// Package upgrade runs earlier versions of the program and this one on the same database, one after the other and side by
// side. See run.sh. Without its variables, nothing runs.
package upgrade

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

type object = map[string]any

const origin = "https://flawforge.example.org"

// this is the version to update to: that of this folder, or another commit.
var this = cmp.Or(os.Getenv("UPGRADE_TO"), "this")

func versions(t *testing.T) []string {
	list := strings.Fields(os.Getenv("UPGRADE_FROM"))
	if len(list) == 0 || os.Getenv("UPGRADE_PROGRAMS") == "" {
		t.Skip("started by tests/upgrade/run.sh")
	}
	return list
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// site is one installation: its database, its Wazuh and its settings. Programs come and go.
type site struct {
	t        *testing.T
	database string // address, or a file for the demo
	demo     bool
	db       *pgx.Conn
	wazuh    *wazuhtest.Server
	env      map[string]string
	logs     string
	clock    bool // with the build whose clock can be set
	rounds   bool // look at Wazuh as installations do; otherwise every read is a full one
}

var sites atomic.Int64

// newSite makes an empty database. Each has one of its own: locks count for a whole database.
func newSite(t *testing.T) *site {
	t.Helper()
	s := &site{t: t, logs: t.TempDir()}
	address := os.Getenv("TEST_DATABASE_URL")
	main, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	defer main.Close(context.Background())
	name := fmt.Sprintf("upgrade_%d_%d", os.Getpid(), sites.Add(1))
	_, err = main.Exec(t.Context(), "CREATE DATABASE "+name)
	ok(t, err)
	u, err := url.Parse(address)
	ok(t, err)
	u.Path = "/" + name
	s.database = u.String()
	s.db, err = pgx.Connect(t.Context(), s.database)
	ok(t, err)
	t.Cleanup(func() {
		s.db.Close(context.Background())
		if main, err := pgx.Connect(context.Background(), address); err == nil {
			main.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
			main.Close(context.Background())
		}
	})
	s.wazuh = wazuhtest.New(1)
	s.wazuh.Fits = true // every program with a finding is in the list, as in Wazuh
	web := httptest.NewTLSServer(withVersions{s.wazuh})
	t.Cleanup(web.Close)
	ca := filepath.Join(s.logs, "ca.pem")
	ok(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}), 0o600))
	s.env = map[string]string{"MODE": "live", "PUBLIC_ORIGIN": origin, "DATABASE_URL": s.database, "INDEXER_URL": web.URL, "INDEXER_USERNAME": "reader", "INDEXER_PASSWORD": "of-the-indexer",
		"EXTRA_CA_CERTS": ca, "AUTH": "local", "ADMIN_USERNAME": "ada", "ADMIN_PASSWORD": firstPassword, "FEEDS": "off", "LISTEN_MINUTES": "0", "FIX_CONFIRM_HOURS": "24", "TRUST_PROXY": "1",
		"OWNER_GROUPS": `{"g-ot":"OT engineering","g-web":"Web team"}`, "HOST_OWNERS": `[{"match":"web*","team":"g-web"},{"match":"*","team":"g-ot"}]`,
		"CONNECTIONS_KEY": "b25seSBmb3IgdGhpcyB0ZXN0LCAzMiBieXRlcyAuLi4="}
	if hours := os.Getenv("UPGRADE_CONFIRM_HOURS"); hours != "" {
		s.env["FIX_CONFIRM_HOURS"] = hours
	}
	return s
}

// withVersions has the version of the package in each record.
type withVersions struct{ *wazuhtest.Server }

func (v withVersions) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := httptest.NewRecorder()
	v.Server.ServeHTTP(got, r)
	var answer object
	if json.Unmarshal(got.Body.Bytes(), &answer) == nil {
		if found, _ := answer["hits"].(object); found != nil {
			for _, hit := range found["hits"].([]any) {
				if fields, _ := hit.(object)["fields"].(object); fields != nil && fields["vulnerability.id"] != nil {
					fields["package.version"] = []any{versionOf(fields)}
				}
			}
			data, _ := json.Marshal(answer)
			got.Body = bytes.NewBuffer(data)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(got.Code)
	w.Write(got.Body.Bytes())
}

// reported are versions in records that are not 1, by agent and package.
var reported sync.Map

// versionOf is the version in a record: a program with a flaw has version 1 when nothing else is said, and a system ends with its own.
func versionOf(fields object) string {
	if said, _ := fields["package.version"].([]any); len(said) == 1 && said[0] != "1" {
		return fmt.Sprint(said[0])
	}
	if agent, _ := fields["agent.id"].([]any); len(agent) == 1 {
		if v, there := reported.Load(fmt.Sprint(agent[0], " ", fields["package.name"].([]any)[0])); there {
			return v.(string)
		}
	}
	if name, _ := fields["package.name"].([]any)[0].(string); strings.Contains(name, "Windows") {
		return name[strings.LastIndex(name, " ")+1:]
	}
	return "1"
}

// program is one running copy.
type program struct {
	*site
	version string
	port    int
	cmd     *exec.Cmd
	ended   chan struct{}
	log     string
	ready   time.Duration // how long it took to start
}

var portsGiven atomic.Int64

// portsFrom is the first of a thousand ports that only this process uses, although others test at the same time. It listens
// on that one until it ends.
var portsFrom = sync.OnceValue(func() int {
	for n := range 22 {
		from := 10000 + (os.Getpid()+n)%22*1000
		if l, err := net.Listen("tcp", fmt.Sprint(":", from)); err == nil {
			portsKept = l
			return from
		}
	}
	panic("no free ports")
})

var portsKept net.Listener

// freePort does not give a port twice: a program needs a moment until it listens. The ports are below those that the system
// takes for connections, and other runs of this test on the same machine have others.
func freePort(t *testing.T) int {
	for {
		port := portsFrom() + 1 + int(portsGiven.Add(1)%999)
		if l, err := net.Listen("tcp", fmt.Sprint(":", port)); err == nil {
			l.Close()
			return port
		}
	}
}

// quick tells whether there is a build of a version whose rounds wait for seconds, see run.sh. UPGRADE_PACE=real leaves it out.
func quick(version string) bool {
	_, err := os.Stat(filepath.Join(os.Getenv("UPGRADE_PROGRAMS"), version+"-quick"))
	return err == nil && os.Getenv("UPGRADE_PACE") != "real"
}

// launch starts a program and does not wait for it.
func (s *site) launch(version string, more ...string) *program {
	s.t.Helper()
	p := &program{site: s, version: version, port: freePort(s.t), ended: make(chan struct{})}
	env := maps.Clone(s.env)
	env["PORT"], env["METRICS_PORT"] = fmt.Sprint(p.port), fmt.Sprint(freePort(s.t))
	for _, x := range more {
		name, value, _ := strings.Cut(x, "=")
		env[name] = value
	}
	file := filepath.Join(os.Getenv("UPGRADE_PROGRAMS"), version)
	if s.clock {
		file += "-clock"
	} else if s.rounds && quick(version) {
		file += "-quick" // see run.sh
	}
	p.cmd = exec.Command(file)
	p.cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}
	for name, value := range env {
		p.cmd.Env = append(p.cmd.Env, name+"="+value)
	}
	f, err := os.CreateTemp(s.logs, version+"-*.log")
	ok(s.t, err)
	p.log, p.cmd.Stdout, p.cmd.Stderr = f.Name(), f, f
	ok(s.t, p.cmd.Start())
	go func() {
		p.cmd.Wait()
		f.Close()
		close(p.ended)
	}()
	s.t.Cleanup(func() { p.kill() })
	return p
}

// start starts a program and waits until it is ready.
func (s *site) start(version string, more ...string) *program {
	s.t.Helper()
	p := s.launch(version, more...)
	if !p.waits(90 * time.Second) {
		s.t.Fatalf("%s does not get ready:\n%s", version, p.said())
	}
	return p
}

func (p *program) waits(most time.Duration) bool {
	began := time.Now()
	path := "/ready"
	if p.demo {
		path = "/api/v1/summary"
	}
	for time.Since(began) < most {
		select {
		case <-p.ended:
			return false
		case <-time.After(20 * time.Millisecond):
		}
		if res, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", p.port, path)); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				p.ready = time.Since(began).Round(10 * time.Millisecond)
				return true
			}
		}
	}
	return false
}

// said returns the end of its log.
func (p *program) said() string {
	data, _ := os.ReadFile(p.log)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	return strings.Join(lines[max(0, len(lines)-25):], "\n")
}

// complaints returns what it logged as an error, and as a warning.
func (p *program) complaints() (errors, warnings []string) {
	data, _ := os.ReadFile(p.log)
	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, `"level":"error"`) {
			errors = append(errors, line)
		} else if strings.Contains(line, `"level":"warn"`) {
			warnings = append(warnings, line)
		}
	}
	return
}

func (p *program) stop() {
	p.t.Helper()
	p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.ended:
	case <-time.After(20 * time.Second):
		p.t.Errorf("%s does not stop", p.version)
		p.kill()
	}
}

func (p *program) kill() {
	p.cmd.Process.Kill()
	<-p.ended
}

const firstPassword, laterPassword = "the first password", "another password, longer"

// person uses a program like the pages do.
type person struct {
	t      *testing.T
	name   string
	cookie string
	bearer string
	mu     sync.Mutex
}

func (u *person) do(p *program, method, path, kind string, body []byte) (int, []byte) {
	u.t.Helper()
	for {
		r, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", p.port, path), bytes.NewReader(body))
		ok(u.t, err)
		if !p.demo {
			r.Host = strings.TrimPrefix(origin, "https://")
			r.Header.Set("Origin", origin)
		} else {
			r.Header.Set("Origin", fmt.Sprintf("http://127.0.0.1:%d", p.port))
		}
		if len(body) > 0 {
			r.Header.Set("Content-Type", kind)
		}
		if u.cookie != "" {
			r.Header.Set("Cookie", u.cookie)
		}
		if u.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+u.bearer)
		}
		res, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, Timeout: 90 * time.Second}).Do(r)
		if err != nil {
			return 0, []byte(err.Error())
		}
		data, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests { // too many changes in one minute
			time.Sleep(5 * time.Second)
			continue
		}
		for _, c := range res.Cookies() {
			if c.Name == "__Host-flawforge" {
				u.cookie = c.Name + "=" + c.Value
			}
		}
		return res.StatusCode, data
	}
}

// call expects an answer that is not an error.
func (u *person) call(p *program, method, path string, body any) object {
	u.t.Helper()
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	status, got := u.do(p, method, path, "application/json", data)
	if status/100 != 2 {
		u.t.Fatalf("%s: %s %s as %s: %d %s", p.version, method, path, u.name, status, got)
	}
	out := object{}
	if len(got) > 0 {
		if err := json.Unmarshal(got, &out); err != nil {
			u.t.Fatalf("%s: %s %s: %s", p.version, method, path, got)
		}
	}
	return out
}

func (u *person) signIn(p *program, password string) {
	u.t.Helper()
	status, got := u.do(p, "POST", "/login", "application/x-www-form-urlencoded", []byte(url.Values{"username": {u.name}, "password": {password}}.Encode()))
	if status != http.StatusFound || u.cookie == "" {
		u.t.Fatalf("%s: %s cannot sign in: %d %.300s", p.version, u.name, status, got)
	}
}

// signedIn tells whether the session still counts.
func (u *person) signedIn(p *program) bool {
	status, _ := u.do(p, "GET", "/api/v1/summary", "", nil)
	return status == http.StatusOK
}

func sorted[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
