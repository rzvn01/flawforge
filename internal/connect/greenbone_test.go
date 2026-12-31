package connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/testrace"
)

// gvmd plays the manager of Greenbone. What it says was taken from gvmd 26.48, also its answers to what is wrong: only
// get_version works before the sign-in and everything else ends the connection, a page never has more rows than the
// maximum, reports come in pages unless they are asked for whole, and hosts without results only on demand.
type gvmd struct {
	net.Listener
	mu    sync.Mutex
	tasks []gvmdTask
	role  string
	asked []string
	rows  int // most tasks on a page

	drop  string // closes the connection at this command
	cut   int    // closes it after so many bytes of a report
	slow  time.Duration
	greet string // instead of GMP

	quality string // that the last report was asked for with
}

type gvmdTask struct {
	id, name, report string // of the last finished report
	xml              string // results and hosts
	forbidden        bool
}

func newGvmd(t *testing.T) (*gvmd, string) {
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	certificate := s.TLS.Certificates[0]
	s.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	ok(t, err)
	g := &gvmd{Listener: l, role: "Observer", rows: 1000}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go g.serve(conn)
		}
	}()
	sum := sha256.Sum256(certificate.Certificate[0])
	return g, hex.EncodeToString(sum[:])
}

func (g *gvmd) serve(conn net.Conn) {
	defer conn.Close()
	in := xml.NewDecoder(bufio.NewReader(conn))
	signedIn := false
	for {
		t, err := in.Token()
		if err != nil {
			return
		}
		e, is := t.(xml.StartElement)
		if !is {
			continue
		}
		var command struct {
			Attrs    []xml.Attr `xml:",any,attr"`
			User     string     `xml:"credentials>username"`
			Password string     `xml:"credentials>password"`
		}
		if in.DecodeElement(&command, &e) != nil {
			return
		}
		attrs := map[string]string{}
		for _, a := range command.Attrs {
			attrs[a.Name.Local] = a.Value
		}
		g.mu.Lock()
		name := e.Name.Local
		g.asked = append(g.asked, name)
		drop, greet := g.drop == name, g.greet
		answer := ""
		switch {
		case greet != "":
			answer = greet
		case name == "get_version":
			answer = `<get_version_response status="200" status_text="OK"><version>22.7</version></get_version_response>`
		case name == "authenticate" && command.User == "reader" && command.Password == `p<&>"ü`:
			signedIn = true
			answer = `<authenticate_response status="200" status_text="OK"><role>` + g.role + `</role><timezone>UTC</timezone></authenticate_response>`
		case name == "authenticate":
			answer = `<authenticate_response status="400" status_text="Authentication failed"/>`
		case !signedIn:
			io.WriteString(conn, `<gmp_response status="400" status_text="Only command GET_VERSION is allowed before AUTHENTICATE"/>`)
			g.mu.Unlock()
			return
		case name == "get_tasks":
			answer = g.list(attrs)
		case name == "get_reports":
			g.quality = term(attrs["filter"], "min_qod")
			answer = g.report(attrs)
		default:
			answer = `<gmp_response status="400" status_text="Bogus command name"/>`
		}
		cut, slow := g.cut, g.slow
		g.mu.Unlock()
		if drop {
			return
		}
		time.Sleep(slow)
		if name == "get_reports" && cut > 0 {
			io.WriteString(conn, answer[:min(cut, len(answer))])
			return
		}
		if _, err := io.WriteString(conn, answer); err != nil {
			return
		}
	}
}

func term(filter, name string) string {
	for _, word := range strings.Fields(filter) {
		if v, ok := strings.CutPrefix(word, name+"="); ok {
			return v
		}
	}
	return ""
}

func (g *gvmd) list(attrs map[string]string) string {
	if g.role == "None" {
		return `<get_tasks_response status="400" status_text="Permission denied"/>`
	}
	first, _ := strconv.Atoi(term(attrs["filter"], "first"))
	rows, _ := strconv.Atoi(term(attrs["filter"], "rows"))
	if rows < 1 || rows > g.rows {
		rows = g.rows
	}
	var out strings.Builder
	out.WriteString(`<get_tasks_response status="200" status_text="OK"><apply_overrides>0</apply_overrides>`)
	for i := max(first, 1) - 1; i < len(g.tasks) && i < first-1+rows; i++ {
		t := g.tasks[i]
		fmt.Fprintf(&out, `<task id="%s"><owner><name>admin</name></owner><name>%s</name><comment>a > b</comment><usage_type>scan</usage_type><target id=""><name></name></target><status>Done</status><report_count>1<finished>1</finished></report_count><current_report><report id="running"><timestamp/></report></current_report>`, t.id, t.name)
		if t.report != "" {
			fmt.Fprintf(&out, `<last_report><report id="%s"><timestamp>2026-12-23T11:44:46Z</timestamp></report></last_report>`, t.report)
		}
		out.WriteString("</task>")
	}
	fmt.Fprintf(&out, `<tasks start="%d" max="%d"/><task_count>%d<filtered>%d</filtered><page>1</page></task_count></get_tasks_response>`, first, rows, len(g.tasks), len(g.tasks))
	return out.String()
}

var oneHost = regexp.MustCompile(`<host><ip>.*?</host>`)

func (g *gvmd) report(attrs map[string]string) string {
	for _, t := range g.tasks {
		if t.report != attrs["report_id"] {
			continue
		}
		if t.forbidden {
			return `<get_reports_response status="400" status_text="Permission denied"/>`
		}
		body, filter := t.xml, attrs["filter"]
		if attrs["details"] != "1" {
			body = ""
		}
		all := strings.Count(body, "<result ")
		if attrs["ignore_pagination"] != "1" && all > 10 {
			body = body[:strings.Index(body, "</result>")+len("</result>")] + "</results>"
		}
		if term(filter, "result_hosts_only") != "0" {
			body = oneHost.ReplaceAllStringFunc(body, func(h string) string {
				ip := h[len("<host><ip>"):strings.Index(h, "</ip>")]
				if strings.Contains(body, "<host>"+ip+"<") {
					return h
				}
				return ""
			})
		}
		return `<get_reports_response status="200" status_text="OK"><report id="` + t.report + `" format_id="" extension="" content_type="application/xml"><owner><name>admin</name></owner><report id="` + t.report + `"><gmp><version>22.7</version></gmp><filters id=""><term>` + filter + `</term></filters><scan_run_status>Done</scan_run_status>` +
			body + `<result_count>` + fmt.Sprint(all) + `<filtered>` + fmt.Sprint(all) + `</filtered></result_count><scan_end>2026-12-20T09:00:00Z</scan_end></report></report></get_reports_response>`
	}
	return `<get_reports_response status="404" status_text="Failed to find report '` + attrs["report_id"] + `'"/>`
}

// gvmdReport makes results for hosts, and hosts without any.
func gvmdReport(n int, end string, hosts ...string) string {
	var out strings.Builder
	out.WriteString(`<results max="-1" start="1">`)
	for i := range n {
		h := hosts[i%len(hosts)]
		fmt.Fprintf(&out, `<result id="r%d"><name>Flaw</name><host>%s<asset asset_id=""/><hostname>h%s.example.org</hostname></host><port>443/tcp</port><nvt oid="1.%d"><name>A &lt;flaw&gt; %d</name><refs><ref type='cve' id="CVE-2024-%d"/></refs></nvt><threat>High</threat><severity>7.5</severity><qod><value>80</value></qod><description><![CDATA[a > b </x> ]]></description></result>`, i, h, h[strings.LastIndex(h, ".")+1:], i, i, 10000+i)
	}
	out.WriteString("</results>")
	for _, h := range append(hosts, "10.9.9.9") {
		fmt.Fprintf(&out, `<host><ip>%s</ip><asset asset_id=""/><start>2026-12-20T08:00:00Z</start><end>%s</end><detail><name>best_os_txt</name><value>Debian</value></detail></host>`, h, end)
	}
	return out.String()
}

func greenboneAt(t *testing.T, address, fingerprint, password string) *greenbone {
	t.Helper()
	more := ""
	if fingerprint != "" {
		more = `,"fingerprint":"` + fingerprint + `"`
	}
	list, problems := Load([]byte(`[{"name":"G","kind":"greenbone","username":"reader","passwordEnv":"CONNECTION_G","address":"`+address+`"`+more+`}]`), func(string) string { return password })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	c, reason, _, _ := Use(list[0], nil, nil)
	if reason != nil {
		t.Fatal(reason)
	}
	tools, err := NewTools(c, nil, Allow{})
	ok(t, err)
	g, err := c.Kind.Open(c, tools)
	ok(t, err)
	return g.(*greenbone)
}

const rightPassword = `p<&>"ü`

func TestGreenbone(t *testing.T) {
	server, pin := newGvmd(t)
	server.rows = 7
	for i := range 23 {
		server.tasks = append(server.tasks, gvmdTask{id: fmt.Sprint("t", i), name: fmt.Sprint("Task &amp; ", i), report: fmt.Sprint("r", i), xml: gvmdReport(3, "2026-12-20T09:00:00Z", "10.0.0.1", "10.0.0.2")})
	}
	server.tasks[5].report = "" // never finished
	server.tasks[6].xml = gvmdReport(5000, "2026-12-20T09:00:00Z", "10.0.0.1", "10.0.0.2")
	server.tasks[7].forbidden = true
	server.tasks[8].xml = "<results><result></results>" // damaged
	server.tasks[9].xml = ""
	g := greenboneAt(t, server.Addr().String(), pin, rightPassword)
	text, err := g.Check(t.Context())
	if ok(t, err); text != "Works. The user sees 23 scan tasks, 22 of them with a finished report." {
		t.Error(text)
	}
	list, err := g.List(t.Context(), "")
	ok(t, err)
	if len(list.Units) != 22 || list.Units[0].Name != "Task & 0" || list.Note != "" {
		t.Fatalf("%d units, %+v", len(list.Units), list)
	}
	get := func(i int) ([]report.Report, error) {
		return g.Get(t.Context(), &Unit{Key: fmt.Sprint("t", i), Version: fmt.Sprint("r", i), Name: "x"})
	}
	for _, i := range []int{0, 6, 1} {
		all, err := get(i)
		ok(t, err)
		found := 0
		for _, r := range all {
			found += len(r.Findings)
			if r.Partial != "" {
				t.Error(r.Partial)
			}
		}
		if want := map[int]int{0: 3, 1: 3, 6: 5000}[i]; len(all) != 3 || found != want {
			t.Errorf("task %d: %d hosts with %d findings", i, len(all), found)
		}
	}
	connections := strings.Count(strings.Join(server.asked, " "), "authenticate")
	if connections != 2 { // one of Check
		t.Errorf("%d sign-ins", connections)
	}
	if _, err := g.Get(t.Context(), &Unit{Key: "x", Version: "none"}); err != ErrGone {
		t.Error(err)
	}
	if _, err := get(7); err == nil || !strings.Contains(err.Error(), "may not read the report") || strings.Contains(err.Error(), "denied") {
		t.Error(err)
	}
	damaged := new(report.Error)
	for _, i := range []int{8, 9} {
		if _, err := get(i); !errors.As(err, &damaged) {
			t.Error(err)
		}
	}
	if all, err := get(0); err != nil || len(all) != 3 {
		t.Error("after errors:", err)
	}

	// Broken off in the middle: once is tried again on a new connection, then it is an error and never half a report.
	server.mu.Lock()
	server.cut = 3000
	server.mu.Unlock()
	all, err := get(6)
	p := new(Problem)
	if all != nil || !errors.As(err, &p) || !strings.Contains(p.Text, "broke off") {
		t.Error(all, err)
	}
	server.mu.Lock()
	server.cut, server.role = 0, "Admin"
	server.mu.Unlock()
	if list, err = g.List(t.Context(), ""); err != nil || !strings.Contains(list.Note, "Observer is enough") {
		t.Error(list, err)
	}
	// gvmd closes a quiet connection: nobody notices.
	g.s.conn.Close()
	if _, err := get(0); err != nil {
		t.Error(err)
	}
	g.Done()
}

// With the switch, every report is fetched again, with the results that Greenbone calls uncertain.
func TestGreenboneUncertain(t *testing.T) {
	server, pin := newGvmd(t)
	server.tasks = []gvmdTask{{id: "t", name: "Task", report: "r", xml: gvmdReport(3, "2026-12-20T09:00:00Z", "10.0.0.1")}}
	versions := map[string]bool{}
	for uncertain, quality := range map[bool]string{false: "70", true: "0"} {
		g := greenboneAt(t, server.Addr().String(), pin, rightPassword)
		g.uncertain = uncertain
		list, err := g.List(t.Context(), "")
		ok(t, err)
		versions[list.Units[0].Version] = true
		all, err := g.Get(t.Context(), &list.Units[0])
		ok(t, err)
		if len(all) == 0 || all[0].Partial != "" || server.quality != quality {
			t.Errorf("uncertain %v: asked with %q, %d reports, %+v", uncertain, server.quality, len(all), all)
		}
	}
	if len(versions) != 2 {
		t.Error("the switch fetches nothing again:", versions)
	}
}

func TestGreenboneRefuses(t *testing.T) {
	server, pin := newGvmd(t)
	at := server.Addr().String()
	fails := func(what string, g *greenbone, want string) {
		t.Helper()
		_, err := g.Check(t.Context())
		p := new(Problem)
		if !errors.As(err, &p) || !strings.Contains(p.Text, want) {
			t.Errorf("%s: %v", what, err)
		}
		if err != nil && (strings.Contains(err.Error(), "ü") || strings.Contains(err.Error(), "wrong-one")) {
			t.Errorf("%s: the password is in %v", what, err)
		}
	}
	fails("wrong password", greenboneAt(t, at, pin, "wrong-one"), "refused the user name or the password")
	fails("no fingerprint", greenboneAt(t, at, "", rightPassword), "not trusted")
	fails("another fingerprint", greenboneAt(t, at, strings.Repeat("ab", 32), rightPassword), "not the expected one")
	fails("no permission", func() *greenbone { server.role = "None"; return greenboneAt(t, at, pin, rightPassword) }(), "may not list")
	server.role = "Observer"
	for _, greet := range []string{"HTTP/1.1 400 Bad Request\r\n\r\n", "SSH-2.0-x\r\n", `<html><body>x</body></html>`, `<get_version_response status="200"><version>INNER TEXT</version></get_version_response>`, `<get_version_response status="500"/>`} {
		server.greet = greet
		_, err := greenboneAt(t, at, pin, rightPassword).Check(t.Context())
		if err == nil || !strings.Contains(err.Error(), "does not speak GMP") || strings.Contains(err.Error(), "INNER") {
			t.Errorf("%q: %v", greet, err)
		}
	}
	server.greet = ""
	server.drop = "authenticate"
	fails("closed", greenboneAt(t, at, pin, rightPassword), "broke off")
	server.drop = ""
	// A stop ends it at once, also in a slow answer.
	server.slow = 10 * time.Second
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, err := greenboneAt(t, at, pin, rightPassword).Check(ctx); err == nil || time.Since(began) > testrace.Time(3*time.Second) {
		t.Error(err, time.Since(began))
	}
	server.Close()
	fails("nobody there", greenboneAt(t, at, pin, rightPassword), "refuses the connection")
	plain, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	defer plain.Close()
	go func() {
		c, err := plain.Accept()
		if err == nil {
			io.WriteString(c, "SSH-2.0-OpenSSH\r\n")
			time.Sleep(time.Second)
			c.Close()
		}
	}()
	fails("no TLS", greenboneAt(t, plain.Addr().String(), pin, rightPassword), "does not speak TLS")
}

// The answer of a real gvmd 26.48.0 about a report that was imported into it.
func TestRealGvmdReport(t *testing.T) {
	data, err := os.ReadFile("testdata/gvmd-26.48.xml")
	ok(t, err)
	in := bufio.NewReader(io.MultiReader(bytes.NewReader(data), strings.NewReader("<next/>")))
	list, err := report.Parse(&element{r: in}, MostReport)
	ok(t, err)
	if len(list) != 3 {
		t.Fatal(len(list), "hosts")
	}
	found := 0
	for _, r := range list {
		found += len(r.Findings)
		if r.Partial != "" || r.Scanned.Format(time.DateOnly) != "2026-12-20" || r.Asset.OS != "Debian GNU/Linux 12" {
			t.Errorf("%+v", r)
		}
	}
	if rest, _ := io.ReadAll(in); found != 11 || string(rest) != "<next/>" {
		t.Error(found, string(rest))
	}
}

// Elements end where a parser sees their end, whatever is in them.
func TestElement(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var node func(depth int) string
	node = func(depth int) string {
		name := string(rune('a' + r.IntN(5)))
		attrs := []string{"", ` x="1 > 2"`, ` y='"/>'`, ` z = "'"`, ` u="a/"`}[r.IntN(5)]
		if depth == 0 || r.IntN(4) == 0 {
			return "<" + name + attrs + []string{"/>", " />", "></" + name + " >"}[r.IntN(3)]
		}
		body := ""
		for range r.IntN(4) {
			body += []string{node(depth - 1), "text &gt; / > ", "<!-- <x> -- > ->-->", "<![CDATA[</a> ]] > ]>]]>", "<?pi <x> ?>", "<!---->", "<![CDATA[]]>"}[r.IntN(7)]
		}
		return "<" + name + attrs + ">" + body + "</" + name + ">"
	}
	for range 5000 {
		all, want := "", []string{}
		for range 3 {
			n := node(4)
			want = append(want, n)
			all += n
		}
		in := bufio.NewReaderSize(strings.NewReader(all), 16+r.IntN(50))
		for _, n := range want {
			got, err := io.ReadAll(&element{r: in})
			if err != nil || string(got) != n {
				t.Fatalf("%q instead of %q in %q: %v", got, n, all, err)
			}
		}
		if _, err := io.ReadAll(&element{r: bufio.NewReader(strings.NewReader(want[0][:len(want[0])-1]))}); err != io.ErrUnexpectedEOF {
			t.Fatal(err)
		}
	}
}

// A real gvmd: TEST_GREENBONE is a list of address, fingerprint, user and password with spaces between them.
func TestRealGvmd(t *testing.T) {
	x := strings.SplitN(os.Getenv("TEST_GREENBONE"), " ", 4)
	if len(x) < 4 {
		t.Skip("TEST_GREENBONE is not set")
	}
	at := func(fingerprint, password string) Connector {
		g := greenboneAt(t, x[0], fingerprint, password)
		g.user = x[2]
		return g
	}
	for what, g := range map[string]Connector{"wrong password": at(x[1], "wrong"), "certificate": at("", x[3])} {
		text, err := g.Check(t.Context())
		t.Logf("%s: %q %v", what, text, err)
		if err == nil {
			t.Error(what, "works")
		}
	}
	g := at(x[1], x[3])
	text, err := g.Check(t.Context())
	ok(t, err)
	t.Log(text)
	list, err := g.List(t.Context(), "")
	ok(t, err)
	t.Log("note:", list.Note)
	for _, u := range list.Units {
		began := time.Now()
		all, err := g.Get(t.Context(), &u)
		found, skipped, partial := 0, 0, ""
		for _, r := range all {
			found, skipped, partial = found+len(r.Findings), skipped+r.Skipped, r.Partial
		}
		t.Logf("%s: %d hosts, %d findings, %d skipped, partial %q, %v, %v", u.Name, len(all), found, skipped, partial, time.Since(began).Round(time.Millisecond), err)
	}
	_, err = g.Get(t.Context(), &Unit{Key: "x", Version: "33333333-3333-4333-8333-333333333333"})
	t.Log("unknown report:", err)
}
