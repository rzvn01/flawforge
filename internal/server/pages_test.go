package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/web"
)

// TestServePages is the server for the browser tests in ui/tests/scanners.js, connections.js, looks.js and tickets.js: live mode without Wazuh, with a real
// sign-in, on the port in PAGES_PORT. It has no report yet and ends when its input does. Every account has the same
// password. Without PAGES_PORT there is nothing to do.
func TestServePages(t *testing.T) {
	port := os.Getenv("PAGES_PORT")
	if port == "" {
		t.Skip("only for ui/tests/scanners.js")
	}
	env := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "AUTH": "local", "FEEDS": "off", "CONNECTIONS": os.Getenv("PAGES_CONNECTIONS"), "CONNECTIONS_KEY": randomKey(), "APPEARANCE": os.Getenv("APPEARANCE"), "CONNECTION_PAGES": "of-the-configuration",
		"TICKET_SYSTEMS": os.Getenv("PAGES_TICKETS"), "TICKET_PAGES": "token-of-the-configuration", "OWNER_GROUPS": os.Getenv("PAGES_TEAMS")}
	c, problems := config.Load(func(name string) string { return env[name] })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	// Browsers take the cookies of a sign-in without HTTPS from this address only.
	c.Origin = "http://127.0.0.1:" + port
	if os.Getenv("PAGES_WINDOWS") != "" {
		serveWindows(t, port)
		return
	}
	if os.Getenv("PAGES_SERVERS") != "" {
		serveServers(t, port)
		return
	}
	if mistake := os.Getenv("PAGES_MISTAKE"); mistake != "" {
		serveMistake(t, c, mistake)
		return
	}
	s := onFile(t, c, ":memory:", "a")
	withAccounts(t, s)
	s.dressSignIn()
	ok(t, s.settleReason(t.Context()))
	ok(t, s.startReports(t.Context()))
	ok(t, s.loadDesks(t.Context()))
	toyAt("pages-main").units["web"] = &toyUnit{1, "shop/Deployment/web/nginx", "", []parser.Report{imageReport("registry.example.org/shop/web:1", "d", time.Now(), "CVE-2026-1001", "CVE-2026-1002")}}
	toyAt("pages-second").units["api"] = &toyUnit{1, "shop/Deployment/api/app", "", []parser.Report{imageReport("registry.example.org/shop/api:1", "d", time.Now(), "CVE-2026-1002")}}
	toyAt("pages-broken").broken = &connect.Problem{Text: "The certificate of pages-broken.example.org is not trusted.", Do: "Give its CA with caFile, or its fingerprint."}
	s.poll = 100 * time.Millisecond
	s.background(s.fetchLoop)
	servePages(t, s, s.origin, port)
}

// serveWindows has three Windows hosts of Wazuh, which has lost the findings of a program on two of them. A request for
// /test/look?programs=there or gone has FlawForge look at the lists of programs, in which it is or is not.
func serveWindows(t *testing.T, port string) {
	c := liveSettings(t, newIndexer(t, nil), map[string]string{"AUTH": "local", "ADMIN_USERNAME": "", "ADMIN_PASSWORD": "", "FIX_CONFIRM_HOURS": "0"})
	c.Origin = "http://127.0.0.1:" + port
	const tool = "Example Reader"
	x := &installers{findings: map[string][][3]string{}, programs: map[string]map[string][]string{}}
	for _, id := range []string{"1", "2", "3"} {
		x.findings[id] = [][3]string{{"CVE-2026-0009", "stays", "1"}, {"CVE-2026-0001", tool, "7.0"}, {"CVE-2026-0002", tool, "7.0"}}
		x.programs[id] = map[string][]string{tool: {"7.0"}, "stays": {"1"}}
	}
	s := onFile(t, c, ":memory:", "a")
	s.scanner = x
	withAccounts(t, s)
	n := 0
	look := func() {
		n++
		s.programs = map[string]time.Time{}
		readNow(t, s, fmt.Sprint(n))
	}
	look()
	x.findings["1"], x.findings["2"] = x.findings["1"][:1], x.findings["2"][:1]
	look()
	mux := http.NewServeMux()
	mux.Handle("/", s)
	mux.HandleFunc("/test/look", func(w http.ResponseWriter, r *http.Request) {
		for _, id := range []string{"1", "2"} {
			if delete(x.programs[id], tool); r.FormValue("programs") == "there" && r.FormValue("host") == id {
				x.programs[id][tool] = []string{"7.0"}
			}
		}
		look()
	})
	servePages(t, mux, s.origin, port)
}

// serveServers has three Wazuh servers: the first one, one that was just read, and one that has been away for more than a day.
// One machine has an agent at the first two.
func serveServers(t *testing.T, port string) {
	list, err := json.Marshal([]object{{"name": "Branch office", "kind": "wazuh", "address": "https://wazuh-branch.example.org:9200", "username": "reader", "passwordEnv": "CONNECTION_PAGES"},
		{"name": "Old plant", "kind": "wazuh", "address": "https://wazuh-plant.example.org:9200", "username": "reader", "passwordEnv": "CONNECTION_PAGES"}})
	ok(t, err)
	c := liveSettings(t, newIndexer(t, nil), map[string]string{"AUTH": "local", "ADMIN_USERNAME": "", "ADMIN_PASSWORD": "", "FIX_CONFIRM_HOURS": "0", "CONNECTIONS": string(list), "CONNECTION_PAGES": "of-the-configuration", "CONNECTIONS_KEY": randomKey()})
	c.Origin = "http://127.0.0.1:" + port
	c.Indexer.URL = "https://wazuh.example.org:9200"
	s := onFile(t, c, ":memory:", "a")
	withAccounts(t, s)
	ok(t, s.loadConnections(t.Context()))
	read := func(names ...string) *triage.Inventory {
		x := wazuhtest.New(1)
		key := ""
		for i, name := range names {
			if strings.HasPrefix(name, "key:") {
				if key = name[4:]; key == triage.KeyOf("Branch office") {
					x.Become5()
				}
				continue
			}
			id := fmt.Sprintf("%03d", i+1)
			x.SetAgent(agentAt(id, name, "10.20.0."+fmt.Sprint(len(name))))
			for n := range 3 {
				x.Write(flaw(id, name, fmt.Sprintf("CVE-2026-%d", 1001+(i+n)%5), "openssl"), false)
			}
			x.SetProgram(id, "openssl", "1")
		}
		w, err := scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Server: key}, scan.Tools{Client: &http.Client{Transport: x}})
		ok(t, err)
		inv, err := w.Round(t.Context(), nil, nil, false)
		ok(t, err)
		return inv
	}
	branch, plant := triage.KeyOf("Branch office"), triage.KeyOf("Old plant")
	all := triage.Combine([]triage.Part{{Inv: read("web-01", "database-01", "laptop-of-both")}, {Key: branch, Link: "Branch office", Name: "Branch office", Inv: read("key:"+branch, "till-01", "till-002", "laptop-of-both")},
		{Key: plant, Link: "Old plant", Name: "Old plant", Inv: read("key:"+plant, "press-0001", "press-00002")}})
	ok(t, s.take(t.Context(), &store.Snapshot{Inventory: all, Version: "1"}, time.Now()))
	now := time.Now()
	ok(t, s.db.SaveBlob(t.Context(), linkBlob("Branch office"), &fetched{Began: now.Add(-3 * time.Minute), Ended: now.Add(-2 * time.Minute), Good: now.Add(-2 * time.Minute), Next: now.Add(13 * time.Minute)}))
	ok(t, s.db.SaveBlob(t.Context(), linkBlob("Old plant"), &fetched{Began: now.Add(-6 * time.Minute), Ended: now.Add(-5 * time.Minute), Good: now.Add(-30 * time.Hour), Next: now.Add(10 * time.Minute), Failures: 31, Failing: now.Add(-29 * time.Hour),
		Problem: "Nothing answers at wazuh-plant.example.org:9200.", Do: "Look whether the indexer runs."}))
	for _, l := range s.allLinks() {
		_, err := s.stateOf(t.Context(), l)
		ok(t, err)
	}
	s.started = now.Add(-time.Hour)
	servePages(t, s, s.origin, port)
}

func servePages(t *testing.T, handler http.Handler, origin, port string) {
	listener, err := net.Listen("tcp4", "127.0.0.1:"+port)
	ok(t, err)
	pages := &http.Server{Handler: handler, ReadHeaderTimeout: time.Minute}
	go pages.Serve(listener)
	fmt.Println("ready " + origin)
	os.Stdin.Read(make([]byte, 1))
	ok(t, pages.Shutdown(context.Background()))
}

// withAccounts makes an account for each role.
func withAccounts(t *testing.T, s *Server) {
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	for _, role := range []string{"admin", "analyst", "reader"} {
		ok(t, s.db.SaveUser(t.Context(), store.User{Username: role, Name: "The " + role, Role: role, Groups: []string{}, Hash: hash, Changed: "x"}))
	}
	// The sign-in insists on HTTPS, so the tests send its form with that origin.
	s.auth, err = auth.New(t.Context(), s.cfg.SignIn, publicOrigin, &memorySessions{accounts: accounts{s.db}, all: map[string]json.RawMessage{}}, nil)
	ok(t, err)
}

// A person gets a page also when nothing works, and a script gets JSON.
func TestThePageWithoutADatabase(t *testing.T) {
	for _, c := range []struct {
		page         bool
		method       string
		kind, answer string
	}{
		{true, "GET", "text/html", "<p>The database cannot be reached right now. Try again in a minute.</p>"},
		{false, "GET", "application/problem+json", "The database cannot be reached right now."},
		{false, "POST", "application/problem+json", "it is not known whether this was saved"},
	} {
		w := httptest.NewRecorder()
		a := &answer{ResponseWriter: w, page: c.page}
		a.fail(httptest.NewRequest(c.method, "/overview", nil), "x", store.ErrSilent)
		if w.Code != 503 || w.Header().Get("Content-Type") != c.kind || !strings.Contains(w.Body.String(), c.answer) {
			t.Errorf("%+v: %d %s %s", c, w.Code, w.Header(), w.Body)
		}
	}
}

// Two versions side by side give each other's scripts, so that a page of either works whichever replica answers.
func TestFilesOfAnotherVersion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "db")
	c := withoutWazuh(t, nil).cfg
	before, now := onFile(t, c, file, "before"), onFile(t, c, file, "now")
	const script, other = "/assets/index-AAAAAAAA.js", "/assets/index-BBBBBBBB.js"
	for s, at := range map[*Server]string{before: script, now: other} {
		s.files = map[string]web.File{at: {Type: "text/javascript", Data: []byte(at)}, "/theme.js": {Data: []byte("x")}}
		s.mux = s.newMux()
		ok(t, s.db.KeepFiles(t.Context(), s.ownFiles(), filesUnused))
	}
	stranger := &person{t: t}
	for _, s := range []*Server{before, now} {
		for _, at := range []string{script, other} {
			w := stranger.send(s, "GET", at, "", nil)
			if w.Code != 200 || w.Body.String() != at || w.Header().Get("Content-Type") != "text/javascript" || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
				t.Error(at, w.Code, w.Header(), w.Body)
			}
		}
	}
	for _, at := range []string{"/assets/index-CCCCCCCC.js", "/assets/x/../index-AAAAAAAA.js", "/theme2.js"} {
		if w := stranger.send(now, "GET", at, "", nil); w.Code == 200 {
			t.Error(at, w.Code)
		}
	}
	// What no replica has any more goes away.
	ok(t, now.db.KeepFiles(t.Context(), now.ownFiles(), -time.Hour))
	equal(t, "forgotten", stranger.send(now, "GET", script, "", nil).Code == 200, false)
}

// What starts the page is part of it, so that it cannot come from another version. No other script is allowed there.
func TestTheScriptInsideOfThePage(t *testing.T) {
	s := onFile(t, withoutWazuh(t, nil).cfg, ":memory:", "x")
	w := (&person{t: t}).send(s, "GET", "/overview", "", nil)
	_, rest, _ := strings.Cut(w.Body.String(), "<script>")
	script, _, _ := strings.Cut(rest, "</script>")
	sum := sha256.Sum256([]byte(script))
	want := "; script-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	if policy := w.Header().Get("Content-Security-Policy"); !strings.Contains(script, "async function repair()") || !strings.HasSuffix(policy, want) || strings.Contains(policy, "script-src 'self' 'unsafe") {
		t.Errorf("%.60q %s", script, policy)
	}
	equal(t, "no script, no exception", pagePolicy([]byte("<html>")), contentPolicy)
}
