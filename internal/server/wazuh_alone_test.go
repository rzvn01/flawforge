package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// networked starts a server at an address of the network, because no connection from the page may go to the computer itself.
func networked(t *testing.T, does http.Handler) *httptest.Server {
	t.Helper()
	all, err := net.InterfaceAddrs()
	ok(t, err)
	for _, a := range all {
		if n, is := a.(*net.IPNet); is && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			l, err := net.Listen("tcp", net.JoinHostPort(n.IP.String(), "0"))
			if err != nil {
				continue
			}
			x := httptest.NewUnstartedServer(does)
			x.Listener.Close()
			x.Listener = l
			x.StartTLS()
			t.Cleanup(x.Close)
			return x
		}
	}
	t.Skip("this computer is in no network")
	return nil
}

func inNetwork(t *testing.T, found map[string][]string) *indexer {
	t.Helper()
	x := &indexer{found: found}
	x.Server = networked(t, x)
	return x
}

func printOf(x *httptest.Server) string {
	sum := sha256.Sum256(x.Certificate().Raw)
	return hex.EncodeToString(sum[:])
}

// Two replicas without any scanner in the configuration. Somebody adds a Wazuh server on the page: its hosts are there, its
// repairs count, they stay while it is away and after the database has lost the cache. A server can come into the
// configuration and leave it again beside it. After the last one is removed, there is nothing, as at the beginning.
func TestWazuhIsAConnectionLikeTheOthers(t *testing.T) {
	address := schema(t)
	x := inNetwork(t, map[string][]string{"till": {"CVE-1", "CVE-3"}, "web": {"CVE-1"}})
	other := newIndexer(t, map[string][]string{"db": {"CVE-7"}})
	env := map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password", "CONNECTIONS_KEY": randomKey(),
		"INDEXER_URL": "", "INDEXER_USERNAME": "", "INDEXER_PASSWORD": ""}
	with := maps.Clone(env)
	for _, name := range []string{"INDEXER_URL", "INDEXER_USERNAME", "INDEXER_PASSWORD"} {
		delete(with, name)
	}
	c := liveSettings(t, x, env)
	a, b := start(t, c), start(t, c)
	defer func() { a.Close(); b.Close() }()
	ready := func(s *Server) bool {
		return (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
	}
	hosts := func(s *Server) (out []string) {
		for _, h := range s.fresh().Inv.Hosts {
			out = append(out, triage.OwnID(h.ID))
		}
		slices.Sort(out)
		return out
	}
	shows := func(what string, want []string, on ...*Server) {
		t.Helper()
		for _, s := range on {
			eventually(t, what, func() bool { return s.now.Load() != nil && ready(s) && slices.Equal(hosts(s), want) })
		}
	}
	shows("nothing at first", nil, a, b)
	me := &person{t: t}
	me.signIn(a, "the first password")
	me.v1(a, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(a, "another password")
	wazuh := func(s *Server) bool { return me.v1(s, "GET /summary", nil, 200)["wazuh"].(bool) }
	equal(t, "nothing of Wazuh", wazuh(a), false)
	equal(t, "no row", len(me.v1(a, "GET /connections", nil, 200)["items"].([]any)), 0)

	print := printOf(x.Server)
	values := object{"name": "Wazuh", "address": x.URL, "username": "reader", "fingerprint": print}
	me.use(a, "add", "", object{"kind": "wazuh", "values": values, "password": "secret-of-the-indexer"}, 200)
	both := []string{"till@till", "web@web"}
	shows("the hosts", both, a, b)
	equal(t, "findings", a.fresh().Inv.Count(), 3)
	equal(t, "Wazuh is read", []bool{wazuh(a), wazuh(b)}, []bool{true, true})
	row := func(s *Server) map[string]any {
		t.Helper()
		list := me.v1(s, "GET /connections", nil, 200)["items"].([]any)
		equal(t, "one row", len(list), 1)
		return list[0].(map[string]any)
	}
	eventually(t, "the row is well", func() bool { r := row(a); return r["state"] == "ok" && r["assets"] == 2.0 && r["findings"] == 3.0 })
	id := row(a)["id"].(string)
	till := triage.OnServer(triage.KeyOf(id), "till@till")
	equal(t, "its server", me.v1(a, "GET /hosts/"+till, nil, 200)["servers"], []any{"Wazuh"})
	me.v1(a, "GET /vulnerabilities/CVE-1", nil, 200)
	me.decide(a, "CVE-1", "Duplicate")
	equal(t, "a decision on the other replica", me.stateOf(b, "CVE-1"), "Duplicate")
	me.use(a, "add", "", object{"kind": "wazuh", "values": object{"name": "Again", "address": x.URL, "username": "reader", "fingerprint": print}, "password": "secret-of-the-indexer"}, http.StatusBadRequest)

	press := func() {
		for _, s := range []*Server{a, b} {
			s.link(id).pressed.Store(true)
			s.wakeLinks()
		}
	}
	x.set(map[string][]string{"till": {"CVE-1"}, "web": {"CVE-1"}}, nil)
	press()
	eventually(t, "the fix", func() bool { return me.changes(a, "CVE-3") == 1 })

	// One in the configuration comes beside it, and goes again.
	a.Close()
	b.Close()
	d := liveSettings(t, other, maps.Clone(with))
	a, b = start(t, d), start(t, d)
	shows("with one in the configuration", []string{"db@db", "till@till", "web@web"}, a, b)
	equal(t, "nothing of the other is fixed", me.changes(a, "CVE-1"), 0)
	a.Close()
	b.Close()
	a, b = start(t, c), start(t, c)
	shows("without it", both, a, b)
	equal(t, "that is no fix", me.changes(a, "CVE-7"), 0)
	equal(t, "one row", row(a)["name"], "Wazuh")

	// It is away while the database has lost what is only a cache, and while nobody has it in memory.
	x.mu.Lock()
	x.found = nil
	x.mu.Unlock()
	a.Close()
	b.Close()
	conn, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	_, err = conn.Exec(t.Context(), "TRUNCATE triage_cache")
	ok(t, err)
	ok(t, conn.Close(t.Context()))
	a, b = start(t, c), start(t, c)
	shows("after the loss", both, a, b)
	equal(t, "nothing is fixed", me.changes(a, "CVE-1"), 0)

	mark := me.use(a, "show", url.PathEscape(id), nil, 200)["mark"]
	me.use(a, "remove", url.PathEscape(id), object{"mark": mark, "findings": "forget"}, 200)
	shows("after the removal", nil, a, b)
	eventually(t, "nothing of Wazuh is left", func() bool { return !wazuh(a) && !wazuh(b) })
	equal(t, "nor fixed", me.changes(a, "CVE-1"), 0)
	a.Close()
	b.Close()
	a, b = start(t, d), start(t, d)
	shows("the one in the configuration alone", []string{"db@db"}, a, b)
	if a.fresh().Inv.Several() {
		t.Error("one server has parts")
	}
	if strings.Contains(hosts(a)[0], ".") {
		t.Error("its hosts have the key of a connection")
	}
}

// Two Wazuh servers from the page have an agent with the same number. One of them has an API and a dashboard: its configuration
// checks and its link are there on both replicas, and only for its own hosts.
func TestChecksAndLinksOfAServerFromThePage(t *testing.T) {
	address := schema(t)
	plain := func(name, cve string) *httptest.Server {
		x := wazuhtest.New(1)
		x.SetAgent(wazuhtest.Agent{ID: "001", Name: name, OS: "Ubuntu 22.04", Status: "active"})
		x.SetProgram("001", "openssl", "1")
		x.Write(wazuhtest.Record{Agent: "001", Name: name, OS: "Ubuntu 22.04", Package: "openssl", CVE: cve, Severity: "High", Score: 7.5, Detected: time.Now().AddDate(0, 0, -40)}, false)
		x.Refresh()
		return networked(t, x)
	}
	one, two := plain("till", "CVE-1"), plain("desk", "CVE-2")
	var asked, status atomic.Int64
	var mu sync.Mutex
	plays := &wazuhtest.API{Before: func(path string) int {
		if strings.HasPrefix(path, "/sca/") {
			asked.Add(1)
		}
		return int(status.Load())
	}}
	api := networked(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		plays.ServeHTTP(w, r)
	}))
	c := liveSettings(t, &indexer{Server: one}, map[string]string{"DATABASE_URL": address, "LISTEN_MINUTES": "15", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password", "CONNECTIONS_KEY": randomKey(), "WAZUH_API_RATE": "6000",
		"OWNER_GROUPS": `{"g-a":"Team A"}`, "HOST_OWNERS": `[{"match":"till","team":"g-a"}]`,
		"INDEXER_URL": "", "INDEXER_USERNAME": "", "INDEXER_PASSWORD": ""})
	a, b := start(t, c), start(t, c)
	defer func() { a.Close(); b.Close() }()
	eventually(t, "the start", func() bool { return a.now.Load() != nil && b.now.Load() != nil })
	me := &person{t: t}
	me.signIn(a, "the first password")
	me.v1(a, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(a, "another password")

	values := object{"name": "Shops", "address": one.URL, "username": "reader", "fingerprint": printOf(one), "dashboard": "wazuh.example.org/",
		"apiAddress": api.URL, "apiUsername": "checks", "apiFingerprint": printOf(api)}
	shops := object{"kind": "wazuh", "values": values, "password": "secret-of-the-indexer"}
	me.use(a, "add", "", shops, http.StatusBadRequest) // without the password of the API
	shops["secondPassword"] = "secret-of-the-api"
	check := me.use(a, "check", "", shops, 200)
	if !strings.Contains(fmt.Sprint(check["text"]), "The Wazuh API works too.") {
		t.Error(check)
	}
	for _, wrong := range []object{{"dashboard": "http://wazuh.example.org"}, {"dashboard": "javascript:alert(1)"}, {"apiAddress": "http://10.0.0.1:55000"}, {"apiUsername": ""}, {"apiAddress": ""}} {
		bad := maps.Clone(values)
		maps.Copy(bad, wrong)
		me.use(a, "add", "", object{"kind": "wazuh", "values": bad, "password": "p", "secondPassword": "q"}, http.StatusBadRequest)
	}
	me.use(a, "add", "", shops, 200)
	// Two at the same time would take turns, with a pause of minutes.
	eventually(t, "the first server", func() bool { return len(a.fresh().Inv.Hosts) == 1 })
	me.use(a, "add", "", object{"kind": "wazuh", "values": object{"name": "Office", "address": two.URL, "username": "reader", "fingerprint": printOf(two)}, "password": "p"}, 200)
	ids := map[string]string{}
	for _, x := range me.v1(a, "GET /connections", nil, 200)["items"].([]any) {
		row := x.(map[string]any)
		ids[row["name"].(string)] = row["id"].(string)
	}
	host := func(s *Server, name string) map[string]any {
		return me.v1(s, "GET /hosts/"+triage.OnServer(triage.KeyOf(ids[name]), map[string]string{"Shops": "001@till", "Office": "001@desk"}[name]), nil, 200)
	}
	for _, s := range []*Server{a, b} {
		eventually(t, "both servers", func() bool { return len(s.fresh().Inv.Hosts) == 2 })
	}
	failing := func(s *Server, name string) int {
		s.assessFurther(t.Context())
		list, _ := host(s, name)["checks"].([]any)
		return len(list)
	}
	eventually(t, "the checks", func() bool { return failing(a, "Shops") == 1 })
	reads := asked.Load()
	eventually(t, "the checks at the other replica", func() bool { return failing(b, "Shops") == 1 })
	equal(t, "which did not ask again", asked.Load(), reads)
	equal(t, "nothing of the other server", failing(a, "Office"), 0)
	equal(t, "the link", host(b, "Shops")["inWazuh"], "https://wazuh.example.org/app/endpoints-summary#/agents?tab=welcome&agent=001")
	equal(t, "no link", host(b, "Office")["inWazuh"], nil)

	// Who sees only the hosts of a team gets the same link for them, and nothing about others.
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	ok(t, b.db.SaveUser(t.Context(), store.User{Username: "tom", Name: "tom", Role: auth.TeamReader, Groups: []string{"g-a"}, Hash: hash, Changed: "x"}))
	tom := &person{t: t}
	tom.send(b, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(url.Values{"username": {"tom"}, "password": {testPassword}}.Encode()))
	till, desk := "GET /hosts/"+triage.OnServer(triage.KeyOf(ids["Shops"]), "001@till"), "GET /hosts/"+triage.OnServer(triage.KeyOf(ids["Office"]), "001@desk")
	equal(t, "the link for a team", tom.v1(b, till, nil, 200)["inWazuh"], "https://wazuh.example.org/app/endpoints-summary#/agents?tab=welcome&agent=001")
	tom.v1(b, desk, nil, http.StatusNotFound)

	id := url.PathEscape(ids["Shops"])
	shown := me.use(a, "show", id, nil, 200)
	if text := fmt.Sprint(shown); strings.Contains(text, "secret-of") {
		t.Error("a password is shown: " + text)
	}
	equal(t, "there is one", shown["secondPassword"].(map[string]any)["here"], true)
	mark := func() any { return me.use(a, "show", id, nil, 200)["mark"] }
	me.use(a, "change", id, object{"mark": mark(), "values": object{"apiAddress": "https://10.1.2.3:55000"}}, http.StatusBadRequest)
	me.use(a, "change", id, object{"mark": mark(), "values": object{"dashboard": "https://other.example.org/wazuh"}}, 200)
	eventually(t, "the other dashboard", func() bool {
		return strings.HasPrefix(fmt.Sprint(host(b, "Shops")["inWazuh"]), "https://other.example.org/wazuh/app/")
	})
	equal(t, "the checks stay", failing(a, "Shops"), 1)

	// It is refused now: the last results stay, and administrators see which server it is.
	status.Store(http.StatusUnauthorized)
	eventually(t, "the problem", func() bool {
		a.cfg.WazuhAPI.Every = 0
		a.assessFurther(t.Context())
		return strings.HasPrefix(fmt.Sprint(me.v1(a, "GET /summary", nil, 200)["checks"].(map[string]any)["error"]), "Shops: Wazuh API")
	})
	equal(t, "the last results", failing(a, "Shops"), 1)
	status.Store(0)

	me.use(a, "change", id, object{"mark": mark(), "values": object{"apiAddress": nil, "apiUsername": nil, "apiFingerprint": nil}}, 200)
	for _, s := range []*Server{a, b} {
		eventually(t, "no checks without the API", func() bool { return failing(s, "Shops") == 0 })
		equal(t, "nor anything about them", me.v1(s, "GET /summary", nil, 200)["checks"], nil)
	}
	equal(t, "nor its password", me.use(a, "show", id, nil, 200)["secondPassword"].(map[string]any)["set"], false)
}
