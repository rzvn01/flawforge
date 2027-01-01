package server

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/triage"
)

// inNetwork is an indexer at an address of the network, because no connection from the page may go to the computer itself.
func inNetwork(t *testing.T, found map[string][]string) *indexer {
	t.Helper()
	all, err := net.InterfaceAddrs()
	ok(t, err)
	for _, a := range all {
		if n, is := a.(*net.IPNet); is && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			l, err := net.Listen("tcp", net.JoinHostPort(n.IP.String(), "0"))
			if err != nil {
				continue
			}
			x := &indexer{found: found}
			x.Server = httptest.NewUnstartedServer(x)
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

	sum := sha256.Sum256(x.Certificate().Raw)
	print := hex.EncodeToString(sum[:])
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
