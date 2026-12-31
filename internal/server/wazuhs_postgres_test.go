package server

import (
	"encoding/json"
	"encoding/pem"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Two replicas, a Wazuh server in the configuration and a further one as a connection: with its hosts beside those of the
// first, which stay as they were, also after a restart, while the other one is away, when it is paused, when it leaves the
// configuration, and after somebody has removed it.
func TestAFurtherServerOnTwoReplicas(t *testing.T) {
	address := schema(t)
	first := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}})
	second := newIndexer(t, map[string][]string{"till": {"CVE-1", "CVE-3"}, "web": {"CVE-2"}})
	ca := filepath.Join(t.TempDir(), "second.pem")
	ok(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: second.Certificate().Raw}), 0o600))
	list, err := json.Marshal([]object{{"name": "Branch office", "kind": "wazuh", "address": second.URL, "username": "reader", "passwordEnv": "CONNECTION_SECOND", "caFile": ca}})
	ok(t, err)
	env := map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password", "CONNECTIONS": string(list), "CONNECTION_SECOND": "secret-of-the-indexer"}
	alone := maps.Clone(env)
	delete(alone, "CONNECTIONS")

	ready := func(s *Server) func() bool {
		return func() bool {
			return !s.missing() && (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
		}
	}
	key := triage.KeyOf("Branch office")
	hosts := func(s *Server) (out []string) {
		inv := s.fresh().Inv
		for _, h := range inv.Hosts {
			out = append(out, strings.TrimPrefix(h.ID, key+"."))
			if triage.ServerOf(h.ID) != "" {
				out[len(out)-1] = "further " + out[len(out)-1]
			}
		}
		slices.Sort(out)
		return out
	}
	both := []string{"db@db", "further till@till", "further web@web", "web@web"}
	// The first version of this installation has one server only.
	old := start(t, liveSettings(t, first, alone))
	eventually(t, "the first is ready", ready(old))
	me := &person{t: t}
	me.signIn(old, "the first password")
	me.v1(old, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(old, "another password")
	ids := me.decide(old, "CVE-2", "Duplicate")
	equal(t, "hosts of one", hosts(old), []string{"db@db", "web@web"})
	old.Close()

	c := liveSettings(t, first, env)
	a, b := start(t, c), start(t, c)
	defer func() { a.Close(); b.Close() }()
	shows := func(what string, want []string, on ...*Server) {
		t.Helper()
		for _, s := range on {
			eventually(t, what, func() bool { return s.now.Load() != nil && slices.Equal(hosts(s), want) })
		}
	}
	shows("the hosts of both", both, a, b)
	inv := a.fresh().Inv
	equal(t, "findings", inv.Count(), 6)
	equal(t, "the decision counts for the first", me.stateOf(b, "CVE-2"), "Duplicate")
	row := func(s *Server) map[string]any {
		t.Helper()
		for _, x := range me.v1(s, "GET /connections", nil, 200)["items"].([]any) {
			if x := x.(map[string]any); x["name"] == "Branch office" {
				return x
			}
		}
		t.Fatal("there is no row for the server")
		return nil
	}
	eventually(t, "the row says what it has", func() bool {
		x := row(a)
		return x["state"] == "ok" && x["assets"] == 2.0 && x["findings"] == 3.0 && x["kind"] == "wazuh"
	})
	equal(t, "the server of a host", me.v1(a, "GET /hosts/"+key+".till@till", nil, 200)["servers"], []any{"Branch office"})
	equal(t, "and of the first", me.v1(a, "GET /hosts/db@db", nil, 200)["servers"], []any{"Wazuh"})
	press := func() {
		for _, s := range []*Server{a, b} {
			s.link("Branch office").pressed.Store(true)
			s.wakeLinks()
		}
	}

	// A repair on the second server, and nothing else changes.
	second.set(map[string][]string{"till": {"CVE-1"}, "web": {"CVE-2"}}, nil)
	press()
	eventually(t, "the fix of the second", func() bool { return me.changes(a, "CVE-3") == 1 })
	shows("still the hosts of both", both, a, b)
	equal(t, "nothing else is fixed", me.changes(a, "CVE-1"), 0)

	// The second one is away. A new replica shows what was read before.
	second.Close()
	press()
	eventually(t, "the row says that it is away", func() bool { return row(b)["state"] == "problem" })
	a.Close()
	a = start(t, c)
	shows("after a restart", both, a)
	a.syncPause = 0
	first.set(map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1", "CVE-9"}}, nil)
	eventually(t, "the first is read meanwhile", func() bool {
		select {
		case a.sync <- struct{}{}:
		default:
		}
		return a.fresh().Inv.CVE("CVE-9") >= 0
	})
	shows("with the hosts of both", both, a, b)
	equal(t, "nothing is fixed because one is away", me.changes(a, "CVE-1"), 0)
	me.v1(a, "POST /decisions/undo", object{"ids": ids}, 204)

	// It leaves the configuration. Its hosts stay until somebody removes it.
	a.Close()
	b.Close()
	c = liveSettings(t, first, alone)
	a, b = start(t, c), start(t, c)
	shows("without the connection", both, a, b)
	equal(t, "the row stays", row(a)["state"], "vanished")
	why := me.v1(a, "GET /hosts/"+key+".till@till", nil, 200)["stale"]
	if text, _ := why.(string); !strings.Contains(text, "Branch office is no longer connected") {
		t.Errorf("the host says %v", why)
	}
	id := url.PathEscape(row(a)["id"].(string))
	mark := me.use(a, "show", id, nil, 200)["mark"]
	me.use(a, "remove", id, object{"mark": mark, "findings": "keep"}, http.StatusBadRequest)
	me.use(a, "remove", id, object{"mark": mark, "findings": "forget"}, http.StatusNoContent)
	shows("after the removal", []string{"db@db", "web@web"}, a, b)
	equal(t, "that is no fix", me.changes(a, "CVE-1"), 0)
	if a.fresh().Inv.Several() {
		t.Error("one server has parts")
	}
	eventually(t, "nothing is left of it", func() bool {
		links, err := a.db.Links(t.Context())
		return err == nil && len(links) == 0
	})
	equal(t, "the first findings of the first", a.fresh().Inv.Count(), 4)
}
