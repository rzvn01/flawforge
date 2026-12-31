package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/store/pgtest"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// schema makes an empty schema in the test database and returns the address that leads to it.
func schema(t *testing.T) string {
	t.Helper()
	address := pgtest.Address()
	if address == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, address)
	ok(t, err)
	name := "ff_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+name)
	ok(t, err)
	t.Cleanup(func() {
		admin.Exec(ctx, "DROP SCHEMA "+name+" CASCADE")
		admin.Close(ctx)
	})
	u, err := url.Parse(address)
	ok(t, err)
	q := u.Query()
	q.Set("options", "-c search_path="+name)
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String()
}

func start(t *testing.T, c *config.Config) *Server {
	t.Helper()
	s, err := New(t.Context(), c)
	ok(t, err)
	s.poll = 100 * time.Millisecond
	s.Start()
	return s
}

func (p *person) signIn(s *Server, password string) {
	p.t.Helper()
	form := url.Values{"username": {"admin"}, "password": {password}}.Encode()
	if w := p.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form)); w.Code != http.StatusFound || p.cookie == "" {
		p.t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
}

func TestDecidedAtTheSameMomentOnTwoReplicas(t *testing.T) {
	address := schema(t)
	c := liveSettings(t, newIndexer(t, map[string][]string{"web": sixCVEs}), map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	a, b := start(t, c), start(t, c)
	defer a.Close()
	defer b.Close()
	for _, s := range []*Server{a, b} {
		eventually(t, "ready", func() bool {
			return (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
		})
	}
	me := &person{t: t}
	me.signIn(a, "the first password")
	me.v1(a, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(a, "another password")
	decideTogether(t, me, a, b)
}

// The whole live mode with two replicas: one reads, both show it; sessions and decisions are shared; Sync works; and
// a replica that stops while it reads leaves the work to the other one.
func TestTwoReplicas(t *testing.T) {
	address := schema(t)
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}})
	c := liveSettings(t, x, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	a, b := start(t, c), start(t, c)
	stopped := false
	defer func() {
		if !stopped {
			a.Close()
		}
		b.Close()
	}()
	ready := func(s *Server) func() bool {
		return func() bool {
			return !s.missing() && (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
		}
	}
	eventually(t, "the first is ready", ready(a))
	eventually(t, "the second is ready", ready(b))
	equal(t, "reads", x.count(), 1)

	me := &person{t: t}
	me.v1(a, "GET /summary", nil, http.StatusUnauthorized)
	me.signIn(a, "the first password")
	me.v1(b, "GET /about", nil, http.StatusForbidden) // the password must be changed first
	me.v1(b, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.v1(b, "GET /summary", nil, http.StatusUnauthorized)
	me.signIn(b, "another password")
	for _, s := range []*Server{a, b} {
		equal(t, "findings", me.v1(s, "GET /about", nil, 200)["pairs"], 3)
	}

	ids := me.decide(a, "CVE-1", "Duplicate")
	equal(t, "the decision on the other replica", me.stateOf(b, "CVE-1"), "Duplicate")
	me.v1(b, "POST /decisions/undo", object{"ids": ids}, 204)
	equal(t, "taken back", me.stateOf(a, "CVE-1"), "Needs review")

	// Sync: not right after a read, then on demand, and everybody gets the result. A replica is ready before the read is
	// quite over.
	eventually(t, "the first read is over", func() bool { return me.v1(b, "GET /sync", nil, 200)["reading"] == false })
	me.v1(b, "POST /sync", nil, http.StatusConflict)
	a.syncPause, b.syncPause = 0, 0
	x.set(map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1", "CVE-3"}}, nil)
	equal(t, "started", me.v1(b, "POST /sync", nil, 202)["started"], true)
	for _, s := range []*Server{b, a} {
		eventually(t, "the new inventory", func() bool { return s.now.Load().Inv.CVE("CVE-3") >= 0 })
	}
	equal(t, "reads", x.count(), 2)
	eventually(t, "the fix is recorded", func() bool { return me.changes(a, "CVE-2") == 1 })
	// The decision belongs to the new inventory, which the database checks.
	me.decide(a, "CVE-3", "Duplicate")

	// A replica stops in the middle of a read.
	hold := make(chan struct{})
	x.set(map[string][]string{"web": {"CVE-1", "CVE-4"}, "db": {"CVE-1"}}, hold)
	eventually(t, "no one reads", func() bool { return me.v1(a, "GET /sync", nil, 200)["reading"] == false })
	me.v1(a, "POST /sync", nil, 202)
	eventually(t, "the other sees the read", func() bool { return x.count() == 3 && me.v1(b, "GET /sync", nil, 200)["reading"] == true })
	equal(t, "a second read", me.v1(b, "POST /sync", nil, 202)["started"], false)
	began := time.Now()
	a.Close()
	stopped = true
	if took := time.Since(began); took > testrace.Time(5*time.Second) {
		t.Errorf("stopping took %v", took)
	}
	close(hold)
	eventually(t, "the lock is free", func() bool { return me.v1(b, "GET /sync", nil, 200)["reading"] == false })
	equal(t, "read by the other", me.v1(b, "POST /sync", nil, 202)["started"], true)
	eventually(t, "the inventory after the stop", func() bool { return b.now.Load().Inv.CVE("CVE-4") >= 0 })
	equal(t, "failed", me.v1(b, "GET /summary", nil, 200)["stale"], false)
}

// The rounds with two replicas: one full read, then only what changed. The one that works stops in the middle of each
// kind of question, and the other goes on.
func TestTwoReplicasListen(t *testing.T) {
	address := schema(t)
	x := wazuhtest.New(1)
	record := func(host, cve string) wazuhtest.Record {
		return wazuhtest.Record{Agent: host, Name: host, OS: "Ubuntu 22.04", Package: "openssl", CVE: cve, Severity: "High", Score: 7.5, Detected: time.Now().AddDate(0, 0, -40)}
	}
	for _, host := range []string{"web", "db"} {
		x.SetAgent(wazuhtest.Agent{ID: host, Name: host, OS: "Ubuntu 22.04", Status: "active"})
		x.SetProgram(host, "base", "1")
		x.SetProgram(host, "openssl", "1")
		x.Write(record(host, "CVE-1"), false)
		x.Write(record(host, "CVE-2"), false)
	}
	var mu sync.Mutex
	var stopAt string
	reached, release := make(chan struct{}, 1), make(chan struct{})
	x.Before = func(kind string) int {
		mu.Lock()
		stops := kind == stopAt
		if stops {
			stopAt = ""
		}
		wait := release
		mu.Unlock()
		if stops {
			reached <- struct{}{}
			<-wait
		}
		return 0
	}
	web := httptest.NewTLSServer(x)
	t.Cleanup(web.Close)
	c := liveSettings(t, &indexer{Server: web}, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "LISTEN_MINUTES": "15", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	c.Listen = 200 * time.Millisecond
	run := func() *Server {
		s, err := New(t.Context(), c)
		ok(t, err)
		s.poll = 50 * time.Millisecond
		pace := &s.scanner.(*scan.Wazuh).Pace
		pace.Quiet, pace.Rest = time.Nanosecond, time.Nanosecond
		s.Start()
		return s
	}
	on := [2]*Server{run(), run()}
	defer func() {
		for _, s := range on {
			s.Close()
		}
	}()
	both := func(what string, is func(*triage.Inventory) bool) {
		t.Helper()
		for _, s := range on {
			eventually(t, what, func() bool { now := s.now.Load(); return now != nil && is(now.Inv) })
		}
	}
	both("the first read", func(inv *triage.Inventory) bool { return inv.Count() == 4 })
	x.Write(record("db", "CVE-3"), false)
	both("a new finding", func(inv *triage.Inventory) bool { return inv.CVE("CVE-3") >= 0 })
	x.SetProgram("web", "openssl", "9")
	x.Delete((&wazuhtest.Record{Agent: "web", Package: "openssl", CVE: "CVE-2"}).Key(), false)
	both("a fix", func(inv *triage.Inventory) bool { return inv.Finding(inv.CVE("CVE-2"), inv.Host("web@web")) < 0 })
	fixed := func(cve string) int {
		rows, err := on[0].db.ChangesOfCVE(t.Context(), cve, 10)
		ok(t, err)
		return len(rows)
	}
	eventually(t, "it is recorded", func() bool { return fixed("CVE-2") == 1 })

	me := &person{t: t}
	me.signIn(on[0], "the first password")
	me.v1(on[0], "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(on[1], "another password")
	me.decide(on[1], "CVE-3", "Duplicate")
	equal(t, "the decision on the other replica", me.stateOf(on[0], "CVE-3"), "Duplicate")

	// Without news the version stays, but everybody knows when Wazuh was looked at.
	version, checked := on[0].now.Load().version, me.v1(on[0], "GET /sync", nil, 200)["checked"].(string)
	for _, s := range on {
		eventually(t, "looked at again", func() bool { return me.v1(s, "GET /sync", nil, 200)["checked"].(string) > checked })
		equal(t, "version", s.now.Load().version, version)
	}

	for i, kind := range []string{"look", "new", "hosts"} {
		// One finding is new and one goes, so that every kind of question is asked.
		cve, old := fmt.Sprint("CVE-", 10+i), fmt.Sprint("CVE-", 10+i-1)
		mu.Lock()
		stopAt = kind
		mu.Unlock()
		x.Write(record("web", cve), false)
		x.Delete((&wazuhtest.Record{Agent: "web", Package: "openssl", CVE: old}).Key(), false)
		<-reached
		eventually(t, "only the one that reads is at work", func() bool { return on[0].reading.Load() != on[1].reading.Load() })
		n := 0
		if on[1].reading.Load() {
			n = 1
		}
		began := time.Now()
		on[n].Close()
		if took := time.Since(began); took > testrace.Time(5*time.Second) {
			t.Errorf("stopping took %v", took)
		}
		mu.Lock()
		close(release)
		release = make(chan struct{})
		mu.Unlock()
		on[n] = run()
		both("what changed while the replica stopped at "+kind, func(inv *triage.Inventory) bool {
			return inv.CVE(cve) >= 0 && inv.CVE(old) < 0
		})
		if i > 0 {
			eventually(t, "the fix of "+old, func() bool { return fixed(old) == 1 })
		}
	}
	equal(t, "full reads", x.Asked()["full"], 1)
}
