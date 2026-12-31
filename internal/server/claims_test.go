package server

import (
	"bytes"
	"context"
	"fmt"
	"github.com/rzvn01/flawforge/internal/auth"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A replica reads slowly, another one takes over and saves something newer. What the first one brings then is too old.
func TestSlowRoundIsOvertaken(t *testing.T) {
	on, of := withToys(t, "toy-images", 2, "East")
	a, b, east := on[0], on[1], of["East"]
	at := time.Now().Add(-time.Hour)
	east.units["web"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("web:1", "d", at, "CVE-1", "CVE-2")}}
	fetchNow(t, a, "East")
	east.units["web"] = &toyUnit{2, "a", "a", []parser.Report{imageReport("web:1", "d", at.Add(time.Minute), "CVE-1")}}
	east.then = func() {
		// The claim runs out meanwhile.
		claim, err := b.db.ClaimBlob(t.Context(), leaseBlob("trivy"), lease, time.Now().Add(2*lease))
		ok(t, err)
		if claim == nil {
			t.Error("nobody can take over")
			return
		}
		ok(t, b.db.ReleaseBlob(t.Context(), claim))
		east.units["web"] = &toyUnit{3, "a", "a", []parser.Report{imageReport("web:1", "d", at.Add(2*time.Minute), "CVE-1", "CVE-2", "CVE-3")}}
		fetchNow(t, b, "East")
	}
	fetchNow(t, a, "East")
	ok(t, b.syncReports(t.Context()))
	equal(t, "open", b.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	equal(t, "nothing is fixed", b.fixes(t, "CVE-1")+b.fixes(t, "CVE-2")+b.fixes(t, "CVE-3"), 0)
	fetchNow(t, a, "East")
	equal(t, "afterwards", []any{a.openOn("web:1"), a.fixes(t, "CVE-2")}, "[[CVE-1 CVE-2 CVE-3] 0]")
}

// cable is the way of one replica to PostgreSQL. Cut, it takes everything and passes nothing on.
type cable struct {
	mu   sync.Mutex
	flow *sync.Cond
	cut  bool
}

func (c *cable) set(cut bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cut = cut
	c.flow.Broadcast()
}

func (c *cable) pass(to, from net.Conn) {
	defer to.Close()
	data := make([]byte, 32<<10)
	for {
		n, err := from.Read(data)
		c.mu.Lock()
		for c.cut {
			c.flow.Wait()
		}
		c.mu.Unlock()
		if n > 0 {
			if _, err := to.Write(data[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// through returns the address of the database at the other end of a cable.
func through(t *testing.T, address string) (*cable, string) {
	t.Helper()
	u, err := url.Parse(address)
	ok(t, err)
	target := u.Host
	in, err := net.Listen("tcp", "127.0.0.1:0")
	ok(t, err)
	c := &cable{}
	c.flow = sync.NewCond(&c.mu)
	t.Cleanup(func() { c.set(false); in.Close() })
	go func() {
		for {
			from, err := in.Accept()
			if err != nil {
				return
			}
			to, err := net.Dial("tcp", target)
			if err != nil {
				from.Close()
				continue
			}
			go c.pass(to, from)
			go c.pass(from, to)
		}
	}()
	u.Host = in.Addr().String()
	return c, u.String()
}

// The same with two replicas on PostgreSQL, of which one is cut off for longer than its claim lasts.
func TestCutOffRound(t *testing.T) {
	address := schema(t)
	wire, far := through(t, address)
	name := strings.ToLower(t.Name())
	east := &toy{units: map[string]*toyUnit{}}
	toys.Store(name, east)
	open := func(address string) *Server {
		s, err := New(t.Context(), withoutWazuh(t, map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password",
			"CONNECTIONS": `[{"name":"East","kind":"toy-images","address":"https://` + name + `.example.org"}]`}).cfg)
		ok(t, err)
		t.Cleanup(s.Close)
		s.lease, s.beat = 3*time.Second, 500*time.Millisecond
		ok(t, s.startReports(t.Context()))
		ok(t, s.loadConnections(t.Context()))
		return s
	}
	a, b := open(far), open(address)
	at := time.Now().Add(-time.Hour)
	east.units["web"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("web:1", "d", at, "CVE-1", "CVE-2")}}
	fetchNow(t, a, "East")
	east.units["web"] = &toyUnit{2, "a", "a", []parser.Report{imageReport("web:1", "d", at.Add(time.Minute), "CVE-1")}}
	east.then = func() {
		wire.set(true)
		began := time.Now()
		eventually(t, "the other takes over", func() bool {
			claim, err := b.db.ClaimBlob(t.Context(), leaseBlob("trivy"), b.lease, time.Time{})
			ok(t, err)
			if claim != nil {
				ok(t, b.db.ReleaseBlob(t.Context(), claim))
			}
			return claim != nil
		})
		if took := time.Since(began); took < 2*time.Second {
			t.Error("too early:", took)
		}
		east.units["web"] = &toyUnit{3, "a", "a", []parser.Report{imageReport("web:1", "d", at.Add(2*time.Minute), "CVE-1", "CVE-2", "CVE-3")}}
		fetchNow(t, b, "East")
		wire.set(false)
	}
	fetchNow(t, a, "East")
	ok(t, b.syncReports(t.Context()))
	equal(t, "open", b.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	equal(t, "nothing is fixed", b.fixes(t, "CVE-2"), 0)
	state, err := b.stateOf(t.Context(), b.link("East"))
	ok(t, err)
	equal(t, "the state is that of the other", []any{state.running(), state.Problem, state.Result.Findings}, "[false  3]")
}

// slow is a Wazuh whose answer takes a while to arrive.
type slow struct {
	scan.Scanner
	then func(context.Context)
}

func (x *slow) Read(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
	inv, err := x.Scanner.Read(ctx, before)
	if then := x.then; then != nil {
		x.then = nil
		then(ctx)
	}
	return inv, err
}

// The same for Wazuh: the lock of the reader is gone with its connection, and another replica has read it since.
func TestCutOffReaderOfWazuh(t *testing.T) {
	address := schema(t)
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}})
	open := func() *Server {
		s, err := New(t.Context(), liveSettings(t, x, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"}))
		ok(t, err)
		t.Cleanup(s.Close)
		return s
	}
	a, b := open(), open()
	ok(t, a.refresh(t.Context(), time.Hour))
	ok(t, b.refresh(t.Context(), time.Hour))
	admin, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	defer admin.Close(context.Background())
	// What the first one gets does not have CVE-2, and it is there again when the second one looks.
	x.set(map[string][]string{"web": {"CVE-1"}}, nil)
	a.scanner = &slow{a.scanner, func(context.Context) {
		_, err := admin.Exec(t.Context(), "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND objid=712802 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
		ok(t, err)
		eventually(t, "the lock is gone", func() bool { r, err := b.db.Reading(t.Context()); ok(t, err); return r == nil })
		x.set(map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}}, nil)
		ok(t, b.refresh(t.Context(), 0))
	}}
	if err := a.refresh(t.Context(), 0); err == nil {
		t.Error("the first one stored what it had")
	}
	equal(t, "nothing is fixed", b.fixes(t, "CVE-2"), 0)
	pending, err := b.db.Pending(t.Context())
	ok(t, err)
	equal(t, "nothing waits", len(pending), 0)
}

// patient makes both replicas wait for seconds instead of minutes.
func patient(all ...*Server) {
	for _, s := range all {
		s.db.Patience(2*time.Second, 300*time.Millisecond)
	}
}

// A replica that reads Wazuh loses the database without a word. It stops, and another one reads soon after. The pages do
// not call that reading.
func TestSilentReaderOfWazuh(t *testing.T) {
	address := schema(t)
	wire, far := through(t, address)
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}})
	open := func(address string) *Server {
		s, err := New(t.Context(), liveSettings(t, x, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"}))
		ok(t, err)
		t.Cleanup(s.Close)
		return s
	}
	a, b := open(far), open(address)
	patient(a, b)
	ok(t, a.refresh(t.Context(), time.Hour))
	ok(t, b.refresh(t.Context(), time.Hour))
	x.set(map[string][]string{"web": {"CVE-1"}}, nil)
	a.scanner = &slow{a.scanner, func(ctx context.Context) {
		if reading, unfinished, _ := b.readingNow(t.Context()); !reading || !unfinished.IsZero() {
			t.Error("nobody sees the reader")
		}
		// As long as it speaks, it can take its time.
		select {
		case <-ctx.Done():
			t.Error("stopped without a reason")
		case <-time.After(3 * time.Second):
		}
		ok(t, b.refresh(t.Context(), 0))
		equal(t, "read by the other", b.now.Load().Inv.CVE("CVE-2") >= 0, true)

		wire.set(true)
		began := time.Now()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Error("it goes on without the database")
		}
		if took := time.Since(began); took > testrace.Time(1500*time.Millisecond) {
			t.Error("it stopped after", took)
		}
		eventually(t, "it does not count as reading", func() bool {
			reading, unfinished, _ := b.readingNow(t.Context())
			return !reading && time.Since(unfinished) < time.Minute
		})
		x.set(map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}}, nil)
		ok(t, b.refresh(t.Context(), 0))
		equal(t, "the other has read", b.now.Load().Inv.CVE("CVE-3") >= 0, true)
		wire.set(false)
	}}
	if err := a.refresh(t.Context(), 0); err == nil {
		t.Error("the first one stored what it had")
	}
	equal(t, "nothing is fixed", b.fixes(t, "CVE-2"), 0)
	b.reading.Store(false) // the read loop does that
	reading, unfinished, _ := b.readingNow(t.Context())
	equal(t, "no one reads", []any{reading, unfinished.IsZero()}, "[false true]")
}

// The same while the reports are locked: whoever hands one in gets an answer.
func TestSilentHolderOfTheReports(t *testing.T) {
	address := schema(t)
	wire, far := through(t, address)
	open := func(address string) *Server {
		s, err := New(t.Context(), withoutWazuh(t, map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"}).cfg)
		ok(t, err)
		t.Cleanup(s.Close)
		ok(t, s.startReports(t.Context()))
		return s
	}
	a, b := open(far), open(address)
	patient(a, b)
	take := func(wait time.Duration) error {
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		defer cancel()
		_, err := b.takeReports(ctx, []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1")}, handedBy{who: "script"})
		return err
	}
	unlock, err := a.db.LockReports(t.Context())
	ok(t, err)
	equal(t, "while the holder speaks", take(4*time.Second), errTooManyReports)
	wire.set(true)
	began := time.Now()
	ok(t, take(20*time.Second))
	if took := time.Since(began); took > testrace.Time(6*time.Second) {
		t.Error("it took", took)
	}
	equal(t, "taken", b.openOn("web:1"), "[CVE-1]")
	wire.set(false)
	unlock()
	ok(t, take(5*time.Second)) // the end of the first one takes nothing away
}

// A pooler in transaction mode does not get better by waiting.
func TestPoolerInTransactionMode(t *testing.T) {
	tries := 0
	_, err := retry(t.Context(), "PostgreSQL", func() (int, error) { tries++; return 0, store.ErrPooler })
	if tries != 1 || err == nil || !strings.Contains(err.Error(), "session mode") {
		t.Error(tries, err)
	}
}

// Another user of the database has the lock. The page says who, and what to do.
func TestSomebodyElseReads(t *testing.T) {
	address := schema(t)
	s, err := New(t.Context(), liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": testPassword}))
	ok(t, err)
	t.Cleanup(s.Close)
	ok(t, s.refresh(t.Context(), time.Hour))
	s.reading.Store(false) // the read loop does that
	_, err = s.db.ChangeUser(t.Context(), "admin", func(u *store.User) bool { u.MustChange = false; return true })
	ok(t, err)
	admin, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	defer admin.Close(context.Background())
	const role = "ff_reads_too"
	admin.Exec(t.Context(), "DROP ROLE IF EXISTS "+role)
	_, err = admin.Exec(t.Context(), "CREATE ROLE "+role+" LOGIN PASSWORD 'local_test_only'")
	ok(t, err)
	defer admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+role)
	u, err := url.Parse(address)
	ok(t, err)
	u.User = url.UserPassword(role, "local_test_only")
	theirs, err := pgx.Connect(t.Context(), u.String())
	ok(t, err)
	defer theirs.Close(context.Background())
	_, err = theirs.Exec(t.Context(), "SELECT pg_advisory_lock(712802)")
	ok(t, err)
	me := &person{t: t}
	me.signIn(s, testPassword)
	row := me.v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "row", []any{row["state"], row["running"], strings.Contains(row["problem"].(string), "the database user "+role+" has the lock"), strings.Contains(row["do"].(string), "database of its own")}, "[problem false true true]")
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	ok(t, s.db.SaveUser(t.Context(), store.User{Username: "rita", Name: "rita", Role: "reader", Hash: hash, Changed: "x"}))
	rita := &person{t: t}
	rita.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(url.Values{"username": {"rita"}, "password": {testPassword}}.Encode()))
	if text := fmt.Sprint(rita.v1(s, "GET /connections", nil, 200)["items"]); strings.Contains(text, role) || !strings.Contains(text, "Another person is reading Wazuh") {
		t.Error("the row for a reader:", text)
	}
	equal(t, "sync", me.v1(s, "GET /sync", nil, 200)["reading"], false)
	_, err = s.newInventory(t.Context(), 0)
	ok(t, err) // it waits, and nothing failed
}

// Another user of the database keeps the lock of the reports. Whoever hands one in learns that waiting does not help, an
// administrator who it is, and the log has it once.
func TestSomebodyElseKeepsTheReports(t *testing.T) {
	address := schema(t)
	s, err := New(t.Context(), withoutWazuh(t, map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": testPassword}).cfg)
	ok(t, err)
	t.Cleanup(s.Close)
	ok(t, s.startReports(t.Context()))
	s.patience = 500 * time.Millisecond
	s.db.Patience(2*time.Second, 300*time.Millisecond)
	_, err = s.db.ChangeUser(t.Context(), "admin", func(u *store.User) bool { u.MustChange = false; return true })
	ok(t, err)
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	ok(t, s.db.SaveUser(t.Context(), store.User{Username: "rita", Name: "rita", Role: "reader", Hash: hash, Changed: "x"}))
	admin, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	defer admin.Close(context.Background())
	const role = "ff_keeps_the_reports"
	admin.Exec(t.Context(), "DROP ROLE IF EXISTS "+role)
	_, err = admin.Exec(t.Context(), "CREATE ROLE "+role+" LOGIN PASSWORD 'local_test_only'")
	ok(t, err)
	defer admin.Exec(context.Background(), "DROP ROLE IF EXISTS "+role)
	u, err := url.Parse(address)
	ok(t, err)
	u.User = url.UserPassword(role, "local_test_only")
	theirs, err := pgx.Connect(t.Context(), u.String())
	ok(t, err)
	defer theirs.Close(context.Background())

	var log bytes.Buffer
	quiet := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(quiet)
	me, rita := &person{t: t}, &person{t: t}
	me.signIn(s, testPassword)
	form := url.Values{"username": {"rita"}, "password": {testPassword}}.Encode()
	rita.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))
	take := func() error {
		_, err := s.takeReports(t.Context(), []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1")}, handedBy{who: "script"})
		return err
	}
	shown := func(p *person) any { return p.v1(s, "GET /scanners", nil, 200)["blocked"] }

	_, err = theirs.Exec(t.Context(), "SELECT pg_advisory_lock(712804)")
	ok(t, err)
	s.lookAtReports(t.Context())
	equal(t, "seen once, it can be a short change", shown(me), nil)
	equal(t, "refused", take(), errReportsBlocked)
	s.lookAtReports(t.Context())
	s.lookAtReports(t.Context())
	equal(t, "in the log", strings.Count(log.String(), "databaseUser="+role), 1)
	equal(t, "for the administrator", strings.Contains(shown(me).(map[string]any)["problem"].(string), "the database user "+role+" has the lock"), true)
	if text := fmt.Sprint(shown(rita)); strings.Contains(text, role) || !strings.Contains(text, "An administrator can see why") {
		t.Error("for a reader:", text)
	}
	_, err = theirs.Exec(t.Context(), "SELECT pg_advisory_unlock(712804)")
	ok(t, err)
	ok(t, take())
	s.lookAtReports(t.Context())
	equal(t, "it is over", shown(me), nil)

	// A replica of the same user that takes long is no such case.
	unlock, err := s.db.LockReports(t.Context())
	ok(t, err)
	equal(t, "refused for now", take(), errTooManyReports)
	unlock()
}
