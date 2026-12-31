package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/store/pgtest"

	"github.com/rzvn01/flawforge/internal/triage"
)

// two opens two stores on one empty schema, like two replicas that start at the same time.
func two(t *testing.T) (a, b *Store) {
	t.Helper()
	address := pgtest.Address()
	if address == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	admin := must(pgx.Connect(ctx, sameTLS(address)))(t)
	schema := "ff_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	must(admin.Exec(ctx, "CREATE SCHEMA "+schema))(t)
	t.Cleanup(func() {
		admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close(ctx)
	})
	u := must(url.Parse(address))(t)
	q := u.Query()
	q.Set("options", "-c search_path="+schema)
	address = withQuery(u, q)
	var errs [2]error
	both(func() { a, errs[0] = OpenPostgres(ctx, address, nil) }, func() { b, errs[1] = OpenPostgres(ctx, address, nil) })
	for _, s := range []*Store{a, b} {
		if s != nil {
			t.Cleanup(func() { s.Close() })
		}
	}
	ok(t, errors.Join(errs[:]...))
	return
}

func both(tasks ...func()) {
	var wg sync.WaitGroup
	for _, task := range tasks {
		wg.Go(task)
	}
	wg.Wait()
}

func fleet(hosts ...string) *triage.Inventory {
	var list []triage.Host
	findings := map[string][]triage.Finding{}
	for n, id := range hosts {
		list = append(list, triage.Host{ID: id, Name: id})
		findings["CVE-1"] = append(findings["CVE-1"], triage.Finding{Host: n, Level: 3, Score: 75, Day: 20000})
	}
	return triage.Make(list, findings)
}

func source(read func(context.Context, *triage.Inventory) (*triage.Inventory, error)) Source {
	return Source{Read: read, Encode: triage.Encode, Decode: triage.Decode}
}

func TestReplicasShareOneSnapshot(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	var reads atomic.Int32
	src := source(func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
		reads.Add(1)
		for _, s := range []*Store{a, b} {
			if r, err := s.Reading(ctx); err != nil || r == nil || r.Silent || r.Since.IsZero() {
				t.Error("a replica does not know that one of them reads", err)
			}
		}
		return fleet("a", "b", "c"), nil
	})
	var first, second *Snapshot
	var errs [2]error
	both(func() { first, errs[0] = a.Snapshot(ctx, nil, time.Hour, src) }, func() { second, errs[1] = b.Snapshot(ctx, nil, time.Hour, src) })
	ok(t, errors.Join(errs[:]...))
	current := first
	if current == nil {
		current = second
	}
	cached := must(b.Snapshot(ctx, nil, time.Hour, src))(t)
	equal(t, "reads", reads.Load(), int32(1))
	equal(t, "version", cached.Version, current.Version)
	equal(t, "hosts", len(cached.Hosts), 3)
	equal(t, "nothing newer", must(a.Snapshot(ctx, current, time.Hour, src))(t), (*Snapshot)(nil))
	idle(t, a)

	// New snapshots, and decisions that were made on earlier ones. A replica may be one behind.
	second = must(a.Snapshot(ctx, current, 0, src))(t)
	idle(t, a)
	third := must(a.Snapshot(ctx, second, 0, src))(t)
	idle(t, a)
	refused(t, b.Append(ctx, []triage.Event{event("old")}, 0, current.Version), 409)
	ok(t, b.Append(ctx, []triage.Event{event("last")}, 0, second.Version))
	ok(t, b.Append(ctx, []triage.Event{event("new")}, 1, third.Version))
	equal(t, "taken over before the next read", must(b.Snapshot(ctx, current, 0, src))(t).Version, third.Version)

	// A look without news keeps the version but tells everybody when it was.
	before := b.Checked()
	quiet := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) { return nil, nil })
	equal(t, "no news", must(a.Snapshot(ctx, third, 0, quiet))(t), (*Snapshot)(nil))
	equal(t, "still the same", must(b.Snapshot(ctx, third, time.Hour, quiet))(t), (*Snapshot)(nil))
	equal(t, "checked later", b.Checked().After(before), true)
}

func TestABusyScannerIsLeftAloneForLonger(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	busy := errors.New("busy")
	good := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) { return fleet("a", "b"), nil })
	current := must(a.Snapshot(ctx, nil, time.Hour, good))(t)
	src := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) { return fleet("a", "b", "c"), busy })
	src.Busy = func(err error) bool { return err == busy }
	for _, want := range []float64{2, 4, 8, 16, 30, 30} {
		idle(t, a)
		began := time.Now()
		// What was read before the scanner had enough is not lost.
		next, err := a.Snapshot(ctx, current, 0, src)
		if err != busy || next == nil || len(next.Hosts) != 3 {
			t.Fatal(next, err)
		}
		current = next
		// The database may be far away, so what passed since the pause was written counts as well.
		var minutes float64
		ok(t, a.pool.QueryRow(ctx, "SELECT EXTRACT(EPOCH FROM retry_after-now())::float8/60 FROM triage_refresh").Scan(&minutes))
		passed := time.Since(began).Minutes()
		if minutes+passed < want*0.8 || minutes > want*1.2 {
			t.Errorf("waits %.1f minutes, expected about %v", minutes, want)
		}
		_, err = b.Snapshot(ctx, current, 0, good)
		equal(t, "the other waits too", errors.Is(err, ErrPaused), true)
		ok(t, a.exec(ctx, "UPDATE triage_refresh SET retry_after=now()"))
	}
	idle(t, a)
	must(b.Snapshot(ctx, current, 0, good))(t)
	var left int
	ok(t, a.pool.QueryRow(ctx, "SELECT COUNT(*) FROM triage_refresh").Scan(&left))
	equal(t, "forgotten after a good read", left, 0)
}

func TestSavingWorksAfterAFailoverEmptiedTheSnapshot(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	var reads atomic.Int32
	src := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) {
		reads.Add(1)
		inv := fleet("a", "b", "c")
		inv.Updated = time.Now()
		return inv, nil
	})
	current := must(a.Snapshot(ctx, nil, time.Hour, src))(t)
	idle(t, a)
	ok(t, a.exec(ctx, "TRUNCATE triage_cache"))
	refused(t, a.Append(ctx, []triage.Event{event("lost")}, 0, current.Version), 409)
	var errs [2]error
	both(func() { _, errs[0] = a.Snapshot(ctx, current, time.Hour, src) }, func() { _, errs[1] = b.Snapshot(ctx, current, time.Hour, src) })
	ok(t, errors.Join(errs[:]...))
	ok(t, b.Append(ctx, []triage.Event{event("saved")}, 0, current.Version))
	equal(t, "reads", reads.Load(), int32(1))
}

// idle waits for the end of a read: the lock goes with its session, which can take a moment.
func idle(t *testing.T, s *Store) {
	t.Helper()
	for range 40 {
		if must(s.Reading(t.Context()))(t) == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the lock is still held")
}

func TestAFailoverLosesTheLastWrites(t *testing.T) {
	a, b := two(t)
	loseWrites(t, a, b)
}

func TestAFailedReadPausesAllReplicas(t *testing.T) {
	a, b := two(t)
	good := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) { return fleet("a", "b", "c"), nil })
	current := must(a.Snapshot(t.Context(), nil, time.Hour, good))(t)
	idle(t, b)

	// A replica that is stopped while it reads leaves the work to the others at once.
	ctx, stop := context.WithCancel(t.Context())
	_, err := a.Snapshot(ctx, current, 0, source(func(ctx context.Context, _ *triage.Inventory) (*triage.Inventory, error) {
		stop()
		return nil, ctx.Err()
	}))
	equal(t, "stopped", errors.Is(err, context.Canceled), true)
	idle(t, b)

	_, err = b.Snapshot(t.Context(), current, 0, source(func(_ context.Context, before *triage.Inventory) (*triage.Inventory, error) {
		if before == nil || len(before.Hosts) != 3 {
			t.Error("the read did not get the stored inventory")
		}
		return fleet("a"), nil
	}))
	if err == nil || !strings.Contains(err.Error(), "drop") {
		t.Fatal("two of three hosts are gone, but the read was accepted:", err)
	}
	_, err = a.Snapshot(t.Context(), current, 0, good)
	equal(t, "paused", errors.Is(err, ErrPaused), true)
	equal(t, "the stored one can still be loaded", must(a.Snapshot(t.Context(), nil, time.Hour, good))(t).Version, current.Version)
}

func TestReplicasShareDecisionsAndSettings(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	var errs [2]error
	both(func() { errs[0] = a.Append(ctx, []triage.Event{event("a")}, 0, "") }, func() { errs[1] = b.Append(ctx, []triage.Event{event("b")}, 0, "") })
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatal("exactly one of two decisions must win:", errs)
	}
	refused(t, errors.Join(errs[:]...), 409)
	ok(t, a.Sync(ctx))
	ok(t, b.Sync(ctx))
	equal(t, "same history", a.Events(), b.Events())
	ok(t, a.Append(ctx, []triage.Event{event("m1"), event("m2")}, 1, ""))
	refused(t, b.Append(ctx, []triage.Event{event("x1"), event("x2")}, 1, ""), 409)
	refused(t, a.Append(ctx, []triage.Event{event("x3")}, 3, uuid.New().String()), 409)
	ok(t, b.Sync(ctx))
	equal(t, "all or none", ids(b.Events())[1:], []string{"m1", "m2"})

	ok(t, a.SaveSettings(ctx, SettingsChange{Actor: "a"}, 0))
	refused(t, b.SaveSettings(ctx, SettingsChange{Actor: "b"}, 0), 409)
	ok(t, b.Sync(ctx))
	equal(t, "settings", b.Settings().Last.Actor, "a")
}

func TestReplicasShareTheRest(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	each := func(do func(*Store) error) {
		t.Helper()
		var errs [2]error
		both(func() { errs[0] = do(a) }, func() { errs[1] = do(b) })
		ok(t, errors.Join(errs[:]...))
	}
	row := triage.Change{CVE: "CVE-1", Host: "h", Name: "H", Group: "G", Severity: 4, Days: 9, OnTime: 1, Proof: &triage.Proof{By: triage.Wazuh, Again: true}}
	back := triage.Change{CVE: "CVE-2", Host: "h", Name: "H", Severity: 4}
	each(func(s *Store) error { return s.AddChanges(ctx, Fixed, "2026-12-01", []triage.Change{row}) })
	each(func(s *Store) error { return s.AddChanges(ctx, Reopened, "2026-12-02", []triage.Change{back}) })
	const since = "2026-11-01"
	equal(t, "days", must(a.ChangesByDay(ctx, since, nil))(t), []DayCount{{"2026-12-01", Fixed, 1}, {"2026-12-02", Reopened, 1}})
	hosts := 0
	ok(t, b.EachRepair(ctx, Span{First: since, Last: "2026-12-31"}, func(r *Repair) { hosts += r.N }))
	equal(t, "hosts", hosts, 2)
	equal(t, "fixed before", must(b.FixedBefore(ctx, []triage.Change{row, back}))(t), []triage.Change{row})
	equal(t, "recent", must(b.RecentChanges(ctx, since, 10))(t), []Change{
		{"2026-12-02", "CVE-2", "h", Reopened, 4, nil, nil, "H", "", "", "", "", nil},
		{"2026-12-01", "CVE-1", "h", Fixed, 4, ptr(9), ptr(1), "H", "G", "", "", "", nil},
	})
	equal(t, "some", must(b.HasChanges(ctx))(t), true)

	each(func(s *Store) error { return s.AddPending(ctx, []triage.Pending{{Change: row, Since: time.Now()}}) })
	rows := must(b.Pending(ctx))(t)
	equal(t, "pending", len(rows), 1)
	ok(t, a.DropPending(ctx, rows))
	equal(t, "settled", len(must(b.Pending(ctx))(t)), 0)

	each(func(s *Store) error { return s.RecordTeams(ctx, "2026-12-22", []TeamCount{{"none", 5, 2}}) })
	for _, team := range []string{"none", "all"} {
		equal(t, team, must(a.TeamTrend(ctx, team, since))(t), []TeamDay{{"2026-12-22", 5, 2}})
	}
	ok(t, a.RecordTrend(ctx, TrendPoint{Date: "2026-12-22", Values: []int{1, 2}}))
	ok(t, b.SyncTrend(ctx))
	equal(t, "trend", b.Trend(), a.Trend())

	// Two claims at once: one wins, and a claim that was given back can be taken again.
	slot := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	var claim atomic.Pointer[Claim]
	wins := func(after time.Duration) int32 {
		var n atomic.Int32
		each(func(s *Store) error {
			c, err := s.ClaimBlob(ctx, "digest", after, slot.Add(after))
			if c != nil {
				n.Add(1)
				claim.Store(c)
			}
			return err
		})
		return n.Load()
	}
	equal(t, "first", wins(time.Minute), int32(1))
	equal(t, "later in the same slot", wins(6*time.Minute), int32(0))
	ok(t, a.ReleaseBlob(ctx, claim.Load()))
	equal(t, "given back", wins(11*time.Minute), int32(1))
	ok(t, a.SaveBlob(ctx, "digest", []string{"CVE-1"}))
	var got []string
	must(b.LoadBlob(ctx, "digest", &got))(t)
	equal(t, "blob", got, []string{"CVE-1"})

	// Several changes of one account at once all stay.
	ok(t, a.SaveUser(ctx, User{Username: "u"}))
	fail := func(s *Store) error {
		_, err := s.ChangeUser(ctx, "u", func(u *User) bool { u.Failed++; return true })
		return err
	}
	each(fail)
	each(fail)
	equal(t, "failed", must(a.User(ctx, "u"))(t).Failed, 4)
	ok(t, a.SaveToken(ctx, Token{Hash: "h", Name: "grafana"}))
	equal(t, "token", must(b.Token(ctx, "h"))(t).Name, "grafana")
}

func TestSessionsAreSharedAndTakenOnce(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	ok(t, a.SaveSession(ctx, "key", map[string]string{"state": "x"}, time.Minute))
	var entry struct{ State string }
	ok(t, json.Unmarshal(must(b.Session(ctx, "key"))(t), &entry))
	equal(t, "entry", entry.State, "x")
	var taken atomic.Int32
	take := func(s *Store) func() {
		return func() {
			if entry, err := s.TakeSession(ctx, "key"); err != nil {
				t.Error(err)
			} else if entry != nil {
				taken.Add(1)
			}
		}
	}
	both(take(a), take(b))
	equal(t, "taken", taken.Load(), int32(1))
	ok(t, a.SaveSession(ctx, "old", "x", -time.Minute))
	equal(t, "expired", len(must(b.Session(ctx, "old"))(t)), 0)
	ok(t, b.CleanSessions(ctx))
	equal(t, "no key", len(must(b.Session(ctx, ""))(t)), 0)
}

func TestASessionThatEndedStaysEndedAndACallbackWorksOnce(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	role := func(s *Store) string {
		var session struct{ Role string }
		if text := must(s.Session(ctx, "key"))(t); text != nil {
			ok(t, json.Unmarshal(text, &session))
		}
		return session.Role
	}
	ok(t, a.SaveSession(ctx, "key", map[string]string{"role": "reader"}, time.Minute))
	equal(t, "changed", must(b.ChangeSession(ctx, "key", map[string]string{"role": "analyst"}, time.Minute))(t), true)
	equal(t, "seen by the other", role(a), "analyst")
	// Signed out on one replica while the other one changes the session: it does not come back.
	must(a.TakeSession(ctx, "key"))(t)
	equal(t, "change after the end", must(b.ChangeSession(ctx, "key", map[string]string{"role": "admin"}, time.Minute))(t), false)
	equal(t, "gone", role(a), "")
	var first atomic.Int32
	use := func(s *Store) func() {
		return func() {
			if fresh, err := s.UseOnce(ctx, "callback", time.Minute); err != nil {
				t.Error(err)
			} else if fresh {
				first.Add(1)
			}
		}
	}
	both(use(a), use(b))
	equal(t, "used", first.Load(), int32(1))
	equal(t, "another", must(a.UseOnce(ctx, "another callback", time.Minute))(t), true)
}

func TestTidyShrinksOnlyALargeEmptyTable(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	equal(t, "small", must(a.Tidy(ctx))(t), int64(0))
	ok(t, a.exec(ctx, "INSERT INTO triage_pending SELECT 'CVE-'||i, 'h', 'x', repeat('x', 400) FROM generate_series(1,150000) i"))
	equal(t, "full", must(a.Tidy(ctx))(t), int64(0))
	ok(t, a.exec(ctx, "DELETE FROM triage_pending WHERE cve <> 'CVE-7'"))
	// A transaction that began before, also one in another database of the server, keeps the deleted rows until it ends.
	var deleted string
	wait, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	ok(t, a.db.QueryRowContext(ctx, "SELECT pg_current_xact_id()::text").Scan(&deleted))
	for over := false; !over; time.Sleep(10 * time.Millisecond) {
		ok(t, a.db.QueryRowContext(wait, "SELECT pg_snapshot_xmin(pg_current_snapshot()) > $1::text::xid8", deleted).Scan(&over))
	}
	if freed := must(b.Tidy(ctx))(t); freed < 50<<20 {
		t.Fatal("freed", freed)
	}
	var left int
	ok(t, a.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_pending").Scan(&left))
	equal(t, "rows", left, 1)
	equal(t, "again", must(a.Tidy(ctx))(t), int64(0))
}

// PostgreSQL crashed, so its unlogged table is empty, and no replica has the inventory in memory. The copy says what was
// there. What was fixed since then does not come back.
func TestACrashLosesNoFirstDays(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	first := fleet("a", "b", "c")
	src := source(func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) { return first, nil })
	must(a.Snapshot(ctx, nil, time.Hour, src))(t)
	var copies int
	count := func() int {
		if err := a.pool.QueryRow(ctx, "SELECT count(*) FROM triage_cache_saved WHERE data=(SELECT data FROM triage_cache)").Scan(&copies); err != nil {
			t.Fatal(err)
		}
		return copies
	}
	if count() != 1 {
		t.Fatal("no copy")
	}
	fixed := triage.Change{CVE: first.CVEs[0].ID, Host: first.Hosts[1].ID, Name: "b", Proof: &triage.Proof{By: triage.Wazuh}}
	if first.Finding(0, 1) < 0 {
		t.Fatal("setup")
	}
	ok(t, a.AddChanges(ctx, Fixed, time.Now().UTC().Format(time.DateOnly), []triage.Change{fixed}))
	must(a.pool.Exec(ctx, "TRUNCATE triage_cache"))(t)
	var got *triage.Inventory
	next := must(b.Snapshot(ctx, nil, 24*time.Hour, source(func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
		t.Error("it was read at once, and the hosts have to be compared with something")
		return first, nil
	})))(t)
	if next == nil {
		t.Fatal("nothing is there")
	}
	if got = next.Inventory; got.Count() != first.Count()-1 || got.Finding(got.CVE(fixed.CVE), got.Host(fixed.Host)) >= 0 || got.Seen[0] != first.Seen[0] {
		t.Errorf("%d findings of %d", got.Count(), first.Count())
	}
	// The next copy is made a day later, and not with every change.
	first = fleet("a", "b")
	must(a.pool.Exec(ctx, "UPDATE triage_cache SET checked=now()-interval '2 days', created=now()-interval '2 days'"))(t)
	must(b.Snapshot(ctx, next, time.Hour, src))(t)
	if count() != 0 {
		t.Error("copied again on the same day")
	}
	must(a.pool.Exec(ctx, "UPDATE triage_cache_saved SET saved=now()-interval '2 days'"))(t)
	must(a.pool.Exec(ctx, "UPDATE triage_cache SET checked=now()-interval '2 days', created=now()-interval '2 days'"))(t)
	must(b.Snapshot(ctx, must(b.Snapshot(ctx, nil, 100*time.Hour, src))(t), time.Hour, src))(t)
	if count() != 1 {
		t.Error("no new copy after a day")
	}
}

// Whoever does not wait any longer leaves no work behind in the database.
func TestAQuestionThatIsGivenUpEnds(t *testing.T) {
	a, b := two(t)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := texts(ctx, a, "SELECT 'given up' FROM pg_sleep(60)"); err == nil {
		t.Fatal("no time limit")
	}
	for range 50 {
		if len(must(texts(t.Context(), b, "SELECT 'x' FROM pg_stat_activity WHERE state='active' AND query LIKE 'SELECT ''given up''%'"))(t)) == 0 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Error("it is still running")
}
