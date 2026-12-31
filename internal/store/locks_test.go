package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/store/pgtest"

	"github.com/rzvn01/flawforge/internal/triage"
)

// pooler stands between a replica and PostgreSQL. It gives each connection another number than the database, like
// PgBouncer, and it can swallow everything without closing anything.
type pooler struct {
	mu   sync.Mutex
	flow *sync.Cond
	cut  bool
}

func (p *pooler) set(cut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cut = cut
	p.flow.Broadcast()
}

func (p *pooler) wait() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.cut {
		p.flow.Wait()
	}
}

// renumber passes the answers to the handshake on, with another number in the message that has it.
func renumber(to io.Writer, from io.Reader) error {
	for {
		head := make([]byte, 5)
		if _, err := io.ReadFull(from, head); err != nil {
			return err
		}
		body := make([]byte, binary.BigEndian.Uint32(head[1:])-4)
		if _, err := io.ReadFull(from, body); err != nil {
			return err
		}
		if head[0] == 'K' {
			binary.BigEndian.PutUint32(body, binary.BigEndian.Uint32(body)+1_000_000)
		}
		if _, err := to.Write(append(head, body...)); err != nil || head[0] == 'Z' {
			return err
		}
	}
}

func behindPooler(t *testing.T, address string) (*pooler, *Store) {
	t.Helper()
	u := must(url.Parse(address))(t)
	target := u.Host
	in := must(net.Listen("tcp", "127.0.0.1:0"))(t)
	p := &pooler{}
	p.flow = sync.NewCond(&p.mu)
	copyAll := func(to, from net.Conn) {
		defer to.Close()
		data := make([]byte, 32<<10)
		for {
			n, err := from.Read(data)
			p.wait()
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
			go copyAll(to, from)
			go func() {
				if renumber(from, to) == nil {
					copyAll(from, to)
				}
			}()
		}
	}()
	u.Host = in.Addr().String()
	q := u.Query()
	q.Set("sslmode", "disable")                             // the stand-in does not know the question for TLS
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20") // PostgreSQL takes a plus as it is
	s := must(OpenPostgres(t.Context(), u.String(), nil))(t)
	s.Patience(2*time.Second, 300*time.Millisecond)
	t.Cleanup(func() { p.set(false); s.Close(); in.Close() })
	return p, s
}

// place makes an empty schema and returns the address that leads to it.
func place(t *testing.T) string {
	t.Helper()
	a, _ := two(t)
	return a.pool.Config().ConnString()
}

func reads(work func(*Claim)) Source {
	var claim *Claim
	src := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) {
		if work != nil {
			work(claim)
		}
		return fleet("1@a"), nil
	})
	src.Held = func(c *Claim) { claim = c }
	return src
}

// Behind a pooler a connection has two numbers, and only that of the database is in its list of locks.
func TestLocksBehindAPooler(t *testing.T) {
	address := place(t)
	p, a := behindPooler(t, address)
	_, b := behindPooler(t, address)
	for _, s := range []*Store{a, b} {
		s.Patience(6*time.Second, 300*time.Millisecond) // a busy machine can stand still for some seconds
	}
	conn := must(a.pool.Acquire(t.Context()))(t)
	var pid uint32
	ok(t, conn.QueryRow(t.Context(), "SELECT pg_backend_pid()").Scan(&pid))
	if pid == conn.Conn().PgConn().PID() {
		t.Fatal("the stand-in does not change the number")
	}
	conn.Release()

	now := must(a.Snapshot(t.Context(), nil, 0, reads(func(claim *Claim) {
		ok(t, a.SaveHeld(t.Context(), claim, "result", "a"))
		time.Sleep(7 * time.Second) // it speaks
		ok(t, a.SaveHeld(t.Context(), claim, "result", "a"))
		r := must(b.Reading(t.Context()))(t)
		if r == nil || r.Silent || r.Since.IsZero() || r.Other != "" {
			t.Errorf("%+v", r)
		}
	})))(t)
	// And it is ended when it is silent.
	if _, err := a.Snapshot(t.Context(), now, 0, reads(func(*Claim) {
		p.set(true)
		began := time.Now()
		for {
			next := must(b.Snapshot(t.Context(), now, 0, reads(func(claim *Claim) { ok(t, b.SaveHeld(t.Context(), claim, "result", "b")) })))(t)
			var got string
			must(b.LoadBlob(t.Context(), "result", &got))(t)
			if got == "b" && next != nil {
				break
			}
			if time.Since(began) > 40*time.Second {
				t.Error("the silent one keeps the lock")
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		p.set(false)
	})); err == nil {
		t.Error("the silent one saved its inventory")
	}
}

// A replica that is lost while it waits gets the lock without ever saying so.
func TestLostWhileItWaited(t *testing.T) {
	address := place(t)
	p, waits := behindPooler(t, address)
	_, a := behindPooler(t, address)
	unlock := must(a.LockReports(t.Context()))(t)
	go func() {
		if free, err := waits.LockReports(t.Context()); err == nil {
			free()
		}
	}()
	held := "SELECT COUNT(*) FROM pg_locks WHERE " + holders + "712804"
	count := func(query string) (n int) {
		ok(t, a.pool.QueryRow(t.Context(), query).Scan(&n))
		return n
	}
	for count(strings.Replace(held, "granted", "NOT granted", 1)) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	p.set(true)
	unlock()
	if count(held) != 1 {
		t.Fatal("the lost one did not get the lock")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	began := time.Now()
	free, err := a.LockReports(ctx)
	if err != nil {
		t.Fatal("nobody ends it: ", err)
	}
	if took := time.Since(began); took < time.Second {
		t.Error("ended after only", took)
	}
	free()
}

// A session that has the lock and not the name of a replica never says that it is alive. Nobody knows what it does, so it stays.
func TestHolderWithoutTheNameOfAReplica(t *testing.T) {
	a, _ := two(t)
	a.Patience(500*time.Millisecond, 100*time.Millisecond)
	old := must(a.pool.Acquire(t.Context()))(t)
	defer old.Release()
	must(old.Exec(t.Context(), "SELECT pg_advisory_lock(712802)"))(t)
	time.Sleep(1500 * time.Millisecond)
	conn := must(a.pool.Acquire(t.Context()))(t)
	defer conn.Release()
	equal(t, "the lock", must(a.tryLock(t.Context(), conn, readerLock, a.silence))(t), (*Claim)(nil))
	r := must(a.Reading(t.Context()))(t)
	if r == nil || r.Silent || !r.Since.IsZero() {
		t.Errorf("%+v", r)
	}
	must(old.Exec(t.Context(), "SELECT pg_advisory_unlock(712802)"))(t)
}

// Another user of the database keeps its lock, and that is no error here.
func TestHolderIsAnotherUser(t *testing.T) {
	a, _ := two(t)
	a.Patience(500*time.Millisecond, 100*time.Millisecond)
	ctx := t.Context()
	other, mine := pgtest.Role(), pgtest.Role()
	for _, role := range []string{other, mine} {
		a.pool.Exec(ctx, "DROP ROLE IF EXISTS "+role)
		must(a.pool.Exec(ctx, "CREATE ROLE "+role+" LOGIN PASSWORD 'local_test_only'"))(t)
		t.Cleanup(func() { a.pool.Exec(context.Background(), "DROP ROLE IF EXISTS "+role) })
	}
	as := func(role string) string {
		u := must(url.Parse(sameTLS(pgtest.Address())))(t)
		u.User = url.UserPassword(role, "local_test_only")
		return u.String()
	}
	theirs := must(pgx.Connect(ctx, as(other)))(t)
	defer theirs.Close(context.Background())
	must(theirs.Exec(ctx, "SET application_name='"+lockHolder+"'"))(t)
	must(theirs.Exec(ctx, "SELECT pg_advisory_lock(712802)"))(t)
	time.Sleep(time.Second)
	conn := must(a.pool.Acquire(ctx))(t)
	defer func() { end(conn); conn.Release() }()
	must(conn.Exec(ctx, "SET SESSION AUTHORIZATION "+mine))(t)
	ended, err := false, error(nil)
	if _, err = conn.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE "+holders+"712802"); err == nil {
		t.Error("the test does not have two users")
	}
	must(conn.Exec(ctx, "RESET SESSION AUTHORIZATION"))(t)
	ended, err = a.endSilent(ctx, conn, readerLock, a.silence)
	ok(t, err)
	equal(t, "ended", ended, false)
	r := must(a.Reading(ctx))(t)
	if r == nil || r.Other != other {
		t.Errorf("%+v", r)
	}
}

func TestSharedSessions(t *testing.T) {
	for want, list := range map[bool][][2][]uint32{
		false: {{{1, 1, 1}, {2, 2, 2}}},
		true:  {{{1, 1, 1}, {1, 1, 1}}, {{1, 1, 2}, {2, 2, 3}}, {{1, 3, 1}, {2, 2, 2}}, {{1, 2, 1}, {2, 1, 2}}},
	} {
		for _, pids := range list {
			equal(t, "shared", shared(pids[0], pids[1]), want)
		}
	}
}

// A save that takes longer than anybody waits does not make its owner look silent once it is over.
func TestSlowSave(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	for _, s := range []*Store{a, b} {
		s.Patience(time.Second, time.Hour) // no other word comes in between
	}
	third := must(pgx.Connect(ctx, a.pool.Config().ConnString()))(t)
	defer third.Close(context.Background())
	slow := func(claim *Claim) error {
		return a.Holding(ctx, claim, func(s *Store) error {
			time.Sleep(1500 * time.Millisecond)
			if claim.key == readerLock {
				// Others still see the time of before, and must not take that for silence.
				var old bool
				ok(t, third.QueryRow(ctx, "SELECT claimed < "+fmt.Sprintf(stampOf, "1")+" FROM triage_blobs WHERE name=$1", claim.name).Scan(&old))
				equal(t, "the row is old during the save", old, true)
				if r := must(b.Reading(ctx))(t); r == nil || r.Silent {
					t.Errorf("during the save it looks silent: %+v", r)
				}
			}
			return s.SaveBlob(ctx, "result", "a")
		})
	}
	conn := must(b.pool.Acquire(ctx))(t)
	defer func() { end(conn); conn.Release() }()
	must(a.Snapshot(ctx, nil, 0, reads(func(claim *Claim) {
		ok(t, slow(claim))
		var fresh bool
		ok(t, third.QueryRow(ctx, "SELECT claimed > "+fmt.Sprintf(stampOf, "0.5")+" FROM triage_blobs WHERE name=$1", claim.name).Scan(&fresh))
		equal(t, "the row is fresh after the save", fresh, true)
		if r := must(b.Reading(ctx))(t); r == nil || r.Silent {
			t.Errorf("after the save it looks silent: %+v", r)
		}
		equal(t, "the lock", must(b.tryLock(ctx, conn, readerLock, b.silence))(t), (*Claim)(nil))
		ok(t, a.SaveHeld(ctx, claim, "result", "a"))
	})))(t)

	// The same for work that only has a claim.
	claim := must(a.ClaimBlob(ctx, "work", time.Second, time.Time{}))(t)
	ok(t, slow(claim))
	equal(t, "taken over", must(b.ClaimBlob(ctx, "work", time.Second, time.Time{}))(t), (*Claim)(nil))
	ok(t, a.RenewBlob(ctx, claim))
}

// A reader that breaks off without an error gives everything back: nobody speaks for it any more with a connection that
// others have, the lock is free, and the next one reads.
func TestAReaderThatBreaks(t *testing.T) {
	a, b := two(t)
	for _, s := range []*Store{a, b} {
		s.Patience(10*time.Second, 5*time.Millisecond)
	}
	panics := func() { panic("broken") }
	for _, round := range []struct {
		what   string
		breaks func()
	}{{"a panic", panics}, {"the end of its goroutine", runtime.Goexit}, {"another panic", panics}} {
		what, began := round.what, false
		over := make(chan any)
		go func() {
			defer close(over)
			defer func() {
				if p := recover(); p != nil {
					over <- p
				}
			}()
			a.Snapshot(context.WithoutCancel(t.Context()), nil, 0, reads(func(*Claim) { began = true; round.breaks() }))
		}()
		if p := <-over; !began || (p != nil) != strings.HasSuffix(what, "panic") {
			t.Fatal(what, "began to read:", began, p)
		}
		// The connections of the pool are used again, and the old speaker would have had its turn many times.
		for range 20 {
			must(a.pool.Exec(t.Context(), "SELECT 1"))(t)
			time.Sleep(5 * time.Millisecond)
		}
		// The database ends the session a moment after the connection is closed.
		for until := time.Now().Add(10 * time.Second); must(b.Reading(t.Context()))(t) != nil && time.Now().Before(until); {
			time.Sleep(20 * time.Millisecond)
		}
		equal(t, what+": reads", must(b.Reading(t.Context()))(t), (*Reader)(nil))
		if next := must(b.Snapshot(t.Context(), nil, 0, reads(nil)))(t); next == nil {
			t.Error(what, "keeps the next one from reading")
		}
		// The copy goes too, or the next round would take it and not read.
		must(b.pool.Exec(t.Context(), "DELETE FROM triage_cache"))(t)
		must(b.pool.Exec(t.Context(), "DELETE FROM triage_cache_saved"))(t)
	}
	// Who gives a lock back twice does no harm.
	unlock := must(a.LockReports(t.Context()))(t)
	unlock()
	unlock()
	must(b.LockReports(t.Context()))(t)()
}

// A database that is slow for longer than a beat costs nobody the work. One that stays silent does, and surely before
// others may take over.
func TestAnOwnerIsPatient(t *testing.T) {
	a, b := two(t)
	const silence = 3 * time.Second
	for _, s := range []*Store{a, b} {
		s.Patience(silence, 100*time.Millisecond)
	}
	third := must(pgx.Connect(t.Context(), a.pool.Config().ConnString()))(t)
	defer third.Close(context.Background())
	// block keeps the row, so that the beat gets no answer.
	block := func(claim *Claim) (free func()) {
		must(third.Exec(t.Context(), "BEGIN"))(t)
		must(third.Exec(t.Context(), "SELECT 1 FROM triage_blobs WHERE name=$1 FOR UPDATE", claim.name))(t)
		return func() { must(third.Exec(t.Context(), "ROLLBACK"))(t) }
	}
	src := func(work func(context.Context, *Claim)) Source {
		var claim *Claim
		out := source(func(ctx context.Context, _ *triage.Inventory) (*triage.Inventory, error) {
			work(ctx, claim)
			return fleet("1@a"), nil
		})
		out.Held = func(c *Claim) { claim = c }
		return out
	}
	now := must(a.Snapshot(t.Context(), nil, 0, src(func(ctx context.Context, claim *Claim) {
		time.Sleep(300 * time.Millisecond)
		free := block(claim)
		time.Sleep(silence / 3) // ten beats
		free()
		time.Sleep(300 * time.Millisecond)
		if ctx.Err() != nil {
			t.Error("a slow database ends the work:", context.Cause(ctx))
		}
	})))(t)
	_, err := a.Snapshot(t.Context(), now, 0, src(func(ctx context.Context, claim *Claim) {
		time.Sleep(300 * time.Millisecond)
		free := block(claim)
		var row string
		ok(t, b.pool.QueryRow(t.Context(), "SELECT claimed FROM triage_blobs WHERE name=$1", claim.name).Scan(&row))
		said := must(time.Parse(time.RFC3339, row[:24]))(t)
		select {
		case <-ctx.Done():
		case <-time.After(2 * silence):
			t.Error("it goes on for ever")
		}
		if left := silence - must(b.Clock(t.Context()))(t).Sub(said); left < silence/6 {
			t.Error("only this is left before others may take over:", left)
		}
		free()
	}))
	if err == nil {
		t.Error("what a lost owner has worked out is stored")
	}
}

// A computer that slept does not know it: the clock of a program can stand still meanwhile. For the database and the other
// replica an hour has passed, and the other one has taken over. The sleeper saves nothing, and its first word ends its work.
func TestAnOwnerThatSlept(t *testing.T) {
	a, b := two(t)
	const beat = 500 * time.Millisecond
	for _, s := range []*Store{a, b} {
		s.Patience(time.Minute, beat)
	}
	ctx := t.Context()
	sleep := func(name string) {
		must(b.pool.Exec(ctx, "UPDATE triage_blobs SET claimed=to_char((left(claimed,24)::timestamptz - interval '1 hour') AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"') || substr(claimed,25) WHERE name=$1", name))(t)
	}
	now := must(a.Snapshot(ctx, nil, 0, reads(nil)))(t)
	var claim *Claim
	src := source(func(working context.Context, _ *triage.Inventory) (*triage.Inventory, error) {
		sleep(claim.name)
		must(b.Snapshot(ctx, now, 0, reads(func(c *Claim) { ok(t, b.SaveHeld(ctx, c, "result", "b")) })))(t)
		woke := time.Now()
		if until := claim.Patience(woke, a.silence, a.beat); until.Before(woke.Add(a.silence / 3)) {
			t.Error("the test is about one that believes to have time:", until.Sub(woke))
		}
		lost(t, "the save of a sleeper", a.SaveHeld(ctx, claim, "result", "a"))
		select {
		case <-working.Done():
		case <-time.After(3 * beat):
			t.Error("it goes on after its first word")
		}
		return fleet("1@a", "2@a"), nil
	})
	src.Held = func(c *Claim) { claim = c }
	if _, err := a.Snapshot(ctx, now, 0, src); !errors.Is(err, ErrLost) {
		t.Error("its inventory:", err)
	}
	var got string
	must(b.LoadBlob(ctx, "result", &got))(t)
	equal(t, "what stays", got, "b")
	if s := must(b.Snapshot(ctx, nil, time.Hour, reads(nil)))(t); len(s.Hosts) != 1 {
		t.Error("the inventory of the sleeper is stored")
	}

	// The same for work that only has a claim, as the connections do.
	mine := must(a.ClaimBlob(ctx, "work", time.Minute, time.Time{}))(t)
	sleep("work")
	theirs := must(b.ClaimBlob(ctx, "work", time.Minute, time.Time{}))(t)
	if theirs == nil {
		t.Fatal("nobody takes over")
	}
	lost(t, "a word", a.RenewBlob(ctx, mine))
	lost(t, "a save", a.SaveHeld(ctx, mine, "result", "a"))
	ok(t, b.SaveHeld(ctx, theirs, "result", "c"))
}

func TestPatience(t *testing.T) {
	now := time.Now()
	c := &Claim{}
	for _, x := range []struct{ spoke, want time.Duration }{{0, 80 * time.Second}, {-30 * time.Second, 50 * time.Second}, {-79 * time.Second, 30 * time.Second}, {-time.Hour, 30 * time.Second}} {
		c.heard(now.Add(x.spoke))
		if got := c.Patience(now, 2*time.Minute, 30*time.Second).Sub(now); got != x.want {
			t.Errorf("heard %v ago: %v", -x.spoke, got)
		}
	}
}

// Whoever comes when a holder has been silent for long enough does not wait first and look afterwards.
func TestSilentHolderIsSeenAtOnce(t *testing.T) {
	address := place(t)
	p, a := behindPooler(t, address)
	_, b := behindPooler(t, address)
	b.Patience(40*time.Second, 5*time.Second)
	unlock := must(a.LockReports(t.Context()))(t)
	p.set(true)
	must(b.pool.Exec(t.Context(), "UPDATE triage_blobs SET claimed='2020' || substr(claimed,5) WHERE name=$1", lockName(reportsLock)))(t)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second) // shorter than one wait
	defer cancel()
	if free, err := b.LockReports(ctx); err != nil {
		t.Error("it is refused: ", err)
	} else {
		free()
	}
	p.set(false)
	unlock()
}
