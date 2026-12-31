package auth

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countHashes replaces scrypt by a counter for one test. Every run waits until open is closed.
func countHashes(t *testing.T) (runs, most *atomic.Int32, open chan struct{}) {
	runs, most, open = &atomic.Int32{}, &atomic.Int32{}, make(chan struct{})
	var now atomic.Int32
	before := scryptKey
	t.Cleanup(func() { scryptKey = before })
	scryptKey = func(_, _ []byte, _, _, _, length int) ([]byte, error) {
		runs.Add(1)
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		<-open
		return make([]byte, length), nil
	}
	return
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for range 2000 {
		if done() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("waited too long: ", what)
}

func TestFewHashesAtOnce(t *testing.T) {
	a := start(t, localOnly, newMemory(), nil)
	runs, most, open := countHashes(t)
	var all sync.WaitGroup
	for i := range 200 { // different names and addresses, so neither of those limits helps
		all.Go(func() {
			(&browser{auth: a, address: fmt.Sprint("10.5.0.", i)}).login(fmt.Sprint("user", i), "wrong password")
		})
	}
	waitFor(t, "four hashes", func() bool { return runs.Load() == 4 })
	time.Sleep(50 * time.Millisecond)
	if runs.Load() != 4 {
		t.Errorf("%d hashes at once", runs.Load())
	}
	close(open)
	if all.Wait(); most.Load() != 4 || runs.Load() != 200 {
		t.Errorf("%d hashes at once, %d in all", most.Load(), runs.Load())
	}
}

func TestBlockedAddressCostsNoHash(t *testing.T) {
	a := start(t, localOnly, newMemory(), nil)
	runs, _, open := countHashes(t)
	close(open)
	b := &browser{auth: a}
	for range 50 {
		b.login("nobody", "wrong password")
	}
	if runs.Load() != maxAttempts {
		t.Errorf("%d hashes for one address", runs.Load())
	}
}

func TestHangingUpEndsTheWait(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	runs, _, open := countHashes(t)
	var busy, waiting sync.WaitGroup
	for i := range 4 {
		busy.Go(func() {
			(&browser{auth: a, address: fmt.Sprint("10.6.0.", i)}).login(fmt.Sprint("user", i), "wrong password")
		})
	}
	waitFor(t, "four hashes", func() bool { return runs.Load() == 4 })
	ctx, hangUp := context.WithCancel(t.Context())
	for i := range 20 { // half wait for a hash, half for the account
		waiting.Go(func() {
			b := &browser{auth: a, address: fmt.Sprint("10.7.0.", i), ctx: ctx}
			if got := b.login([]string{"admin", fmt.Sprint("other", i)}[i%2], "wrong password"); got.err == nil {
				t.Error("no error after hanging up")
			}
		})
	}
	hangUp()
	waiting.Wait() // the four hashes are still running
	close(open)
	busy.Wait()
	if runs.Load() != 4 || account(db, "admin").Failed != 0 || len(a.accounts.byName) != 0 {
		t.Errorf("%d hashes, %d failures, %d locks left", runs.Load(), account(db, "admin").Failed, len(a.accounts.byName))
	}
}

func TestHangingUpStillCounts(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	runs, _, open := countHashes(t)
	ctx, hangUp := context.WithCancel(t.Context())
	var all sync.WaitGroup
	all.Go(func() { (&browser{auth: a, ctx: ctx}).login("admin", "wrong password") })
	waitFor(t, "the hash", func() bool { return runs.Load() == 1 })
	hangUp()
	close(open)
	if all.Wait(); account(db, "admin").Failed != 1 {
		t.Error("a guess is free for who hangs up during the check")
	}
}

func TestAddressTableIsBounded(t *testing.T) {
	l := limiter{byAddress: map[string]*attempts{}}
	now := time.Now()
	for i := range 10100 { // blocked addresses stay, so only these can fill the table
		l.byAddress[fmt.Sprint(i)] = &attempts{n: maxAttempts, until: now.Add(time.Minute)}
	}
	l.start("new", now.Add(2*time.Minute))
	if len(l.byAddress) > 1 {
		t.Errorf("%d expired addresses stay", len(l.byAddress))
	}
	for i := range maxTable + 1 {
		l.byAddress[fmt.Sprint(i)] = &attempts{n: maxAttempts, until: now.Add(time.Hour)}
	}
	if l.start("new", now); len(l.byAddress) > maxTable {
		t.Errorf("%d addresses", len(l.byAddress))
	}
}
