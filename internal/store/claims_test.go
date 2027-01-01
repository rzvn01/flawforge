package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func lost(t *testing.T, what string, err error) {
	t.Helper()
	if !errors.Is(err, ErrLost) {
		t.Errorf("%s: %v", what, err)
	}
}

// A replica that was away for longer than its claim lasts can neither prolong it, nor give it back, nor save anything.
func takenOver(t *testing.T, a, b *Store) {
	ctx := t.Context()
	first := must(a.ClaimBlob(ctx, "work", time.Minute, time.Time{}))(t)
	equal(t, "at the same time", must(b.ClaimBlob(ctx, "work", time.Minute, time.Time{}))(t), (*Claim)(nil))
	ok(t, a.RenewBlob(ctx, first))
	ok(t, a.SaveHeld(ctx, first, "result", "old"))
	second := must(b.ClaimBlob(ctx, "work", time.Minute, time.Now().Add(3*time.Minute)))(t)
	ok(t, b.SaveHeld(ctx, second, "result", "new"))
	lost(t, "renewed", a.RenewBlob(ctx, first))
	lost(t, "saved", a.SaveHeld(ctx, first, "result", "old"))
	ok(t, a.ReleaseBlob(ctx, first))
	ok(t, b.RenewBlob(ctx, second))
	var got string
	must(b.LoadBlob(ctx, "result", &got))(t)
	equal(t, "what stays", got, "new")

	// A save that takes long keeps the claim, and the renewal beside it does not wait for it.
	ok(t, b.Holding(ctx, second, func(*Store) error {
		short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		return b.RenewBlob(short, second)
	}))

	// A change that was worked out from something else is refused.
	change := func(before string) *ReportsChange {
		return &ReportsChange{Before: before, Save: []Report{{ID: "r", Payload: []byte("{}"), Findings: []byte("x")}}}
	}
	one := change("")
	ok(t, a.ChangeReports(ctx, one))
	if err := b.ChangeReports(ctx, change("")); !errors.Is(err, ErrChanged) {
		t.Error("an old change:", err)
	}
	ok(t, b.ChangeReports(ctx, change(one.Mark)))
}

func TestTakenOver(t *testing.T) {
	s := demo(t)
	takenOver(t, s, s)
}

func TestTakenOverInPostgreSQL(t *testing.T) {
	a, b := two(t)
	takenOver(t, a, b)
}

// The lock of the reader of Wazuh is gone with its connection. What it worked out meanwhile must not be saved.
func TestReaderWithoutItsConnection(t *testing.T) {
	a, b := two(t)
	ctx := t.Context()
	src := func(work func(claim *Claim)) Source {
		var claim *Claim
		out := source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) {
			if work != nil {
				work(claim)
			}
			return fleet("1@a"), nil
		})
		out.Held = func(c *Claim) { claim = c }
		return out
	}
	other := func(name string, takes bool) {
		_, err := a.Snapshot(ctx, nil, 0, src(func(claim *Claim) {
			ok(t, a.SaveHeld(ctx, claim, "history", "a"))
			must(b.pool.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE "+holders+"712802"))(t)
			for must(b.Reading(ctx))(t) != nil {
				time.Sleep(10 * time.Millisecond)
			}
			if takes { // without this, nothing in the row says that somebody else was there
				must(b.Snapshot(ctx, nil, 0, src(func(claim *Claim) { ok(t, b.SaveHeld(ctx, claim, "history", "b")) })))(t)
			}
			lost(t, name, a.SaveHeld(ctx, claim, "history", "a"))
		}))
		if err == nil {
			t.Error(name, "stored its inventory")
		}
		must(b.pool.Exec(ctx, "DELETE FROM triage_refresh"))(t)
	}
	other("alone", false)
	other("after another one", true)
	var got string
	must(b.LoadBlob(ctx, "history", &got))(t)
	equal(t, "what stays", got, "b")
}

// A replica can be stopped at the moment when it takes a claim. Then nobody knows of the claim, so it may not stay: all others
// would wait until it is too old.
func TestStoppedWhileClaiming(t *testing.T) {
	a, b := two(t)
	left := 0
	for i := range 2000 {
		ctx, stop := context.WithCancel(t.Context())
		time.AfterFunc(time.Duration(i%200)*10*time.Microsecond, stop)
		name := fmt.Sprint("stopped:", i)
		mine, _ := a.ClaimBlob(ctx, name, time.Hour, time.Time{})
		stop()
		if mine != nil {
			continue
		}
		next, err := b.ClaimBlob(t.Context(), name, time.Hour, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if next == nil {
			left++
		}
	}
	if left > 0 {
		t.Errorf("%d of 2000 claims stayed without an owner", left)
	}
}
