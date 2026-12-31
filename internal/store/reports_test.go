package store

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// useReports goes through everything that a and b, which share a database, do with reports.
func useReports(t *testing.T, a, b *Store) {
	ctx := t.Context()
	got := must(a.Reports(ctx, "", nil))(t)
	equal(t, "nothing yet", got == nil, true)
	first := &ReportsChange{Save: []Report{{ID: "1", Payload: json.RawMessage(`{"n":1}`), Findings: []byte{0, 1}, Texts: []byte{2}}, {ID: "2", Payload: json.RawMessage(`{}`), Findings: []byte{3}}}, Day: "2026-12-01",
		Fixed: []triage.Change{{CVE: "CVE-1", Host: "old", Name: "x"}}, Pending: []triage.Pending{{Change: triage.Change{CVE: "CVE-2", Host: "h"}, Since: time.Now()}}}
	ok(t, a.ChangeReports(ctx, first))
	got = must(b.Reports(ctx, "", nil))(t)
	equal(t, "all", len(got.Changed), 2)
	equal(t, "mark", got.Mark, first.Mark)
	marks := got.Marks
	equal(t, "nothing new", must(b.Reports(ctx, got.Mark, marks))(t) == nil, true)
	equal(t, "waiting", len(must(b.PendingOf(ctx, "h"))(t)), 1)

	// The first changes without its findings, the second goes, and a host has another ID.
	second := &ReportsChange{Before: first.Mark, Save: []Report{{ID: "1", Payload: json.RawMessage(`{"n":2}`)}}, Delete: []string{"2"}, Former: map[string]string{"old": "new"}, Renamed: map[string]string{"old": "new"}, Day: "2026-12-02",
		Reopened: []triage.Change{{CVE: "CVE-1", Host: "old", Name: "x"}}, Settled: []triage.Pending{{Change: triage.Change{CVE: "CVE-2", Host: "h"}}}}
	ok(t, b.ChangeReports(ctx, second))
	got = must(a.Reports(ctx, first.Mark, marks))(t)
	equal(t, "changed", len(got.Changed), 1)
	equal(t, "left", len(got.Marks), 1)
	r := got.Changed[0]
	equal(t, "report", []any{r.ID, string(r.Payload), r.Findings, r.Mark == second.Save[0].Mark}, []any{"1", `{"n":2}`, []byte{0, 1}, true})
	equal(t, "texts", must(a.ReportTexts(ctx, "1"))(t), []byte{2})
	equal(t, "former", got.Former["old"], "new")
	equal(t, "history", len(must(a.ChangesOfHost(ctx, "new", 10))(t)), 2)
	equal(t, "nothing waits", len(must(a.PendingOf(ctx, "h"))(t)), 0)

	// All or nothing: the last step fails.
	broken := &ReportsChange{Before: second.Mark, Delete: []string{"1"}, Day: "2026-12-03", Fixed: []triage.Change{{CVE: "CVE-9", Host: "new"}}}
	stopped, stop := context.WithCancel(ctx)
	stop()
	if a.ChangeReports(stopped, broken) == nil {
		t.Error("saved although it was stopped")
	}
	equal(t, "nothing changed", must(a.Reports(ctx, second.Mark, nil))(t) == nil, true)
	equal(t, "no fix", len(must(a.ChangesOfCVE(ctx, "CVE-9", 10))(t)), 0)
}

func TestReports(t *testing.T) {
	s := demo(t)
	useReports(t, s, s)
}

func TestReplicasShareReports(t *testing.T) {
	a, b := two(t)
	useReports(t, a, b)

	// Only one at a time works on them, and a lock ends with its waiting.
	unlock := must(a.LockReports(t.Context()))(t)
	short, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := b.LockReports(short); err == nil {
		t.Fatal("two have the lock")
	}
	got := make(chan func())
	go func() {
		free, err := b.LockReports(t.Context())
		if err != nil {
			t.Error(err)
		}
		got <- free
	}()
	select {
	case <-got:
		t.Fatal("two have the lock")
	case <-time.After(200 * time.Millisecond):
	}
	unlock()
	(<-got)()
	must(a.LockReports(t.Context()))(t)()

	// Latest returns what another replica read and never reads itself.
	equal(t, "no inventory", must(b.Latest(t.Context(), "", source(nil)))(t) == nil, true)
	made := must(a.Snapshot(t.Context(), nil, time.Hour, source(func(context.Context, *triage.Inventory) (*triage.Inventory, error) { return fleet("1@a"), nil })))(t)
	late := must(b.Latest(t.Context(), "", source(nil)))(t)
	equal(t, "version", late.Version, made.Version)
	equal(t, "the same again", must(b.Latest(t.Context(), late.Version, source(nil)))(t) == nil, true)
	// A snapshot without its inventory gets it when it has to be stored again.
	must(a.pool.Exec(t.Context(), "DELETE FROM triage_cache"))(t)
	asked := 0
	src := source(nil)
	src.Before = func() *triage.Inventory { asked++; return made.Inventory }
	must(a.Snapshot(t.Context(), &Snapshot{Version: made.Version}, time.Hour, src))(t)
	equal(t, "stored again", []any{asked, must(b.Latest(t.Context(), "", source(nil)))(t).Version}, []any{1, made.Version})
}
