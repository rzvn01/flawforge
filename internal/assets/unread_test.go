package assets

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// A stored report that cannot be read does not keep the others away, and nothing it may have counts as fixed.
func TestAReportThatCannotBeRead(t *testing.T) {
	b := newBench(t)
	b.take(host("greenbone", "web", "10.0.0.1", "", "CVE-2026-1"))
	b.take(host("greenbone", "db", "10.0.0.2", "", "CVE-2026-2"))
	stored := func(change func(*store.Report)) *store.Reports {
		out := &store.Reports{Mark: "m", Marks: map[string]string{}}
		for i, a := range b.set.All() {
			row, err := b.set.row(a, true)
			if err != nil {
				t.Fatal(err)
			}
			if row.Mark = "m"; i == 0 {
				change(&row)
			}
			out.Marks[row.ID], out.Changed = "m", append(out.Changed, row)
		}
		return out
	}
	id := b.set.All()[0].ID
	for name, c := range map[string]struct {
		change func(*store.Report)
		other  bool // whether it may have a CVE that is not in its findings
	}{
		"no description":     {func(r *store.Report) { r.Payload = nil }, false},
		"no findings either": {func(r *store.Report) { r.Payload, r.Findings = nil, []byte("x") }, true},
		"damaged findings":   {func(r *store.Report) { r.Findings = r.Findings[:len(r.Findings)/2] }, true},
	} {
		next := Empty().Load(stored(c.change))
		if all := next.All(); len(all) != 1 || all[0].Name != "db" || len(next.Unreadable()) != 1 || next.Unreadable()[0].ID != id {
			t.Fatalf("%s: %d reports, unreadable %v", name, len(all), next.Unreadable())
		}
		// It is not read again and again.
		if next.Marks()[id] != "m" {
			t.Errorf("%s: %v", name, next.Marks())
		}
		has := next.Change().Index()
		if !has("CVE-2026-1", "any host") || has("CVE-2026-9", "any host") != c.other {
			t.Errorf("%s: what it has could count as fixed", name)
		}
		// It stays through a change of another one, until somebody removes it.
		change := next.Change()
		change.Remove(change.Get(next.All()[0].ID), b.handed())
		rows, err := change.Rows(b.now)
		if err != nil {
			t.Fatal(err)
		}
		if next = change.Saved(rows); len(next.All()) != 0 || len(next.Unreadable()) != 1 {
			t.Errorf("%s: lost with another change", name)
		}
		change = next.Change()
		if change.RemoveUnreadable("another") || !change.RemoveUnreadable(id) || !change.Any() {
			t.Errorf("%s: not removed", name)
		}
		if rows, err = change.Rows(b.now); err != nil || len(rows.Delete) != 1 || rows.Delete[0] != id {
			t.Errorf("%s: %v %v", name, rows, err)
		}
		if next = change.Saved(rows); len(next.Unreadable()) != 0 || next.Change().Index()("CVE-2026-1", "any host") {
			t.Errorf("%s: still there", name)
		}
	}
	// A readable one takes its place when it is stored again.
	broken := Empty().Load(stored(func(r *store.Report) { r.Payload = nil }))
	again := stored(func(*store.Report) {})
	again.Marks[id] = "n"
	again.Changed = again.Changed[:1]
	again.Changed[0].Mark = "n"
	if next := broken.Load(again); len(next.All()) != 2 || len(next.Unreadable()) != 0 {
		t.Error("not taken again")
	}
}

// Times that cannot be true would make a row that cannot be stored.
func TestTimesFromOutside(t *testing.T) {
	for _, text := range []string{"9999-12-31T23:30:00-01:00", "0000-01-01T00:30:00+01:00", "0001-02-03T00:00:00Z", "2500-01-01T00:00:00Z"} {
		at, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatal(err)
		}
		b := newBench(t)
		r := image("trivy", "web:1", report.Finding{CVE: "CVE-2026-1", Package: "p", Severity: "High"})
		r.Scanned, r.Asset.Built, r.Asset.Pushed, r.Findings[0].Published = at, at, at, at
		b.take(r)
		a := b.set.All()[0]
		if row, err := b.set.row(a, true); err != nil || len(row.Payload) == 0 || !a.Built.IsZero() || !a.Pushed.IsZero() || a.Scanned.After(b.now) {
			t.Errorf("%s: %v %v %v", text, err, a.Built, a.Scanned)
		}
	}
}
