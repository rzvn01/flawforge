package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A finding that was looked at with a shorter waiting time is not due any more with a longer one. After an update of the
// package its sentence names the version that is there, and what decides about the finding stays as it was.
func TestTheSentenceNamesTheVersionThatIsThere(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name, installed, program string
		wasSure, sure            bool
	}{
		{"nothing has changed", "1.0-1", "zlibx 1.0-1", true, true},
		{"an update that surely has the flaw", "1.0-3", "zlibx 1.0-3", true, true},
		{"the same, and nobody was sure before", "1.0-3", "zlibx 1.0-3", false, true},
		{"it is removed", "", "", true, false},
	} {
		w := small("off", now)
		w.Inv.Hosts[0].OS, w.Inv.Hosts[0].Agent = "Debian GNU/Linux 12", &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}
		p := triage.Pending{Change: triage.Change{CVE: "CVE-1", Host: "1", Day: "2027-02-20"}, Since: now.Add(-9 * 24 * time.Hour), Kept: now.Add(-8 * 24 * time.Hour), Program: "zlibx", Version: "1.0-1", Sure: c.wasSure, Shown: true,
			Programs: []triage.Program{{Name: "zlibx", Condition: "Package less than 2.0", Versions: "1.0-1"}}, Packages: []string{"zlibx"}}
		list := map[string][]string{"other": {"1"}}
		if c.installed != "" {
			list["zlibx"] = []string{c.installed}
		}
		look := func(p triage.Pending, due bool) (triage.Pending, int) {
			fixes, early := []triage.Pending{p}, []triage.Pending(nil)
			if !due {
				fixes, early = nil, fixes
			}
			_, _, seen := w.confirm(fixes, early, triage.Make(w.Inv.Hosts, nil), func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"1": list}
			}, 720*time.Hour, nil, nil)
			if len(seen) == 1 {
				return seen[0], 1
			}
			return p, len(seen)
		}
		said := func(p triage.Pending) *lostView {
			inv := *w.Inv
			inv.SetLost(map[int]*triage.Loss{0: {Waiting: &p}})
			return (&World{Inv: &inv}).lost(0)
		}
		got, _ := look(p, false)
		if v := said(got); v.Program != c.program || v.Sure != c.sure {
			t.Errorf("%s: %q, sure %v", c.name, v.Program, v.Sure)
		}
		if got.Program != p.Program || got.Version != p.Version {
			t.Errorf("%s: what decides has changed: %s %s", c.name, got.Program, got.Version)
		}
		if c.installed == "" {
			continue
		}
		if _, n := look(got, false); n != 0 {
			t.Errorf("%s: the same again is saved again", c.name)
		}
		if got, _ = look(got, true); got.Version != c.installed || got.Present != "" || said(got).Program != c.program {
			t.Errorf("%s, when it is due: %+v", c.name, got)
		}
	}
}
