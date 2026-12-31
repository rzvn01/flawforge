package app

import (
	"fmt"
	"maps"
	"math/bits"
	"net/url"
	"slices"
	"testing"
	"time"
)

// One update of a plan is found by its key, however short that is, and by any of its packages. It has the figures of the
// whole plan, and what is asked about it next finds it too, also when the plan of the page ends before it.
func TestOneUpdateOfThePlan(t *testing.T) {
	beyond := 0
	for seed := range uint64(60) {
		f, chance := newPatchFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		w := NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		plan := func(q url.Values) *Plan {
			t.Helper()
			p, err := w.Plan(q)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		text := func(s *Step) string {
			return fmt.Sprint(s.Key, s.Name, s.Packages, s.FixVersions, s.Hosts, s.CVEs, s.First, s.Tally, s.Shared, s.After)
		}
		for _, kind := range []string{"host", "image"} {
			// Every update, in the order of the whole plan: a search that leaves nothing out.
			whole := plan(url.Values{"asset": {kind}, "take": {"50"}})
			if whole.Updates > len(whole.Steps) {
				continue
			}
			first := plan(url.Values{"asset": {kind}, "take": {"1"}})
			for i := range whole.Steps {
				s := &whole.Steps[i]
				for _, name := range append([]string{s.Key}, s.Packages...) {
					one := plan(url.Values{"asset": {kind}, "update": {name}})
					if one.Kind != kind || one.Updates != 1 || len(one.Steps) != 1 || text(&one.Steps[0]) != text(s) {
						t.Fatalf("seed %d, %s %q: %+v, expected %s", seed, kind, name, one.Steps, text(s))
					}
				}
				if first.step(s.Key) >= 0 {
					continue
				}
				beyond++
				q := url.Values{"asset": {kind}, "take": {"1"}, "update": {s.Key}}
				hosts, err := w.PlanHosts(q)
				if err != nil {
					t.Fatalf("seed %d, %q: %v", seed, s.Key, err)
				}
				var sum Tally
				for _, h := range hosts {
					sum.add(h.Tally)
				}
				if len(hosts) != s.Hosts || sum != s.Tally {
					t.Fatalf("seed %d, %q: %d hosts with %+v, expected %d with %+v", seed, s.Key, len(hosts), sum, s.Hosts, s.Tally)
				}
				table, err := w.PlanTable(q)
				if err != nil || len(table) != s.Hosts+1 || table[1][1] != s.Name {
					t.Fatalf("seed %d, %q: %d rows, %v", seed, s.Key, len(table), err)
				}
				set, err := w.planned(q)
				removed := 0
				for _, x := range set {
					removed += bits.OnesCount64(x)
				}
				if err != nil || removed != s.Findings {
					t.Fatalf("seed %d, %q: %d findings, expected %d, %v", seed, s.Key, removed, s.Findings, err)
				}
				_, marked, err := w.MarkStep(&Mark{Plan: url.Values{"asset": {kind}, "take": {"1"}}, Update: s.Key, Owner: slices.Sorted(maps.Keys(f.settings.Owners))[0], Reason: "Next window", Compared: true}, &User{Actor: "ann", Edit: true, Admin: true})
				if s.Pending > 0 && (err != nil || marked.Findings+marked.LeftFindings != s.Pending) {
					t.Fatalf("seed %d, %q: %+v, expected %d, %v", seed, s.Key, marked, s.Pending, err)
				}
			}
		}
		if p := plan(url.Values{"update": {"nothing"}}); len(p.Steps) != 0 || p.Updates != 0 {
			t.Fatalf("an unknown update: %+v", p.Steps)
		}
		if _, err := w.PlanHosts(url.Values{"update": {"nothing"}}); err != planChanged {
			t.Fatal("hosts of an unknown update:", err)
		}
	}
	if beyond < 50 {
		t.Error("nearly every update was in the first plan:", beyond)
	}
}
