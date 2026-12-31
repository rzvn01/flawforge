package app

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A search only leaves rows out: what it lists has the order and the figures of the whole plan, and so do its hosts.
func TestASearchChangesNoFigure(t *testing.T) {
	listed := 0
	for seed := range uint64(80) {
		f, chance := newPatchFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		w := NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		plan := func(more url.Values) *Plan {
			t.Helper()
			more.Set("take", "50")
			p, err := w.Plan(more)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		for _, of := range []string{"", "programs"} {
			whole := plan(url.Values{"of": {of}})
			for _, q := range []url.Values{{"find": {"BROWSER"}}, {"find": {"lib"}}, {"risk": {"exploited"}}, {"risk": {"critical"}, "find": {"e"}}, {"risk": {"late"}}, {"find": {"nothing"}}} {
				q.Set("of", of)
				want := []string{}
				text := func(s *Step) string {
					return fmt.Sprint(s.Key, s.Name, s.Packages, s.FixVersions, s.Hosts, s.CVEs, s.First, s.Tally, s.Shared, s.After)
				}
				for i := range whole.Steps {
					s := &whole.Steps[i]
					names := strings.ToLower(s.Name + "\n" + strings.Join(s.Packages, "\n"))
					fits := map[string]bool{"": true, "exploited": s.Exploited > 0, "critical": s.Critical > 0, "late": s.Late > 0}[q.Get("risk")]
					if fits && strings.Contains(names, strings.ToLower(q.Get("find"))) {
						want = append(want, text(s))
					}
				}
				got := []string{}
				some := plan(q)
				for i := range some.Steps {
					s := &some.Steps[i]
					// One of its packages can fit although it is on no host of this plan.
					if names := strings.ToLower(s.Name + "\n" + strings.Join(s.Packages, "\n")); strings.Contains(names, strings.ToLower(q.Get("find"))) {
						got = append(got, text(s))
					}
				}
				if strings.Join(got, "\n") != strings.Join(want, "\n") || some.Updates != len(some.Steps) {
					t.Fatalf("seed %d, %v:\n%s\nexpected\n%s", seed, q, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
				listed += len(got)
			}
		}
		// All of them begin with the first 50.
		few, _ := w.Plan(url.Values{"of": {"programs"}, "take": {"3"}})
		every, err := w.Plan(url.Values{"of": {"programs"}, "take": {"all"}})
		if err != nil || len(every.Steps) != every.Updates || few.Updates != every.Updates {
			t.Fatalf("seed %d: %d of %d updates, %v", seed, len(every.Steps), every.Updates, err)
		}
		all := plan(url.Values{"of": {"systems"}})
		n := 0
		for _, s := range all.Systems {
			if strings.Contains(s.Name, "Ubuntu") {
				n++
			}
		}
		if some := plan(url.Values{"of": {"systems"}, "find": {"ubuntu"}}); len(some.Systems) != n || len(some.Steps) != len(all.Steps) {
			t.Fatalf("seed %d: %d systems, expected %d", seed, len(some.Systems), n)
		}
	}
	if listed < 100 {
		t.Error("nearly nothing was found:", listed)
	}
}
