package app

import (
	"maps"
	"net/url"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The figure beside a filter is the number of findings on the list after a click on it, whatever else is set, and also for
// somebody who sees only the hosts of their teams.
func TestFiguresBesideFiltersAreWhatTheClickGives(t *testing.T) {
	clicks := map[string]struct {
		name, value string
		figure      func(*Risk) int
	}{
		"unconfirmed": {"unconfirmed", "yes", func(r *Risk) int { return r.Unconfirmed }},
		"unreported":  {"unreported", "yes", func(r *Risk) int { return r.Unreported }},
		"unlisted":    {"why", triage.WhySignedIn, func(r *Risk) int { return r.Unlisted }},
	}
	filters := []string{"", "group=web", "severity=high", "state=open", "state=needs-review", "team=a", "mine=yes", "overdue=yes", "kev=yes&overdue=yes", "kev=yes&overdue=yes&match=any", "fix=yes", "taken=nobody", "pkg=pkg-1",
		"unconfirmed=yes", "unreported=yes", "why=" + triage.WhyShrunk, "why=" + triage.WhySignedIn, "group=web&severity=high,critical&state=open", "unreported=yes&unconfirmed=yes&group=db"}
	seen := map[string]int{} // so that nothing is compared with nothing only
	for seed := range uint64(40) {
		f := newFleet(seed)
		for range 60 {
			f.act()
		}
		f.lose()
		all := f.world()
		inv, from := all.Inv.Part(all.HostsOf([]string{"a"}))
		part, err := all.Part([]string{"a"}, inv, from)
		if err != nil {
			t.Fatal(err)
		}
		u := &User{Actor: "x", Groups: []string{"a"}}
		for who, w := range map[string]*World{"all": all, "own teams": part} {
			for _, filter := range filters {
				q, _ := url.ParseQuery(filter)
				list, err := w.List(q, u, false)
				if err != nil {
					t.Fatal(err)
				}
				for what, click := range clicks {
					after := maps.Clone(q)
					after.Set(click.name, click.value)
					behind, err := w.List(after, u, true)
					if err != nil {
						t.Fatal(err)
					}
					// Each row is a CVE, with its findings.
					rows := 0
					for _, item := range behind.Items {
						rows += item.(Vulnerability).Total
					}
					if got := click.figure(list.Risk); got != rows {
						t.Errorf("seed %d, %s, %q: %d beside %s, and %d after the click", seed, who, filter, got, what, rows)
					}
					seen[who+", "+filter+", "+what] += rows
				}
			}
		}
	}
	for _, who := range []string{"all", "own teams"} {
		for _, filter := range []string{"", "group=web", "severity=high"} {
			for what := range clicks {
				if key := who + ", " + filter + ", " + what; seen[key] == 0 {
					t.Error("nothing was compared for " + key)
				}
			}
		}
	}
}
