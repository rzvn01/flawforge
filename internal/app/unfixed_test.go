package app

import (
	"fmt"
	"maps"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// why is the reason that a finding has no update, looked up again for every finding.
func (p *plainPlan) why(x *plainFinding) string {
	if p.needs(x) != nil {
		return ""
	}
	all, why := p.behind(x), triage.Unexplained
	for _, c := range p.conditions(x.cve, x.host) {
		if exact(c) == "" && slices.Contains(all, p.update[c.Pkg]) {
			why = max(why, c.NoFix)
		}
	}
	return why.String()
}

// The patch plan, the lists, a single CVE and the figures of open work say the same about what no update fixes.
func TestWhatNoUpdateFixesIsTheSameEverywhere(t *testing.T) {
	reasons := map[string]int{}
	for seed := range uint64(60) {
		f, chance := newPatchFleet(seed)
		if seed%3 > 0 {
			f.addReports()
		}
		w := NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		p := &plainPlan{f: f, in: func(*triage.Host) bool { return true }}
		p.join()
		by, web := map[string]int{}, map[string]int{}
		for _, x := range f.found {
			why := p.why(x)
			by[why]++
			if x.host.Group == "web" {
				web[why]++
			}
			d, err := w.Detail(x.cve)
			if err != nil {
				t.Fatal(err)
			}
			h := d.Hosts[slices.IndexFunc(d.Hosts, func(h CVEHost) bool { return h.ID == x.host.ID })]
			if h.NoFix != why {
				t.Errorf("seed %d, %s on %s: %q, expected %q", seed, x.cve, x.host.ID, h.NoFix, why)
			}
			reasons[why]++
		}
		same := func(what string, got, want any) {
			t.Helper()
			if a, b := fmt.Sprint(got), fmt.Sprint(want); a != b {
				t.Errorf("seed %d, %s: %s, expected %s", seed, what, a, b)
			}
		}
		noFix := func(by map[string]int) map[string]int {
			out := maps.Clone(by)
			delete(out, "")
			return out
		}
		same("open work", w.Figures(&User{}).Work, Work{len(f.found), by[""], noFix(by)})
		s, err := w.scopeOf("", "web")
		if err == nil {
			total := 0
			for _, n := range web {
				total += n
			}
			same("open work of a group", w.next(s).Work, Work{total, web[""], noFix(web)})
		}
		for word, n := range map[string]int{"yes": by[""], "no": len(f.found) - by[""], "deferred": by["deferred"], "will-not-fix": by["will-not-fix"], "unexplained": by["unexplained"]} {
			list, err := w.List(url.Values{"fix": {word}, "limit": {"500"}}, &User{}, false)
			if err != nil {
				t.Fatal(err)
			}
			same("findings with fix="+word, *list.Findings, n)
			same("figures beside the list", []any{list.Risk.Fixable, list.Risk.NoFix}, []any{by[""], noFix(by)})
			for _, item := range list.Items {
				if v := item.(Vulnerability); word == "yes" && v.NoFix > 0 || word != "yes" && v.NoFix != v.Total {
					t.Errorf("seed %d: %s with fix=%s says %d of %d", seed, v.ID, word, v.NoFix, v.Total)
				}
			}
		}
		// A plan is about hosts, or images, so this one is only some of them.
		plan, sum := w.mustPlan(""), 0
		for _, n := range plan.NoFix.Why {
			sum += n
		}
		same("the plan", sum, plan.NoFix.Findings)
		if seed%3 == 0 {
			same("the reasons in the plan", plan.NoFix.Why, noFix(by))
		}
	}
	for _, word := range append([]string{""}, triage.NoFixes...) {
		if reasons[word] == 0 {
			t.Errorf("no finding of the tests has the reason %q", word)
		}
	}
}
