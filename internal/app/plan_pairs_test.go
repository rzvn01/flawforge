package app

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The file of a plan with all updates has every host with every package of its own that an open finding needs an update for,
// with the highest version that one of them needs, and no other pair. What a host has is what was put into the records.
func TestThePlanHasEveryPairOfHostAndPackage(t *testing.T) {
	pairs, without, shared := 0, 0, 0
	for seed := range uint64(90) {
		f, chance := newPatchFleet(seed)
		if f.named == nil {
			continue // data of an earlier version, which did not record the packages of a host
		}
		if seed%2 == 1 {
			f.addReports()
		}
		for range 12 {
			f.act()
		}
		f.judge()
		w := NewWorld(f.inv, f.events, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		for _, query := range []string{"asset=host", "asset=image", "asset=host&group=web", "asset=host&team=none"} {
			q, _ := url.ParseQuery(query + "&take=50")
			in := func(h *triage.Host) bool {
				return kindOf(h) == q.Get("asset") && (q.Get("group") == "" || h.Group == q.Get("group")) && (q.Get("team") == "" || triage.TeamOf(f.settings.HostOwners, h) == "")
			}
			plan, err := w.Plan(q)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Updates >= 50 || len(plan.Steps) > 0 && plan.Steps[len(plan.Steps)-1].After.Findings != plan.Possible.Findings {
				t.Fatalf("seed %d, %s: the plan does not have all updates", seed, query)
			}
			p := &plainPlan{f: f, in: in, chance: chance}
			p.join()
			want := map[string]string{} // by host and package; the version is that of the update on this host
			highest := map[string]string{}
			for _, x := range f.found {
				if x.state > triage.LastOpen || !in(x.host) {
					continue
				}
				if p.needs(x) == nil { // one of its packages has no version that repairs it
					without++
					continue
				}
				all := slices.Compact(slices.Sorted(slices.Values(p.exactly(x.cve, x.host))))
				if len(all) > 1 {
					shared++
				}
				for _, pkg := range all {
					want[x.host.Name+"\t"+pkg] = p.update[pkg]
				}
				// What the report of this host says comes before what is said about others with the same system.
				own := map[string][]string{}
				if i := f.inv.CVE(x.cve); f.inv.Of(f.inv.Finding(i, f.inv.Host(x.host.ID)))&triage.ByWazuh == 0 {
					for _, pkg := range all {
						own[p.update[pkg]] = append(own[p.update[pkg]], f.repairs[[3]string{x.cve, x.host.ID, pkg}]...)
					}
				}
				raise := func(update, v string) {
					at := x.host.Name + "\t" + update
					if highest[at] == "" || triage.OrderOf(x.host.OS).Rank(v, highest[at]) > 0 {
						highest[at] = v
					}
				}
				for update, versions := range own {
					for _, v := range versions {
						raise(update, v)
					}
				}
				for _, c := range p.conditions(x.cve, x.host) {
					if len(own[p.update[c.Pkg]]) == 0 {
						raise(p.update[c.Pkg], exact(c))
					}
				}
			}
			table, err := w.PlanTable(q)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]bool{}
			for _, row := range table[1:] {
				for _, pkg := range strings.Split(row[15], "; ") {
					key := row[3] + "\t" + pkg
					switch update, ok := want[key]; {
					case !ok:
						t.Errorf("seed %d, %s: %q is not needed there: %q", seed, query, pkg, row)
					case got[key]:
						t.Errorf("seed %d, %s: %q is there twice", seed, query, key)
					case row[2] != highest[row[3]+"\t"+update]:
						t.Errorf("seed %d, %s: %q needs %s, want %s", seed, query, key, row[2], highest[row[3]+"\t"+update])
					}
					got[key] = true
				}
			}
			for key := range want {
				if pairs++; !got[key] {
					t.Errorf("seed %d, %s: %q is missing", seed, query, key)
				}
			}
			if t.Failed() {
				return
			}
		}
	}
	if pairs < 2000 || without < 200 || shared < 200 {
		t.Errorf("%d pairs, %d findings without a version and %d in several packages are too few to tell", pairs, without, shared)
	}
}

// A host can have more packages than fit into the cell. It says then how many are left out.
func TestAPlanSaysWhatItLeavesOut(t *testing.T) {
	var many []string
	for n := range 130 {
		many = append(many, fmt.Sprintf("package-%03d", n))
	}
	cell := few(many)
	shown := strings.Split(cell, "; ")
	last := shown[len(shown)-1]
	if left := len(many) - (len(shown) - 1); last != fmt.Sprintf("and %d more", left) || left < 1 || !slices.Equal(shown[:len(shown)-1], many[:len(shown)-1]) {
		t.Error(cell)
	}
}
