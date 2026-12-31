package app

import (
	"cmp"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Who hears about which new findings, against a plain look at all of them.
func TestSevereFindingsAgainstPlainCounting(t *testing.T) {
	messages := 0
	for seed := range uint64(40) {
		f := newFleet(seed)
		for range 10 {
			f.act()
		}
		f.judge()
		w := NewWorld(f.inv, f.events, &f.settings, f.exploited, nil, 7, 7, func() time.Time { return f.now })
		for choice, from := range map[string]int{config.NewCritical: 4, config.NewHigh: 3} {
			expected, there := map[string]map[string]bool{}, map[string]map[string]bool{}
			for _, x := range f.found {
				if x.level >= from {
					if there[x.cve] == nil {
						there[x.cve] = map[string]bool{}
					}
					there[x.cve][cmp.Or(x.team, noTeam)] = true
				}
				if x.level >= from && x.state <= triage.LastOpen && !x.kev {
					if expected[x.cve] == nil {
						expected[x.cve] = map[string]bool{}
					}
					expected[x.cve][cmp.Or(x.team, noTeam)] = true
				}
			}
			got, ids := map[string]map[string]bool{}, []string{}
			known := map[string]map[string]bool{}
			for _, o := range w.Severe(choice) {
				known[o.ID] = map[string]bool{}
				for _, team := range o.There {
					known[o.ID][team] = true
				}
				if len(o.Open) == 0 {
					continue
				}
				ids = append(ids, o.ID)
				got[o.ID] = map[string]bool{}
				for _, team := range o.Open {
					got[o.ID][team] = true
				}
			}
			if fmt.Sprint(known) != fmt.Sprint(there) {
				t.Fatalf("seed %d, %s: %v is there, expected %v", seed, choice, known, there)
			}
			if fmt.Sprint(got) != fmt.Sprint(expected) {
				t.Fatalf("seed %d, %s: %v, expected %v", seed, choice, got, expected)
			}
			for _, team := range []string{allTeams, noTeam, "a", "b"} {
				cves, hosts, fixable := map[string]map[string]bool{}, map[string]map[string]bool{}, map[string]bool{}
				some := map[string]bool{}
				for _, x := range f.found {
					if x.level < from || x.state > triage.LastOpen || x.kev || team != allTeams && cmp.Or(x.team, noTeam) != team {
						continue
					}
					if cves[x.pkg] == nil {
						cves[x.pkg], hosts[x.pkg] = map[string]bool{}, map[string]bool{}
					}
					cves[x.pkg][x.cve], hosts[x.pkg][x.host.ID], some[x.cve] = true, true, true
					fixable[x.pkg] = fixable[x.pkg] || x.fix
				}
				m := w.Fresh(team, choice, append(ids, "CVE-1999-0001"))
				if m == nil {
					if len(some) > 0 {
						t.Fatalf("seed %d, %s, %s: nothing", seed, choice, team)
					}
					continue
				}
				messages++
				if m.CVEs != len(some) || len(m.Packages) != len(cves) {
					t.Errorf("seed %d, %s, %s: %d CVEs in %d packages, expected %d in %d", seed, choice, team, m.CVEs, len(m.Packages), len(some), len(cves))
				}
				for _, p := range m.Packages {
					if len(p.CVEs) != len(cves[p.Name]) || p.Places != several(len(hosts[p.Name]), "host") || p.Fixable != fixable[p.Name] || p.Update != "" && p.Update != "1.2" {
						t.Errorf("seed %d, %s, %s: %+v, expected %d CVEs on %d hosts, %v", seed, choice, team, p, len(cves[p.Name]), len(hosts[p.Name]), fixable[p.Name])
					}
				}
			}
		}
	}
	if messages < 100 {
		t.Errorf("only %d messages", messages)
	}
}
