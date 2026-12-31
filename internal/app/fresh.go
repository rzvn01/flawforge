package app

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// severeFrom is the lowest severity that a choice in the settings includes.
func severeFrom(choice string) int {
	if choice == config.NewHigh {
		return criticalLevel - 1
	}
	return criticalLevel
}

// Severe lists the CVEs with severe findings and the teams that have them. Those that are known to be exploited have a
// message of their own, and a finding that somebody has closed is no news, also when that ends.
func (w *World) Severe(choice string) (out []notify.Severe) {
	from, today := severeFrom(choice), w.today()
	for i := range w.Inv.CVEs {
		c := &w.Inv.CVEs[i]
		_, exploited := w.Exploited[c.ID]
		open := map[string]bool{} // by team, whether something is open there
		for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
			if int(w.Inv.Code[p]>>7) >= from {
				x := w.finding(i, p, today, exploited)
				team := cmp.Or(w.teams[x.host], noTeam)
				open[team] = open[team] || x.state <= triage.LastOpen && !exploited
			}
		}
		if len(open) == 0 {
			continue
		}
		s := notify.Severe{ID: c.ID, There: sortedKeys(open)}
		for _, team := range s.There {
			if open[team] {
				s.Open = append(s.Open, team)
			}
		}
		out = append(out, s)
	}
	return
}

// HadBefore returns those of some CVEs that the history knows from before a day, alone and with each team whose hosts had it.
func (w *World) HadBefore(ctx context.Context, db *store.Store, ids []string, day string) ([]string, error) {
	rows, err := db.Known(ctx, ids, day)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for _, r := range rows {
		team := ""
		if n := w.Inv.Host(r.Host); n >= 0 {
			team = w.teams[n]
		} else if team = triage.TeamOf(w.Settings.HostOwners, &triage.Host{ID: r.Host, Name: r.Name, Group: r.Group}); !has(w.Settings.Owners, team) {
			team = ""
		}
		keys[r.CVE], keys[r.CVE+" "+cmp.Or(team, noTeam)] = true, true
	}
	return sortedKeys(keys), nil
}

// Fresh gathers new CVEs for a team by package. It is nil when none of them is open there any more.
func (w *World) Fresh(team, choice string, ids []string) *notify.Fresh {
	type pack struct {
		notify.Package
		findings, due int
		cves          map[string]int // with their highest rating
		hosts         map[int]bool
		fixes         map[string]string // by operating system, the highest version
	}
	byName, some, left, among, today := map[string]*pack{}, map[string]bool{}, w.left(), w.Inv.Among(), w.today()
	for _, id := range ids {
		i := w.Inv.CVE(id)
		if i < 0 {
			continue
		}
		at := map[*pack][]int{}
		_, exploited := w.Exploited[id]
		for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
			if int(w.Inv.Code[p]>>7) < severeFrom(choice) {
				continue
			}
			x := w.finding(i, p, today, exploited)
			if x.state > triage.LastOpen || team != allTeams && cmp.Or(w.teams[x.host], noTeam) != team {
				continue
			}
			name := w.packageAt(i, p)
			b := byName[name]
			if b == nil {
				b = &pack{Package: notify.Package{Name: name}, due: triage.Never, cves: map[string]int{}, hosts: map[int]bool{}, fixes: map[string]string{}}
				byName[name] = b
			}
			some[id], b.hosts[x.host], b.cves[id] = true, true, max(b.cves[id], int(w.Inv.Code[p]))
			b.findings, b.due, b.Fixable = b.findings+1, min(b.due, x.due), b.Fixable || left[p].fixable()
			at[b] = append(at[b], p)
		}
		for b, here := range at {
			for family, fix := range among.Fixes(i, b.Name, slices.Values(here)) {
				if fix != nil && fix.Exact && (b.fixes[family] == "" || triage.OrderOf(family).Rank(fix.Version, b.fixes[family]) > 0) {
					b.fixes[family] = fix.Version
				}
			}
		}
	}
	if len(some) == 0 {
		return nil
	}
	out := &notify.Fresh{Team: team, Name: w.TeamName(team), Level: choice, CVEs: len(some)}
	packs := make([]*pack, 0, len(byName))
	for _, b := range byName {
		packs = append(packs, b)
	}
	slices.SortFunc(packs, func(a, b *pack) int {
		return cmp.Or(b.findings-a.findings, triage.CompareText(a.Name, b.Name), cmp.Compare(a.Name, b.Name))
	})
	for _, b := range packs {
		b.CVEs = sortedKeys(b.cves)
		slices.SortStableFunc(b.CVEs, func(x, y string) int { return b.cves[y] - b.cves[x] })
		kinds := map[string]int{}
		for host := range b.hosts {
			kinds[kindOf(&w.Inv.Hosts[host])]++
		}
		b.Places, b.Due = kindsText(kinds), isoDay(b.due)
		if versions := slices.Compact(slices.Sorted(maps.Values(b.fixes))); len(versions) == 1 {
			b.Update = versions[0]
		}
		out.Packages = append(out.Packages, b.Package)
	}
	return out
}
