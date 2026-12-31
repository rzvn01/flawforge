package app

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// SystemItself in place of a package means the findings of the operating systems themselves that no update removes. No package
// has this name.
const SystemItself = "operating-system"

// UnfixedRow is a package with findings that no update removes, or a system in one edition and version.
type UnfixedRow struct {
	Key         string            `json:"key" about:"What finds its findings: unfixed of the list of vulnerabilities, for a system together with system."`
	Name        string            `json:"name"`
	System      string            `json:"system,omitempty" about:"For an operating system its full name, with edition and version. Name is that without them."`
	Edition     string            `json:"edition,omitempty"`
	Version     string            `json:"version,omitempty"`
	Why         string            `json:"why" about:"The reason that a scanner gives for most of these findings: not-yet, under-investigation, deferred, end-of-support, will-not-fix or unexplained."`
	Ended       string            `json:"ended,omitempty" about:"The day on which the maker has stopped to repair it. That explains what the scanner does not."`
	Hosts       int               `json:"hosts"`
	Versions    []SoftwareVersion `json:"versions,omitempty" about:"For a program: the installed versions with findings, the most used first."`
	Unversioned int               `json:"unversioned,omitempty" about:"Hosts for which no scanner has said which version is installed."`
	Unsynced    int               `json:"unsynced,omitempty" about:"Those of unversioned for which Wazuh was not asked yet."`
	Tally
}

// unfixed lists them, the largest risk first.
func (w *World) unfixed(plan *Plan, in []bool, s planScope) {
	type gathering struct {
		Tally
		packages map[int32]bool // that are there
		hosts    map[int]bool
		why      map[triage.NoFix]int
	}
	type key struct {
		group  int32  // of a package
		system string // of a system, whatever its packages are called
	}
	u, all := w.planner.known, map[key]*gathering{}
	u.walk(w, in, nil, func(x *openFinding) {
		if x.need >= 0 {
			return
		}
		at := key{group: x.main}
		if u.system[x.main] {
			at = key{system: w.onSystem()[x.host]}
		}
		g := all[at]
		if g == nil {
			g = &gathering{packages: map[int32]bool{}, hosts: map[int]bool{}, why: map[triage.NoFix]int{}}
			all[at] = g
		}
		g.add(x.Tally)
		g.packages[x.listed], g.hosts[x.host] = true, true
		g.why[x.noFix]++
	})
	rows := []UnfixedRow{}
	for at, g := range all {
		var r UnfixedRow
		var names []string
		if at.system != "" {
			for n := range g.hosts { // all of them have the same
				id := systemOf(w.Inv.Hosts[n].OS)
				r = UnfixedRow{Key: SystemItself, Name: id.name, System: at.system, Edition: id.edition, Version: id.version}
				if i := slices.IndexFunc(w.ends()[n], func(x Support) bool { return x.Kind == "system" && x.State == supportEnded }); i >= 0 {
					r.Ended = w.ends()[n][i].last()
				}
				break
			}
			names = []string{at.system}
		} else {
			key, packages := u.stands(g.packages)
			r = UnfixedRow{Key: u.names[key], Name: u.name(key, packages), Ended: w.ended(u, packages)}
			names = append(names, r.Name)
			for _, p := range packages {
				names = append(names, u.names[p])
			}
		}
		r.Hosts, r.Tally = len(g.hosts), g.Tally
		if !s.lists(&r.Tally, names...) {
			continue
		}
		most := triage.NoFix(0)
		for why, n := range g.why {
			if n > g.why[most] || n == g.why[most] && why > most {
				most = why
			}
		}
		r.Why = most.String()
		versions := map[string]int{}
		for n := range g.hosts {
			if at.system != "" {
				break
			}
			here := w.installed(at.group, n)
			for _, v := range here {
				versions[v]++
			}
			if len(here) == 0 {
				if r.Unversioned++; w.Inv.AwaitsVersions(n) {
					r.Unsynced++
				}
			}
		}
		r.Versions = mostUsed(versions)
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, b UnfixedRow) int {
		return cmp.Or(s.compare(&a.Tally, &b.Tally), triage.CompareText(a.Name, b.Name), triage.CompareText(a.System, b.System), strings.Compare(a.Key, b.Key))
	})
	plan.Updates = len(rows)
	plan.Unfixed = rows[:min(len(rows), cmp.Or(s.count, mostUpdates))]
}

// reason is why there is no fix, in one word: what the scanner says, or that the support has ended.
func (r *UnfixedRow) reason() string {
	if r.Why == triage.Unexplained.String() && r.Ended != "" {
		return triage.Unsupported.String()
	}
	return r.Why
}

func unfixedTable(rows []UnfixedRow) [][]string {
	out := [][]string{{"Name", "Edition", "Version", "Reason", "Type", "Hosts", "Findings", "Known exploited", "Critical"}}
	for _, r := range rows {
		what, version := "Software", versionCell(r.Versions)
		if r.System != "" {
			what, version = "Operating system", r.Version
		}
		out = append(out, []string{r.Name, r.Edition, version, r.reason(), what, number(r.Hosts), number(r.Findings), number(r.Exploited), number(r.Critical)})
	}
	return out
}
