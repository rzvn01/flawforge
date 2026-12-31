package app

import (
	"cmp"
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// EndRow is a system in one edition and version, or a program, whose support has ended, ends soon or is in another way not
// just there.
type EndRow struct {
	Support
	System  string `json:"system" about:"For a system its name without edition and version. Name is that of the maker's page."`
	Edition string `json:"edition" about:"Such as Pro. Empty for a program, and when it has none."`
	Version string `json:"version" about:"The release or service pack of a system, with the build of Windows. Empty for a program."`
	// Of a program.
	Versions    []SoftwareVersion `json:"versions,omitempty" about:"For a program: the installed versions, the most used first."`
	Unversioned int               `json:"unversioned,omitempty" about:"For a program: hosts for which no scanner has said which version is installed."`
	Unsynced    int               `json:"unsynced,omitempty" about:"Those of unversioned for which Wazuh was not asked yet."`
	Hosts       int               `json:"hosts"`
	Unchecked   int               `json:"unchecked" about:"For a system: hosts on which Wazuh reports no flaw of the system itself. It may not know this system, or all of them have every update."`
	// Open findings of the system itself or of the program.
	Tally
}

// supports is what is known about the support of each host.
type supports struct {
	by       [][]Support           // its system first, then its programs by name
	packages []map[string]string   // the programs in by, by the names that their packages have there
	versions []map[string][]string // of these programs, where they are known
}

// endsOf lists the systems and programs of some hosts that have no support for long.
func (w *World) endsOf(in []bool, s planScope) []EndRow {
	type key struct {
		kind, name, state string
		system            systemID
	}
	u, at, rows, known := w.planner.known, map[key]int{}, []EndRow{}, w.supports()
	system := make([]int, len(in)) // the row of each host, from 1
	program := make([]map[string]int, len(in))
	versions := []map[string]int{}
	holes := w.holes()
	for n, list := range known.by {
		if !in[n] {
			continue
		}
		for _, x := range list {
			if x.State == supportLater || x.State == supportUnknown || s.ends != "" && x.State != s.ends {
				continue
			}
			k := key{kind: x.Kind, name: x.Name, state: x.State}
			if x.Kind == "system" {
				k.system = systemOf(w.Inv.Hosts[n].OS)
			}
			i, ok := at[k]
			if !ok {
				i = len(rows)
				at[k] = i
				rows = append(rows, EndRow{Support: x, System: cmp.Or(k.system.name, x.Name), Edition: k.system.edition, Version: k.system.version})
				versions = append(versions, map[string]int{})
			}
			r := &rows[i]
			if r.Hosts++; x.before(&r.Support) {
				r.Support = x // administrators can say different days for some hosts: the first one counts
			}
			if x.Kind == "system" {
				if system[n] = i + 1; holes[n] != "" {
					r.Unchecked++
				}
				continue
			}
			if program[n] == nil {
				program[n] = map[string]int{}
			}
			program[n][x.Name] = i
			here := known.versions[n][x.Name]
			for _, v := range here {
				versions[i][v]++
			}
			if len(here) == 0 {
				if r.Unversioned++; w.Inv.AwaitsVersions(n) {
					r.Unsynced++
				}
			}
		}
	}
	u.walk(w, in, nil, func(x *openFinding) {
		if u.ofSystem(x) {
			if i := system[x.host]; i > 0 {
				rows[i-1].add(x.Tally)
			}
			return
		}
		if program[x.host] == nil {
			return
		}
		names := slices.Clone(w.Inv.NamesAt(x.cve, x.at))
		for _, e := range x.exact {
			names = append(names, u.names[e.pkg])
		}
		if len(names) == 0 {
			names = append(names, u.names[x.listed])
		}
		counted := map[int]bool{} // a finding can be about several packages of one program
		for _, name := range names {
			if i, ok := program[x.host][known.packages[x.host][name]]; ok && !counted[i] {
				counted[i] = true
				rows[i].add(x.Tally)
			}
		}
	})
	for i := range rows {
		rows[i].Versions = mostUsed(versions[i])
	}
	rows = slices.DeleteFunc(rows, func(r EndRow) bool {
		return !s.lists(&r.Tally, r.Name, systemID{r.System, r.Edition, r.Version}.String())
	})
	slices.SortFunc(rows, func(a, b EndRow) int {
		return cmp.Or(slices.Index(supportStates, a.State)-slices.Index(supportStates, b.State), s.compare(&a.Tally, &b.Tally), b.Hosts-a.Hosts,
			triage.CompareText(a.System, b.System), triage.CompareText(a.Edition, b.Edition), triage.CompareText(a.Version, b.Version))
	})
	return rows
}

// versionCell is "26.02 (201), 19.00 (57)" for a file.
func versionCell(all []SoftwareVersion) string {
	var out []string
	for _, v := range all {
		out = append(out, v.Version+" ("+number(v.Hosts)+")")
	}
	return few(out)
}

func endsTable(rows []EndRow) [][]string {
	out := [][]string{{"Name", "Edition", "Version", "Type", "Support", "Support ends", "Contract or time without support until", "Reason", "Hosts", "Findings", "Known exploited", "Critical", "Hosts not checked by Wazuh"}}
	for _, r := range rows {
		what, version := "Software", versionCell(r.Versions)
		if r.Kind == "system" {
			what, version = "Operating system", r.Version
		}
		out = append(out, []string{r.System, r.Edition, version, what, r.State, r.Ends, r.Until, cmp.Or(r.Reason, r.Depends), number(r.Hosts), number(r.Findings), number(r.Exploited), number(r.Critical), number(r.Unchecked)})
	}
	return out
}

// ofSystem tells whether a finding is about the system itself: only updates of the system remove it, or none does.
func (u *updates) ofSystem(x *openFinding) bool {
	if x.need < 0 {
		return u.system[x.main]
	}
	return !slices.ContainsFunc(u.needs[x.need], func(g int32) bool { return !u.system[g] })
}
