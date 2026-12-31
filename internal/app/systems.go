package app

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// SystemRow is one operating system of the plan, with its edition and version, and all of its hosts, also those that need no update or for which there is none.
type SystemRow struct {
	Name     string   `json:"name"`
	Edition  string   `json:"edition" about:"Such as Pro or Enterprise LTSC 2019. Empty when it has none."`
	Version  string   `json:"version" about:"The release or service pack, with the build of Windows. Empty when no scanner names it."`
	Hosts    int      `json:"hosts"`
	ToUpdate int      `json:"toUpdate" about:"Hosts that need an update of the system."`
	Versions []string `json:"versions" about:"The versions to install at least, for these hosts."`
	Steps    []string `json:"steps" about:"The keys of the updates among the steps."`
	// Open findings of the system itself, those of the programs on it are not in here.
	Tally
	Unfixed   int      `json:"unfixed" about:"Findings of these for which no version with a fix is known."`
	Unchecked int      `json:"unchecked" about:"Hosts on which Wazuh reports no flaw of the system itself. It may not know this system, or all of them have every update."`
	Support   *Support `json:"support" about:"The support of the system, the worst when it differs between the hosts. Null when nothing is known about it."`
}

var (
	windowsName = regexp.MustCompile(`^Windows (Server \d{4}( R2)?|Embedded [A-Z]\w*( \d\b)?|XP|Vista|\d+(\.\d+)?)`)
	exactBuild  = regexp.MustCompile(` (\d+\.\d+)\.(\d+)[\d.]*$`)
	otherName   = regexp.MustCompile(`^(\D+?) (\d+(?:\.\d+)*(?: LTS)?)`)
)

// systemID says which system it is, as exactly as the scanners know it.
type systemID struct{ name, edition, version string }

// String is its full name, which is also what the filter on systems takes.
func (s systemID) String() string {
	return strings.Join(strings.Fields(s.name+" "+s.edition+" "+s.version), " ")
}

// systemOf splits the name of a system as scanners write it.
func systemOf(os string) (id systemID) {
	text := strings.TrimPrefix(strings.TrimSpace(os), "Microsoft ")
	if text == "" {
		return systemID{name: "Unknown"}
	}
	if strings.HasPrefix(text, "Windows ") {
		build := exactBuild.FindStringSubmatch(text)
		if build != nil {
			text = strings.TrimSuffix(text, build[0])
			id.version = windowsRelease(build[1], build[2])
		}
		if id.name = windowsName.FindString(text); id.name == "" {
			id.name = text
		}
		id.edition = strings.TrimSpace(strings.TrimPrefix(text, id.name))
		if id.name == "Windows Embedded Standard" && build != nil && build[1] == "6.1" {
			id.name += " 7"
		}
		return id
	}
	if m := otherName.FindStringSubmatch(text); m != nil {
		return systemID{name: m[1], version: m[2]}
	}
	return systemID{name: text}
}

// windowsRelease is the version as people know it, with the build.
func windowsRelease(major, build string) string {
	switch {
	case major == "10.0" && windowsVersions[build] != "":
		return windowsVersions[build] + " (build " + build + ")"
	case major == "6.1" && build == "7601":
		return "Service Pack 1 (build " + build + ")"
	}
	return "Build " + build
}

// systemNames is the full name of the system of each host.
func (w *World) systemNames() []string {
	out, known := make([]string, len(w.Inv.Hosts)), map[string]string{}
	for n := range w.Inv.Hosts {
		os := w.Inv.Hosts[n].OS
		name, ok := known[os]
		if !ok {
			name = systemOf(os).String()
			known[os] = name
		}
		out[n] = name
	}
	return out
}

var supportRank = map[string]int{supportEnded: 5, supportSoon: 4}

// systems lists every operating system of the plan. Unfixed is what no update removes, by host.
func (w *World) systems(plan *Plan, in []bool, unfixed []Tally, s planScope) []SystemRow {
	u, rows, at := w.planner.known, []SystemRow{}, map[systemID]int{}
	holes, ends := w.holes(), w.ends()
	for n := range w.Inv.Hosts {
		if !in[n] {
			continue
		}
		id := systemOf(w.Inv.Hosts[n].OS)
		i, ok := at[id]
		if !ok {
			i = len(rows)
			at[id] = i
			rows = append(rows, SystemRow{Name: id.name, Edition: id.edition, Version: id.version, Versions: []string{}, Steps: []string{}})
		}
		r := &rows[i]
		r.Hosts++
		if holes[n] != "" {
			r.Unchecked++
		}
		r.add(unfixed[n])
		r.Unfixed += unfixed[n].Findings
		needs := false
		for _, x := range plan.on[n] {
			needs = true
			r.add(x.Tally)
			step := &plan.Steps[x.step]
			if !slices.Contains(r.Steps, step.Key) {
				r.Steps = append(r.Steps, step.Key)
			}
			if v := step.FixVersions[u.families[u.family[n]]]; v != "" && !slices.Contains(r.Versions, v) {
				r.Versions = append(r.Versions, v)
			}
		}
		if needs {
			r.ToUpdate++
		}
		for _, x := range ends[n] {
			if x.Kind == "system" && (r.Support == nil || supportRank[x.State] > supportRank[r.Support.State] || x.State == r.Support.State && x.before(r.Support)) {
				r.Support = new(x)
				break
			}
		}
	}
	rows = slices.DeleteFunc(rows, func(r SystemRow) bool { return !s.lists(&r.Tally, systemID{r.Name, r.Edition, r.Version}.String()) })
	slices.SortFunc(rows, func(a, b SystemRow) int {
		return cmp.Or(s.compare(&a.Tally, &b.Tally), b.Unchecked-a.Unchecked, b.Hosts-a.Hosts, triage.CompareText(a.Name, b.Name), triage.CompareText(a.Edition, b.Edition), triage.CompareText(a.Version, b.Version))
	})
	return rows
}
