package app

import (
	"cmp"
	"regexp"
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// SoftwareVersion is an installed version with findings, and on how many hosts it is.
type SoftwareVersion struct {
	Version string `json:"version"`
	Hosts   int    `json:"hosts"`
}

// dotNet has the version in the names of the parts of .NET: "Microsoft .NET Host - 8.0.21 (x64)".
var dotNet = regexp.MustCompile(`^Microsoft (?:\.NET|ASP\.NET|Windows Desktop) .*?(\d+\.\d+\.\d+)`)

// versionOf is the version as people know it. The installers of .NET give Windows a number of their own, such as 64.84.40925
// for 8.0.21. Of other programs the name can be older than what is installed, so there the version counts.
func versionOf(p triage.ProgramVersion) string {
	if m := dotNet.FindStringSubmatch(p.Name); m != nil {
		return m[1]
	}
	return p.Version
}

// installed returns the versions with findings of the programs of an update on a host, the lowest first. It is empty when no
// scanner has said which one it is.
func (w *World) installed(group int32, n int) []string {
	u, out := w.planner.known, []string{}
	w.Inv.EachAffected(n, func(p triage.ProgramVersion) {
		if pkg, ok := u.number[p.Name]; ok && u.group[pkg] == group && !slices.Contains(out, versionOf(p)) {
			out = append(out, versionOf(p))
		}
	})
	order := triage.OrderOf(w.Inv.Hosts[n].OS)
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(order.Rank(a, b), triage.CompareText(a, b)) })
	return out
}

// countVersions notes for each update of programs which versions its hosts have, the most used first. A host with two of
// them counts for both.
func (w *World) countVersions(plan *Plan) {
	for k := range plan.Steps {
		s := &plan.Steps[k]
		if w.planner.known.system[s.group] {
			continue
		}
		hosts := map[string]int{}
		for n := range plan.on {
			if plan.at(n, k) == nil {
				continue
			}
			versions := w.installed(s.group, n)
			if len(versions) == 0 {
				if s.Unversioned++; w.Inv.AwaitsVersions(n) {
					s.Unsynced++
				}
			}
			for _, v := range versions {
				hosts[v]++
			}
		}
		s.Versions = mostUsed(hosts)
	}
}

func mostUsed(hosts map[string]int) (out []SoftwareVersion) {
	for v, n := range hosts {
		out = append(out, SoftwareVersion{v, n})
	}
	slices.SortFunc(out, func(a, b SoftwareVersion) int {
		return cmp.Or(b.Hosts-a.Hosts, triage.CompareNumeric(b.Version, a.Version), triage.CompareText(a.Version, b.Version))
	})
	return
}

// withSoftware marks the hosts that need an update, all or those with one installed version, as a plan counts them. The update is
// named by one of its packages.
func (w *World) withSoftware(pkg, version string) []bool {
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	out, all, u := make([]bool, len(w.Inv.Hosts)), make([]bool, len(w.Inv.Hosts)), w.knownUpdates()
	of, ok := u.number[pkg]
	if !ok {
		return out
	}
	for n := range all {
		all[n] = true
	}
	group := u.group[of]
	u.walk(w, all, map[int32]int{group: 0}, func(x *openFinding) {
		if x.need >= 0 && slices.Contains(u.needs[x.need], group) {
			out[x.host] = true
		}
	})
	for n := range out {
		out[n] = out[n] && (version == "" || slices.Contains(w.installed(group, n), version))
	}
	return out
}
