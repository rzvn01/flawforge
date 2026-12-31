package triage

import (
	"slices"
	"strings"
)

// Windows tells whether a host runs it, as far as its scanner knows.
func (h *Host) Windows() bool { return strings.Contains(strings.ToLower(h.OS), "windows") }

// EachProgram calls do for programs that are surely installed on hosts with Windows, with the versions that they can have
// there. Without the lists of programs, those without a finding are not known: Wazuh does not say which of several packages a CVE comes from, and has
// the versions of all hosts together: with several packages nothing is said, and with several versions do gets all of them.
// What nobody reports any more may be gone. Named tells which names are worth a look.
func (inv *Inventory) EachProgram(named func(pkg string) bool, do func(host int, pkg string, versions []string)) {
	wanted := map[string]bool{}
	want := func(pkg string) bool {
		yes, ok := wanted[pkg]
		if !ok {
			yes = named(pkg)
			wanted[pkg] = yes
		}
		return yes
	}
	// The lists of programs know it exactly, also without any finding.
	listed := make([]bool, len(inv.Hosts))
	for n := range inv.Hosts {
		if inv.Hosts[n].Windows() {
			listed[n] = inv.EachDated(n, func(p ProgramVersion) {
				if want(p.Name) {
					do(n, p.Name, []string{p.Version})
				}
			})
		}
	}
	among := inv.Among()
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		if !slices.ContainsFunc(c.Conditions, func(k Condition) bool { return k.SaidBy()&ByWazuh != 0 && want(k.Pkg) }) {
			continue
		}
		for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
			host := int(inv.On[p])
			if listed[host] || inv.Of(p)&ByWazuh == 0 || inv.Lost(p) != nil || !inv.Hosts[host].Windows() {
				continue
			}
			var only *Condition
			sure := true
			for k := range c.Conditions {
				x := &c.Conditions[k]
				if x.SaidBy()&ByWazuh != 0 && slices.Contains(among.of(host), x.Family) {
					sure = sure && (only == nil || only.Pkg == x.Pkg)
					only = x
				}
			}
			// A list that is full does not have all versions.
			if only != nil && sure && want(only.Pkg) && len(only.Versions) < mostVersions/2 {
				do(host, only.Pkg, linesOf(only.Versions))
			}
		}
	}
	for host, sheets := range inv.sheets {
		if !inv.Hosts[host].Windows() {
			continue
		}
		for _, s := range sheets {
			for _, hit := range s.Hits {
				if f := &inv.flaws[hit.Flaw]; hit.Code&Kept == 0 && want(f.Pkg) {
					do(host, f.Pkg, linesOf(f.Installed))
				}
			}
		}
	}
}
