package triage

import (
	"slices"
	"strings"
)

// A CVE can be in several packages, and Wazuh has a record for each of them on each host. When the record of one of them is
// lost, or gone before anybody has read it, FlawForge only knows the package of the other one. When that one is repaired, the
// CVE is still on the host. So before a finding counts as fixed, the list of its host must not have another package either
// that hosts with the same system have the CVE in. One that is not installed says nothing.

const (
	mostBesides = 50  // packages that are kept with a finding
	besidesRoom = 500 // bytes for the versions of all of them
)

// Besides returns the packages that other hosts with the system of this one have a CVE in, and that Wazuh does not name for
// this one.
func (inv *Inventory) Besides(cve string, h *Host) []Program {
	var own []string
	if i, n := inv.CVE(cve), inv.Host(h.ID); i >= 0 && n >= 0 {
		if p := inv.Finding(i, n); p >= 0 {
			own = inv.NamesAt(i, p)
		}
	}
	return slices.DeleteFunc(packagesOn(inv.words(cve), OSFamily(h.OS)), func(x Program) bool { return slices.Contains(own, x.Name) })
}

// packagesOn returns the packages that Wazuh reports a CVE in now on hosts with a system, by what is said about the CVE.
func packagesOn(words []Condition, family string) (out []Program) {
	room := besidesRoom
	for _, k := range words {
		if k.Family == "" || k.Pkg == "" || k.System || k.SaidBy()&ByWazuh == 0 || !sameLimits(k.Family, family) || OddName(k.Pkg) || len(out) == mostBesides {
			continue
		}
		x := Program{Name: k.Pkg, Condition: k.Text, Others: k.Others}
		x.Versions, x.Noted = k.versionsFor(max(room, 0), false)
		room -= len(x.Versions)
		out = append(out, x)
	}
	return out
}

type systemOf struct{ cve, family string }

// besides are those that were noted when a finding went, and those that are reported now.
func (h *heard) besides(p *Pending, now *Inventory) [2][]Program {
	if now == nil {
		return [2][]Program{p.Besides}
	}
	n, i, words := now.Host(p.Host), now.CVE(p.CVE), now.words(p.CVE)
	if n < 0 || len(words) == 0 {
		return [2][]Program{p.Besides}
	}
	if i >= 0 && now.Finding(i, n) >= 0 {
		return [2][]Program{} // Wazuh has the CVE on this host in another package, so it is open and nothing is hidden
	}
	key := systemOf{p.CVE, OSFamily(now.Hosts[n].OS)}
	if h == nil {
		return [2][]Program{p.Besides, packagesOn(words, key.family)}
	}
	today, known := h.near[key]
	if !known {
		if h.near == nil || len(h.near) >= mostHeard {
			h.near = map[systemOf][]Program{}
		}
		today = packagesOn(words, key.family)
		h.near[key] = today
	}
	return [2][]Program{p.Besides, today}
}

// stillIn looks for another package with the CVE in the list of a host. It returns the one that has the flaw, or one that
// nobody can judge. Missing tells that the list is only a part and lacks one of them.
func (p *Pending) stillIn(now *Inventory, list map[string][]string, open []Condition, family string, order Order, h *heard) (worst answer, left Left, missing bool) {
	worst = fixed
	_, part := list[PartOfList]
	for _, all := range h.besides(p, now) {
		for k := range all {
			x := &all[k]
			if len(list[x.Name]) == 0 {
				missing = missing || part && !p.has(x.Name)
				continue
			}
			if p.has(x.Name) {
				continue
			}
			about := h.said(p, x, open, family, order)
			for _, v := range list[x.Name] {
				is := fixed
				if h.among(order, about.today, v) || h.among(order, about.before, v) {
					is = flawed
				} else {
					is = h.stateWhen(x.Name, v, about.texts, true, order)
				}
				if is == flawed && worst != flawed || is == unclear && worst == fixed {
					worst, left = is, Left{Name: x.Name, Version: v, Why: "other hosts with this system have the CVE in this package, too: " + strings.Join(about.texts, ", ")}
				}
			}
		}
	}
	return worst, left, missing
}

func (p *Pending) has(name string) bool {
	return slices.ContainsFunc(p.Programs, func(x Program) bool { return x.Name == name })
}

// has tells whether Wazuh reports the CVE of a finding on its host now.
func (inv *Inventory) has(p *Pending) bool {
	if inv == nil {
		return false
	}
	i, n := inv.CVE(p.CVE), inv.Host(p.Host)
	return i >= 0 && n >= 0 && inv.Finding(i, n) >= 0
}
