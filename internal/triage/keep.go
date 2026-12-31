package triage

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
)

// kept is what Keep adds to an inventory.
type kept struct {
	pure    *Inventory // without it
	waiting map[[2]string]*Pending
	owners  map[[2]string][]string // the same with the hosts of their servers, when there are several
}

// outranks tells whether a finding that waits for its proof is more severe than the one that is reported now for the same CVE
// on the same host, at this position. That one can come from another package and says nothing about the one that waits. But
// scanners also rate a CVE anew. That is so when all of its own packages are reported again on this host, and on no host of this
// system as severe as before. A lower severity of such a package on another host is no sign of it: that record can be older.
//
// While the scanner writes the records of a host again, the highest one can be the last. So until the host is read
// completely nothing gets lower, not even the score.
func (inv *Inventory) outranks(p *Pending, cve, at int) bool {
	severity := max(p.Severity, int(p.Code>>7))
	if inv.partly(&inv.Hosts[inv.On[at]]) && max(p.Code, uint16(p.Severity)<<7) > inv.Code[at] {
		return true
	}
	if severity <= int(inv.Code[at]>>7) {
		return false
	}
	own, now := p.Packages, inv.NamesAt(cve, at)
	if len(own) == 0 { // an earlier version has not noted which of these it was
		for _, x := range p.Programs {
			own = append(own, x.Name)
		}
	}
	if len(own) == 0 || now == nil || len(without(own, now)) > 0 {
		return true
	}
	family, from := OSFamily(inv.Hosts[inv.On[at]].OS), inv.everybody()
	i := from.CVE(p.CVE)
	if i < 0 {
		return true
	}
	for q := from.First[i]; q < from.First[i+1]; q++ {
		if int(from.Code[q]>>7) >= severity && sameLimits(OSFamily(from.Hosts[from.On[q]].OS), family) {
			return true
		}
	}
	return false
}

// Keep returns the inventory with the findings that the scanner lost although their programs are still there. They are
// open like all others, with their first day. The inventory itself stays as the scanner has it: the next read is compared
// with that, see Base.
func (inv *Inventory) Keep(list []Pending) *Inventory {
	more, found := map[int][]*Pending{}, map[[2]string]*Pending{}
	next := *inv
	var owners map[[2]string][]string
	if inv.Parts != nil {
		list, owners = inv.gathered(list)
	}
	own, higher := false, map[int]*Pending{} // by the position of the finding that is reported now
	for k := range list {
		p := &list[k]
		n := inv.Host(p.Host)
		if n < 0 {
			continue
		}
		i := next.CVE(p.CVE)
		key := [2]string{p.CVE, inv.Hosts[n].ID}
		if found[key] != nil {
			continue
		}
		if i >= 0 && i < len(inv.CVEs) {
			if at := inv.Finding(i, n); at >= 0 {
				if inv.outranks(p, i, at) {
					higher[at], found[key] = p, p
				}
				continue // it is back
			}
		}
		if i < 0 {
			if !own {
				next.CVEs, next.byCVE, own = slices.Clone(inv.CVEs), maps.Clone(inv.byCVE), true
			}
			i = len(next.CVEs)
			next.byCVE[p.CVE] = i
			next.CVEs = append(next.CVEs, p.cve(&inv.Hosts[n]))
		}
		if !own {
			next.CVEs, next.byCVE, own = slices.Clone(inv.CVEs), maps.Clone(inv.byCVE), true
		}
		var today []Condition
		if i < len(inv.CVEs) {
			today = inv.CVEs[i].Conditions
		}
		next.CVEs[i].bring(p, OSFamily(inv.Hosts[n].OS), today)
		more[i], found[key] = append(more[i], p), p
	}
	if len(found) == 0 && len(owners) == 0 {
		return inv
	}
	size, sets := len(inv.On)+len(found), newSets(inv.Sets)
	next.Own, next.Told = make([]uint16, 0, size), make([]uint32, 0, size)
	next.First = make([]uint32, 1, len(next.CVEs)+1)
	next.On, next.Code, next.Seen, next.Eval = make([]uint32, 0, size), make([]uint16, 0, size), make([]uint16, 0, size), make([]uint8, 0, size)
	for i := range next.CVEs {
		same := uint16(0) // the highest code of this severity: all hosts have the same score, mostly
		if i < len(inv.CVEs) {
			from, to := inv.First[i], inv.First[i+1]
			next.On, next.Code, next.Seen, next.Eval = append(next.On, inv.On[from:to]...), append(next.Code, inv.Code[from:to]...), append(next.Seen, inv.Seen[from:to]...), append(next.Eval, inv.Eval[from:to]...)
			next.Own, next.Told = append(next.Own, inv.ownOf(from, to)...), append(next.Told, inv.toldOf(from, to)...)
			if !next.CVEs[i].Single() && inv.CVEs[i].Single() {
				one := sets.number([]string{inv.CVEs[i].Pkg})
				for p := len(next.Own) - int(to-from); p < len(next.Own); p++ {
					if next.Own[p] == only {
						next.Own[p] = one
					}
				}
			}
			for at := from; at < to && len(higher) > 0; at++ {
				if p := higher[int(at)]; p != nil {
					k := len(next.On) - int(to-at)
					next.Code[k], next.Seen[k] = max(p.Code, uint16(p.Severity)<<7), min(next.Seen[k], uint16(p.First()))
				}
			}
			if len(more[i]) > 0 {
				same = slices.Max(append([]uint16{0}, inv.Code[from:to]...))
			}
		}
		for _, p := range more[i] {
			code := p.Code
			if code == 0 {
				if code = uint16(p.Severity) << 7; same>>7 == uint16(p.Severity) {
					code = same
				}
			}
			next.On, next.Code, next.Seen, next.Eval = append(next.On, uint32(inv.Host(p.Host))), append(next.Code, code), append(next.Seen, uint16(p.First())), append(next.Eval, 0)
			next.Own, next.Told = append(next.Own, sets.kept(p, &next.CVEs[i])), append(next.Told, 0)
		}
		next.First = append(next.First, uint32(len(next.On)))
	}
	next.Sets = sets.list
	next.kept = kept{inv, found, owners}
	return &next
}

// cve is what is known about a CVE that the scanner reports on no host any more.
func (p *Pending) cve(h *Host) CVE {
	if len(p.Packages) > 0 { // Programs can be those of other hosts, too
		c := CVE{ID: p.CVE, Pkg: p.Packages[0]}
		c.bring(p, OSFamily(h.OS), nil)
		return c
	}
	c := CVE{ID: p.CVE, Pkg: p.Program}
	for _, x := range p.Programs {
		c.Pkg = cmp.Or(c.Pkg, x.Name)
	}
	c.Conditions = p.conditions(p.Programs, OSFamily(h.OS), nil)
	c.Pkg = cmp.Or(c.Pkg, unknownPackage)
	c.Multiple = len(c.Conditions) > 1
	sortConditions(c.Conditions)
	c.Fixes = fixes(c.Pkg, c.Conditions)
	return c
}

// conditions returns one for each package. The words of several releases of Windows can be among the programs, and one that
// says only the name here takes nothing from the others.
func (p *Pending) conditions(list []Program, family string, today []Condition) (out []Condition) {
	at := map[string]int{}
	for _, x := range list {
		k := p.condition(&x, family, today)
		n, ok := at[x.Name]
		if !ok {
			at[x.Name] = len(out)
			out = append(out, k)
			continue
		}
		if out[n].onlyName() {
			out[n], k = k, out[n]
		}
		if k.onlyName() {
			out[n].System = out[n].System || k.System
		} else {
			out[n].join(k.Words, false)
		}
	}
	return out
}

// bring adds what is known about the packages of a finding that is kept: its CVE can be in other ones on the hosts where it
// is still reported. Today is what the scanner says about the CVE now.
func (c *CVE) bring(p *Pending, family string, today []Condition) {
	list := p.conditions(slices.DeleteFunc(slices.Clone(p.Programs), func(x Program) bool {
		return x.Name == "" || x.Name == unknownPackage || x.Borrowed || len(p.Packages) > 0 && !slices.Contains(p.Packages, x.Name)
	}), family, today)
	for _, name := range p.Packages {
		if name != unknownPackage && !slices.ContainsFunc(list, func(k Condition) bool { return k.Pkg == name }) {
			list = append(list, Condition{Words: &Words{Pkg: name, Family: family}})
		}
	}
	list = slices.DeleteFunc(list, func(x Condition) bool {
		return slices.ContainsFunc(c.Conditions, func(k Condition) bool { return k.Pkg == x.Pkg && k.Family == family && (x.onlyName() || !k.onlyName()) })
	})
	if len(list) == 0 {
		return
	}
	// Another host of the system can know more than the name. Others share the old list.
	old := slices.DeleteFunc(slices.Clone(c.Conditions), func(k Condition) bool {
		return k.onlyName() && slices.ContainsFunc(list, func(x Condition) bool { return k.Pkg == x.Pkg && k.Family == x.Family })
	})
	c.Conditions = append(old, list...)
	sortConditions(c.Conditions)
	c.Multiple = c.Multiple || slices.ContainsFunc(list, func(k Condition) bool { return k.Pkg != c.Pkg })
	c.Fixes = fixes(c.Pkg, c.Conditions)
}

// condition is what a program of a finding that is kept says about the system of its host. A version for another system
// repairs nothing there, so then it is only the name.
func (p *Pending) condition(x *Program, family string, today []Condition) Condition {
	if f := FixedIn(x.Condition); f != nil && f.Exact && (x.Borrowed || builtForAnother(f.Version, family) || len(p.Packages) == 0 && saidElsewhere(x, family, today)) {
		return Condition{Words: &Words{Pkg: x.Name, Family: family, System: x.System}}
	}
	return Condition{Words: &Words{x.Name, family, x.Condition, x.Others, x.Versions, x.System, x.Noted, notedBefore, Unexplained}}
}

// onlyName tells that a condition says nothing but which package it is.
func (c Condition) onlyName() bool { return c.By == 0 && c.Text+c.Others+c.Versions == "" }

var (
	builtRelease = regexp.MustCompile(`\.el(\d+)`)
	ownRelease   = regexp.MustCompile(` (\d+)$`)
)

// builtForAnother tells whether a version was built for another release of Red Hat Enterprise Linux and its rebuilds.
func builtForAnother(version, family string) bool {
	built, own := builtRelease.FindStringSubmatch(version), ownRelease.FindStringSubmatch(family)
	return built != nil && own != nil && built[1] != own[1]
}

// saidElsewhere tells whether the same is said about other systems today, and nothing about this one. Findings of earlier
// versions do not have Program.Borrowed.
func saidElsewhere(x *Program, family string, today []Condition) (yes bool) {
	for _, k := range today {
		switch {
		case k.Pkg != x.Name:
		case k.Family == family || k.Text == x.Condition && sameLimits(k.Family, family):
			return false
		case k.Text == x.Condition:
			yes = true
		}
	}
	return yes
}

// kept returns the number of the set for a finding that is kept. Without Packages it is from an earlier version, and
// Programs can be those of other hosts.
func (s *sets) kept(p *Pending, c *CVE) uint16 {
	switch {
	case len(p.Packages) == 0:
		return unread
	case p.nameless():
		return nameless
	case len(p.Packages) == 1 && p.Packages[0] == c.Pkg && c.Single():
		return only
	}
	return s.number(p.Packages)
}

// nameless tells that the record of the finding had no package.
func (p *Pending) nameless() bool { return len(p.Packages) == 1 && p.Packages[0] == unknownPackage }

// Waits returns why a finding is still open that the scanner does not report any more, or nil for all others.
func (inv *Inventory) Waits(cve, host string) *Pending { return inv.kept.waiting[[2]string{cve, host}] }

// NotesVersions tells whether nearly all packages have the versions that were installed. Inventories of earlier versions
// have none, until the next full read.
func (inv *Inventory) NotesVersions() bool {
	all, with := 0, 0
	for i := range inv.CVEs {
		for k := range inv.CVEs[i].Conditions {
			if all++; inv.CVEs[i].Conditions[k].Versions != "" {
				with++
			}
		}
	}
	return with > 0 && with*10 >= all*7
}

// Reports tells whether the scanner reports a CVE on some host for a package in a version.
func (inv *Inventory) Reports(cve, pkg, version string) bool {
	return slices.ContainsFunc(inv.words(cve), func(c Condition) bool {
		if c.Pkg != pkg || hasLine(c.Versions, version) {
			return c.Pkg == pkg
		}
		// What a limit explains can be missing in a long list.
		some, _ := explains(version, c.texts(), OrderOf(c.Family))
		return some && c.SaidBy()&ByWazuh != 0
	})
}
