package triage

import (
	"iter"
	"slices"
	"strings"
)

// The words of a CVE are about all hosts that have it. What stands for one host must be its own: a wrong package leads to
// the wrong update.

// HostPackage is a package behind a CVE on one host.
type HostPackage struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"` // that is installed, when a report says so
	Fixed   string `json:"fixed,omitempty"`   // in the words of the report
}

// PackagesOf returns a function that tells which packages a CVE comes from on a host. Reports name them for each host.
// Wazuh's are known too, unless an earlier version read them: then only the packages of the CVE on an operating system are,
// and with several, sure is false and it can be any.
func (inv *Inventory) PackagesOf(host int) func(cve int) (list []HostPackage, sure bool) {
	reported := map[string][]HostPackage{}
	for _, s := range inv.sheets[host] {
		for _, hit := range s.Hits {
			f := &inv.flaws[hit.Flaw]
			if p := (HostPackage{f.Pkg, f.Installed, f.Fixed}); f.Pkg != "" && !slices.Contains(reported[f.CVE], p) {
				reported[f.CVE] = append(reported[f.CVE], p)
			}
		}
	}
	family := OSFamily(inv.Hosts[host].OS)
	return func(cve int) (list []HostPackage, sure bool) {
		c := &inv.CVEs[cve]
		list = slices.Clip(reported[c.ID])
		at := inv.Finding(cve, host)
		if at < 0 || inv.Of(at)&ByWazuh == 0 {
			return list, true
		}
		names := inv.NamesAt(cve, at)
		known := names != nil
		for _, all := range []bool{false, true} {
			if known {
				break
			}
			for _, k := range c.Conditions {
				if k.SaidBy()&ByWazuh != 0 && (all || k.Family == family) && !slices.Contains(names, k.Pkg) {
					names = append(names, k.Pkg)
				}
			}
			if len(names) > 0 {
				break
			}
		}
		if len(names) == 0 && len(list) == 0 {
			names = []string{c.Pkg}
		}
		for _, name := range names {
			if !slices.ContainsFunc(list, func(p HostPackage) bool { return p.Name == name }) {
				list = append(list, HostPackage{Name: name})
			}
		}
		return list, known || len(names) < 2
	}
}

// families returns those of the operating system of a host, as Wazuh and each report call it.
func (inv *Inventory) families(host int) []string {
	out := []string{OSFamily(inv.Hosts[host].OS)}
	for _, s := range inv.sheets[host] {
		if !slices.Contains(out, s.Family) {
			out = append(out, s.Family)
		}
	}
	return out
}

// Among tells what a CVE is called where it was found.
type Among struct {
	inv     *Inventory
	systems []uint32 // per host, the number of its families from 1, or 0 when nobody asked yet
	list    [][]string
	number  map[string]uint32
	fixed   map[string]*Fix // by the words of a condition: thousands of CVEs have the same
	sorted  map[int]*sorted // the conditions of the CVEs with many of them
}

// sorted has the positions of the conditions of a CVE.
type sorted struct{ byFamily, byPkg map[string][]int }

// manyConditions is from where on they are sorted. Real CVEs have fewer, and going through them all is faster then.
var manyConditions = 256

func (inv *Inventory) Among() *Among {
	return &Among{inv: inv, systems: make([]uint32, len(inv.Hosts)), number: map[string]uint32{}, fixed: map[string]*Fix{}, sorted: map[int]*sorted{}}
}

// sort returns nil for a CVE with few conditions.
func (a *Among) sort(cve int) *sorted {
	list := a.inv.CVEs[cve].Conditions
	if len(list) < manyConditions {
		return nil
	}
	s := a.sorted[cve]
	if s == nil {
		s = &sorted{map[string][]int{}, map[string][]int{}}
		for at, k := range list {
			s.byFamily[k.Family], s.byPkg[k.Pkg] = append(s.byFamily[k.Family], at), append(s.byPkg[k.Pkg], at)
		}
		a.sorted[cve] = s
	}
	return s
}

// under returns the conditions of a CVE for some families, in their order.
func (a *Among) under(cve int, families []string) []Condition {
	list, s := a.inv.CVEs[cve].Conditions, a.sort(cve)
	if s == nil {
		return list
	}
	var places []int
	for _, f := range families {
		places = append(places, s.byFamily[f]...)
	}
	slices.Sort(places)
	return pick(list, places)
}

// about returns the conditions of a CVE that name a package, in their order. With few conditions, others are among them.
func (a *Among) about(cve int, pkg string) []Condition {
	list, s := a.inv.CVEs[cve].Conditions, a.sort(cve)
	if s == nil {
		return list
	}
	return pick(list, s.byPkg[pkg])
}

func pick(list []Condition, places []int) []Condition {
	out := make([]Condition, len(places))
	for i, at := range places {
		out[i] = list[at]
	}
	return out
}

func (a *Among) system(host int) uint32 {
	if a.systems[host] == 0 {
		families := a.inv.families(host)
		key := strings.Join(families, "\x00")
		if a.number[key] == 0 {
			a.list = append(a.list, families)
			a.number[key] = uint32(len(a.list))
		}
		a.systems[host] = a.number[key]
	}
	return a.systems[host]
}

func (a *Among) of(host int) []string { return a.list[a.system(host)-1] }

func (a *Among) fixedIn(text string) *Fix {
	fix, ok := a.fixed[text]
	if !ok {
		fix = FixedIn(text)
		a.fixed[text] = fix
	}
	return fix
}

// Called is the same for two findings of a CVE that are called the same: it has the systems of the host, the scanners,
// and the packages that they name there.
type Called struct {
	system uint32
	image  int // the packages of an image or an app, or -1
	set    uint16
	by     uint8
}

func (a *Among) Key(cve, p int) Called {
	key := Called{system: a.system(int(a.inv.On[p])), image: a.inv.NamedAt(cve, p), by: a.inv.Of(p)}
	if p < len(a.inv.Own) {
		key.set = a.inv.Own[p]
	}
	return key
}

// At returns the packages that a finding can come from, the one it is listed under first: that of the CVE when it is one
// of them. For an image or an app its own scanner names them, for a host they are those on its operating system.
func (a *Among) At(cve, p int) []string {
	if s := a.inv.NamedAt(cve, p); s >= 0 {
		return a.inv.Named[s]
	}
	c := &a.inv.CVEs[cve]
	out, _ := a.names(cve, p)
	if k := slices.Index(out, c.Pkg); k > 0 {
		out = slices.Clone(out)
		out[0], out[k] = out[k], out[0]
	}
	if len(out) > 0 {
		return out
	}
	if len(c.Conditions) == 0 || slices.ContainsFunc(c.Conditions, func(k Condition) bool { return k.Family == "" }) {
		return []string{c.Pkg} // older data
	}
	return []string{unknownPackage} // only hosts with other systems name one
}

// names returns the packages of a finding on a host, and whether it has all of them. Otherwise they are those on its
// operating system, and it can be any.
func (a *Among) names(cve, p int) (out []string, sure bool) {
	families, by := a.of(int(a.inv.On[p])), a.inv.Of(p)
	if own := a.inv.NamesAt(cve, p); own != nil {
		return own, true
	}
	known := map[string]bool{}
	for _, k := range a.under(cve, families) {
		if k.SaidBy()&by == 0 || !slices.Contains(families, k.Family) || known[k.Pkg] {
			continue
		}
		known[k.Pkg], out = true, append(out, k.Pkg)
	}
	return out, len(out) == 1
}

// Knows tells whether At has just the packages of the finding on its host, and not those that it can come from.
func (a *Among) Knows(cve, p int) bool {
	if a.inv.NamedAt(cve, p) >= 0 {
		return true
	}
	_, sure := a.names(cve, p)
	return sure
}

// Sure returns the package a finding is listed under, or nothing when it could be one of several, or one of another host.
func (a *Among) Sure(cve, p int) string {
	if name := a.At(cve, p)[0]; a.Knows(cve, p) && name != unknownPackage {
		return name
	}
	return ""
}

// Fixes returns the versions of a package that fix a CVE, by family, for the findings at some positions.
func (a *Among) Fixes(cve int, pkg string, positions iter.Seq[int]) map[string]*Fix {
	c := &a.inv.CVEs[cve]
	by := map[string]uint8{} // the scanners, by family
	type seen struct {
		system uint32
		by     uint8
	}
	known, last := map[seen]bool{}, seen{}
	for p := range positions {
		key := seen{a.system(int(a.inv.On[p])), a.inv.Of(p)}
		if key == last || known[key] {
			continue
		}
		last, known[key] = key, true
		for _, f := range a.of(int(a.inv.On[p])) {
			by[f] |= key.by
		}
	}
	var list, others []Condition
	for _, k := range a.about(cve, pkg) {
		if k.Pkg != pkg {
			continue
		}
		if others = append(others, k); by[k.Family]&k.SaidBy() != 0 {
			list = append(list, k)
		}
	}
	if len(list) == 0 {
		if pkg == c.Pkg {
			return c.Fixes
		}
		list = others
	}
	if len(list) == 0 {
		return nil
	}
	out := make(map[string]*Fix, len(list))
	for _, k := range list {
		out[k.Family] = a.fixedIn(k.Text)
	}
	return out
}

// NamedPackage is a package that a report names for a CVE on a host. Fix is the version that repairs it there, or empty.
type NamedPackage struct {
	CVE, Host int
	Pkg, Fix  string
}

// EachNamed calls do for all of them. The same flaw comes back on many hosts, so its words are worked out once.
func (inv *Inventory) EachNamed(do func(NamedPackage)) {
	type words struct {
		cve   int
		fix   string
		order Order
	}
	known := make([]*words, len(inv.flaws))
	for host, sheets := range inv.sheets {
		for _, s := range sheets {
			order := OrderOf(s.Family)
			for _, hit := range s.Hits {
				f, w := &inv.flaws[hit.Flaw], known[hit.Flaw]
				if w == nil || w.order != order {
					w = &words{cve: inv.CVE(f.CVE), order: order}
					if fix := FixedIn(FixText(f.Installed, f.Fixed, order)); fix != nil {
						w.fix = fix.Version
					}
					known[hit.Flaw] = w
				}
				if f.Pkg != "" && w.cve >= 0 {
					do(NamedPackage{w.cve, host, f.Pkg, w.fix})
				}
			}
		}
	}
}
