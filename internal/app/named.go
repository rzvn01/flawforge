package app

import (
	"iter"
	"net/url"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A CVE is listed under its main package. But the same flaw is in "OpenSSL" on Windows, in "openssl" on Debian, and in
// "libssl3" in an image. A wrong package leads to the wrong update, so every finding has the package of its own host. A CVE
// can be on the list of several packages then, each time with the findings that belong to it.

// calling is what the findings of a CVE are called that are not all called like the CVE.
type calling struct {
	*names
	from   uint32     // the position of the first finding
	of     []uint16   // per finding, the label
	places [][]uint32 // per label, the positions of its findings, in their order; only when there is much to look for
}

// names are the labels that the findings of a CVE have. Thousands of CVEs of one product share them.
type names struct {
	own    []string // the packages they are listed under
	all    []string // and the others that they are in
	labels []label
	having [][]uint16     // per package in all, the labels with it
	number map[string]int // of each package in all, when there are many
}

type label struct {
	pkg     string
	several bool     // there are others too
	names   []string // all of them
}

// fewNames is how many times the findings of a CVE may be gone through for its packages.
const fewNames = 16

// has returns the labels with a package, or nil.
func (c *names) has(pkg string) []uint16 {
	n, ok := c.number[pkg]
	if c.number == nil {
		n = slices.Index(c.all, pkg)
		ok = n >= 0
	}
	if !ok {
		return nil
	}
	return c.having[n]
}

// listed tells whether some findings are listed under a package.
func (c *names) listed(pkg string) bool {
	return slices.ContainsFunc(c.has(pkg), func(n uint16) bool { return c.labels[n].pkg == pkg })
}

// in calls do for the positions of the findings in a package. They are in order only when one label has it.
func (c *calling) in(pkg string, do func(p int)) {
	having := c.has(pkg)
	if c.places != nil {
		for _, n := range having {
			for _, p := range c.places[n] {
				do(int(p))
			}
		}
		return
	}
	var with uint64 // a bit for each label
	for _, n := range having {
		with |= 1 << n
	}
	for k, n := range c.of {
		if with&(1<<n) != 0 {
			do(int(c.from) + k)
		}
	}
}

func (c *calling) at(finding uint32) *label { return &c.labels[c.of[finding]] }

// namedApart returns the CVEs whose findings are called differently or are in several packages.
func namedApart(inv *triage.Inventory) map[int]*calling {
	out, among, shared := map[int]*calling{}, inv.Among(), map[string]*names{}
	type one struct {
		text  string // what the label says
		names []string
	}
	var labels []one
	var count []int
	known, same := map[triage.Called]uint16{}, map[string]uint16{}
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		from, to := int(inv.First[i]), int(inv.First[i+1])
		if from == to || !inv.OwnNames(i) && !inImages(inv, i) && !slices.ContainsFunc(c.Conditions, func(k triage.Condition) bool { return k.Pkg != c.Pkg }) {
			continue
		}
		clear(known)
		clear(same)
		labels, count = labels[:0], count[:0]
		of, apart := make([]uint16, to-from), false
		last, lastLabel := triage.Called{}, uint16(0)
		for p := from; p < to; p++ {
			key := among.Key(i, p)
			if p > from && key == last {
				of[p-from] = lastLabel
				count[lastLabel]++
				continue
			}
			n, ok := known[key]
			if !ok {
				l := one{names: among.At(i, p)}
				l.text = strings.Join(l.names, "\x00")
				if n, ok = same[l.text]; !ok {
					n = uint16(len(labels))
					same[l.text] = n
					labels, count = append(labels, l), append(count, 0)
				}
				known[key] = n
				apart = apart || len(l.names) > 1 || l.names[0] != c.Pkg
			}
			of[p-from], last, lastLabel = n, key, n
			count[n]++
		}
		if !apart {
			continue
		}
		// In an order of their own, so that CVEs with the same labels share them.
		order := make([]uint16, len(labels))
		for k := range order {
			order[k] = uint16(k)
		}
		slices.SortFunc(order, func(a, b uint16) int { return strings.Compare(labels[a].text, labels[b].text) })
		var text strings.Builder
		place := make([]uint16, len(labels))
		for k, n := range order {
			place[n] = uint16(k)
			text.WriteString(labels[n].text)
			text.WriteByte(2)
		}
		x := shared[text.String()]
		if x == nil {
			x = &names{}
			for _, n := range order {
				x.add(labels[n].names)
			}
			listed := map[string]bool{}
			for _, l := range x.labels {
				if !listed[l.pkg] {
					listed[l.pkg], x.own = true, append(x.own, l.pkg)
				}
			}
			shared[text.String()] = x
		}
		called := &calling{names: x, from: uint32(from), of: of}
		if len(x.all) > fewNames || len(x.labels) > 64 {
			called.places = make([][]uint32, len(x.labels))
			for k, n := range order {
				called.places[k] = make([]uint32, 0, count[n])
			}
		}
		for k, n := range of {
			if of[k] = place[n]; called.places != nil {
				called.places[place[n]] = append(called.places[place[n]], uint32(from+k))
			}
		}
		out[i] = called
	}
	return out
}

// add notes one more label.
func (c *names) add(list []string) {
	n := uint16(len(c.labels))
	c.labels = append(c.labels, label{pkg: list[0], several: len(list) > 1, names: list})
	for _, name := range list {
		at, ok := c.number[name]
		if c.number == nil {
			at = slices.Index(c.all, name)
			ok = at >= 0
		}
		if !ok {
			at = len(c.all)
			c.all, c.having = append(c.all, name), append(c.having, nil)
			if c.number != nil {
				c.number[name] = at
			} else if len(c.all) > fewNames {
				c.number = make(map[string]int, len(c.all))
				for i, name := range c.all {
					c.number[name] = i
				}
			}
		}
		c.having[at] = append(c.having[at], n)
	}
}

// positions are those of all findings of a CVE.
func (w *World) positions(cve int) iter.Seq[int] {
	return func(yield func(int) bool) {
		for p := int(w.Inv.First[cve]); p < int(w.Inv.First[cve+1]) && yield(p); p++ {
		}
	}
}

// inImages tells whether images or apps have a CVE.
func inImages(inv *triage.Inventory, cve int) bool {
	if len(inv.Named) == 0 {
		return false
	}
	for p := int(inv.First[cve+1]) - 1; p >= int(inv.First[cve]); p-- {
		if inv.NamedAt(cve, p) >= 0 {
			return true
		}
	}
	return false
}

// calledAt returns what a finding is called.
func (w *World) calledAt(cve, p int) label {
	if x := w.apart()[cve]; x != nil {
		return *x.at(uint32(p) - w.Inv.First[cve])
	}
	c := &w.Inv.CVEs[cve]
	return label{pkg: c.Pkg}
}

// packageAt returns the package a finding is listed under.
func (w *World) packageAt(cve, p int) string {
	if x := w.apart()[cve]; x != nil {
		return x.at(uint32(p) - w.Inv.First[cve]).pkg
	}
	return w.Inv.CVEs[cve].Pkg
}

// packagesOf returns the packages under which a CVE is listed.
func (w *World) packagesOf(cve int) []string {
	if x := w.apart()[cve]; x != nil {
		return x.own
	}
	return []string{w.Inv.CVEs[cve].Pkg}
}

// named tells whether the filters on packages let a finding through. The CVE as a whole was checked already, unless its
// findings are called differently.
func (f *filter) named(cve, p int) bool {
	if f.search == "" && f.pkg == "" || f.host < 0 && f.w.apart()[cve] == nil {
		return true
	}
	if f.host < 0 {
		x := f.w.apart()[cve]
		return f.fits(cve, x)[x.of[uint32(p)-f.w.Inv.First[cve]]]
	}
	// When nobody knows which of several packages it is, each of them finds it.
	l := f.w.calledAt(cve, p)
	list, sure := f.onHost(cve)
	return (f.pkg == "" || l.pkg == f.pkg || slices.ContainsFunc(list, func(x triage.HostPackage) bool { return x.Name == f.pkg })) &&
		(contains(f.search, f.w.Inv.CVEs[cve].ID, l.pkg, packageText(list, sure)) || slices.ContainsFunc(list, func(x triage.HostPackage) bool { return contains(f.search, x.Name) }))
}

// fits tells for each label of a CVE whether the filters on packages let it through. A finding is found by each of its
// packages.
func (f *filter) fits(cve int, x *calling) []bool {
	about := labelsOf{cve + 1, f.pkg}
	if f.fitsOf == about {
		return f.fitting
	}
	id := contains(f.search, f.w.Inv.CVEs[cve].ID)
	found := func(l *label) bool { return id || contains(f.search, l.names...) }
	if f.fitsOf.cve != about.cve || f.pkg == "" || f.fitsOf.pkg == "" {
		f.fitting = append(f.fitting[:0], make([]bool, len(x.labels))...)
	} else { // a CVE can have thousands of packages, and each of them is asked for
		for _, n := range x.has(f.fitsOf.pkg) {
			f.fitting[n] = false
		}
	}
	f.fitsOf = about
	if f.pkg != "" {
		for _, n := range x.has(f.pkg) {
			f.fitting[n] = found(&x.labels[n])
		}
		return f.fitting
	}
	for k := range x.labels {
		f.fitting[k] = found(&x.labels[k])
	}
	return f.fitting
}

// labelsOf says what filter.fitting is about.
type labelsOf struct {
	cve int // + 1
	pkg string
}

// onHost returns the packages of a CVE on the one host of the list.
func (f *filter) onHost(cve int) ([]triage.HostPackage, bool) {
	if f.packages == nil {
		f.packages = f.w.Inv.PackagesOf(f.host)
	}
	return f.packages(cve)
}

// listing counts findings of a CVE by the package they are listed under.
type listing struct {
	count map[string]int
	more  bool // some can come from several packages
}

func (l *listing) add(w *World, cve, p int) {
	if w.apart()[cve] == nil {
		return
	}
	if l.count == nil {
		l.count = map[string]int{}
	}
	x := w.calledAt(cve, p)
	l.count[x.pkg]++
	l.more = l.more || x.several
}

// listing counts the findings for which on says so, or all of them with nil.
func (w *World) listing(cve int, on func(p int) bool) *listing {
	l := &listing{}
	if w.apart()[cve] == nil {
		return l
	}
	for p := int(w.Inv.First[cve]); p < int(w.Inv.First[cve+1]); p++ {
		if on == nil || on(p) {
			l.add(w, cve, p)
		}
	}
	return l
}

// name returns the package that stands for the findings, and whether there are others: that of the CVE if it is one of
// them, or else the one with the most.
func (l *listing) name(c *triage.CVE) (pkg string, more bool) {
	if len(l.count) == 0 {
		return c.Pkg, false // all of them are in this one
	}
	for name, n := range l.count {
		if name == c.Pkg {
			pkg = name
			break
		}
		if most := l.count[pkg]; pkg == "" || n > most || n == most && name < pkg {
			pkg = name
		}
	}
	return pkg, l.more || len(l.count) > 1
}

func (l *listing) pkg(c *triage.CVE) string { pkg, _ := l.name(c); return pkg }

// name says what the counted findings are called, and which versions fix them.
func (v *Vulnerability) name(f *filter, cve int, l *listing, counted []int) {
	w := f.w
	if v.Pkg, v.Multiple = l.name(&w.Inv.CVEs[cve]); f.pkg != "" {
		v.Pkg, v.Multiple = f.pkg, v.Multiple || v.Pkg != f.pkg // what was asked for, and not another one that they are in
	}
	if f.table && f.host < 0 {
		return // a file has the package only, and to work out the rest takes as long as all other cells
	}
	if f.among == nil { // one for the whole list: it knows the system of every host
		f.among = w.Inv.Among()
	}
	if v.Fixes = f.among.Fixes(cve, v.Pkg, slices.Values(counted)); v.Fixes == nil {
		v.Fixes = map[string]*triage.Fix{}
	}
	if f.host < 0 || len(counted) == 0 {
		return
	}
	list, sure := f.onHost(cve)
	if len(list) == 0 || f.source != "" {
		return
	}
	// A report says what this one host has, and which version fixes it there.
	v.Pkg, v.Multiple = packageText(list, sure), false
	for _, p := range list {
		if fix := triage.FixedIn(triage.FixText(p.Version, p.Fixed, triage.OrderOf(w.Inv.Hosts[f.host].OS))); fix != nil {
			v.Fixes = map[string]*triage.Fix{triage.OSFamily(w.Inv.Hosts[f.host].OS): fix}
			break
		}
	}
}

// listedUnder is the package that a row of the list shows for a CVE.
func (f *filter) listedUnder(cve int) string {
	if f.host >= 0 && f.source == "" {
		if list, sure := f.onHost(cve); len(list) > 0 {
			return packageText(list, sure)
		}
	}
	if f.pkg != "" {
		return f.pkg
	}
	l := &listing{}
	if f.w.apart()[cve] != nil {
		f.each(cve, func(p int, _ finding) { l.add(f.w, cve, p) })
	}
	return l.pkg(&f.w.Inv.CVEs[cve])
}

// packagesOn names all packages from which the findings of a CVE come for which on says so, for a message or a ticket. It
// says "or" when it is not known which of them a host has.
func (w *World) packagesOn(cve int, on func(p int) bool) string {
	among, seen, named, sure := w.Inv.Among(), map[triage.Called]bool{}, map[string]bool{}, true
	for p := range w.positions(cve) {
		if !on(p) {
			continue
		}
		key := among.Key(cve, p)
		if seen[key] {
			continue
		}
		seen[key] = true
		sure = sure && among.Knows(cve, p)
		for _, name := range among.At(cve, p) {
			named[name] = true
		}
	}
	names := sortedKeys(named)
	slices.SortStableFunc(names, func(a, b string) int { return unknownLast(a) - unknownLast(b) })
	return joinNames(names, sure)
}

// unknownLast puts the word for a package that nobody names behind the others.
func unknownLast(name string) int {
	if name == triage.UnknownPackage {
		return 1
	}
	return 0
}

// Listed tells for the hosts of a CVE whether the filters on packages, on systems and on steps of the plan let them through, or
// nothing when there is no such filter.
func (w *World) Listed(cve string, q url.Values, u *User) (map[string]bool, error) {
	only := url.Values{}
	for _, name := range []string{"update", "unfixed", "asset", "versions", "group", "team", "window", "system", "critical", "first", "take", "of", "find", "risk"} {
		if q.Get("update")+q.Get("unfixed") != "" {
			only[name] = q[name]
		}
	}
	only["pkg"], only["fix"], only["system"] = q["pkg"], q["fix"], q["system"]
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	i := w.Inv.CVE(cve)
	if i < 0 || only.Get("update")+only.Get("unfixed")+q.Get("fix")+q.Get("system") == "" && (search+q.Get("pkg") == "" || w.apart()[i] == nil) {
		return nil, nil
	}
	f, err := w.newFilter(only, u, search)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
		out[w.Inv.Hosts[w.Inv.On[p]].ID] = f.place(i, int(w.Inv.On[p])) && f.from(i, p) && f.remedied(p)
	}
	return out, nil
}
