package app

import (
	"cmp"
	"math/bits"
	"regexp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// updates is what an inventory says about updates: which packages are updated together, and which of them a finding
// needs. Packages, families, versions and updates are numbers here, because there are millions of findings.
//
// Two packages belong to one update when a CVE has the same fixing version in both on the same operating system: the
// library and the tools of one source package, or the editions of one Windows release. An update has the number of one
// of its packages.
type updates struct {
	names    []string // of packages
	count    []int32  // CVEs per package
	group    []int32  // per package, the update it belongs to
	members  map[int32][]int32
	windows  []bool // per package, whether it is a program for Windows
	systems  []bool // per package, whether it is an operating system
	system   []bool // per update, whether it is one of an operating system or a kernel
	families []string
	unnamed  int32   // the family without a name, or -1
	family   []int32 // per host
	fixes    []fix   // of all CVEs
	first    []int32 // where the fixes of a CVE start
	main     []int32 // per CVE, the package it is listed under
	number   numbers // of the packages
	fixed    []string

	// Per host, a bit for each update that it surely needs, of those where that matters. Only the pages with a bit exist:
	// a report can bring very many packages of its own.
	has [][]*[8]uint64

	// What reports name for each host, by CVE and then by host. Where they start for a CVE is in from.
	named []namedHere
	from  []int32

	// The packages of each set in triage.Inventory.Sets, which findings of Wazuh have.
	sets [][]int32

	// What here found for the CVE that is looked at.
	last  int // + 1
	found map[asked]about

	// The sets of updates that a finding can need. All of them have to be installed to remove it.
	needs [][]int32
	byKey map[string]int
}

// namedHere is a package that a report names for a CVE on a host, so nobody has to guess.
type namedHere struct {
	cve, host, pkg int32
	version        int32 // as in fix
}

type fix struct {
	pkg, family int32
	version     int32        // in fixed, or -1 when the scanner names none
	by          uint8        // the scanners that name the package
	noFix       triage.NoFix // without a version
}

type numbers map[string]int32

func (m numbers) of(text string, list *[]string) int32 {
	n, ok := m[text]
	if !ok {
		n = int32(len(m))
		m[text] = n
		*list = append(*list, text)
	}
	return n
}

func newUpdates(inv *triage.Inventory) *updates {
	u := &updates{members: map[int32][]int32{}, byKey: map[string]int{}, first: make([]int32, 0, len(inv.CVEs)+1), main: make([]int32, len(inv.CVEs)), family: make([]int32, len(inv.Hosts))}
	packages, families, versions, texts := numbers{}, numbers{}, numbers{}, map[string]int32{}
	u.number = packages
	version := func(text string) int32 {
		v, ok := texts[text]
		if !ok {
			v = -1
			if f := triage.FixedIn(text); f != nil && f.Exact {
				v = versions.of(f.Version, &u.fixed)
			}
			texts[text] = v
		}
		return v
	}
	size := 0
	for i := range inv.CVEs {
		size += len(inv.CVEs[i].Conditions)
	}
	u.fixes = make([]fix, 0, size)
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		u.main[i] = packages.of(c.Pkg, &u.names)
		u.first = append(u.first, int32(len(u.fixes)))
		for _, k := range c.Conditions {
			u.fixes = append(u.fixes, fix{packages.of(k.Pkg, &u.names), families.of(k.Family, &u.families), version(k.Text), k.SaidBy(), k.NoFix})
		}
		slices.SortStableFunc(u.fixes[u.first[i]:], func(a, b fix) int { return cmp.Compare(a.family, b.family) })
	}
	u.first = append(u.first, int32(len(u.fixes)))
	inv.EachNamed(func(x triage.NamedPackage) {
		v := int32(-1)
		if x.Fix != "" {
			v = versions.of(x.Fix, &u.fixed)
		}
		u.named = append(u.named, namedHere{int32(x.CVE), int32(x.Host), packages.of(x.Pkg, &u.names), v})
	})
	slices.SortFunc(u.named, func(a, b namedHere) int {
		return cmp.Or(cmp.Compare(a.cve, b.cve), cmp.Compare(a.host, b.host), cmp.Compare(a.pkg, b.pkg))
	})
	u.from = make([]int32, len(inv.CVEs)+1)
	for _, x := range u.named {
		u.from[x.cve+1]++
	}
	for i := range inv.CVEs {
		u.from[i+1] += u.from[i]
	}
	u.sets = make([][]int32, max(1, len(inv.Sets)))
	for k, names := range inv.Sets {
		for _, name := range names {
			u.sets[k] = append(u.sets[k], packages.of(name, &u.names))
		}
	}
	if inv.SomeUnnamed() {
		packages.of(triage.UnknownPackage, &u.names)
	}
	u.join()

	systems := map[string]int32{} // the package that stands for an operating system, or -1
	u.systems = make([]bool, len(u.names))
	for n := range inv.Hosts {
		os := inv.Hosts[n].OS
		u.family[n] = families.of(triage.OSFamily(os), &u.families)
		if _, ok := systems[os]; !ok {
			systems[os] = u.systemOf(os, packages)
		}
	}
	u.system = make([]bool, len(u.names))
	defer func() { // when all systems are known
		for p, g := range u.group {
			u.system[g] = u.system[g] || u.systems[p] || systemItself.MatchString(u.names[p]) || triage.IsKernel(u.names[p])
		}
	}()
	u.has = make([][]*[8]uint64, len(inv.Hosts))
	for n := range inv.Hosts {
		if p := systems[inv.Hosts[n].OS]; p >= 0 {
			u.systems[p] = true
			u.mark(n, u.group[p])
		}
	}
	u.unnamed = -1
	if n, ok := families[""]; ok {
		u.unnamed = n
	}
	u.look(inv)
	return u
}

// systemItself fits the names of a Windows, also of one that no host has now, and of a kernel that has no package name. The
// programs of Microsoft are others.
var systemItself = regexp.MustCompile(`^(Microsoft Windows (XP|Vista|\d+(\.\d+)?|Server \d{4})\b|Linux [Kk]ernel$)`)

// systemOf finds the package that stands for an operating system: it has the same name, with or without the build.
func (u *updates) systemOf(os string, packages numbers) int32 {
	if os == "" {
		return -1
	}
	for name := os; name != ""; name = name[:max(0, strings.LastIndexByte(name, ' '))] {
		// A name of one word, such as "Ubuntu", could be anything.
		if name != os && !strings.Contains(name, " ") {
			break
		}
		if p, ok := packages[name]; ok {
			return p
		}
	}
	return -1
}

// join finds the packages that are updated together.
func (u *updates) join() {
	u.count, u.group = make([]int32, len(u.names)), make([]int32, len(u.names))
	for p := range u.group {
		u.group[p] = int32(p)
	}
	root := func(p int32) int32 {
		for u.group[p] != p {
			u.group[p] = u.group[u.group[p]]
			p = u.group[p]
		}
		return p
	}
	// On Windows, programs of two makers are never one update, also when they fix a flaw of a common part in the same version:
	// Chrome and Edge do. The packages of a Linux come from one source.
	u.windows = make([]bool, len(u.names))
	windows, makers, maker := make([]bool, len(u.families)), numbers{}, make([]int32, len(u.names))
	for f, name := range u.families {
		windows[f] = strings.Contains(strings.ToLower(name), "windows")
	}
	var list []string
	for p, name := range u.names {
		maker[p] = makers.of(makerOf(name), &list)
	}
	type same struct{ family, version, maker int32 }
	// The highest version that a package needs on any Windows. One program with the same one under two names is one update.
	highest := map[int32]int32{}
	raise := func(of map[int32]int32, p, version int32) {
		if v, ok := of[p]; !ok || triage.OrderOf("Windows").Rank(u.fixed[version], u.fixed[v]) > 0 {
			of[p] = version
		}
	}
	for i := range u.main {
		first := map[same]int32{} // package
		for _, f := range u.of(i) {
			u.count[f.pkg]++
			if f.version < 0 {
				continue
			}
			key := same{family: f.family, version: f.version}
			if windows[f.family] {
				u.windows[f.pkg] = true
				key.maker = maker[f.pkg]
				raise(highest, f.pkg, f.version)
			}
			if before, ok := first[key]; ok {
				u.group[root(f.pkg)] = root(before)
			} else {
				first[key] = f.pkg
			}
		}
	}
	// Some packages of an update can be behind the others, so its own highest version counts.
	ofUpdate := map[int32]int32{}
	for p, v := range highest {
		raise(ofUpdate, root(p), v)
	}
	type program struct {
		name    string
		version int32
	}
	one := map[program][]int32{}
	for p := range highest {
		x := program{strings.ToLower(productOf(u.names[p])), ofUpdate[root(p)]}
		one[x] = append(one[x], p)
	}
	for _, all := range one {
		for _, p := range all[1:] {
			u.group[root(p)] = root(all[0])
		}
	}
	for p := range u.group {
		g := root(int32(p))
		u.members[g] = append(u.members[g], int32(p))
	}
	// The package with the most CVEs stands for the update.
	roots := u.members
	u.members = make(map[int32][]int32, len(roots))
	for _, all := range roots {
		slices.SortFunc(all, func(a, b int32) int { return strings.Compare(u.names[a], u.names[b]) })
		best := all[0]
		for _, p := range all {
			if u.count[p] > u.count[best] {
				best = p
			}
		}
		for _, p := range all {
			u.group[p] = best
		}
		u.members[best] = all
	}
}

func (u *updates) of(cve int) []fix { return u.fixes[u.first[cve]:u.first[cve+1]] }

// on returns those of a CVE on one family. They are in the order of the families.
func (u *updates) on(cve int, family int32) []fix {
	all := u.of(cve)
	from, _ := slices.BinarySearchFunc(all, family, func(f fix, family int32) int { return cmp.Compare(f.family, family) })
	to := from
	for to < len(all) && all[to].family == family {
		to++
	}
	return all[from:to]
}

func (u *updates) mark(host int, g int32) {
	if u.has[host] == nil {
		u.has[host] = make([]*[8]uint64, len(u.names)/512+1)
	}
	page := &u.has[host][g>>9]
	if *page == nil {
		*page = new([8]uint64)
	}
	(*page)[g>>6&7] |= 1 << (g & 63)
}
func (u *updates) needsOn(host int, g int32) bool {
	row := u.has[host]
	return row != nil && row[g>>9] != nil && row[g>>9][g>>6&7]&(1<<(g&63)) != 0
}

// options are the updates that can be behind a CVE on one operating system.
type options struct {
	cve     int // + 1
	updates []int32
	open    uint64         // a bit for each of them without a known version
	noFix   []triage.NoFix // for each of them, when it is open
	seen    []seenNeed
	by      uint8                // whose packages these are
	exact   map[uint16]exactNeed // the need of each set of packages
}

type seenNeed struct {
	mask  uint64
	need  int
	noFix triage.NoFix
}

type exactNeed struct {
	need  int
	noFix triage.NoFix
}

// read collects the options of a CVE on one family for the findings of some scanners: each counts with the packages it
// names itself, because another scanner can use other names for the same ones. When it names none, the others help. A
// family without a name stands for all: older data has it.
func (o *options) read(u *updates, cve int, family int32, by uint8) {
	o.cve, o.updates, o.noFix, o.open, o.seen, o.by = cve+1, o.updates[:0], o.noFix[:0], 0, o.seen[:0], by
	clear(o.exact)
	o.collect(u, cve, family)
	if len(o.updates) == 0 && by != anybody {
		o.by = anybody
		o.collect(u, cve, family)
	}
}

func (o *options) collect(u *updates, cve int, family int32) {
	o.add(u, u.on(cve, family))
	if u.unnamed >= 0 && u.unnamed != family {
		o.add(u, u.on(cve, u.unnamed))
	}
}

func (o *options) add(u *updates, fixes []fix) {
	for _, f := range fixes {
		if f.by&o.by == 0 {
			continue
		}
		g := u.group[f.pkg]
		at := slices.Index(o.updates, g)
		if at < 0 {
			// More packages than bits do not happen; the last bit would stand for the rest.
			if at = len(o.updates); at == 64 {
				at--
			} else {
				o.updates, o.noFix = append(o.updates, g), append(o.noFix, triage.Unexplained)
			}
		}
		if f.version < 0 {
			o.open |= 1 << at
			o.noFix[at] = max(o.noFix[at], f.noFix)
		}
	}
}

// anybody stands for all scanners.
const anybody = 255

// desk has the options of the CVE that is looked at, for every operating system and every combination of scanners.
type desk struct {
	*updates
	inv *triage.Inventory
	all []*options // only those that occur
	per int32      // combinations of scanners
}

// exactly returns what reports name for a finding, unless Wazuh has it too and nobody knows in which package.
func (d *desk) exactly(cve int, p uint32) []namedHere {
	if len(d.named) == 0 || d.inv.Of(int(p))&triage.ByWazuh != 0 && !d.inv.Recorded(int(p)) {
		return nil
	}
	all := d.named[d.from[cve]:d.from[cve+1]]
	host := int32(d.inv.On[p])
	at, _ := slices.BinarySearchFunc(all, host, func(x namedHere, host int32) int { return cmp.Compare(x.host, host) })
	end := at
	for end < len(all) && all[end].host == host {
		end++
	}
	return all[at:end]
}

func (u *updates) desk(inv *triage.Inventory) *desk {
	d := &desk{updates: u, inv: inv, per: 1}
	if inv.Joined() {
		d.per = 256
	}
	d.all = make([]*options, int32(len(u.families))*d.per)
	return d
}

// at returns the options for the finding at a position.
func (d *desk) at(cve int, p uint32) *options {
	by := d.inv.Of(int(p))
	k := d.family[d.inv.On[p]] * d.per
	if d.per > 1 {
		k += int32(by)
	}
	o := d.all[k]
	if o == nil {
		o = &options{}
		d.all[k] = o
	}
	if o.cve != cve+1 {
		o.read(d.updates, cve, d.family[d.inv.On[p]], by)
	}
	return o
}

// look finds out which packages are surely on a host: a CVE that only one package can have tells.
func (u *updates) look(inv *triage.Inventory) {
	all := make([]options, len(u.families))
	each := func(do func(i int, o *options)) {
		for f := range all {
			all[f].cve = 0
		}
		for i := range inv.CVEs {
			for _, f := range u.of(i) {
				if o := &all[f.family]; o.cve != i+1 {
					o.read(u, i, f.family, anybody)
					do(i, o)
				}
			}
		}
	}
	// It only matters for packages that share a CVE with another one.
	sharing := make([]bool, len(u.names))
	each(func(_ int, o *options) {
		if len(o.updates) > 1 {
			for _, g := range o.updates {
				sharing[g] = true
			}
		}
	})
	if !slices.Contains(sharing, true) {
		return
	}
	d, done := u.desk(inv), -1
	each(func(i int, o *options) {
		// One scanner can name a single package where all together name several.
		if done == i || len(o.updates) != 1 && !inv.Joined() || !slices.ContainsFunc(o.updates, func(g int32) bool { return sharing[g] }) {
			return
		}
		done = i
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			if inv.Nameless(int(p)) {
				continue
			}
			if o := d.at(i, p); len(o.updates) == 1 && sharing[o.updates[0]] {
				u.mark(int(inv.On[p]), o.updates[0])
			}
		}
	})
	for _, x := range u.named {
		if g := u.group[x.pkg]; sharing[g] {
			u.mark(int(x.host), g)
		}
	}
}

// need returns the number of the set of updates that remove a finding, or -1 when no version is known that does. When
// several packages can have the CVE, those count that Wazuh or a report names there, or else those that are surely on the
// host; without any it takes all of them. The set is that of the packages from Wazuh, or 0. Without a version it also
// returns the reason, as far as a scanner gives one.
func (u *updates) need(o *options, host int, exactly []namedHere, set uint16) (int, triage.NoFix) {
	if set > 0 {
		if n, why := u.exactly(o, host, set); n != unlisted {
			return n, why
		}
	}
	mask := uint64(0)
	for _, x := range exactly {
		if k := slices.Index(o.updates, u.group[x.pkg]); k >= 0 {
			mask |= 1 << k
		}
	}
	if mask == 0 && set > 0 {
		return -1, triage.Unexplained // nobody says any more how to repair what this host has
	}
	if mask == 0 {
		mask = uint64(1)<<len(o.updates) - 1
	}
	if len(o.updates) > 1 && len(exactly) == 0 && set == 0 {
		sure := uint64(0)
		for k, g := range o.updates {
			if u.needsOn(host, g) {
				sure |= 1 << k
			}
		}
		if sure != 0 {
			mask = sure
		}
	}
	for _, s := range o.seen {
		if s.mask == mask {
			return s.need, s.noFix
		}
	}
	n, noFix := -1, triage.Unexplained
	if mask != 0 && mask&o.open == 0 {
		n = u.set(o.updates, mask)
	}
	for k, reason := range o.noFix {
		if mask&o.open&(1<<k) != 0 {
			noFix = max(noFix, reason)
		}
	}
	o.seen = append(o.seen, seenNeed{mask, n, noFix})
	return n, noFix
}

// unlisted says that nobody names a version or none for a set of packages here.
const unlisted = -2

// exactly returns what need does for a finding whose packages are known.
func (u *updates) exactly(o *options, host int, set uint16) (int, triage.NoFix) {
	if n, ok := o.exact[set]; ok {
		return n.need, n.noFix
	}
	var list []int32
	open, noFix := false, triage.Unexplained
	take := func(fixes []fix) {
		for _, f := range fixes {
			if f.by&o.by == 0 || !slices.Contains(u.sets[set], f.pkg) {
				continue
			}
			if f.version < 0 {
				open, noFix = true, max(noFix, f.noFix)
			}
			if g := u.group[f.pkg]; !slices.Contains(list, g) {
				list = append(list, g)
			}
		}
	}
	take(u.on(o.cve-1, u.family[host]))
	if u.unnamed >= 0 && u.unnamed != u.family[host] {
		take(u.on(o.cve-1, u.unnamed))
	}
	n := unlisted
	if len(list) > 0 {
		if n = -1; !open {
			n = u.needOf(list)
		}
	}
	if o.exact == nil {
		o.exact = map[uint16]exactNeed{}
	}
	o.exact[set] = exactNeed{n, noFix}
	return n, noFix
}

func (u *updates) set(all []int32, mask uint64) int {
	set := make([]int32, 0, bits.OnesCount64(mask))
	for k, g := range all {
		if mask&(1<<k) != 0 {
			set = append(set, g)
		}
	}
	return u.needOf(set)
}

// needOf returns the number of a set of updates.
func (u *updates) needOf(set []int32) int {
	slices.Sort(set)
	key := make([]byte, 0, 4*len(set))
	for _, g := range set {
		key = append(key, byte(g), byte(g>>8), byte(g>>16), byte(g>>24))
	}
	n, ok := u.byKey[string(key)]
	if !ok {
		n = len(u.needs)
		u.needs = append(u.needs, set)
		u.byKey[string(key)] = n
	}
	return n
}

// openFinding is one finding that is not closed by a decision, with a tally of its own.
type openFinding struct {
	Tally
	cve, host, need int
	at              int          // position
	main, listed    int32        // the update of the package it is listed under, and this package
	own             uint16       // the set of its packages, or 0
	exact           []namedHere  // what reports name there
	found, by       uint8        // the scanners that report it, and those whose packages count
	noFix           triage.NoFix // without an update
}

// walk calls do for every open finding on some hosts. With only, it leaves out the CVEs that none of these updates
// can remove.
func (u *updates) walk(w *World, in []bool, only map[int32]int, do func(*openFinding)) {
	inv, today := w.Inv, w.today()
	desk := u.desk(inv)
	critical := make([]int, len(in)) // 1 for a business-critical host
	for n := range critical {
		if w.facts[n].Critical {
			critical[n] = 1
		}
	}
	var x openFinding
	for i := range inv.CVEs {
		if only != nil && !slices.ContainsFunc(u.of(i), func(f fix) bool { _, ok := only[u.group[f.pkg]]; return ok }) {
			continue
		}
		id := inv.CVEs[i].ID
		_, exploited := w.Exploited[id]
		chance := int(w.Chance[id] / 100000)
		var allowed [2][5]int
		for level := range allowed[0] {
			allowed[0][level] = w.rules.Deadlines.Allowed(level, exploited, false)
			allowed[1][level] = w.rules.Deadlines.Allowed(level, exploited, true)
		}
		applied, first := w.Sum.Applied[i], inv.First[i]
		for p := first; p < inv.First[i+1]; p++ {
			n := int(inv.On[p])
			if !in[n] {
				continue
			}
			pending := 1
			if applied != nil && applied[p-first] != nil {
				if pending = 0; slices.Index(triage.States, applied[p-first].State) > triage.LastOpen {
					continue
				}
			}
			level := int(inv.Code[p] >> 7)
			x.Tally = Tally{Findings: 1, Pending: pending, chance: chance}
			if level == len(triage.Levels)-1 {
				x.Critical = 1
			}
			if exploited {
				x.Exploited = 1
			}
			days := allowed[critical[n]][level]
			if d := w.own[n]; d != nil {
				days = d.Allowed(level, exploited, critical[n] == 1)
			}
			if up := w.ratedAt(i, n); up > level {
				days = min(days, w.allowed(n, up, exploited))
			}
			if int(inv.Seen[p])+days < today {
				x.Late = 1
			}
			o := desk.at(i, p)
			var none bool
			x.own, none = inv.SetAt(int(p))
			x.exact, x.listed = desk.exactly(i, p), u.main[i]
			x.cve, x.host, x.at, x.need, x.noFix, x.by = i, n, int(p), -1, triage.Unexplained, o.by
			if !none { // the updates of other hosts say nothing about one whose record has no package
				x.need, x.noFix = u.need(o, n, x.exact, x.own)
			}
			if listed := w.apart()[i]; listed != nil {
				x.listed = u.number[listed.at(p-first).pkg]
			}
			x.main = u.group[x.listed]
			x.found = inv.Of(int(p))
			do(&x)
		}
	}
}

// about is what an update is about on a host: its packages there, and the highest version that a finding needs, or -1.
type about struct {
	packages []int32
	version  int32
}

type asked struct {
	update, family int32
	own            uint16
	by             uint8
}

// here returns the packages of an update that a finding can come from, and the version that it needs: those of its host, or
// when they are not known those on its operating system.
func (u *updates) here(x *openFinding, g int32) about {
	if x.own == 0 && len(x.exact) > 0 {
		return u.reported(x, g, u.on(x.cve, u.family[x.host]))
	}
	if u.last != x.cve+1 {
		u.last, u.found = x.cve+1, map[asked]about{}
	}
	key := asked{g, u.family[x.host], x.own, x.by}
	out, ok := u.found[key]
	if !ok {
		out = u.hereOn(x, g)
		u.found[key] = out
	}
	if x.found&triage.ByWazuh == 0 && len(x.exact) > 0 {
		// A report says for this one host which version it needs.
		if own := u.reported(x, g, nil); own.version >= 0 {
			out.version = own.version
		}
	}
	return out
}

func (u *updates) reported(x *openFinding, g int32, fixes []fix) about {
	out := about{version: -1}
	for _, e := range x.exact {
		if u.group[e.pkg] == g {
			if !slices.Contains(out.packages, e.pkg) {
				out.packages = append(out.packages, e.pkg)
			}
			out.version = u.higher(x.host, out.version, e.version)
		}
	}
	for _, f := range fixes {
		if out.version < 0 && f.by&x.by != 0 && slices.Contains(out.packages, f.pkg) {
			out.version = f.version
		}
	}
	return out
}

// higher returns the higher one of two versions, in the order of the system of a host.
func (u *updates) higher(host int, a, b int32) int32 {
	if a < 0 || b >= 0 && triage.OrderOf(u.families[u.family[host]]).Rank(u.fixed[b], u.fixed[a]) > 0 {
		return b
	}
	return a
}

func (u *updates) hereOn(x *openFinding, g int32) about {
	out, known := about{version: -1}, map[int32]bool{}
	for _, p := range u.sets[x.own] {
		if u.group[p] == g {
			known[p], out.packages = true, append(out.packages, p)
		}
	}
	own := len(out.packages) > 0
	for _, family := range []int32{u.family[x.host], u.unnamed} {
		if family < 0 {
			continue
		}
		for _, f := range u.on(x.cve, family) {
			if u.group[f.pkg] != g || f.by&x.by == 0 || own && !known[f.pkg] {
				continue
			}
			if !known[f.pkg] {
				known[f.pkg], out.packages = true, append(out.packages, f.pkg)
			}
			out.version = u.higher(x.host, out.version, f.version)
		}
	}
	if len(out.packages) == 0 {
		out.packages = append(out.packages, u.main[x.cve])
	}
	return out
}

// stands returns the package with the most CVEs, which stands for some of an update, and all of them by name.
func (u *updates) stands(packages map[int32]bool) (key int32, all []int32) {
	key = -1
	for p := range packages {
		all = append(all, p)
	}
	slices.SortFunc(all, func(a, b int32) int { return strings.Compare(u.names[a], u.names[b]) })
	for _, p := range all {
		if key < 0 || u.count[p] > u.count[key] {
			key = p
		}
	}
	return
}

// versions calls do for each version that fixes a CVE with one of these updates, once for each package, family and
// scanners.
func (u *updates) versions(steps map[int32]int, do func(step int, pkg, family int32, by uint8, version string)) {
	type key struct {
		step                 int
		pkg, family, version int32
		by                   uint8
	}
	seen := map[key]bool{}
	for _, f := range u.fixes {
		k, ok := steps[u.group[f.pkg]]
		if !ok || f.version < 0 || seen[key{k, f.pkg, f.family, f.version, f.by}] {
			continue
		}
		seen[key{k, f.pkg, f.family, f.version, f.by}] = true
		do(k, f.pkg, f.family, f.by, u.fixed[f.version])
	}
}

var (
	windowsBuild = regexp.MustCompile(`Windows 1[01] .*\b10\.0\.([0-9]{5})\b`)
	// windowsVersions are what Microsoft calls the builds of Windows. Each gets updates of its own.
	windowsVersions = map[string]string{
		"10240": "1507", "10586": "1511", "14393": "1607", "15063": "1703", "16299": "1709", "17134": "1803", "17763": "1809", "18362": "1903", "18363": "1909",
		"19041": "2004", "19042": "20H2", "19043": "21H1", "19044": "21H2", "19045": "22H2", "20348": "21H2",
		"22000": "21H2", "22621": "22H2", "22631": "23H2", "26100": "24H2", "26200": "25H2",
	}
)

// windowsVersion is the version or the build of a Windows 10 or 11, to put after its name.
func windowsVersion(os string) string {
	m := windowsBuild.FindStringSubmatch(os)
	if m == nil {
		return ""
	}
	if v := windowsVersions[m[1]]; v != "" {
		return " " + v
	}
	return " build " + m[1]
}

var (
	inParentheses = regexp.MustCompile(`\s*\([^()]*\)`)
	itsVersion    = regexp.MustCompile(`(?i)[\s-]*\b(?:version |release |v)?\d+(?:\.\d+)+(?:-\d+)?(?:\s|$)`)
)

// productOf is the name of a program for Windows without its version, its kind of processor and its language.
func productOf(name string) string {
	out := itsVersion.ReplaceAllString(inParentheses.ReplaceAllString(name, "")+" ", " ")
	return cmp.Or(strings.Trim(strings.Join(strings.Fields(out), " "), " -,"), name)
}

// makerOf is the first word of its name.
func makerOf(name string) string {
	word, _, _ := strings.Cut(productOf(name), " ")
	return strings.ToLower(word)
}

// name is what people call an update: the operating system without its build, or the words that these packages
// start with, or else the package with the most CVEs. A version is not a part of it.
func (u *updates) name(g int32, all []int32) string {
	if slices.ContainsFunc(all, func(p int32) bool { return u.systems[p] }) {
		return triage.OSFamily(u.names[g]) + windowsVersion(u.names[g])
	}
	text := func(p int32) string {
		if u.windows[p] {
			return productOf(u.names[p])
		}
		return u.names[p]
	}
	own := text(g)
	words := strings.Fields(own)
	for _, p := range all {
		other := strings.Fields(text(p))
		same := 0
		for same < min(len(words), len(other)) && words[same] == other[same] {
			same++
		}
		words = words[:same]
	}
	// One word says enough when only the versions differ. "Microsoft" alone does not.
	if len(words) == 1 && slices.ContainsFunc(all, func(p int32) bool {
		rest := strings.TrimSpace(strings.TrimPrefix(text(p), words[0]))
		return rest != "" && !strings.ContainsRune("(0123456789", rune(rest[0]))
	}) {
		return own
	}
	return cmp.Or(strings.TrimRight(strings.Join(words, " "), " -(,"), own)
}
