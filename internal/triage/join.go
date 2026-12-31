package triage

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"
)

// Wazuh is the scanner that is asked. Its bit in Inventory.By is the first one, the others belong to scanners whose
// reports are handed in.
const (
	Wazuh        = "Wazuh"
	ByWazuh      = 1
	MostScanners = 8 // with Wazuh: the bits of Inventory.By
)

// Flaw is what a report says about one package. The same ones come back in thousands of reports, so each is kept once.
type Flaw struct {
	CVE, Pkg, Installed, Fixed string
	NoFix                      NoFix // when Fixed is empty
}

// Hit is a flaw on one asset. It takes eight bytes.
type Hit struct {
	Flaw       uint32 // position in Reports.Flaws
	Code, Seen uint16 // as in Inventory; Code can have the bit SignedIn
}

// SignedIn marks a hit in Hit.Code that was last seen by a scan with sign-in, so that one without cannot tell whether it
// is gone.
const SignedIn = 1 << 15

// Kept marks one that the last report does not have, but that may still be there.
const Kept = 1 << 14

// Rating is the code without the marks.
func (h Hit) Rating() uint16 { return h.Code &^ (SignedIn | Kept) }

// Sheet has the hits of one report.
type Sheet struct {
	Bit    uint8 // of the scanner
	Family string
	Hits   []Hit
}

// Place is a host, an image or an app with every report about it. Host is what is shown of it, also when Wazuh knows it.
type Place struct {
	Host   Host
	Sheets []Sheet
}

// Known is what the reports say about a host besides what is shown. Rules and decisions for a name, a group or an
// operating system count when any scanner uses it, so they stay in force when a scanner comes or goes.
type Known struct {
	Names, Groups, OSes []string
	OS                  string // that rules go by, when only somebody who may not change it says that it is another one now
	Reports             []Sighting
	Taken               time.Time // when the last one came
	// The scanners name different addresses, so these can be several machines that show the same name.
	Apart bool
}

// Sighting is one report about a host.
type Sighting struct {
	ID      string    `json:"id"` // of the asset
	Scanner string    `json:"scanner"`
	Version string    `json:"version,omitempty"`
	Name    string    `json:"name"`
	Address string    `json:"address,omitempty"`
	OS      string    `json:"os,omitempty"`
	Used    []string  `json:"used,omitempty"`
	Scanned time.Time `json:"scanned"`
	Since   time.Time `json:"since"` // when the first report came
	// Why the last report cannot tell everything, and how many findings it does not have but that may still exist.
	NoSignIn string `json:"noSignIn,omitempty"`
	Partial  string `json:"partial,omitempty"`
	Kept     int    `json:"kept,omitempty"`
	// Since when an image has not been seen running any more.
	Stopped time.Time `json:"stopped,omitzero"`
	Old     bool      `json:"old"` // set when it is shown
}

// Reports is what other scanners know.
type Reports struct {
	Scanners []string // by bit; the first is Wazuh
	Flaws    []Flaw
	Places   []Place
	Former   map[string]string // host IDs that are not used any more, and what the host is called now
	Updated  time.Time         // the latest one
}

// joined is the part of an inventory that Join fills in.
type joined struct {
	Scanners []string          // by bit; nil when there are no reports
	By       []uint8           // the scanners that report each finding; nil when there are no reports
	Former   map[string]string // see Reports

	// Wazuh alone, without the findings: those come first under each CVE, in their order. This way nothing is kept twice.
	bare *Inventory
	own  []own

	ownSeen bool // see SetSeen

	// The packages that the scanners of an image or an app name for a finding, the one it is listed under first. Findings
	// share these sets; named has the number of the set plus one for every finding that Wazuh does not have, 0 for hosts.
	Named [][]string
	named []uint32

	half map[int]bool // positions of findings that one scanner rates and another one reports without a severity

	// What the reports say, by the number of the host. They are those of the reports themselves.
	flaws  []Flaw
	sheets map[int][]Sheet
}

// NamedAt returns the number of the set in Named for the finding of a CVE at a position, or -1 for that of a host.
func (inv *Inventory) NamedAt(cve, p int) int {
	if len(inv.Named) == 0 {
		return -1
	}
	before, own := 0, 0 // findings of Wazuh up to this CVE, and of it
	if b := inv.bare; b != nil {
		last := len(b.First) - 1
		before = int(b.First[min(cve+1, last)])
		own = before - int(b.First[min(cve, last)])
	}
	if p < int(inv.First[cve])+own {
		return -1
	}
	return int(inv.named[p-before]) - 1
}

// own is what Wazuh says about a finding that another scanner rates higher or saw earlier.
type own struct {
	at         uint32 // position in the inventory of Wazuh
	code, seen uint16
	set        uint16 // see Inventory.Own
}

// Joined tells whether reports are part of the inventory.
func (inv *Inventory) Joined() bool { return inv.Scanners != nil }

// Of returns the scanners that report the finding at a position.
func (inv *Inventory) Of(p int) uint8 {
	if inv.By == nil {
		return ByWazuh
	}
	return inv.By[p]
}

// SeenBy returns the scanners that see a host.
func (h *Host) SeenBy() uint8 { return cmp.Or(h.By, ByWazuh) }

// Bit returns the bit of a scanner by its name, 0 for an unknown one.
func (inv *Inventory) Bit(scanner string) uint8 {
	if inv.Scanners == nil && scanner == Wazuh {
		return ByWazuh
	}
	if i := slices.Index(inv.Scanners, scanner); i >= 0 {
		return 1 << i
	}
	return 0
}

// Names returns the scanners behind the bits.
func (inv *Inventory) Names(bits uint8) []string {
	out := []string{}
	if inv.Scanners == nil {
		return append(out, Wazuh)
	}
	for i, name := range inv.Scanners {
		if bits&(1<<i) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// Bare returns the hosts and CVEs of Wazuh, maybe without the findings, or nil without Wazuh.
func (inv *Inventory) Bare() *Inventory {
	if inv == nil || !inv.Joined() {
		return inv
	}
	return inv.bare
}

// WazuhRead is when Wazuh was last read with news, zero without Wazuh.
func (inv *Inventory) WazuhRead() (at time.Time) {
	if bare := inv.Bare(); bare != nil {
		at = bare.Updated
	}
	return
}

// WazuhHas tells whether Wazuh reports a CVE on a host, and since which day it is known.
func (inv *Inventory) WazuhHas(cve, host string) (day int, yes bool) {
	base := inv.Bare()
	if base == nil {
		return 0, false
	}
	i, n := find(base.byCVE, cve), find(base.byID, host)
	if i < 0 || n < 0 {
		return 0, false
	}
	first := inv.First[i]
	for p := first; p < first+base.First[i+1]-base.First[i]; p++ {
		if int(inv.On[p]) == n {
			return int(inv.Seen[p]), true
		}
	}
	return 0, false
}

// Plain tells whether the inventory is just what Wazuh reports.
func (inv *Inventory) Plain() bool { return !inv.Joined() && inv.kept.pure == nil }

// Base returns the inventory of Wazuh alone, as Join or Keep got it, or nil when there was none.
func (inv *Inventory) Base() *Inventory {
	if inv.kept.pure != nil {
		return inv.kept.pure
	}
	if !inv.Joined() {
		return inv
	}
	if inv.bare == nil {
		return nil
	}
	b := *inv.bare
	count := b.First[len(b.CVEs)]
	b.On, b.Code, b.Seen, b.Eval = make([]uint32, 0, count), make([]uint16, 0, count), make([]uint16, 0, count), make([]uint8, 0, count)
	b.Own, b.Told, b.Tellings = make([]uint16, 0, count), make([]uint32, 0, count), inv.Tellings
	for i := range b.CVEs {
		from := inv.First[i]
		to := from + b.First[i+1] - b.First[i]
		b.On, b.Code, b.Seen, b.Eval = append(b.On, inv.On[from:to]...), append(b.Code, inv.Code[from:to]...), append(b.Seen, inv.Seen[from:to]...), append(b.Eval, inv.Eval[from:to]...)
		b.Own, b.Told = append(b.Own, inv.ownOf(from, to)...), append(b.Told, inv.toldOf(from, to)...)
	}
	for _, o := range inv.own {
		b.Code[o.at], b.Seen[o.at], b.Own[o.at] = o.code, o.seen, o.set
	}
	for i := range b.CVEs {
		if b.CVEs[i].Single() {
			// Only the reports know other packages.
			for p, n := range b.Own[b.First[i]:b.First[i+1]] {
				if n != unread && n != nameless {
					b.Own[int(b.First[i])+p] = only
				}
			}
		}
	}
	return &b
}

type item struct {
	cve, host  uint32
	code, seen uint16
	by         uint8
	unrated    bool // one of the reports has no severity
	named      uint32
	set        uint32 // first the flaw, then the number of the set of the packages that the reports name
}

// Join makes one inventory from that of Wazuh, or nil, and the reports. A finding that several scanners report counts
// once, with the highest severity, the earliest day and the packages that any of them names. The hosts, CVEs and findings of Wazuh keep their positions.
func Join(base *Inventory, r *Reports) *Inventory {
	return join(base, r, func(string) string { return "" })
}

// join takes the package that stands for a CVE that only reports know from main, or else the first one that they name.
func join(base *Inventory, r *Reports, main func(cve string) string) *Inventory {
	if base != nil && len(r.Places)+len(r.Former) == 0 {
		return base
	}
	inv := &Inventory{Updated: r.Updated, byID: map[string]int{}, byCVE: map[string]int{}}
	inv.Scanners, inv.Former = r.Scanners, r.Former
	inv.flaws, inv.sheets = r.Flaws, make(map[int][]Sheet, len(r.Places))
	if base != nil {
		bare := *base
		bare.On, bare.Code, bare.Seen, bare.Eval, bare.Own, bare.Told, bare.Tellings = nil, nil, nil, nil, nil, nil, nil
		inv.Tellings = base.Tellings
		inv.bare, inv.kept = &bare, base.kept
		inv.Hosts, inv.CVEs, inv.byID, inv.byCVE = slices.Clone(base.Hosts), slices.Clone(base.CVEs), maps.Clone(base.byID), maps.Clone(base.byCVE)
		inv.Records, inv.Agents, inv.Unnamed, inv.Watch, inv.Checks, inv.Past = base.Records, base.Agents, base.Unnamed, base.Watch, base.Checks, base.Past
		inv.Parts, inv.twins, inv.twinAgents = base.Parts, base.twins, base.twinAgents
		if base.Updated.After(inv.Updated) {
			inv.Updated = base.Updated
		}
	} else {
		base = &Inventory{First: []uint32{0}}
	}
	sets := newSets(base.Sets)
	items := inv.collect(r, sets, main)
	size := len(base.On) + len(items)
	inv.First = make([]uint32, 1, len(inv.CVEs)+1)
	inv.On, inv.Code, inv.Seen, inv.Eval, inv.By = make([]uint32, 0, size), make([]uint16, 0, size), make([]uint16, 0, size), make([]uint8, 0, size), make([]uint8, 0, size)
	inv.Own, inv.Told = make([]uint16, 0, size), make([]uint32, 0, size)
	at := make([]uint32, len(base.Hosts))
	half := func(p int) {
		if inv.half == nil {
			inv.half = map[int]bool{}
		}
		inv.half[p] = true
	}
	for i := range inv.CVEs {
		start, known := uint32(len(inv.On)), i < len(base.CVEs)
		single := inv.CVEs[i].Single()
		if known {
			from, to := base.First[i], base.First[i+1]
			inv.On, inv.Code, inv.Seen, inv.Eval = append(inv.On, base.On[from:to]...), append(inv.Code, base.Code[from:to]...), append(inv.Seen, base.Seen[from:to]...), append(inv.Eval, base.Eval[from:to]...)
			inv.Own, inv.Told = append(inv.Own, base.ownOf(from, to)...), append(inv.Told, base.toldOf(from, to)...)
			if !single && base.CVEs[i].Single() {
				// Its findings had one package until the reports came.
				one := sets.number([]string{base.CVEs[i].Pkg})
				for p := start; p < uint32(len(inv.Own)); p++ {
					if inv.Own[p] == only {
						inv.Own[p] = one
					}
				}
			}
			for range to - from {
				inv.By = append(inv.By, ByWazuh)
			}
		}
		marked := false
		for len(items) > 0 && items[0].cve == uint32(i) {
			x := items[0]
			items = items[1:]
			set := uint16(x.set)
			if single && set != nameless {
				set = only
			}
			if known && int(x.host) < len(base.Hosts) {
				if !marked {
					base.mark(i, at)
					marked = true
				}
				if q := at[x.host]; q > 0 {
					p := start + q - 1 - base.First[i]
					all := inv.Own[p]
					if own := inv.Code[p]>>7 == 0; own != (x.code>>7 == 0) || !own && x.unrated {
						half(int(p))
					}
					switch { // one that names it is enough
					case all == nameless:
						all = set
					case set != nameless:
						all = sets.both(all, set, inv.CVEs[i].Pkg)
					}
					if x.code > inv.Code[p] || x.seen < inv.Seen[p] || all != inv.Own[p] {
						inv.own = append(inv.own, own{q - 1, inv.Code[p], inv.Seen[p], inv.Own[p]})
						inv.Code[p], inv.Seen[p], inv.Own[p] = max(x.code, inv.Code[p]), min(x.seen, inv.Seen[p]), all
					}
					inv.By[p] |= x.by
					continue
				}
			}
			inv.On, inv.Code, inv.Seen, inv.Eval, inv.By = append(inv.On, x.host), append(inv.Code, x.code), append(inv.Seen, x.seen), append(inv.Eval, 0), append(inv.By, x.by)
			inv.named = append(inv.named, x.named)
			if x.unrated && x.code>>7 > 0 {
				half(len(inv.On) - 1)
			}
			inv.Own, inv.Told = append(inv.Own, set), append(inv.Told, 0)
		}
		if marked {
			base.unmark(i, at)
		}
		inv.First = append(inv.First, uint32(len(inv.On)))
	}
	if len(inv.On) < size/16*15 {
		inv.On, inv.Code, inv.Seen, inv.Eval, inv.By = tight(inv.On), tight(inv.Code), tight(inv.Seen), tight(inv.Eval), tight(inv.By)
		inv.Own, inv.Told = tight(inv.Own), tight(inv.Told)
	}
	inv.Sets = sets.list
	if len(inv.Tellings) == 0 {
		inv.Told = nil
	}
	return inv
}

func tight[T any](list []T) []T { return append(make([]T, 0, len(list)), list...) }

// place is a package on a family of operating systems.
type place struct{ pkg, family string }

// collect adds the hosts and CVEs of the reports. It returns one item for each CVE on each place, by CVE.
func (inv *Inventory) collect(r *Reports, sets *sets, main func(cve string) string) []item {
	type said struct {
		flaw   uint32
		by     uint8
		family string
	}
	var items []item
	type naming struct {
		cve uint32
		pkg string
	}
	var names []naming
	numbers := map[string]uint32{} // in Named
	known := map[said]bool{}
	cveOf := make([]uint32, len(r.Flaws)) // position + 1
	changed := map[uint32]bool{}
	many := map[string]map[place]int{} // see learn
	for k := range r.Places {
		h := &r.Places[k].Host
		n, ok := inv.byID[h.ID]
		if !ok {
			n = len(inv.Hosts)
			inv.byID[h.ID] = n
			inv.Hosts = append(inv.Hosts, Host{})
		}
		inv.Hosts[n] = *h
		inv.Hosts[n].N = n
		inv.sheets[n] = append(inv.sheets[n], r.Places[k].Sheets...)
		start := len(items)
		names = names[:0]
		apart := h.Kind != "" && h.Kind != "host"
		for _, s := range r.Places[k].Sheets {
			for _, hit := range s.Hits {
				f := &r.Flaws[hit.Flaw]
				i := cveOf[hit.Flaw]
				if i == 0 {
					at, ok := inv.byCVE[f.CVE]
					if !ok {
						at = len(inv.CVEs)
						inv.byCVE[f.CVE] = at
						inv.CVEs = append(inv.CVEs, CVE{ID: f.CVE, Pkg: cmp.Or(main(f.CVE), f.Pkg, unknownPackage)})
					}
					i = uint32(at) + 1
					cveOf[hit.Flaw] = i
				}
				if key := (said{hit.Flaw, s.Bit, s.Family}); !known[key] {
					known[key] = true
					if inv.CVEs[i-1].learn(f, s.Family, s.Bit, changed[i-1], many) {
						changed[i-1] = true
					}
				}
				items = append(items, item{i - 1, uint32(n), hit.Rating(), hit.Seen, s.Bit, hit.Rating()>>7 == 0, 0, hit.Flaw})
				if apart {
					names = append(names, naming{i - 1, cmp.Or(f.Pkg, unknownPackage)})
				}
			}
		}
		items = items[:start+len(onePerCVE(items[start:], r.Flaws, sets))]
		if !apart {
			continue
		}
		// The main package of the CVE comes first when it is one of them, so that one CVE has few names.
		first := func(x naming) int {
			if x.pkg == inv.CVEs[x.cve].Pkg {
				return 0
			}
			return 1
		}
		slices.SortFunc(names, func(a, b naming) int {
			return cmp.Or(cmp.Compare(a.cve, b.cve), first(a)-first(b), strings.Compare(a.pkg, b.pkg))
		})
		list := slices.Compact(names)
		for k := start; k < len(items); k++ {
			n := 0
			var set []string
			for n < len(list) && list[n].cve == items[k].cve {
				set = append(set, list[n].pkg)
				n++
			}
			list = list[n:]
			key := strings.Join(set, "\x00")
			if numbers[key] == 0 {
				inv.Named = append(inv.Named, set)
				numbers[key] = uint32(len(inv.Named))
			}
			items[k].named = numbers[key]
		}
	}
	for i := range changed {
		c := &inv.CVEs[i]
		sortConditions(c.Conditions)
		c.Fixes = fixes(c.Pkg, c.Conditions)
	}
	// Sorted by CVE, and within one by place.
	next := make([]int, len(inv.CVEs)+1)
	for _, x := range items {
		next[x.cve+1]++
	}
	for i := range inv.CVEs {
		next[i+1] += next[i]
	}
	out := make([]item, len(items))
	for _, x := range items {
		out[next[x.cve]] = x
		next[x.cve]++
	}
	return out
}

func onePerCVE(list []item, flaws []Flaw, sets *sets) []item {
	slices.SortStableFunc(list, func(a, b item) int { return cmp.Compare(a.cve, b.cve) })
	out := list[:0]
	var names []string // of the last one
	done := func() {
		if len(out) > 0 {
			out[len(out)-1].set = uint32(sets.of(slices.Clone(names)))
		}
		names = names[:0]
	}
	for _, x := range list {
		pkg := flaws[x.set].Pkg
		if len(out) > 0 && out[len(out)-1].cve == x.cve {
			last := &out[len(out)-1]
			last.code, last.seen, last.by = max(last.code, x.code), min(last.seen, x.seen), last.by|x.by
			last.unrated = last.unrated || x.unrated
			names = append(names, pkg)
			continue
		}
		done()
		names = append(names, pkg)
		out = append(out, x)
	}
	done()
	return out
}

// learn adds what a report says about a package. The words of Wazuh stay, unless only the report knows the version that
// fixes it. Of reports that name different versions, the highest helps everybody. A package without a known version is
// noted too: an update of another one does not remove the finding. Own tells whether the list of conditions belongs to
// this CVE alone, so that it can be changed. Many has the places of those with many conditions, by CVE.
func (c *CVE) learn(f *Flaw, family string, by uint8, own bool, many map[string]map[place]int) (changed bool) {
	if f.Pkg == "" {
		return false
	}
	c.Multiple = c.Multiple || f.Pkg != c.Pkg
	add := Condition{&Words{Pkg: f.Pkg, Family: family, Text: FixText(f.Installed, f.Fixed, OrderOf(family)), NoFix: f.NoFix}, by}
	i, at := -1, many[c.ID]
	if at == nil && len(c.Conditions) >= 32 {
		at = make(map[place]int, 2*len(c.Conditions))
		for n, k := range c.Conditions {
			at[place{k.Pkg, k.Family}] = n
		}
		many[c.ID] = at
	}
	if at == nil {
		i = slices.IndexFunc(c.Conditions, func(k Condition) bool { return k.Pkg == add.Pkg && k.Family == add.Family })
	} else if n, ok := at[place{add.Pkg, add.Family}]; ok {
		i = n
	}
	if i < 0 {
		if at != nil {
			at[place{add.Pkg, add.Family}] = len(c.Conditions)
		}
		if !own {
			c.Conditions = slices.Clip(c.Conditions)
		}
		c.Conditions = append(c.Conditions, add)
		return true
	}
	old := c.Conditions[i]
	if add.By |= old.SaidBy(); add.Text == "" {
		add.Text = old.Text
	} else if fix := FixedIn(old.Text); fix != nil && fix.Exact && (old.SaidBy()&ByWazuh != 0 || OrderOf(family).Rank(fix.Version, FixedIn(add.Text).Version) >= 0) {
		add.Text = old.Text
	}
	add.NoFix = max(add.NoFix, old.NoFix)
	if fix := FixedIn(add.Text); fix != nil && fix.Exact {
		add.NoFix = Unexplained
	}
	if add.Others, add.Versions, add.System, add.Noted, add.Kept = old.Others, old.Versions, old.System, old.Noted, old.Kept; *add.Words == *old.Words {
		if add.Words = old.Words; add.By == old.By {
			return false
		}
	}
	if !own {
		c.Conditions = slices.Clone(c.Conditions)
	}
	c.Conditions[i] = add
	return true
}

// FixText writes the version that fixes a flaw like a condition of Wazuh. Reports can name one for each branch: the next
// one after the installed version belongs to its branch, and without that, the highest is right everywhere.
func FixText(installed, fixed string, o Order) string {
	next, best := "", ""
	for _, v := range strings.FieldsFunc(fixed, func(r rune) bool { return r == ',' || r == ' ' || r == '|' || r == ';' }) {
		v = strings.TrimPrefix(v, "v")
		if FixedIn("Package less than "+v) == nil {
			continue
		}
		if best == "" || o.Rank(v, best) > 0 {
			best = v
		}
		if installed != "" && o.Rank(v, strings.TrimPrefix(installed, "v")) > 0 && (next == "" || o.Rank(v, next) < 0) {
			next = v
		}
	}
	if best = cmp.Or(next, best); best == "" {
		return ""
	}
	return "Package less than " + best
}

// SetSeen gives a finding the day on which another scanner saw it first, so that no deadline moves when that scanner
// goes. inv must not be in use yet, but it may share its days with one that is.
func (inv *Inventory) SetSeen(p int, day uint16) {
	if !inv.ownSeen {
		inv.Seen, inv.ownSeen = slices.Clone(inv.Seen), true
	}
	inv.Seen[p] = day
}
