package triage

import (
	"math"
	"slices"
	"strings"
)

// The words of a CVE are about all hosts that have it, and hosts of one system can have it from different packages: the
// kernel has its version in the name. So each finding has the number of a set of packages, or one of these.
//
// A stored snapshot has the packages of a CVE in "sets", and in "own" for each finding the number of its set from 1, or 0
// when it is not recorded. Without the two, every finding has the one package of the CVE. That is only certain when the
// head of the snapshot has "own": earlier versions did not write it, and nobody knows then. See snapshotKnown.
const (
	unread   uint16 = 0                  // an earlier version read it: it can be any package of the CVE on its system
	nameless uint16 = math.MaxUint16     // a record of Wazuh or a report has no package
	only     uint16 = math.MaxUint16 - 1 // the only package of the CVE

	mostSets = int(only) - 1
	// mostNames is how many names all sets together can have. A finding in more of them counts as not recorded.
	mostNames = 2_000_000
)

// sets are the sets of packages of an inventory. The first one stands for "not recorded".
type sets struct {
	list [][]string
	byID map[string]uint16
	size int // names in all of them

	joined map[[2]uint16]uint16 // see both
}

// number returns the number of a set, whose names are sorted, or 0 when there is no room for another one.
func (s *sets) number(names []string) uint16 {
	if len(names) == 0 {
		return 0
	}
	if s.byID == nil {
		s.list, s.byID = [][]string{nil}, map[string]uint16{}
	}
	key := strings.Join(names, "\x00")
	n, ok := s.byID[key]
	if !ok {
		if len(s.list) > mostSets || s.size+len(names) > mostNames {
			return 0
		}
		n = uint16(len(s.list))
		s.list, s.byID[key], s.size = append(s.list, names), n, s.size+len(names)
	}
	return n
}

// of returns the number of the set with these names, in any order and maybe more than once. One without a name says that
// they are not all known.
func (s *sets) of(names []string) uint16 {
	slices.Sort(names)
	if len(names) > 0 && names[0] == "" {
		return nameless
	}
	return s.number(slices.Clip(slices.Compact(names)))
}

// both returns the number of the set with the packages of two findings of a CVE. Pkg is the package that only stands for.
func (s *sets) both(a, b uint16, pkg string) uint16 {
	switch {
	case a == b:
		return a
	case a == nameless || b == nameless: // the stronger doubt
		return nameless
	case a == unread || b == unread:
		return unread
	case a == only:
		return s.both(s.number([]string{pkg}), b, pkg)
	case b == only:
		return s.both(a, s.number([]string{pkg}), pkg)
	}
	key := [2]uint16{a, b}
	n, ok := s.joined[key]
	if !ok {
		if n = s.of(slices.Concat(s.list[a], s.list[b])); s.joined == nil {
			s.joined = map[[2]uint16]uint16{}
		}
		s.joined[key] = n
	}
	return n
}

// UnknownPackage stands for a package that nobody names.
const UnknownPackage = unknownPackage

// SetAt returns the number in Sets for the finding at a position, or 0 without one. Nameless tells that nothing names its
// package, so that of another host must not stand for it.
func (inv *Inventory) SetAt(p int) (set uint16, none bool) {
	if p >= len(inv.Own) {
		return 0, false
	}
	switch n := inv.Own[p]; n {
	case only, nameless:
		return 0, n == nameless
	default:
		return n, false
	}
}

// Nameless tells whether nothing names the package of the finding at a position.
func (inv *Inventory) Nameless(p int) bool { _, none := inv.SetAt(p); return none }

// Recorded tells whether it is known which packages the finding at a position comes from, or that nothing names one.
func (inv *Inventory) Recorded(p int) bool { return p < len(inv.Own) && inv.Own[p] != unread }

// NamesAt returns the packages that the scanners name for a finding, sorted. It is UnknownPackage when they name none, and
// nil when it is not recorded.
func (inv *Inventory) NamesAt(cve, p int) []string {
	set, none := inv.SetAt(p)
	switch {
	case set > 0:
		return inv.Sets[set]
	case none:
		return []string{unknownPackage}
	case inv.Recorded(p):
		return []string{inv.CVEs[cve].Pkg}
	}
	return nil
}

// Single tells whether all that is known of a CVE is about one package.
func (c *CVE) Single() bool {
	return !c.Multiple && !slices.ContainsFunc(c.Conditions, func(k Condition) bool { return k.Pkg != c.Pkg })
}

// OnePackage tells whether it is certain that every finding of a CVE comes from its one package.
func (inv *Inventory) OnePackage(cve int) bool {
	return !slices.ContainsFunc(inv.ownOf(inv.First[cve], inv.First[cve+1]), func(n uint16) bool { return n != only })
}

// ownOf returns the numbers of the sets from one position to another, zeros when there are none.
func (inv *Inventory) ownOf(from, to uint32) []uint16 {
	if int(to) <= len(inv.Own) {
		return inv.Own[from:to]
	}
	return make([]uint16, to-from)
}

// sameNames tells whether two inventories with the same findings name the same packages for them.
func sameNames(a, b *Inventory) bool {
	known := map[[2]uint16]bool{}
	for i := range a.CVEs {
		from, to := a.First[i], a.First[i+1]
		x, y := a.ownOf(from, to), b.ownOf(from, to)
		for k := range x {
			if x[k] == y[k] && (x[k] == unread || x[k] == nameless) {
				continue
			}
			key, p := [2]uint16{x[k], y[k]}, int(from)+k
			same, ok := known[key]
			if !ok {
				same = a.Recorded(p) == b.Recorded(p) && slices.Equal(a.NamesAt(i, p), b.NamesAt(i, p))
				if x[k] != only && y[k] != only { // this one is another package for each CVE
					known[key] = same
				}
			}
			if !same {
				return false
			}
		}
	}
	return true
}

// snapshotKnown says for the head of a snapshot what it knows about the packages of each finding: 0 for nothing, as an
// earlier version had it, 1 for all of them, and 2 when some are left that an earlier version read. With 1, a 0 in "own"
// is a finding whose record has no package.
func (inv *Inventory) snapshotKnown() int {
	some, all := false, len(inv.Own) == len(inv.On)
	for _, n := range inv.Own {
		some, all = some || n != unread, all && n != unread
	}
	switch {
	case all:
		return 1
	case some:
		return 2
	}
	return 0
}

// snapshotSets writes the sets of one CVE: the packages of each, and the number of one of them, from 1, for each finding.
func (inv *Inventory) snapshotSets(cve, known int) (list [][]string, at []uint16) {
	if known == 0 || inv.OnePackage(cve) {
		return nil, nil
	}
	own := inv.ownOf(inv.First[cve], inv.First[cve+1])
	number := map[uint16]uint16{unread: 0, nameless: 0}
	at = make([]uint16, len(own))
	for k, n := range own {
		m, ok := number[n]
		if !ok {
			list = append(list, inv.NamesAt(cve, int(inv.First[cve])+k))
			m = uint16(len(list))
			number[n] = m
		}
		at[k] = m
	}
	return list, at
}

// newSets goes on from those of an inventory, which stays as it is.
func newSets(list [][]string) *sets {
	s := &sets{byID: make(map[string]uint16, len(list)), list: slices.Clip(list)}
	if len(list) == 0 {
		s.list = [][]string{nil}
	}
	for n := 1; n < len(list); n++ {
		s.byID[strings.Join(list[n], "\x00")] = uint16(n)
		s.size += len(list[n])
	}
	return s
}

// usedSets numbers the sets in the order of the findings, so that the same data gives the same inventory.
func (inv *Inventory) usedSets() {
	list, number := [][]string{nil}, make([]uint16, max(1, len(inv.Sets)))
	for p, n := range inv.Own {
		if n == unread || n == only || n == nameless {
			continue
		}
		if number[n] == 0 {
			number[n] = uint16(len(list))
			list = append(list, inv.Sets[n])
		}
		inv.Own[p] = number[n]
	}
	inv.Sets = nil
	if len(list) > 1 {
		inv.Sets = list
	}
}

// OwnNames tells whether some finding of a CVE has other packages than the one of the CVE, or none that is known.
func (inv *Inventory) OwnNames(cve int) bool {
	return slices.ContainsFunc(inv.ownOf(inv.First[cve], inv.First[cve+1]), func(n uint16) bool { return n != unread && n != only })
}

// SomeUnnamed tells whether there may be a finding whose package nobody names.
func (inv *Inventory) SomeUnnamed() bool {
	return inv.snapshotKnown() != 1 || slices.Contains(inv.Own, nameless)
}
