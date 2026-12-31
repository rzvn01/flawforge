package triage

import "slices"

// The words of a CVE are about all hosts with a system together: the version that fixes a package, and the versions that are
// installed. Somebody who sees only some hosts must see what was said about those. So each finding remembers what its own
// records said, as the number of a telling in Inventory.Told, or 0 when nobody noted it: an earlier version read it, or
// there were too many.

// Telling is what one record of Wazuh said, with those of the same finding before it. Findings share them.
type Telling struct {
	Before  uint32 `json:"b,omitempty"` // the number of the one before, or 0
	Pkg     string `json:"p,omitempty"`
	Version string `json:"v,omitempty"` // only on Windows, where the end of support needs it
	Text    string `json:"t,omitempty"`
}

// mostTellings is how many there can be. With more, nothing is noted.
const mostTellings = 400_000

// tellings are those of an inventory that is being made. The first one stands for "not noted".
type tellings struct {
	list   []Telling
	number map[Telling]uint32
	full   bool
}

// add returns the number for a finding with one more record.
func (t *tellings) add(before uint32, pkg, version, text string) uint32 {
	for at := before; at > 0; at = t.list[at].Before {
		if x := &t.list[at]; x.Pkg == pkg && x.Version == version && x.Text == text {
			return before
		}
	}
	x := Telling{before, pkg, version, text}
	n, ok := t.number[x]
	if ok {
		return n
	}
	if len(t.list) >= mostTellings {
		t.full = true
		return 0
	}
	if t.number == nil {
		t.list, t.number = []Telling{{}}, map[Telling]uint32{}
	}
	n = uint32(len(t.list))
	t.list, t.number[x] = append(t.list, x), n
	return n
}

// adopt returns the number here for one of another inventory. Known has the numbers that were asked for before.
func (t *tellings) adopt(from []Telling, n uint32, known []uint32) uint32 {
	if n == 0 || int(n) >= len(from) {
		return 0
	}
	if known[n] == 0 {
		x := &from[n]
		before := t.adopt(from, x.Before, known)
		if x.Before > 0 && before == 0 {
			return 0
		}
		known[n] = t.add(before, x.Pkg, x.Version, x.Text)
	}
	return known[n]
}

// both returns the number for a finding that has what two reads said. When one of them did not note it, nobody knows all.
func (t *tellings) both(a, b uint32) uint32 {
	if a == 0 || b == 0 || a == b {
		return min(a, b)
	}
	var more []Telling
	for ; b > 0; b = t.list[b].Before {
		more = append(more, t.list[b])
	}
	for _, x := range slices.Backward(more) {
		if a = t.add(a, x.Pkg, x.Version, x.Text); a == 0 {
			return 0
		}
	}
	return a
}

// finish gives them to the inventory, with the number for each finding, or nothing when some are missing.
func (t *tellings) finish(inv *Inventory, told []uint32) {
	if inv.Told, inv.Tellings = nil, nil; !t.full && len(t.list) > 0 {
		inv.Told, inv.Tellings = told, t.list
	}
}

// toldAt returns the number of the telling of a finding, or 0.
func (inv *Inventory) toldAt(p int) uint32 {
	if p >= len(inv.Told) || int(inv.Told[p]) >= len(inv.Tellings) {
		return 0
	}
	return inv.Told[p]
}

// toldOf returns the numbers from one position to another, zeros when there are none.
func (inv *Inventory) toldOf(from, to uint32) []uint32 {
	if int(to) <= len(inv.Told) {
		return inv.Told[from:to]
	}
	return make([]uint32, to-from)
}

// notesTold tells whether everything that was read says what its records said.
func (inv *Inventory) notesTold() bool {
	return len(inv.Told) == len(inv.On) && !slices.Contains(inv.Told, 0)
}

// packed writes the numbers of a CVE as pairs of a number and how often it follows: neighbours mostly say the same.
func packed(told []uint32) (out [][2]uint32) {
	for _, n := range told {
		if last := len(out) - 1; last >= 0 && out[last][0] == n {
			out[last][1]++
			continue
		}
		out = append(out, [2]uint32{n, 1})
	}
	if len(out) == 1 && out[0][0] == 0 {
		return nil
	}
	return out
}

// goodTellings tells whether a stored list can be used: each one only follows an earlier one.
func goodTellings(list []Telling) bool {
	for n := range list {
		if x := &list[n]; x.Before > 0 && int(x.Before) >= n {
			return false
		}
	}
	return true
}
