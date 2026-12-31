package triage

import "slices"

// How says what a read means for one of its hosts.
type How uint8

const (
	// Replace: the read is complete, and what is not in it is gone.
	Replace How = iota
	// Grow: the read has a part of the records, or the host was changing. It can only add findings and raise them.
	Grow
	// Hold: the read is complete, but so short that everything stays for now as with Grow.
	Hold
)

// Merge returns prev with the hosts that part has read, how[m] being the way for host m. The other hosts stay, or are
// gone when the read was a full one. Everything keeps its order, so that lists do not jump. added tells the hosts, by
// their position in the result, on which Grow changed something.
func Merge(prev, part *Inventory, how []How, full bool) (next *Inventory, added []bool) {
	size := prev.Count() + part.Count()
	if full {
		size = max(prev.Count(), part.Count()) * 21 / 20 // mostly the same findings
	}
	next = &Inventory{
		Updated: part.Updated, Records: part.Records, Agents: part.Agents, Watch: part.Watch, Checks: part.Checks, Past: part.Past, byID: map[string]int{}, byCVE: make(map[string]int, len(prev.CVEs)),
		CVEs: make([]CVE, 0, len(prev.CVEs)), First: make([]uint32, 1, len(prev.First)),
		On: make([]uint32, 0, size), Code: make([]uint16, 0, size), Seen: make([]uint16, 0, size), Eval: make([]uint8, 0, size), Own: make([]uint16, 0, size),
	}
	if part.Unnamed != nil && (full || *part.Unnamed > 0) { // that a few hosts have none says nothing about the others
		next.Unnamed = part.Unnamed
	}
	next.CountUnnamed(prev)
	put := func(h Host) int {
		h.N = len(next.Hosts)
		next.Hosts = append(next.Hosts, h)
		next.byID[h.ID] = h.N
		return h.N
	}
	read := places(prev, part) // where the hosts of prev are in part
	from, to := make([]int, len(prev.Hosts)), make([]int, len(part.Hosts))
	for m := range to {
		to[m] = -1
	}
	for n, h := range prev.Hosts {
		switch m := read[n]; {
		case m >= 0:
			held, kept := h.HeldSince, h.Kept
			if h = part.Hosts[m]; how[m] == Grow {
				h.HeldSince = held
			}
			h.Kept = how[m] != Replace && (full || kept)
			from[n] = put(h)
			to[m] = from[n]
		case full:
			from[n] = -1
		default:
			from[n] = put(h)
		}
	}
	for m := range part.Hosts {
		if to[m] < 0 {
			to[m] = put(part.Hosts[m])
		}
	}
	added = make([]bool, len(next.Hosts))

	at := make([]uint32, len(part.Hosts))
	var all sets
	var said tellings
	told, oldTold, newTold := make([]uint32, 0, size), make([]uint32, len(prev.Tellings)), make([]uint32, len(part.Tellings))
	oldSets, newSets := make([]uint16, len(prev.Sets)), make([]uint16, len(part.Sets)) // their numbers in the result, once known
	add := func(c CVE, old, now int) {
		start, one := len(next.On), c.Single()
		// set is the number in the result for the packages of a finding.
		set := func(inv *Inventory, cve int, p uint32, known []uint16) uint16 {
			at, none := inv.SetAt(int(p))
			switch {
			case none:
				return nameless
			case !inv.Recorded(int(p)):
				return unread
			case one:
				return only
			case at > 0:
				if known[at] == 0 {
					known[at] = all.number(inv.Sets[at])
				}
				return known[at]
			}
			return all.number(inv.NamesAt(cve, int(p)))
		}
		c.Evaluating = 0
		row := func(n int, code, seen uint16, eval uint8, own uint16, tells uint32) {
			next.Own, told = append(next.Own, own), append(told, tells)
			next.On, next.Code, next.Seen, next.Eval = append(next.On, uint32(n)), append(next.Code, code), append(next.Seen, seen), append(next.Eval, eval)
			c.Evaluating += int(eval)
		}
		part.mark(now, at)
		if old >= 0 {
			for p := prev.First[old]; p < prev.First[old+1]; p++ {
				n := prev.On[p]
				if from[n] < 0 {
					continue
				}
				code, seen, eval, own := prev.Code[p], prev.Seen[p], prev.Eval[p], set(prev, old, p, oldSets)
				var tells uint32
				if m := read[n]; m < 0 || at[m] == 0 || how[m] != Replace {
					tells = said.adopt(prev.Tellings, prev.toldAt(int(p)), oldTold)
				}
				if m := read[n]; m >= 0 {
					q := at[m]
					at[m] = 0
					switch {
					case q == 0 && how[m] == Replace:
						continue
					case q == 0:
					case how[m] == Replace:
						code, seen, eval = part.Code[q-1], part.Seen[q-1], part.Eval[q-1]
						own, tells = set(part, now, q-1, newSets), said.adopt(part.Tellings, part.toldAt(int(q-1)), newTold)
					default:
						own = all.both(own, set(part, now, q-1, newSets), c.Pkg) // it has what either read saw
						tells = said.both(tells, said.adopt(part.Tellings, part.toldAt(int(q-1)), newTold))
						if part.Code[q-1] > code {
							code = part.Code[q-1]
							added[from[n]] = how[m] == Grow
						}
						if part.Eval[q-1] > eval {
							eval = part.Eval[q-1]
							added[from[n]] = how[m] == Grow
						}
						seen = min(seen, part.Seen[q-1])
					}
				}
				row(from[n], code, seen, eval, own, tells)
			}
		}
		if now >= 0 {
			for q := part.First[now]; q < part.First[now+1]; q++ {
				m := part.On[q]
				if at[m] == 0 {
					continue // it was in prev
				}
				at[m] = 0
				if how[m] == Grow {
					added[to[m]] = true
				}
				row(to[m], part.Code[q], part.Seen[q], part.Eval[q], set(part, now, q, newSets), said.adopt(part.Tellings, part.toldAt(int(q)), newTold))
			}
		}
		if len(next.On) > start {
			next.byCVE[c.ID] = len(next.CVEs)
			next.CVEs = append(next.CVEs, c)
			next.First = append(next.First, uint32(len(next.On)))
		}
	}
	for i := range prev.CVEs {
		now := part.CVE(prev.CVEs[i].ID)
		c := prev.CVEs[i]
		if now >= 0 {
			// The words about a finding that is only kept are in the earlier read.
			kept := slices.ContainsFunc(prev.On[prev.First[i]:prev.First[i+1]], func(n uint32) bool { return read[n] >= 0 && how[read[n]] != Replace })
			if c = part.CVEs[now]; !full || kept {
				c = both(&prev.CVEs[i], &part.CVEs[now], full)
			}
		}
		add(c, i, now)
	}
	for i := range part.CVEs {
		if prev.CVE(part.CVEs[i].ID) < 0 {
			add(part.CVEs[i], -1, i)
		}
	}
	next.Sets = all.list
	said.finish(next, told)
	return next, added
}

// both joins what two reads say about a CVE. The words of the newer one count. A full read has seen the versions of all hosts
// but those that it did not replace, so what the list of before lacks is only noted for these.
func both(old, now *CVE, full bool) CVE {
	c := *old
	c.Multiple = old.Multiple || now.Multiple || old.Pkg != now.Pkg
	c.Conditions = slices.Clone(now.Conditions)
	for _, k := range old.Conditions {
		at := slices.IndexFunc(now.Conditions, func(o Condition) bool { return o.Pkg == k.Pkg && o.Family == k.Family })
		if at < 0 {
			c.Conditions = append(c.Conditions, k)
			continue
		}
		// Other hosts can still have what the earlier read saw.
		o := *c.Conditions[at].Words
		o.join(k.Words, full)
		if o != *c.Conditions[at].Words {
			if c.Conditions[at].Words = k.Words; o != *k.Words {
				c.Conditions[at].Words = &o
			}
		}
	}
	sortConditions(c.Conditions)
	if slices.EqualFunc(c.Conditions, old.Conditions, Condition.Equal) {
		c.Conditions = old.Conditions
	} else {
		c.Fixes = fixes(c.Pkg, c.Conditions)
	}
	return c
}

// join adds what others say about the same package. When they are only the hosts that a full read did not replace, a list of
// which nobody said whether it is whole says nothing about the other hosts. One that was cut does: the version of such a host
// can be missing, and another host can get the same one.
func (c *Words) join(k *Words, kept bool) {
	c.System = c.System || k.System
	for _, text := range k.texts() {
		c.say(text)
	}
	for _, v := range linesOf(k.Versions) {
		c.sawVersion(v)
	}
	if c.Noted, c.Kept = c.mark(), c.Kept.and(k.Kept); kept && k.mark() == notedUnsaid {
		c.Kept = c.Kept.and(notedUnsaid)
	} else {
		c.Noted = c.Noted.and(k.mark())
	}
}

// CountUnnamed joins the number of records without a package with what the inventory before knew. That there are none is
// only known after a read of everything, and one of nearly nothing is no answer: the index may be about to be filled again.
// The number never falls, because findings from before can wait for long.
func (inv *Inventory) CountUnnamed(prev *Inventory) {
	some, had := 0, 0
	if inv.Unnamed != nil {
		some = *inv.Unnamed
	}
	if prev != nil {
		had = prev.Count()
		if prev.Unnamed != nil {
			some = max(some, *prev.Unnamed)
		} else {
			some = max(some, prev.unnamed())
		}
	}
	switch {
	case some > 0 || prev != nil && prev.Unnamed != nil:
		inv.Unnamed = &some
	case inv.Records == 0 || inv.Records < had*9/10:
		inv.Unnamed = nil
	}
}

// unnamed counts the CVEs whose first record had no package. That is all an inventory of an earlier version tells about it.
func (inv *Inventory) unnamed() (n int) {
	for i := range inv.CVEs {
		if inv.CVEs[i].Pkg == unknownPackage {
			n++
		}
	}
	return n
}

// Same tells whether two inventories show the same. When a host was last seen does not count, nor how many records
// there are.
func Same(a, b *Inventory) bool {
	return slices.EqualFunc(a.Hosts, b.Hosts, func(x, y Host) bool {
		return x.ID == y.ID && x.Group == y.Group && x.OS == y.OS && x.HeldSince == y.HeldSince && x.HadFindings == y.HadFindings &&
			(x.Agent == nil) == (y.Agent == nil) && (x.Agent == nil || x.Agent.Status == y.Agent.Status)
	}) && slices.EqualFunc(a.Past, b.Past, samePast) && slices.EqualFunc(a.CVEs, b.CVEs, func(x, y CVE) bool { return x.ID == y.ID }) && slices.Equal(a.First, b.First) &&
		slices.Equal(a.On, b.On) && slices.Equal(a.Code, b.Code) && slices.Equal(a.Seen, b.Seen) && slices.Equal(a.Eval, b.Eval) && sameNames(a, b) && a.notesTold() == b.notesTold() && sameChecks(a, b) &&
		(a.Unnamed == nil) == (b.Unnamed == nil) && (a.Unnamed == nil || (*a.Unnamed == 0) == (*b.Unnamed == 0))
}
