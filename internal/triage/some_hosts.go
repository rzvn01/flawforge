package triage

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"
)

// Origin says where the parts of an inventory were in the whole one.
type Origin struct {
	Hosts    []int    // per host of the part, its number in the whole
	CVEs     []uint32 // the same per CVE
	Findings []uint32 // and per finding, its position
	Broken   bool     // the part has not the same findings as the whole on these hosts
}

// Part returns the inventory as if only some hosts existed. It is made like the whole one: from what Wazuh said about these
// hosts, joined with the reports about them. So there is no other host, no CVE that only others have, and nothing about
// a package or the version that repairs it that was only said about others. Where nobody noted what was said about a host
// alone, no version is named. A part answers questions; nothing is recorded from it.
func (inv *Inventory) Part(in []bool) (*Inventory, *Origin) {
	from := &Origin{}
	images := inv.ownImages(in)
	main := inv.ownMain(in)
	part := inv.partOfWazuh(in, main)
	if part != nil {
		for n := range part.Hosts {
			if h := &part.Hosts[n]; h.Image != nil {
				h.Image = images[h.ID]
			}
		}
	}
	if inv.Joined() {
		part = join(part, inv.ownReports(in, images), main)
		if part.bare != nil { // what a part is never asked for
			part.bare = &Inventory{Updated: part.bare.Updated, First: part.bare.First}
		}
	}
	part.Updated = inv.changedOn(part)
	part.usedSets()

	for n := range part.Hosts {
		from.Hosts = append(from.Hosts, find(inv.byID, part.Hosts[n].ID))
	}
	at, all := make([]uint32, len(inv.Hosts)), 0
	for _, n := range inv.On {
		if in[n] {
			all++
		}
	}
	from.Broken = all != len(part.On)
	from.Findings = make([]uint32, len(part.On))
	part.lost, part.lostCVEs = map[int]*Loss{}, map[int]bool{}
	part.half = map[int]bool{} // as the whole says, which decides whether a rule covers a finding
	for k := range part.CVEs {
		i := inv.CVE(part.CVEs[k].ID)
		inv.mark(i, at)
		part.CVEs[k].Evaluating = 0
		for p := int(part.First[k]); p < int(part.First[k+1]); p++ {
			q := at[from.Hosts[part.On[p]]]
			if q == 0 {
				from.Broken = true
				continue
			}
			q--
			from.Findings[p] = q
			// The day and the severity can have been settled after the reports were joined.
			part.Code[p], part.Seen[p], part.Eval[p] = inv.Code[q], inv.Seen[q], inv.Eval[q]
			part.CVEs[k].Evaluating += int(inv.Eval[q])
			if inv.half[int(q)] {
				part.half[p] = true
			}
			if l := inv.lost[int(q)]; l != nil {
				part.lost[p], part.lostCVEs[k] = l.withoutServers(), true
			}
		}
		inv.unmark(i, at)
		from.CVEs = append(from.CVEs, uint32(i))
	}
	return part, from
}

// withoutServers leaves out that the same machine is known to another server.
func (l *Loss) withoutServers() *Loss {
	if l.Waiting == nil || l.Waiting.Why != WhyNoAgent {
		return l
	}
	out, p := *l, *l.Waiting
	if p.Why = WhyUnproven; out.Why == WhyNoAgent {
		out.Why = WhyUnproven
	}
	out.Waiting = &p
	return &out
}

// changedOn is when something last changed on the hosts of a part, as far as that is known for them alone. Without the
// marks of each agent every read is one of all hosts.
func (inv *Inventory) changedOn(part *Inventory) (at time.Time) {
	for n := range part.Hosts {
		h := &part.Hosts[n]
		if h.Also != nil && h.Also.Taken.After(at) {
			at = h.Also.Taken
		}
		if h.SeenBy()&ByWazuh == 0 {
			continue
		}
		read := inv.WazuhRead()
		if inv.Parts != nil {
			read = inv.ReadAt(h)
		} else if inv.Watch != nil {
			read = time.Unix(inv.Watch.Full, 0)
			if r := inv.Watch.Agents[AgentID(h.ID)]; r != nil && r.At > 0 {
				read = time.Unix(r.At, 0)
			}
		}
		if read.After(at) {
			at = read
		}
	}
	return at
}

// ownImages says which version each image is when only some hosts exist, by the ID.
func (inv *Inventory) ownImages(in []bool) map[string]*Image {
	own := func(id string) bool { n := find(inv.byID, id); return n >= 0 && in[n] }
	if inv.Lines != nil {
		return inv.Lines(own)
	}
	// Nobody can say which versions belong together, so only the names of the others go.
	out := map[string]*Image{}
	for n := range inv.Hosts {
		if h := &inv.Hosts[n]; in[n] && h.Image != nil {
			i := *h.Image
			if !own(i.As) {
				i.As = ""
			}
			if !own(i.Before) {
				i.Before = ""
			}
			out[h.ID] = &i
		}
	}
	return out
}

// ownReports are the reports about some hosts.
func (inv *Inventory) ownReports(in []bool, images map[string]*Image) *Reports {
	r, seen := &Reports{Scanners: slices.Clone(inv.Scanners), Flaws: inv.flaws, Former: map[string]string{}}, uint8(ByWazuh)
	for _, n := range slices.Sorted(maps.Keys(inv.sheets)) {
		if !in[n] {
			continue
		}
		h := inv.Hosts[n]
		if h.Image != nil {
			h.Image = images[h.ID]
		}
		seen |= h.SeenBy()
		r.Places = append(r.Places, Place{h, inv.sheets[n]})
	}
	// The place in the list is the bit of a scanner, so one that only others have leaves a gap.
	for i := range r.Scanners {
		if seen&(1<<i) == 0 {
			r.Scanners[i] = ""
		}
	}
	for old, now := range inv.Former {
		if n := find(inv.byID, now); n >= 0 && in[n] {
			r.Former[old] = now
		}
	}
	return r
}

// ownMain tells which package of the reports about these hosts can stand for a CVE: that of the whole when it is one of
// them, or else the first by name. It is empty when they do not name any.
func (inv *Inventory) ownMain(in []bool) func(cve string) string {
	at, has := make([]int32, len(inv.flaws)), map[string]string{} // the number of the CVE of each flaw, from 1
	for n, sheets := range inv.sheets {
		if !in[n] {
			continue
		}
		for _, s := range sheets {
			for _, hit := range s.Hits {
				f := &inv.flaws[hit.Flaw]
				if at[hit.Flaw] == 0 {
					at[hit.Flaw] = int32(inv.CVE(f.CVE)) + 1
				}
				i := at[hit.Flaw] - 1
				if i < 0 {
					continue
				}
				whole, pkg, known := inv.CVEs[i].Pkg, cmp.Or(f.Pkg, unknownPackage), has[f.CVE]
				if pkg == whole || known != whole && pkg != unknownPackage && (known == "" || pkg < known) {
					has[f.CVE] = pkg
				}
			}
		}
	}
	return func(cve string) string { return has[cve] }
}

// partOfWazuh returns what Wazuh said about some hosts, without the reports, or nil without Wazuh.
func (inv *Inventory) partOfWazuh(in []bool, main func(cve string) string) *Inventory {
	base := inv.Bare()
	if base == nil {
		return nil
	}
	next, to, agents := &Inventory{Watch: inv.Watch, Checks: inv.Checks, First: []uint32{0}, Updated: base.Updated}, make([]int32, len(inv.Hosts)), 0
	// Each server answers for its own hosts, whatever else it knows. That there are several is not shown.
	next.Parts, next.twins, next.twinAgents = inv.Parts, inv.twins, inv.twinAgents
	for n := range inv.Hosts {
		if to[n] = -1; n >= len(base.Hosts) || !in[n] {
			continue
		}
		to[n] = int32(len(next.Hosts))
		next.Hosts = append(next.Hosts, base.Hosts[n])
		if base.Hosts[n].Agent != nil {
			agents++
		}
	}
	if inv.Agents != nil {
		next.Agents = &agents
	}
	before := map[uint32]uint16{} // the packages of findings that a report has added to, by their position in base
	for _, o := range inv.own {
		before[o.at] = o.set
	}
	size := 0
	for _, n := range inv.On {
		if to[n] >= 0 {
			size++
		}
	}
	next.On, next.Code, next.Seen, next.Eval, next.Own = make([]uint32, 0, size), make([]uint16, 0, size), make([]uint16, 0, size), make([]uint8, 0, size), make([]uint16, 0, size)
	w := &ownWords{inv: inv, families: map[string]string{}, words: map[Words]*Words{}}
	for i := range base.CVEs {
		start, whole := len(next.On), &base.CVEs[i]
		first, count := inv.First[i], base.First[i+1]-base.First[i]
		w.kinds = w.kinds[:0]
		for p := first; p < first+count; p++ {
			n := inv.On[p]
			if to[n] < 0 {
				continue
			}
			set := inv.ownOf(p, p+1)[0]
			if inv.Joined() {
				if old, changed := before[base.First[i]+p-first]; changed {
					set = old
				}
				if whole.Single() && set != unread && set != nameless {
					set = only // only the reports know other packages
				}
			}
			next.On, next.Code, next.Seen, next.Eval = append(next.On, uint32(to[n])), append(next.Code, inv.Code[p]), append(next.Seen, inv.Seen[p]), append(next.Eval, inv.Eval[p])
			next.Own = append(next.Own, uint16(w.kind(findingKind{w.family(base.Hosts[n].OS), set, inv.toldAt(int(p))}))) // for now
		}
		if len(next.On) == start {
			continue
		}
		c := *whole
		numbers := w.narrow(&c, main(c.ID))
		for p := start; p < len(next.Own); p++ {
			next.Own[p] = numbers[next.Own[p]]
		}
		next.CVEs, next.First = append(next.CVEs, c), append(next.First, uint32(len(next.On)))
	}
	next.CVEs, next.Sets = slices.Clip(next.CVEs), w.sets.list
	next.index()
	return next
}

// findingKind is what decides which words of a CVE are about a finding.
type findingKind struct {
	family string
	own    uint16 // the packages, see Inventory.Own
	told   uint32 // see Inventory.Told
}

// ownWords makes the words of CVEs from what was said about some hosts.
type ownWords struct {
	inv      *Inventory
	families map[string]string
	words    map[Words]*Words
	sets     sets
	kinds    []findingKind // of the findings of one CVE
	said     []Words
}

func (w *ownWords) family(os string) string {
	f, ok := w.families[os]
	if !ok {
		f = OSFamily(os)
		w.families[os] = f
	}
	return f
}

// kind returns the number of a kind for this CVE.
func (w *ownWords) kind(k findingKind) int {
	for n := len(w.kinds) - 1; n >= 0; n-- { // neighbours are mostly the same
		if w.kinds[n] == k {
			return n
		}
	}
	w.kinds = append(w.kinds, k)
	return len(w.kinds) - 1
}

// about returns the words for a package on a system, new ones when there are none yet.
func (w *ownWords) about(pkg, family string) *Words {
	for n := range w.said {
		if w.said[n].Pkg == pkg && w.said[n].Family == family {
			return &w.said[n]
		}
	}
	w.said = append(w.said, Words{Pkg: pkg, Family: family, Noted: notedAll})
	return &w.said[len(w.said)-1]
}

// narrow gives a CVE the words about these kinds of findings only, and returns for each kind the number of its packages.
// Reported is the package that stands for the CVE when a report about these hosts names it too.
func (w *ownWords) narrow(c *CVE, reported string) []uint16 {
	whole := *c
	w.said = w.said[:0]
	names := make([][]string, len(w.kinds)) // nil when they are not recorded
	for n, k := range w.kinds {
		switch {
		case k.own == only:
			names[n] = []string{whole.Pkg}
		case k.own == nameless:
			names[n] = []string{unknownPackage}
		case k.own != unread:
			names[n] = w.inv.Sets[k.own]
		}
		if k.told > 0 {
			for at := k.told; at > 0; at = w.inv.Tellings[at].Before {
				if t := &w.inv.Tellings[at]; t.Pkg != "" {
					x := w.about(t.Pkg, k.family)
					x.say(t.Text)
					x.sawVersion(t.Version)
				}
			}
			continue
		}
		// Which version was named for this host alone is not known.
		for _, name := range names[n] {
			if name != unknownPackage {
				w.about(name, k.family)
			}
		}
		if names[n] == nil {
			for _, x := range whole.Conditions {
				if x.Family == k.family || x.Family == "" {
					w.about(x.Pkg, x.Family)
				}
			}
		}
	}

	// The package that stands for the CVE has to be one of theirs.
	is, first := len(whole.Conditions) == 0, ""
	note := func(name string) {
		is = is || name == whole.Pkg
		if name != unknownPackage && (first == "" || name < first) {
			first = name
		}
	}
	if reported != "" {
		note(reported)
	}
	for n := range w.said {
		note(w.said[n].Pkg)
	}
	for _, own := range names {
		for _, name := range own {
			note(name)
		}
	}
	if !is {
		c.Pkg = cmp.Or(first, unknownPackage)
	}

	c.Conditions = make([]Condition, len(w.said))
	for n := range w.said {
		c.Conditions[n].Words = w.share(&whole, &w.said[n])
	}
	sortConditions(c.Conditions)
	same := slices.EqualFunc(c.Conditions, whole.Conditions, func(a, b Condition) bool { return a.Words == b.Words && b.By == 0 })
	if same {
		c.Conditions = whole.Conditions
	}
	if c.Multiple = slices.ContainsFunc(c.Conditions, func(x Condition) bool { return x.Pkg != c.Pkg }) || slices.ContainsFunc(names, func(own []string) bool { return len(own) > 1 }); !c.Multiple {
		c.Multiple = slices.ContainsFunc(names, func(own []string) bool { return len(own) == 1 && own[0] != c.Pkg && own[0] != unknownPackage })
	}
	if !is || !same {
		c.Fixes = fixes(c.Pkg, c.Conditions)
	}

	numbers := make([]uint16, len(w.kinds))
	single := c.Single()
	for n, k := range w.kinds {
		switch {
		case k.own == unread || k.own == nameless:
			numbers[n] = k.own
		case single:
			numbers[n] = only
		default:
			numbers[n] = w.sets.number(names[n])
		}
	}
	return numbers
}

// share returns the copy of the words that others use too: that of the whole when it says the same.
func (w *ownWords) share(whole *CVE, x *Words) *Words {
	for _, k := range whole.Conditions {
		if k.Pkg == x.Pkg && k.Family == x.Family && k.Text == x.Text && k.Others == x.Others && k.Versions == x.Versions {
			return k.Words
		}
	}
	kept := w.words[*x]
	if kept == nil {
		own := *x
		kept = &own
		w.words[own] = kept
	}
	return kept
}

// Known returns the position of a host, or -1, also for the ID under which another server knows it.
func (inv *Inventory) Known(id string) int { return inv.Host(inv.HostOf(id)) }

// What stands for the words and the people of a decision that somebody may not see.
const (
	ReasonNotShown = "Reason not shown"
	NameNotShown   = "Not shown"
	notShown       = "not-shown" // the account
)

// PartOf returns the history as if only the hosts of a part existed: what was decided about them, with nothing about the
// others. Own names the owner teams of these hosts. Without open, it does not say why and by whom: a note can name others.
func PartOf(events History, part *Inventory, own map[string]string, open bool) History {
	owners := map[string]bool{}
	for _, name := range own {
		owners[strings.ToLower(name)] = true
	}
	kept, out := map[string]bool{}, []Event{}
	for _, saved := range events.All() {
		if of := cmp.Or(saved.Revokes, saved.Approves); of != "" {
			if kept[of] {
				e := *saved
				e.hide(open)
				out = append(out, e)
			}
			continue
		}
		if part.CVE(saved.CVE) < 0 {
			continue
		}
		e := *saved
		e.WithoutFix = slices.DeleteFunc(slices.Clone(e.WithoutFix), func(id string) bool { return id != NoFixAnywhere && part.Known(id) < 0 })
		if e.Future {
			some := false
			for n := range part.Hosts {
				if some = Matches(&part.Hosts[n], e.Scope, e.Value); some {
					break
				}
			}
			if !some {
				continue
			}
			e.Count = nil // of the day on which it was saved
		} else {
			hosts := []string{}
			for _, id := range slices.Concat(e.Hosts, e.Also) { // a machine can go on under the ID of another server
				if n := part.Host(id); n >= 0 && (len(e.Also) == 0 || part.Hosts[n].ID == id && !slices.Contains(hosts, id)) {
					hosts = append(hosts, id)
				}
			}
			if len(hosts) == 0 {
				continue
			}
			others := func(id string) bool { return part.Known(id) < 0 }
			if e.ByTeam && !slices.ContainsFunc(e.Hosts, others) && !slices.ContainsFunc(e.Also, others) && own[e.OwnerGroup] != "" {
				// Somebody made it who saw no other hosts, and all of them are here: it can say nothing about others.
				e.Replaces, e.Also = map[bool]string{true: e.Replaces}[kept[e.Replaces]], nil
				kept[e.ID] = true
				out = append(out, e)
				continue
			}
			e.ByTeam = false
			if n := len(hosts); e.Count != nil {
				e.Count = &n
			}
			if e.Hosts = hosts; e.Scope == "host" && len(e.Also) > 0 {
				e.Value = hosts[0]
			}
		}
		e.Also = nil // that another server knows the same machine
		if _, is := own[e.OwnerGroup]; !is && (e.OwnerGroup != "" || e.Owner != "" && !owners[strings.ToLower(e.Owner)]) {
			e.Owner, e.OwnerGroup = AnotherTeam, ""
		}
		if !kept[e.Replaces] {
			e.Replaces = ""
		}
		if e.MaxSeverity != "" { // it can be the severity on a host of others
			e.MaxSeverity = Levels[min(max(0, slices.Index(Levels, e.MaxSeverity)), part.highest(&e))]
			e.Severity, e.Unrated = e.MaxSeverity, false
		}
		e.hide(open)
		kept[e.ID] = true
		out = append(out, e)
	}
	return HistoryOf(out)
}

// Nameless leaves out who decided.
func (e *Event) Nameless() {
	e.Actor, e.Name, e.Maker, e.SamePerson = notShown, NameNotShown, "", false
}

// hide leaves out why something was decided and who did it.
func (e *Event) hide(open bool) {
	if open {
		return
	}
	if e.Reason != "" {
		e.Reason = ReasonNotShown
	}
	e.Nameless()
}

// highest is the highest severity that the hosts of a decision have now, or that of all when none of them has the CVE.
func (inv *Inventory) highest(e *Event) int {
	i, on, all := inv.CVE(e.CVE), -1, 0
	for p := inv.First[i]; p < inv.First[i+1]; p++ {
		h, level := &inv.Hosts[inv.On[p]], int(inv.Code[p]>>7)
		all = max(all, level)
		if e.Future && Matches(h, e.Scope, e.Value) || !e.Future && slices.Contains(e.Hosts, h.ID) {
			on = max(on, level)
		}
	}
	if on < 0 {
		return all
	}
	return on
}

// AnotherTeam stands for the owner of a decision that somebody else owns.
const AnotherTeam = "Another team"
