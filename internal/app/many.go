package app

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// One decision for many findings: who saves it signs a list. See triage.Set for what it holds; here is how the list is made,
// shown, compared and signed.

const (
	severeSetDays = 30 // with High
	// likelyFrom is the chance of being exploited from which on a finding deserves a look of its own, see Probability.
	likelyFrom = 1000

	mostLiveSets   = 100 // in force or waiting: every replica goes through all of them with each new inventory
	setsADay       = 50  // of one person
	mostSetHosts   = 10  // that a preview names
	mostSetCVEs    = 10
	listsGoodFor   = 7 * 24 * time.Hour
	highestPackage = 3 // High
	highestNoFix   = 2 // Medium
)

// Why a finding of a choice is not on the list.
const (
	leftDecided   = "decided"
	leftAsked     = "asked"
	leftLost      = "unreported"
	leftCritical  = "critical"
	leftExploited = "exploited"
	leftLikely    = "likely"
	leftUnrated   = "unrated"
	leftHigher    = "higher"  // than what was chosen
	leftElsewhere = "listed"  // under another package
	leftNoBuild   = "nobuild" // an image: nobody could tell a new build from this one
)

var leftOrder = []string{leftCritical, leftExploited, leftLikely, leftHigher, leftUnrated, leftDecided, leftAsked, leftLost, leftElsewhere, leftNoBuild}

// ListAge says when one of the lists of exploited CVEs was read. Zero when it is not there.
type ListAge struct {
	Read time.Time
	Old  bool // its newest entry is too old
}

// Many is what somebody asks for.
type Many struct {
	Choice                         triage.Choice
	Owner, Expires, Reason, Before string
	Fingerprint                    string // of the preview
}

// liveSet is a set that is in force or waits for approval, as this world sees it.
type liveSet struct {
	*triage.Set
	event *triage.Event
	list  []triage.Pair // what everybody who signed has seen, see triage.Set.Signed
	names [][]string    // of the pairs
	at    []uint32      // the position of each finding plus one, or 0 when it is not there now
	out   []uint8       // see triage.Set.Fates
	when  []string
	fresh map[string][]int
	holds int
	away  int // findings on hosts that are not there now
}

// foundAgain is how long after it was noted as gone a finding that is there counts as found again. Before that, the inventory
// in use can be the one from before it went.
const foundAgain = time.Hour

// fate is why a finding is out, as a position in triage.Backs plus one. One that was gone and is there is open.
func (l *liveSet) fate(k int) uint8 {
	if n := l.out[k]; n > 0 && triage.Backs[n-1] == triage.BackGone && l.at[k] > 0 {
		return uint8(slices.Index(triage.Backs, triage.BackAnew) + 1)
	}
	return l.out[k]
}

func (l *liveSet) leaves(k int, why string) {
	l.out[k] = uint8(slices.Index(triage.Backs, why) + 1)
	l.fresh[why] = append(l.fresh[why], k)
}

// unfixable says that no version is known that fixes a finding, as the patch plan sees it.
func (w *World) unfixable(p int) bool { return !w.left()[p].fixable() }

// namesOn returns the packages that a finding can come from, the one it is listed under first.
func (w *World) namesOn(cve, p int) []string {
	l := w.calledAt(cve, p)
	if len(l.names) > 0 {
		return l.names
	}
	return []string{l.pkg}
}

// setHost describes a host as a set keeps it.
func (w *World) setHost(n int) triage.SetHost {
	h := &w.Inv.Hosts[n]
	out := triage.SetHost{ID: h.ID, Name: h.Name, Group: h.Group, Team: w.TeamOf(n), System: triage.OSFamily(h.OS), Kind: kindOf(h)}
	if h.Image != nil {
		out.Build, out.Image = h.Image.Build, h.Image.Name
	}
	out.Also = strings.Join(w.Inv.OtherIDs(h.ID), "\n")
	return out
}

// within tells whether a host is in what makes a choice smaller.
func within(c *triage.Choice, h *triage.SetHost) bool {
	return (c.Group == "" || h.Group == c.Group) && (c.Team == "" || h.Team == c.Team) && (c.System == "" || h.System == c.System) && (c.Kind == "" || h.Kind == c.Kind)
}

// takeSets looks at every set that is not over and returns what those in force hold now. What a set does not hold any more is
// in fresh, and it does not come back under it: see NewBacks. Unsaved are entries that are not in the log yet.
func (w *World) takeSets(log, unsaved []triage.SetEntry) (held []triage.Held) {
	if w.setLog = len(log); len(log) > 0 {
		w.lastSet = log[len(log)-1].ID
	}
	w.sets = triage.SetsOf(slices.Concat(log, unsaved))
	at := []uint32(nil)
	for _, s := range w.sets {
		waits := s.Asks(w.rules.Now)
		if !waits && !s.InForce(w.rules.Now) {
			continue
		}
		l := &liveSet{Set: s, event: s.Event(), fresh: map[string][]int{}}
		var err error
		if l.list, l.names, l.out, l.when, err = s.Signed(); err != nil {
			continue // it cannot be read, so its findings are open
		}
		l.at = make([]uint32, len(l.list))
		w.live = append(w.live, l)
		if at == nil {
			at = make([]uint32, len(w.Inv.Hosts))
		}
		w.look(l, at)
		if waits {
			continue
		}
		for k, p := range l.at {
			if p > 0 && l.out[k] == 0 {
				held = append(held, triage.Held{P: p - 1, Pair: uint32(k), By: l.event})
			}
		}
	}
	slices.SortStableFunc(held, func(a, b triage.Held) int { return cmp.Compare(a.P, b.P) })
	return held
}

// look finds the findings of a set in the inventory and what does not hold any more. At has a place for each host, all zero.
func (w *World) look(l *liveSet, at []uint32) {
	signed, _ := time.Parse(time.RFC3339, l.At)
	day := int(signed.Unix() / 86400)
	where, why := make([]int, len(l.Pairs.Hosts)), make([]string, len(l.Pairs.Hosts))
	for k := range l.Pairs.Hosts {
		h := &l.Pairs.Hosts[k]
		n := w.Inv.Exactly(h.ID)
		if where[k] = n; n < 0 {
			continue
		}
		now := w.setHost(n)
		switch {
		case !triage.SameName(now.Name, h.Name):
			why[k] = triage.BackMachine
		case now.Build != h.Build:
			why[k] = triage.BackBuild
		case !within(l.Choice, &now):
			why[k] = triage.BackMoved
		}
	}
	// A host of a report that is joined with another one is that one for now. What is not reported there is gone for it too.
	joined := make([]int, len(l.Pairs.Hosts))
	for k := range l.Pairs.Hosts {
		if joined[k] = -1; where[k] < 0 {
			joined[k] = w.Inv.Host(l.Pairs.Hosts[k].ID)
		}
	}
	alone := w.decidedSince(l.Revision)
	for from := 0; from < len(l.list); {
		to := from
		for to < len(l.list) && l.list[to].CVE == l.list[from].CVE {
			to++
		}
		id := l.Pairs.CVEs[l.list[from].CVE]
		i := w.Inv.CVE(id)
		if i >= 0 {
			for p := w.Inv.First[i]; p < w.Inv.First[i+1]; p++ {
				at[w.Inv.On[p]] = p + 1
			}
		}
		_, exploited := w.Exploited[id]
		likely := w.Chance[id]/100000 >= likelyFrom
		for k := from; k < to; k++ {
			x := &l.list[k]
			n := where[x.Host]
			if n < 0 {
				if m := joined[x.Host]; m >= 0 && l.out[k] == 0 && at[m] == 0 {
					l.leaves(k, triage.BackGone)
				}
				l.away++
				continue
			}
			p := at[n]
			if l.at[k] = p; l.out[k] != 0 {
				if noted, err := time.Parse(time.RFC3339, l.when[k]); l.fate(k) != l.out[k] && (err != nil || w.rules.Now.Sub(noted) > foundAgain) {
					l.leaves(k, triage.BackAnew)
				}
				continue
			}
			if reason := w.lets(l, x, i, n, int(p)-1, day, why[x.Host], exploited, likely, alone[id]); reason != "" {
				l.leaves(k, reason)
			}
		}
		if i >= 0 {
			for p := w.Inv.First[i]; p < w.Inv.First[i+1]; p++ {
				at[w.Inv.On[p]] = 0
			}
		}
		from = to
	}
}

// lets returns why a set lets a finding go, or nothing. P is -1 when nobody reports it any more.
func (w *World) lets(l *liveSet, x *triage.Pair, i, n, p, day int, host string, exploited, likely bool, alone []*triage.Event) string {
	// What is known of the CVE and decided on the host comes first: a replica that is behind notes these too, see NewBacks.
	switch {
	case exploited:
		return triage.BackExploited
	case likely:
		return triage.BackLikely
	case slices.ContainsFunc(alone, func(e *triage.Event) bool { return isAbout(e, &w.Inv.Hosts[n]) }):
		return triage.BackDecided
	case p < 0:
		return triage.BackGone
	}
	if host != "" {
		return host
	}
	h := &l.Pairs.Hosts[x.Host]
	if slices.ContainsFunc(w.Inv.Owners(w.Inv.CVEs[i].ID, h.ID), func(own string) bool { return own != h.ID && !slices.Contains(strings.Split(h.Also, "\n"), own) }) {
		return triage.BackOther
	}
	level := int(w.Inv.Code[p] >> 7)
	names, known := w.namesOn(i, p), l.names[x.Names]
	switch {
	case l.Choice.Package != "" && names[0] != l.Choice.Package, slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(known, name) }):
		return triage.BackPackage
	case int(w.Inv.Seen[p]) > day:
		return triage.BackAnew
	case level > int(x.Level):
		return triage.BackHigher
	case level == 0:
		return triage.BackUnrated
	case x.NoFix && !w.unfixable(p):
		return triage.BackFix
	}
	return ""
}

// isAbout tells whether a single decision is about a host.
func isAbout(e *triage.Event, h *triage.Host) bool {
	if e.Future {
		return triage.Matches(h, e.Scope, e.Value)
	}
	return slices.Contains(e.Hosts, h.ID)
}

// decidedSince returns the single decisions, by CVE, that came into the history after its first entries and were in force at some
// time, or are.
func (w *World) decidedSince(revision int) map[string][]*triage.Event {
	if known, ok := w.alone[revision]; ok {
		return known
	}
	out, agreed := map[string][]*triage.Event{}, map[string]int{} // the last approval of each, counted from 1
	for i, e := range w.Events.All() {
		if e.Approves != "" {
			agreed[e.Approves] = i + 1
		}
	}
	for i, e := range w.Events.All() {
		if e.Approves != "" || e.Revokes != "" || e.Waiting && agreed[e.ID] == 0 {
			continue
		}
		// One that was asked for before counts from its approval. When the database lost entries, the number says nothing: then
		// all count.
		if max(i, agreed[e.ID]-1) >= revision || revision > w.Events.Len() {
			out[e.CVE] = append(out[e.CVE], e)
		}
	}
	if w.alone == nil {
		w.alone = map[int]map[string][]*triage.Event{}
	}
	w.alone[revision] = out
	return out
}

// countSets notes what single decisions took from the sets, and how much each one holds.
func (w *World) countSets() {
	by := map[*triage.Event]*liveSet{}
	for _, l := range w.live {
		by[l.event] = l
	}
	for _, x := range w.Sum.Overruled {
		by[x.By].leaves(int(x.Pair), triage.BackDecided)
	}
	w.Sum.Overruled, w.rules.Held, w.alone = nil, nil, nil
	for _, l := range w.live {
		for k, p := range l.at {
			if p > 0 && l.out[k] == 0 {
				l.holds++
			}
		}
	}
}

// NewBacks are the entries that note what came back and is in no entry yet. Without them, a finding could go back under its
// set when its reason passes.
func (w *World) NewBacks() (out []triage.SetEntry) {
	for _, l := range w.live {
		back := l.backs()
		if w.older(l.Set) {
			// What this inventory says can be from before the signature, so it is no reason to note anything for good.
			back = slices.DeleteFunc(back, func(b triage.Back) bool {
				return b.Why != triage.BackExploited && b.Why != triage.BackLikely && b.Why != triage.BackDecided
			})
		}
		if len(back) == 0 {
			continue
		}
		out = append(out, triage.SetEntry{ID: newID(), Kind: triage.SetBack, Set: l.ID, At: w.Now().UTC().Format(timeText), Back: back})
	}
	return out
}

// readAt is when Wazuh was read for this inventory, or zero.
func (w *World) readAt() time.Time {
	if base := w.Inv.Base(); base != nil {
		return base.Updated
	}
	return time.Time{}
}

// older tells whether this inventory may be older than what a set was signed against: a replica that has not read the newest
// reports, or what Wazuh said then.
func (w *World) older(s *triage.Set) bool {
	if w.Behind {
		return true
	}
	read, err := time.Parse(time.RFC3339, s.Read)
	return err == nil && w.readAt().Before(read)
}

// Lives tells whether any decision for many findings is in force or waits.
func (w *World) Lives() bool { return len(w.live) > 0 }

func (l *liveSet) backs() (out []triage.Back) {
	for _, why := range triage.Backs {
		if list := l.fresh[why]; len(list) > 0 {
			slices.Sort(list)
			out = append(out, triage.Back{Why: why, Count: len(list), Pairs: triage.PackNumbers(list)})
		}
	}
	return out
}

// listsKnown refuses while nobody can tell what is exploited: then nobody may sign that nothing on the list is.
func (w *World) listsKnown() error {
	for _, x := range []struct {
		age  ListAge
		what string
	}{{w.KEV, "The list of known exploited vulnerabilities"}, {w.Likely, "The list of the chances that something is exploited (EPSS)"}} {
		state := "is too old"
		switch {
		case x.age.Read.IsZero():
			state = "is not loaded"
		case !x.age.Old && w.Now().Sub(x.age.Read) <= listsGoodFor:
			continue
		}
		return fail(conflict, x.what+" "+state+". Without it, it is not known which of these findings are dangerous, so one decision for many is not possible now. The page About says more.")
	}
	return nil
}

// calledSo gives the package the name that the scanners use, when it was typed in other letters.
func (w *World) calledSo(c *triage.Choice) error {
	if c.Package == "" || c.Package == triage.UnknownPackage {
		return nil
	}
	found := ""
	for _, p := range w.packed(part{}) {
		if p.Pkg == c.Package {
			return nil
		}
		if strings.EqualFold(p.Pkg, c.Package) {
			found = p.Pkg
		}
	}
	if found == "" {
		return fail(bad, "No package with findings is called "+strconv.Quote(c.Package)+". The page Packages has the names.")
	}
	c.Package = found
	return nil
}

// checkChoice checks what the list is made by.
func (w *World) checkChoice(c *triage.Choice) error {
	level := slices.Index(triage.Levels, c.Severity)
	switch {
	case (c.Package == "") == !c.NoFix:
		return fail(bad, "Choose one package, or the findings without a fix that is known")
	case c.Package == triage.UnknownPackage:
		return fail(bad, "No one knows the package of these findings, so they are nothing that one reason can be true for")
	case level < 1 || level > highestPackage:
		return fail(bad, "Choose Low, Medium or High as the highest severity. Critical findings need a decision of their own")
	case c.NoFix && level > highestNoFix:
		return fail(bad, "Without a fix that is known, Medium is the highest severity for one decision about many")
	case c.Kind != "" && !slices.Contains(assetKinds, c.Kind):
		return fail(bad, "Choose host, image or app")
	case c.Team != "" && c.Team != noTeam && !has(w.Settings.Owners, c.Team):
		return fail(bad, "Choose an owner team")
	}
	return nil
}

// decidedOn tells for the findings of a CVE whether somebody has decided on them alone. A decision that names a host is about it
// also when it does not count there now, because the host has left its group or has another system.
func (w *World) decidedOn() func(cve int) func(p int) bool {
	by := map[string][]*triage.Event{}
	for _, e := range w.Sum.Active {
		by[e.CVE] = append(by[e.CVE], e)
	}
	return func(cve int) func(p int) bool {
		free, named, rules := w.Sum.Undecided(w.Inv, cve), map[string]bool{}, []*triage.Event(nil)
		for _, e := range by[w.Inv.CVEs[cve].ID] {
			if e.Future {
				rules = append(rules, e)
			}
			for _, id := range e.Hosts {
				named[id] = true
			}
		}
		return func(p int) bool {
			h := &w.Inv.Hosts[w.Inv.On[p]]
			return !free(p) || named[h.ID] || slices.ContainsFunc(rules, func(e *triage.Event) bool { return isAbout(e, h) })
		}
	}
}

// picked is a list that can be signed.
type picked struct {
	choice triage.Choice
	pairs  triage.Pairs
	list   []triage.Pair
	at     []uint32 // positions
	left   map[string]int
	hosts  []int // numbers in the inventory, by the position in pairs
}

// asked tells whether a decision that waits for approval is about a finding. Those of sets are by position.
func (w *World) askedFor(but *triage.Set) func(cve, n int, p uint32) bool {
	single, named, sets := map[string][]*triage.Event{}, map[[2]string]bool{}, map[uint32]bool{}
	for _, e := range w.Sum.Waiting {
		if e.Future {
			single[e.CVE] = append(single[e.CVE], e)
		}
		for _, id := range e.Hosts {
			named[[2]string{e.CVE, id}] = true
		}
	}
	for _, l := range w.live {
		if l.Set == but || !l.Asks(w.rules.Now) {
			continue
		}
		for k, p := range l.at {
			if p > 0 && l.out[k] == 0 {
				sets[p-1] = true
			}
		}
	}
	return func(cve, n int, p uint32) bool {
		id := w.Inv.CVEs[cve].ID
		return sets[p] || named[[2]string{id, w.Inv.Hosts[n].ID}] || slices.ContainsFunc(single[id], func(e *triage.Event) bool { return isAbout(e, &w.Inv.Hosts[n]) })
	}
}

// pick makes the list of a choice. It looks at every finding, so what it leaves out is counted too.
func (w *World) pick(c *triage.Choice) (*picked, error) {
	if err := w.checkChoice(c); err != nil {
		return nil, err
	}
	inv, out := w.Inv, &picked{choice: *c, left: map[string]int{}}
	in := make([]bool, len(inv.Hosts))
	for n := range in {
		h := w.setHost(n)
		in[n] = within(c, &h)
	}
	asked, decidedOn, most := w.askedFor(nil), w.decidedOn(), slices.Index(triage.Levels, c.Severity)
	var found []setSpot
	count := 0
	for i := range inv.CVEs {
		id := inv.CVEs[i].ID
		apart := w.apart()[i]
		if c.Package != "" && (apart == nil && inv.CVEs[i].Pkg != c.Package || apart != nil && apart.has(c.Package) == nil) {
			continue
		}
		_, exploited := w.Exploited[id]
		likely := w.Chance[id]/100000 >= likelyFrom
		decided := decidedOn(i)
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			n := int(inv.On[p])
			if !in[n] || c.NoFix && !w.unfixable(int(p)) {
				continue
			}
			if c.Package != "" && apart != nil {
				names := w.namesOn(i, int(p))
				if !slices.Contains(names, c.Package) {
					continue
				}
				if names[0] != c.Package {
					out.left[leftElsewhere]++
					continue
				}
			}
			level, h := int(inv.Code[p]>>7), &inv.Hosts[n]
			why := ""
			switch {
			case decided(int(p)):
				why = leftDecided
			case asked(i, n, p):
				why = leftAsked
			case inv.Lost(int(p)) != nil:
				why = leftLost
			case level == criticalLevel:
				why = leftCritical
			case exploited:
				why = leftExploited
			case likely:
				why = leftLikely
			case level == 0:
				why = leftUnrated
			case level > most:
				why = leftHigher
			case h.Image != nil && h.Image.Build == "":
				why = leftNoBuild
			}
			if why != "" {
				out.left[why]++
				continue
			}
			if count++; count <= triage.MostPairs {
				found = append(found, setSpot{i, p})
			}
		}
	}
	if count > triage.MostPairs {
		return nil, fail(bad, fmt.Sprintf("These are %s findings, and no one can look at so many at once. One decision can be about %s: choose a host group, a team or an operating system too.", thousands(count), thousands(triage.MostPairs)))
	}
	w.arrange(out, found)
	return out, nil
}

// setSpot is a finding by its CVE and its position.
type setSpot struct {
	cve int
	p   uint32
}

// arrange puts findings into a list, in an order of their own, so that all replicas write the same.
func (w *World) arrange(out *picked, found []setSpot) {
	inv, used := w.Inv, map[int]bool{}
	for _, x := range found {
		used[int(inv.On[x.p])] = true
	}
	out.hosts = slices.SortedFunc(maps.Keys(used), func(a, b int) int { return strings.Compare(inv.Hosts[a].ID, inv.Hosts[b].ID) })
	place := make([]int, len(inv.Hosts))
	for k, n := range out.hosts {
		place[n] = k
		out.pairs.Hosts = append(out.pairs.Hosts, w.setHost(n))
	}
	slices.SortFunc(found, func(a, b setSpot) int {
		if a.cve != b.cve {
			return strings.Compare(inv.CVEs[a.cve].ID, inv.CVEs[b.cve].ID)
		}
		return cmp.Compare(place[inv.On[a.p]], place[inv.On[b.p]])
	})
	last, names, number := -1, []string(nil), map[string]int{}
	set := 0
	for _, x := range found {
		if x.cve != last {
			last = x.cve
			out.pairs.CVEs = append(out.pairs.CVEs, inv.CVEs[x.cve].ID)
		}
		if now := w.namesOn(x.cve, int(x.p)); names == nil || !slices.Equal(now, names) {
			names = now
			key := strings.Join(slices.Sorted(slices.Values(now)), "\x00")
			n, ok := number[key]
			if !ok {
				n = len(out.pairs.Names)
				number[key] = n
				out.pairs.Names = append(out.pairs.Names, slices.Sorted(slices.Values(now)))
			}
			set = n
		}
		out.at = append(out.at, x.p)
		out.list = append(out.list, triage.Pair{CVE: int32(len(out.pairs.CVEs) - 1), Host: int32(place[inv.On[x.p]]), Names: int32(set), Level: int8(inv.Code[x.p] >> 7), NoFix: w.unfixable(int(x.p))})
	}
	out.pairs.Pack(out.list)
}

// fingerprint changes with every finding of the list, its severity, its packages, whether a fix is known, and what the
// record keeps of its host.
func (x *picked) fingerprint(ends string) string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%q %#v\n%q\n", ends, x.choice, x.pairs.CVEs)
	for i := range x.pairs.Hosts {
		fmt.Fprintf(sum, "%q\n", x.pairs.Hosts[i])
	}
	fmt.Fprintf(sum, "%q\n", x.pairs.Names)
	sum.Write(x.pairs.Packed)
	return hex.EncodeToString(sum.Sum(nil))
}

// LeftOut is how many findings of a choice are not on the list for one reason. They stay open.
type LeftOut struct {
	Why   string `json:"why" about:"critical, exploited (known), likely (an EPSS of 10% or more), higher (than what was chosen), unrated, decided, asked (a decision waits for approval), unreported (nobody reports it any more), listed (under another package), nobuild (an image whose build nobody knows)."`
	Count int    `json:"count"`
}

// SetCVE and SetOn are lines of a preview.
type SetCVE struct {
	ID       string       `json:"id"`
	Severity triage.Level `json:"severity"`
	Hosts    int          `json:"hosts"`

	code int
}

type SetOn struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// ManyPreview says exactly what would be signed.
type ManyPreview struct {
	Choice  triage.Choice  `json:"choice"`
	Text    string         `json:"text" about:"The choice in words."`
	Count   int            `json:"count"`
	CVEs    int            `json:"cves"`
	Hosts   int            `json:"hosts"`
	Levels  [5]int         `json:"bySeverity"`
	Left    []LeftOut      `json:"leftOut" about:"What belongs to the choice and is not on the list. It stays as it is."`
	Open    int            `json:"openThere" about:"All open findings on these hosts."`
	Late    int            `json:"overdue" about:"How many are past due today, and with overdueThen on the day on which it ends."`
	Then    int            `json:"overdueThen"`
	Urgent  int            `json:"criticalHosts" about:"How many of the hosts are business-critical."`
	Kinds   map[string]int `json:"kinds" about:"How many hosts, images and apps."`
	NoFix   int            `json:"noFix" about:"For how many no fix is known. They come back as soon as one is."`
	Unrated int            `json:"withoutEPSS" about:"CVEs for which the list of chances has no value."`
	Top     []SetCVE       `json:"top" about:"The CVEs with the highest rating."`
	On      []SetOn        `json:"topHosts" about:"The hosts with the most of these findings."`
	Expires string         `json:"expires" about:"Empty for no end date."`
	Longest int            `json:"longest" about:"How many days such a decision can last."`

	Fingerprint string `json:"fingerprint" about:"Of every finding on the list. Saving needs it."`
}

// longest is how many days a set for a choice can last.
func (w *World) longest(c *triage.Choice) int {
	days := triage.MostSetDays
	if c.Severity == triage.Levels[highestPackage] {
		days = severeSetDays
	}
	return min(days, w.Settings.MaxExpiryDays)
}

func (w *World) setEnd(c *triage.Choice, expires string) (string, error) {
	ends, err := w.endDate(accepted, expires, "")
	if err != nil || ends == "" {
		return "", err
	}
	if day, _ := time.Parse(time.DateOnly, ends); int(day.Unix()/86400)-w.today() > w.longest(c) {
		return "", fail(bad, fmt.Sprintf("One decision for many findings can last %d days here, up to %s", w.longest(c), longDay(w.today()+w.longest(c))))
	}
	return ends, nil
}

// PreviewMany shows what one decision would sign. It returns the list too, to say later what changed.
func (w *World) PreviewMany(m *Many) (*ManyPreview, *triage.Pairs, error) {
	x, ends, err := w.askMany(m)
	if err != nil {
		return nil, nil, err
	}
	return w.previewOf(x, ends), &x.pairs, nil
}

func (w *World) askMany(m *Many) (*picked, string, error) {
	if err := w.listsKnown(); err != nil {
		return nil, "", err
	}
	if err := w.checkChoice(&m.Choice); err != nil {
		return nil, "", err
	}
	ends, err := w.setEnd(&m.Choice, m.Expires)
	if err != nil {
		return nil, "", err
	}
	x, err := w.pick(&m.Choice)
	return x, ends, err
}

func (w *World) previewOf(x *picked, ends string) *ManyPreview {
	out := &ManyPreview{Choice: x.choice, Text: w.choiceText(&x.choice), Count: len(x.list), CVEs: len(x.pairs.CVEs), Hosts: len(x.hosts), Left: []LeftOut{}, Kinds: map[string]int{}, Top: []SetCVE{}, On: []SetOn{}, Expires: ends, Longest: w.longest(&x.choice), Fingerprint: x.fingerprint(ends)}
	for _, why := range leftOrder {
		if n := x.left[why]; n > 0 {
			out.Left = append(out.Left, LeftOut{why, n})
		}
	}
	then, today := 0, w.today() // without an end, nothing comes back on a day
	if end, err := time.Parse(time.DateOnly, ends); err == nil {
		then = int(end.Unix() / 86400)
	}
	top, on := make([]SetCVE, len(x.pairs.CVEs)), make([]SetOn, len(x.hosts))
	cves := make([]int, len(x.pairs.CVEs))
	for k, id := range x.pairs.CVEs {
		cves[k] = w.Inv.CVE(id)
	}
	for k := range x.list {
		pair, p := &x.list[k], int(x.at[k])
		out.Levels[pair.Level]++
		if pair.NoFix {
			out.NoFix++
		}
		n := int(w.Inv.On[p])
		due := int(w.Inv.Seen[p]) + w.allowedFor(cves[pair.CVE], n, int(pair.Level), false)
		if due < today {
			out.Late++
		}
		if due < then {
			out.Then++
		}
		t := &top[pair.CVE]
		t.Hosts++
		t.code = max(t.code, int(w.Inv.Code[p]))
		on[pair.Host].Count++
	}
	for k, id := range x.pairs.CVEs {
		top[k].ID, top[k].Severity = id, triage.Levels[top[k].code>>7]
		if _, ok := w.Chance[id]; !ok {
			out.Unrated++
		}
	}
	for k, n := range x.hosts {
		h := &w.Inv.Hosts[n]
		on[k].ID, on[k].Name = h.ID, h.Name
		out.Open += w.Sum.Hosts[w.byHost[n]].Open
		out.Kinds[kindOf(h)]++
		if w.facts[n].Critical {
			out.Urgent++
		}
	}
	slices.SortStableFunc(top, func(a, b SetCVE) int { return cmp.Or(b.code-a.code, b.Hosts-a.Hosts) })
	slices.SortStableFunc(on, func(a, b SetOn) int { return cmp.Or(b.Count-a.Count, triage.CompareText(a.Name, b.Name)) })
	out.Top, out.On = append(out.Top, top[:min(mostSetCVEs, len(top))]...), append(out.On, on[:min(mostSetHosts, len(on))]...)
	return out
}

// choiceText says in words what a list was made by.
func (w *World) choiceText(c *triage.Choice) string {
	parts := []string{c.Package, "up to " + string(c.Severity)}
	if c.NoFix {
		parts[0] = "No fix known"
	}
	if c.Group != "" {
		parts = append(parts, "group "+c.Group)
	}
	if c.Team != "" {
		parts = append(parts, "team "+w.TeamName(c.Team))
	}
	if c.System != "" {
		parts = append(parts, c.System)
	}
	if c.Kind != "" {
		parts = append(parts, c.Kind+"s only")
	}
	return strings.Join(parts, ", ")
}

// SaveMany makes the entry for a list that somebody has seen. Shown is what the preview had on it, or nil when nobody knows.
func (w *World) SaveMany(m *Many, shown *triage.Pairs, u *User) (*triage.SetEntry, error) {
	state := accepted
	if err := w.checkTerms(Terms{State: &state, Owner: &m.Owner, Reason: &m.Reason}); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(m.Reason)
	if reason == "" {
		return nil, fail(bad, "Enter a reason: one decision for many findings always needs one")
	}
	if m.Before != "" && !slices.ContainsFunc(w.sets, func(s *triage.Set) bool { return s.ID == m.Before }) {
		return nil, fail(bad, "The decision that this one goes on from does not exist")
	}
	x, ends, err := w.askMany(m)
	if err != nil {
		return nil, err
	}
	if len(x.list) == 0 && m.Fingerprint == x.fingerprint(ends) || m.Fingerprint == "" && len(x.list) == 0 {
		return nil, fail(bad, "Nothing is on this list, so there is nothing to accept")
	}
	if m.Fingerprint != x.fingerprint(ends) {
		return nil, fail(conflict, listChanged(shown, x))
	}
	live, mine, since := 0, 0, w.Now().Add(-24*time.Hour).UTC().Format(timeText)
	for _, s := range w.sets {
		if !s.Over(w.rules.Now) {
			live++
		}
		if s.Actor == u.Actor && s.At > since {
			mine++
		}
	}
	if live >= mostLiveSets {
		return nil, fail(conflict, fmt.Sprintf("%d such decisions are in force or wait for approval already, and there cannot be more at once. Revoke one that is no longer needed.", mostLiveSets))
	}
	if mine >= setsADay {
		return nil, fail(429, fmt.Sprintf("One person can save %d such decisions in 24 hours", setsADay))
	}
	e := &triage.SetEntry{ID: newID(), Kind: triage.SetSaved, At: w.Now().UTC().Format(timeText), Actor: u.Actor, Name: u.Name, Choice: &x.choice, Reason: reason, Expires: ends, Endless: ends == "", Again: m.Before,
		Waiting: w.rules.Approval, Revision: w.Events.Len(), Count: len(x.list), CVEs: len(x.pairs.CVEs), Hosts: len(x.pairs.Hosts), Pairs: &x.pairs}
	for i := range x.list {
		e.Levels[x.list[i].Level]++
	}
	e.Owner, e.OwnerGroup = w.owner(m.Owner)
	if read := w.readAt(); !read.IsZero() {
		e.Read = read.UTC().Format(timeText)
	}
	return e, nil
}

// listChanged says what is another now than on the list that somebody has seen.
func listChanged(shown *triage.Pairs, now *picked) string {
	const again = " Nothing was saved. Look at the new list first."
	old, err := shown.List()
	if err != nil {
		return "The list, or the day on which this ends, is not the one of the preview." + again
	}
	type key struct{ cve, host string }
	before := make(map[key]triage.Pair, len(old))
	for _, x := range old {
		before[key{shown.CVEs[x.CVE], shown.Hosts[x.Host].ID}] = x
	}
	came, higher, lower, other := 0, 0, 0, 0
	for _, x := range now.list {
		k := key{now.pairs.CVEs[x.CVE], now.pairs.Hosts[x.Host].ID}
		was, ok := before[k]
		switch {
		case !ok:
			came++
		case x.Level > was.Level:
			higher++
		case x.Level < was.Level:
			lower++
		case x.NoFix != was.NoFix || !slices.Equal(now.pairs.Names[x.Names], shown.Names[was.Names]) || now.pairs.Hosts[x.Host] != shown.Hosts[was.Host]:
			other++
		}
		delete(before, k)
	}
	var out []string
	add := func(n int, text string) {
		if n > 0 {
			out = append(out, fmt.Sprintf(text, several(n, "finding")))
		}
	}
	add(came, "%s came")
	add(len(before), "%s went")
	add(higher, "%s rated higher")
	add(lower, "%s rated lower")
	add(other, "%s with another package, fix, name or place of the host")
	if len(out) == 0 {
		return "The choice, or the day on which this ends, is not the one of the preview." + again
	}
	return "The list changed since the preview: " + strings.Join(out, ", ") + "." + again
}

// SetsSeen is how many entries about sets this world was made from, and the ID of the last one.
func (w *World) SetsSeen() (n int, last string) { return w.setLog, w.lastSet }
