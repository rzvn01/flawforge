package triage

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"time"
)

// One decision for many findings is a signature under a list, and not a rule: it holds for the pairs of a CVE and a host that
// were on the list when it was saved, and for nothing else. What comes back once stays out for good. Everything that is
// decided on a finding alone wins over it, also after that has ended.

// Choice is what the list was made by: a package, or no fix that is known, and what makes that smaller.
type Choice struct {
	Package  string `json:"package,omitempty" about:"One package, by its whole name. Either this or noFix."`
	NoFix    bool   `json:"noFix,omitempty" about:"Findings for which no version is known that fixes them."`
	Severity Level  `json:"severity" about:"The highest severity: low, medium, or high for a package."`
	Group    string `json:"group,omitempty" about:"Only this host group."`
	Team     string `json:"team,omitempty" about:"Only hosts of this owner team, or none for those without one."`
	System   string `json:"system,omitempty" about:"Only this family of operating systems, such as Ubuntu 22.04."`
	Kind     string `json:"kind,omitempty" about:"Only host, image or app."`
}

// The kinds of entries about a set. The first one is the set itself.
const (
	SetSaved    = "saved"
	SetApproved = "approved"
	SetEnded    = "ended"     // revoked, rejected, withdrawn or undone, see SetEntry.State
	SetBack     = "came back" // some of its findings
)

// SetEntry is an entry of the history of sets. Entries never change.
type SetEntry struct {
	ID    string `json:"id"`
	Kind  string `json:"kind"`
	Set   string `json:"set,omitempty"` // which one it is about, unless it is the set itself
	At    string `json:"at"`
	Actor string `json:"actor,omitempty"`
	Name  string `json:"name,omitempty"`

	Choice     *Choice `json:"choice,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	Owner      string  `json:"owner,omitempty"`
	OwnerGroup string  `json:"ownerGroup,omitempty"`
	Expires    string  `json:"expires,omitempty"`
	Endless    bool    `json:"endless,omitempty"` // it has no end date, on purpose
	Waiting    bool    `json:"waiting,omitempty"`
	Again      string  `json:"again,omitempty"`    // the set that it goes on from
	Revision   int     `json:"revision,omitempty"` // how many single decisions there were
	Read       string  `json:"read,omitempty"`     // when Wazuh was read, of what was signed against
	Count      int     `json:"count,omitempty"`
	CVEs       int     `json:"cves,omitempty"`
	Hosts      int     `json:"hosts,omitempty"`
	Levels     [5]int  `json:"levels,omitzero"`
	Pairs      *Pairs  `json:"pairs,omitempty"`

	State      string `json:"state,omitempty"`
	SamePerson bool   `json:"samePerson,omitempty"`
	Back       []Back `json:"back,omitempty"` // also of an approval: what does not qualify any more. Its Pairs are what the approver was shown
}

// Back are the findings of a set that it does not hold any more for one reason.
type Back struct {
	Why   string `json:"why"`
	Count int    `json:"count"`
	Pairs []byte `json:"pairs"` // their numbers, see PackNumbers
}

// Why a finding is not in force under a set any more.
const (
	BackGone      = "gone"      // nobody reports it any more
	BackAnew      = "anew"      // it was found again after that
	BackHigher    = "higher"    // rated
	BackUnrated   = "unrated"   // the rating was taken back
	BackExploited = "exploited" // known
	BackLikely    = "likely"    // to be exploited
	BackFix       = "fix"       // known now
	BackPackage   = "package"   // it counts for another one, or is in one more
	BackMoved     = "moved"     // its host, out of what the choice named
	BackMachine   = "machine"   // the ID belongs to a host with another name
	BackBuild     = "build"     // of the image
	BackDecided   = "decided"   // somebody decided on it alone
	BackAsked     = "asked"     // a decision on it alone waits; of an approval
	BackLost      = "lost"      // nobody reported it any more at the approval, and nothing proves a repair
	BackServer    = "server"    // its Wazuh server was removed from the settings, and it went with that
	BackOther     = "other"     // another Wazuh server has it on the same host since, which nobody who signed could see
	BackUnknown   = "unknown"   // a word of a later version
)

// Backs are all of them, in the order in which they are looked at.
var Backs = []string{BackGone, BackMachine, BackBuild, BackMoved, BackPackage, BackAnew, BackHigher, BackUnrated, BackExploited, BackLikely, BackFix, BackDecided, BackAsked, BackLost, BackServer, BackOther, BackUnknown}

// SetHost is a host as it was when the set was saved. The file of the set needs it when the host is gone.
type SetHost struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Group  string `json:"group,omitempty"`
	Team   string `json:"team,omitempty"`
	System string `json:"system,omitempty"`
	Kind   string `json:"kind,omitempty"`
	Build  string `json:"build,omitempty"` // of an image
	Image  string `json:"image,omitempty"` // its name without the tag, as the history of the findings has it
	Also   string `json:"also,omitempty"`  // its IDs at further Wazuh servers, one in each line, when more than one knew it then
}

// Pairs are the findings of a set, by CVE and then by host. Each takes one or two bytes.
type Pairs struct {
	Hosts  []SetHost  `json:"hosts"`
	CVEs   []string   `json:"cves"`
	Names  [][]string `json:"names"` // sets of packages
	Packed []byte     `json:"packed"`
}

// Pair is one finding as it was when the set was saved. CVE, Host and Names are positions in Pairs.
type Pair struct {
	CVE, Host, Names int32
	Level            int8
	NoFix            bool
}

// Pack writes them. They have to be in order, by CVE and then by host.
func (p *Pairs) Pack(list []Pair) {
	p.Packed = p.Packed[:0]
	at := 0
	names := int32(-1)
	for cve := range p.CVEs {
		end := at
		for end < len(list) && int(list[end].CVE) == cve {
			end++
		}
		p.Packed = binary.AppendUvarint(p.Packed, uint64(end-at))
		last := int32(-1)
		for ; at < end; at++ {
			x := &list[at]
			v := uint64(x.Host-last-1)<<5 | uint64(x.Level)
			if x.NoFix {
				v |= 1 << 3
			}
			if last = x.Host; x.Names != names {
				v |= 1 << 4
			}
			p.Packed = binary.AppendUvarint(p.Packed, v)
			if x.Names != names {
				names = x.Names
				p.Packed = binary.AppendUvarint(p.Packed, uint64(names))
			}
		}
	}
}

var errPairs = errors.New("the findings of a decision cannot be read")

// MostPairs is how many findings one set can have.
const MostPairs = 100_000

// List reads them. With anything wrong in it nothing counts: then the findings are open.
func (p *Pairs) List() ([]Pair, error) {
	if p == nil {
		return nil, errPairs
	}
	data := p.Packed
	next := func() int {
		v, n := binary.Uvarint(data)
		if n <= 0 || v > 1<<31 {
			data = nil
			return -1
		}
		data = data[n:]
		return int(v)
	}
	out, names := make([]Pair, 0, min(len(data), MostPairs)), -1
	for cve := range p.CVEs {
		count := next()
		if count < 0 || len(out)+count > MostPairs {
			return nil, errPairs
		}
		host := -1
		for range count {
			v := next()
			if v < 0 {
				return nil, errPairs
			}
			if host += v>>5 + 1; v&(1<<4) != 0 {
				names = next()
			}
			x := Pair{CVE: int32(cve), Host: int32(host), Names: int32(names), Level: int8(v & 7), NoFix: v&(1<<3) != 0}
			if host >= len(p.Hosts) || names < 0 || names >= len(p.Names) || v&7 >= len(Levels) {
				return nil, errPairs
			}
			out = append(out, x)
		}
	}
	if len(data) > 0 {
		return nil, errPairs
	}
	return out, nil
}

// PackNumbers writes numbers that go up.
func PackNumbers(list []int) []byte {
	var out []byte
	last := -1
	for _, n := range list {
		out = binary.AppendUvarint(out, uint64(n-last-1))
		last = n
	}
	return out
}

// EachNumber reads them. It returns false when they cannot be read, or one is not below the limit.
func EachNumber(data []byte, limit int, do func(n int)) bool {
	last := -1
	for len(data) > 0 {
		v, n := binary.Uvarint(data)
		if n <= 0 || v >= uint64(limit) {
			return false
		}
		data = data[n:]
		if last += int(v) + 1; last >= limit {
			return false
		}
		do(last)
	}
	return true
}

// MostSetDays is how long a set can last, whatever the settings say.
const MostSetDays = 90

// Set is one decision for many findings with everything that happened to it.
type Set struct {
	*SetEntry
	Approval, Ending *SetEntry
	Backs            []*SetEntry // what came back, the approval among them
	broken           bool        // something about it cannot be read, so it holds for nothing
}

// SetsOf puts the entries together, the oldest set first.
func SetsOf(log []SetEntry) []*Set {
	var out []*Set
	by := map[string]*Set{}
	for i := range log {
		e := &log[i]
		if e.Kind == SetSaved {
			if by[e.ID] == nil {
				s := &Set{SetEntry: e, broken: e.Choice == nil || e.Pairs == nil}
				by[e.ID] = s
				out = append(out, s)
			}
			continue
		}
		s := by[e.Set]
		if s == nil {
			continue
		}
		if len(e.Back) > 0 {
			s.Backs = append(s.Backs, e)
		}
		switch e.Kind {
		case SetApproved:
			if s.Approval == nil {
				s.Approval = e
			}
		case SetEnded:
			if s.Ending == nil {
				s.Ending = e
			}
		case SetBack:
		default:
			s.broken = true // a later version has done something with it that nobody here knows
		}
	}
	return out
}

// Over tells whether a set has ended. One without a right date never began: it ends, unless somebody said that it does not.
func (s *Set) Over(now time.Time) bool {
	at, ok := instant(s.At)
	if s.broken || s.Ending != nil || !ok {
		return true
	}
	if s.Endless && s.Expires == "" {
		return false
	}
	end, known := instant(s.Expires)
	return !known || !end.After(now) || end.Sub(at) > (MostSetDays+1)*24*time.Hour
}

// Asks tells whether it waits for approval, and InForce whether it holds.
func (s *Set) Asks(now time.Time) bool    { return s.Waiting && s.Approval == nil && !s.Over(now) }
func (s *Set) InForce(now time.Time) bool { return (!s.Waiting || s.Approval != nil) && !s.Over(now) }

// Signed returns what everybody who signed the set has seen of its findings, the stricter of the two where they saw something
// else: the lower severity, that no fix was known, and only the packages that both saw. Out and when are those of Fates. The
// findings that the approver was not shown are out.
func (s *Set) Signed() (list []Pair, names [][]string, out []uint8, when []string, err error) {
	if list, err = s.Pairs.List(); err != nil {
		return
	}
	if names = s.Pairs.Names; len(list) != s.Count {
		return nil, nil, nil, nil, errPairs
	}
	if out, when, err = s.Fates(); err != nil || s.Approval == nil {
		return
	}
	shown := s.Approval.Pairs
	later, err := shown.List()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	type key struct{ cve, host string }
	seen := make(map[key]*Pair, len(later))
	for i := range later {
		seen[key{shown.CVEs[later[i].CVE], shown.Hosts[later[i].Host].ID}] = &later[i]
	}
	names = slices.Clone(names)
	both := map[[2]int32]int32{}
	for k := range list {
		x := &list[k]
		y := seen[key{s.Pairs.CVEs[x.CVE], s.Pairs.Hosts[x.Host].ID}]
		if y == nil {
			if out[k] == 0 {
				out[k], when[k] = backNumber(BackUnknown), s.Approval.At
			}
			continue
		}
		x.Level, x.NoFix = min(x.Level, y.Level), x.NoFix || y.NoFix
		of := [2]int32{x.Names, y.Names}
		n, ok := both[of]
		if !ok {
			n = x.Names
			if a, b := s.Pairs.Names[x.Names], shown.Names[y.Names]; !slices.Equal(a, b) {
				n = int32(len(names))
				names = append(names, slices.DeleteFunc(slices.Clone(a), func(name string) bool { return !slices.Contains(b, name) }))
			}
			both[of] = n
		}
		x.Names = n
	}
	return
}

func backNumber(why string) uint8 {
	n := slices.Index(Backs, why)
	if n < 0 {
		n = slices.Index(Backs, BackUnknown)
	}
	return uint8(n + 1)
}

// Fates returns for each of its findings why the set does not hold it any more, as a position in Backs plus one, or 0, and
// when that was noted. The first reason counts, but one that was gone can be found again.
func (s *Set) Fates() (out []uint8, when []string, err error) {
	out, when = make([]uint8, s.Count), make([]string, s.Count)
	gone := backNumber(BackGone)
	for _, e := range s.Backs {
		for _, b := range e.Back {
			why := backNumber(b.Why)
			if !EachNumber(b.Pairs, s.Count, func(n int) {
				if out[n] == 0 || out[n] == gone && why != gone {
					out[n], when[n] = why, e.At
				}
			}) {
				return nil, nil, errPairs
			}
		}
	}
	return out, when, nil
}

// Unnoted leaves out of some entries what the log says already: another replica can have noted the same.
func Unnoted(log, add []SetEntry) (out []SetEntry) {
	for _, e := range add {
		at := slices.IndexFunc(log, func(x SetEntry) bool { return x.Kind == SetSaved && x.ID == e.Set })
		if at < 0 {
			continue
		}
		set := &Set{SetEntry: &log[at]}
		for i := range log {
			if log[i].Set == e.Set && len(log[i].Back) > 0 {
				set.Backs = append(set.Backs, &log[i])
			}
		}
		for i := range out {
			if out[i].Set == e.Set {
				set.Backs = append(set.Backs, &out[i])
			}
		}
		known, _, err := set.Fates()
		if err != nil {
			continue // it holds for nothing
		}
		gone, back := backNumber(BackGone), []Back(nil)
		for _, b := range e.Back {
			var list []int
			why := backNumber(b.Why)
			EachNumber(b.Pairs, set.Count, func(n int) {
				if known[n] == 0 || known[n] == gone && why != gone {
					list = append(list, n)
				}
			})
			if len(list) > 0 {
				back = append(back, Back{b.Why, len(list), PackNumbers(list)})
			}
		}
		if e.Back = back; len(back) > 0 {
			out = append(out, e)
		}
	}
	return out
}

// LeftWith returns the entries that note which findings of the sets went with some rows of the history, by CVE and host. The history
// has the fixes of an image under its name without the tag. ID makes the ID of an entry.
func LeftWith(log []SetEntry, rows map[[2]string]bool, now time.Time, id func() string) []SetEntry {
	return leftSets(log, now, id, BackGone, func(s *Set, x *Pair) bool { return s.In(rows, x) })
}

func leftSets(log []SetEntry, now time.Time, id func() string, why string, went func(*Set, *Pair) bool) (out []SetEntry) {
	for _, s := range SetsOf(log) {
		if s.Over(now) {
			continue
		}
		list, _, known, _, err := s.Signed()
		if err != nil {
			continue
		}
		var gone []int
		for k := range list {
			if known[k] == 0 && went(s, &list[k]) {
				gone = append(gone, k)
			}
		}
		if len(gone) > 0 {
			out = append(out, SetEntry{ID: id(), Kind: SetBack, Set: s.ID, At: now.UTC().Format("2006-01-02T15:04:05.000Z"), Back: []Back{{why, len(gone), PackNumbers(gone)}}})
		}
	}
	return out
}

// LeftWithServer returns the entries that note which findings of the sets went because their Wazuh server was removed from the
// settings. That is no repair, and what a server brings that is added later is open. Went tells it by CVE and host.
func LeftWithServer(log []SetEntry, went func(cve, host string) bool, now time.Time, id func() string) []SetEntry {
	return leftSets(log, now, id, BackServer, func(s *Set, x *Pair) bool { return went(s.Pairs.CVEs[x.CVE], s.Pairs.Hosts[x.Host].ID) })
}

// LeftHosts returns the entries that note which findings of the sets went with the assets of some hosts, which somebody removed.
func LeftHosts(log []SetEntry, hosts map[string]bool, now time.Time, id func() string) []SetEntry {
	return leftSets(log, now, id, BackGone, func(s *Set, x *Pair) bool { return hosts[s.Pairs.Hosts[x.Host].ID] })
}

// In tells whether a finding of the set is among some by CVE and host.
func (s *Set) In(rows map[[2]string]bool, x *Pair) bool {
	h, cve := &s.Pairs.Hosts[x.Host], s.Pairs.CVEs[x.CVE]
	return rows[[2]string{cve, h.ID}] || h.Image != "" && rows[[2]string{cve, "image:" + h.Image}]
}

// ManyScope is the scope of the event that stands for a set where its findings are listed. It is wider than all others.
const ManyScope = "many"

// Event stands for the set among the single decisions. It is made in memory and in no history.
func (s *Set) Event() *Event {
	listed, count := false, s.Hosts
	return &Event{ID: s.ID, Scope: ManyScope, Severity: s.Choice.Severity, MaxSeverity: s.Choice.Severity, Listed: &listed, State: States[stateAccepted], Reason: s.Reason, Owner: s.Owner, OwnerGroup: s.OwnerGroup,
		Expires: s.Expires, Actor: s.Actor, Name: s.Name, At: s.At, Count: &count, Waiting: s.Waiting}
}

// Held is a finding that a set holds, by its position in the inventory. Pair is its number in the set.
type Held struct {
	P, Pair uint32
	By      *Event
}

// Exactly returns the position of the host with this ID, or -1. Unlike Host, it does not follow an earlier ID to its
// successor: nobody has looked at that one.
func (inv *Inventory) Exactly(id string) int { return find(inv.byID, id) }

// SameName compares the names of two hosts. An address of the network behind the name is not a part of it.
func SameName(a, b string) bool { return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) }

// Undecided tells for the findings of a CVE whether no single decision is about them: neither one in force, nor one that has
// lost its hold.
func (s *Summary) Undecided(inv *Inventory, cve int) func(p int) bool {
	first, applied := int(inv.First[cve]), s.Applied[cve]
	var about map[uint32]bool
	for _, list := range [][]uint32{s.Raised[cve], s.Overtaken[cve], s.Repairable[cve], s.Superseded[cve], s.Unconfirmed[cve], s.Passed[cve]} {
		for _, n := range list {
			if about == nil {
				about = map[uint32]bool{}
			}
			about[n] = true
		}
	}
	return func(p int) bool { return (applied == nil || applied[p-first] == nil) && !about[inv.On[p]] }
}
