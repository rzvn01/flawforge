package triage

import (
	"cmp"
	"iter"
	"slices"
	"time"
)

// Change is a finding that disappeared, or appeared on a host that reported before.
type Change struct {
	Day      string `json:"day,omitempty"`
	CVE      string `json:"cve"`
	Host     string `json:"host"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Severity int    `json:"severity"`
	// Severity and score as in Inventory.Code, for a finding that the scanner reports again. Only the history keeps it.
	Rated uint16 `json:"-"`
	// The package it is listed under on this host. Empty when nobody knows: other hosts can have it in another one.
	Pkg string `json:"pkg,omitempty"`
	// For fixed findings only: how many days it was open, and 1 when that was within the deadline.
	Days   int `json:"days"`
	OnTime int `json:"ontime"`
	// The scanner that found it again, for one that came back.
	By string `json:"by,omitempty"`
	// Why it does not count as fixed although nobody reports it any more.
	Why string `json:"why,omitempty"`
	// What was seen, for everything that is not open any more.
	Proof *Proof `json:"proof,omitempty"`
}

// Pending is a finding that disappeared and counts as fixed once it has stayed away for some time.
type Pending struct {
	Change
	Since time.Time `json:"-"`
	// When it was noted that it is gone. Unlike Since it never changes: a decision about it counts from here.
	Noted time.Time `json:"noted,omitzero"`
	// The host was held before this was believed.
	Held bool `json:"held,omitempty"`
	// Where the finding came from. Earlier versions did not note it.
	Programs []Program `json:"programs,omitempty"`
	// Those that only other hosts with the same system had the CVE in when it went. See beside.go.
	Besides []Program `json:"besides,omitempty"`
	// Those of the finding on its own host, when the version that stored it was sure of them. Programs can be of other
	// hosts, too.
	Packages []string `json:"packages,omitempty"`
	// The version that was still there when the scanner was asked, so that the fix is not confirmed.
	Version string `json:"version,omitempty"`
	// Since when it is shown as open again, because its program is still there. See Inventory.Keep.
	Kept    time.Time `json:"kept,omitzero"`
	Program string    `json:"program,omitempty"` // that is there
	// The program and version that a later look showed instead, while the finding is not due. Only people read it: until then
	// Version stays what a new version is compared with.
	Present string `json:"present,omitempty"`
	Sure    bool   `json:"sure,omitempty"`  // this version surely has the flaw
	Limit   string `json:"limit,omitempty"` // the version that repairs it, when Red Hat says so
	Grave   bool   `json:"-"`               // see Missing.Grave; whoever asks sets it
	Runs    bool   `json:"runs,omitempty"`  // the program is the kernel that runs, and a repaired one is installed
	Code    uint16 `json:"code,omitempty"`  // severity and score, as in Inventory.Code
	// The list of its host has shown one of its programs with the flaw since it waits, so the host had it.
	Shown bool `json:"shown,omitempty"`
	// The first and the last look at a whole list of programs in which its program was missing, in Unix seconds.
	Away     int64 `json:"away,omitempty"`
	AwaySeen int64 `json:"awaySeen,omitempty"`
	// The programs that were missing, one in each line.
	AwayOf string `json:"awayOf,omitempty"`
	// The version with the flaw was beside another one, and only is missing since. It stays until that version is back or
	// somebody closes it, also when nothing remembers the versions any more. See beside.go.
	SideBySide string `json:"sideBySide,omitempty"`
	// The release of the system on which it was found, as in OSFamily. Another one has other packages and other limits.
	Family string `json:"family,omitempty"`
	// The days on which a complete read did not find it and the list of programs was there. See Quiet.
	Looked []int `json:"looked,omitempty"`
	// What the last whole list of programs showed in a version that surely has the flaw, also before the finding is due.
	Flawed string `json:"flawed,omitempty"`
	// When that was seen: the first time, and again after somebody has said that the finding is fixed or gone.
	FlawedAt time.Time `json:"flawedAt,omitzero"`
	// When its program was there again after its removal had closed the finding.
	Back time.Time `json:"back,omitzero"`
	// Host is the agent of the server that reported the finding, and only a list of that one can prove its repair. This is where
	// it is shown when that agent left and the machine goes on with one of another server. See Orphans.
	On string `json:"on,omitempty"`
	// The host on which this goes on because the agent has another name. See app.followNames.
	MovedTo string `json:"movedTo,omitempty"`
	// The host under which its fix is in the history, for those that store.Removed returns.
	FixedOn string `json:"-"`
}

// First is the day on which the finding was seen first, counted from 1970.
func (p *Pending) First() int {
	day, err := time.Parse(time.DateOnly, p.Day)
	if err != nil {
		return int(p.Since.Unix()/86400) - p.Days
	}
	return max(0, int(day.Unix()/86400)-p.Days)
}

// Due returns when a complete read confirms the fix. Earlier versions did not hold a small host that lost everything, so
// its findings wait for that time too. Empty tells whether the host has no findings at all.
func (p *Pending) Due(confirmAfter time.Duration, empty bool) time.Time {
	if empty && !p.Held {
		confirmAfter += HoldFor
	}
	return p.Since.Add(confirmAfter)
}

const (
	// A host that is being rewritten keeps its earlier findings this long.
	HoldFor = 48 * time.Hour
	// When fewer findings than this go and some are left, that is believed at once: they can be patched in one go.
	holdMinimum = 50
)

// left tells whether a host does not belong to the scanner any more. All others keep what they had until something proves
// that it is repaired, also while nobody knows how they are.
func left(h *Host, reports bool) bool {
	return !reports && h.Agent != nil && (h.Agent.Status == "removed" || h.Agent.Status == "never_connected")
}

// Has returns what tells whether a host is still there: it is known, and its agent was not removed. It goes through all
// findings once, so ask for it once.
func (inv *Inventory) Has() func(host string) bool {
	reports := inv.Reporting()
	return func(host string) bool {
		n := inv.Host(host)
		return n >= 0 && !left(&inv.Hosts[n], reports[n])
	}
}

// places returns where the hosts of one inventory are in another, -1 for those that are not there.
func places(from, to *Inventory) []int {
	out := make([]int, len(from.Hosts))
	for n := range from.Hosts {
		out[n] = to.Host(from.Hosts[n].ID)
	}
	return out
}

// mark notes the position + 1 of each finding of a CVE under its host. One list serves all CVEs: unmark clears it.
func (inv *Inventory) mark(cve int, at []uint32) {
	if cve >= 0 {
		for p := inv.First[cve]; p < inv.First[cve+1]; p++ {
			at[inv.On[p]] = p + 1
		}
	}
}

func (inv *Inventory) unmark(cve int, at []uint32) {
	if cve >= 0 {
		for _, n := range inv.On[inv.First[cve]:inv.First[cve+1]] {
			at[n] = 0
		}
	}
}

// CarrySeen keeps the earliest first detection of each finding: Wazuh, for one, dates all findings of a host anew when it
// scans the host from scratch. The earlier day comes from the previous read or, for a finding that was away for a while,
// from the pending fixes, or from a host of the same name that has left, see Past. It changes next, which must not be in
// use yet, and returns how many days it moved.
func CarrySeen(prev, next *Inventory, pending []Pending) (kept int) {
	type pair struct{ cve, host int }
	held := map[pair]int{}
	for _, p := range pending {
		day, err := time.Parse(time.DateOnly, p.Day)
		if i, n := next.CVE(p.CVE), next.Host(p.Host); err == nil && i >= 0 && n >= 0 {
			held[pair{i, n}] = int(day.Unix()/86400) - p.Days
		}
	}
	if prev == nil {
		prev = &Inventory{}
	}
	before := places(next, prev)
	reported, reports := prev.Reporting(), next.Reporting()
	for n := range next.Hosts {
		if was := before[n]; !reports[n] && was >= 0 && (reported[was] || prev.Hosts[was].HadFindings) {
			next.Hosts[n].HadFindings = true
		}
	}
	at := make([]uint32, len(prev.Hosts))
	for i := range next.CVEs {
		old := prev.CVE(next.CVEs[i].ID)
		if old < 0 && len(held) == 0 {
			continue
		}
		prev.mark(old, at)
		for p := next.First[i]; p < next.First[i+1]; p++ {
			n := int(next.On[p])
			var day int
			if was := before[n]; was >= 0 && at[was] > 0 {
				day = int(prev.Seen[at[was]-1])
			} else if d, ok := held[pair{i, n}]; ok {
				day = max(0, d)
			} else {
				continue
			}
			if day < int(next.Seen[p]) {
				next.Seen[p] = uint16(day)
				kept++
			}
		}
		prev.unmark(old, at)
	}
	next.Past = remember(prev, next, pending)
	return kept + next.again()
}

// tooShort tells whether a host lost so many findings at once that the scanner may be writing them again: all of them,
// or more than a fifth and not just a few, which can be patched in one go.
func tooShort(had, has, lost int) bool {
	return lost*5 > had && (lost >= holdMinimum || has == 0)
}

// HoldShrunk looks for hosts that lost all or many of their findings and sets how to Hold for them. Wazuh deletes the
// findings of a host that it scans anew and writes them again, which can take hours; a read in between sees an active
// host with little on it. Without this, the totals would swing and those findings would count as fixed. A disconnected
// host is held until it is back: otherwise its deadlines would start again when the findings return.
//
// The shorter list is believed at once when something is left on it and every program with a finding that went is gone
// too, or has another version. Otherwise it is believed when a complete read finds it again after HoldFor, unless the
// programs with these findings are still there. It returns the number of hosts that are held.
func HoldShrunk(prev, part *Inventory, how []How, installed Installed, now time.Time) (held int) {
	had, has := prev.sizes(), part.sizes()
	type doubt struct {
		over                 bool // HoldFor is
		gone, there, unasked int
	}
	doubts := map[int]*doubt{}
	for m := range part.Hosts {
		h := &part.Hosts[m]
		n := prev.Host(h.ID)
		// Without its status, an agent may be active.
		status := "active"
		if h.Agent != nil {
			status = string(h.Agent.Status)
		}
		if how[m] != Replace || n < 0 || status == "removed" || status == "never_connected" || !tooShort(had[n], has[m], had[n]-has[m]) {
			continue
		}
		// The clock may have been ahead when it was noted.
		stamp := now.UTC().Format(timeText)
		since := min(cmp.Or(prev.Hosts[n].HeldSince, stamp), stamp)
		t, ok := instant(since)
		if !ok {
			continue
		}
		h.HeldSince, how[m] = since, Hold
		held++
		if over := now.Sub(t) >= HoldFor; status == "active" && (over || has[m] > 0) {
			doubts[n] = &doubt{over: over}
		}
	}
	if len(doubts) == 0 {
		return held
	}
	StillThere(vanished(prev, part, func(n int) bool { return doubts[n] != nil }), part, installed, func(p *Pending, v Verdict, left Left) {
		d := doubts[prev.Host(p.Host)]
		switch v {
		case Gone, Updated:
			d.gone++
		case There:
			d.there++
		case Unasked, InPart:
			// Of a list of Wazuh 5, no later look says more. The finding stays open and waits alone, as one that nobody can judge.
			if left.Reason != WhyWazuh5 {
				d.unasked++
			}
		}
	})
	for n, d := range doubts {
		m := part.Host(prev.Hosts[n].ID)
		if d.over && d.unasked == 0 && !tooShort(had[n], has[m], d.there) || has[m] > 0 && d.gone > 0 && d.gone >= had[n]-has[m] {
			part.Hosts[m].HeldSince, how[m] = "", Replace
			held--
		}
	}
	return held
}

// Proven tells whether a scanner that has nothing about some hosts any more can be right: every program with a finding on
// them is in a version without the flaw, or not in the list. The second proves no repair, so such a finding stays open when
// the read is believed. It returns how many findings they had, and for how many of them neither is so.
func (inv *Inventory) Proven(installed Installed, of func(*Host) bool) (had, open int) {
	none := &Inventory{Hosts: inv.Hosts, First: []uint32{0}}
	none.byID = inv.byID
	StillThere(vanished(inv, none, func(n int) bool { return of(&inv.Hosts[n]) }), none, installed, func(_ *Pending, v Verdict, left Left) {
		if had++; v != Gone && left.Reason != WhySignedIn {
			open++
		}
	})
	return had, open
}

// vanished returns the findings that some of the hosts of prev have lost in part.
func vanished(prev, part *Inventory, of func(host int) bool) iter.Seq[*Pending] {
	to := places(prev, part)
	return func(yield func(*Pending) bool) {
		at := make([]uint32, len(part.Hosts))
		for i := range prev.CVEs {
			id := prev.CVEs[i].ID
			now := part.CVE(id)
			part.mark(now, at)
			for _, n := range prev.On[prev.First[i]:prev.First[i+1]] {
				if h := &prev.Hosts[n]; of(int(n)) && at[to[n]] == 0 && !yield(&Pending{Change: Change{CVE: id, Host: h.ID}, Programs: prev.ProgramsOf(id, h)}) {
					return
				}
			}
			part.unmark(now, at)
		}
	}
}

// KeepUnlisted repairs a full read that got no list of agents. A host without findings is only known from that list:
// without it, one whose findings are being written again would be gone, and nothing could hold them. When there never was
// a list, only the hosts that had findings stay. It changes next, which must not be in use yet.
func (next *Inventory) KeepUnlisted(prev *Inventory) {
	if prev == nil || next.Agents != nil {
		return
	}
	next.Agents = prev.Agents
	reported := prev.Reporting()
	for was, h := range prev.Hosts {
		n := next.Host(h.ID)
		if n < 0 && prev.Agents == nil && !reported[was] {
			continue
		}
		if n < 0 {
			n = len(next.Hosts)
			h.N, h.HeldSince, h.HadFindings = n, "", false // decided anew
			next.Hosts = append(next.Hosts, h)
			next.byID[h.ID] = n
		}
		if next.Hosts[n].Agent == nil {
			next.Hosts[n].Agent, next.Hosts[n].Group = h.Agent, h.Group
		}
	}
}

// HoldRescans does this for a full read. It changes next, which must not be in use yet.
func HoldRescans(prev, next *Inventory, installed Installed, now time.Time) int {
	if prev == nil {
		return 0
	}
	how := make([]How, len(next.Hosts))
	held := HoldShrunk(prev, next, how, installed, now)
	if held > 0 {
		whole, _ := Merge(prev, next, how, true)
		*next = *whole
	}
	return held
}

// sizes counts the findings of each host.
func (inv *Inventory) sizes() []int {
	out := make([]int, len(inv.Hosts))
	for _, n := range inv.On {
		out[n]++
	}
	return out
}

// Changes compares two complete reads. A finding is gone when it was reported before and is not now, while its host
// still reports: a host that went quiet proves nothing. A finding appeared when its host reported before, and is
// there again when its host had reported nothing at all; the caller knows whether it had been fixed once. Deadlines, Own, Exploited and Important of the options decide what was in time.
//
// Everything carries the day of the read and not of the clock, so that all instances record the same day.
func Changes(prev, next *Inventory, o Options) (gone, appeared, again []Change) {
	today := int(next.Updated.Unix() / 86400)
	day := next.Updated.UTC().Format(time.DateOnly)
	reported, reports := prev.Reporting(), next.Reporting()
	was, is := prev.Among(), next.Among()
	change := func(c *CVE, h *Host, level int, pkg string) Change {
		return Change{Day: day, CVE: c.ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: level, Pkg: pkg}
	}

	after := places(prev, next)
	for n, now := range after {
		if now >= 0 && left(&next.Hosts[now], reports[now]) {
			after[n] = -1
		}
	}
	at := make([]uint32, len(next.Hosts))
	for i := range prev.CVEs {
		c := &prev.CVEs[i]
		later := next.CVE(c.ID)
		next.mark(later, at)
		for p := prev.First[i]; p < prev.First[i+1]; p++ {
			n := prev.On[p]
			if after[n] < 0 || at[after[n]] > 0 {
				continue
			}
			h, level, open := &prev.Hosts[n], int(prev.Code[p]>>7), today-int(prev.Seen[p])
			x := change(c, h, level, was.Sure(i, int(p)))
			x.Days = max(0, open)
			if open <= o.AllowedFor(c.ID, h.ID, level, o.Exploited[c.ID]) {
				x.OnTime = 1
			}
			gone = append(gone, x)
		}
		next.unmark(later, at)
	}

	before := places(next, prev)
	at = make([]uint32, len(prev.Hosts))
	for i := range next.CVEs {
		c := &next.CVEs[i]
		old := prev.CVE(c.ID)
		prev.mark(old, at)
		for p := next.First[i]; p < next.First[i+1]; p++ {
			n := next.On[p]
			if was := before[n]; was < 0 || at[was] > 0 {
				continue
			} else if reported[was] {
				appeared = append(appeared, change(c, &next.Hosts[n], int(next.Code[p]>>7), is.Sure(i, int(p))))
				appeared[len(appeared)-1].Rated = next.Code[p]
			} else if len(again) <= mostAgain {
				again = append(again, change(c, &next.Hosts[n], int(next.Code[p]>>7), is.Sure(i, int(p))))
				again[len(again)-1].Rated = next.Code[p]
			}
		}
		prev.unmark(old, at)
	}
	if len(again) > mostAgain { // an index is filled again
		again = nil
	}
	return gone, appeared, again
}

// mostAgain is how many findings on hosts without any before are looked up in the history.
const mostAgain = 100_000

// Lowered returns the findings that are less severe than before because one of their packages is not reported any more. The
// higher severity can have come from that one, so it goes on until something proves that this package was repaired. When
// the same packages are reported, the scanner has rated the CVE anew, and that counts.
func Lowered(prev, next *Inventory) (out []Change) {
	today, day := int(next.Updated.Unix()/86400), next.Updated.UTC().Format(time.DateOnly)
	after, at := places(prev, next), make([]uint32, len(next.Hosts))
	for i := range prev.CVEs {
		later := next.CVE(prev.CVEs[i].ID)
		if later < 0 {
			continue
		}
		next.mark(later, at)
		for p := prev.First[i]; p < prev.First[i+1]; p++ {
			n := prev.On[p]
			if after[n] < 0 || at[after[n]] == 0 {
				continue
			}
			q, level := int(at[after[n]]-1), int(prev.Code[p]>>7)
			if level <= int(next.Code[q]>>7) || len(without(prev.NamesAt(i, int(p)), next.NamesAt(later, q))) == 0 {
				continue
			}
			h := &prev.Hosts[n]
			out = append(out, Change{Day: day, CVE: prev.CVEs[i].ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: level, Days: max(0, today-int(prev.Seen[p]))})
		}
		next.unmark(later, at)
	}
	return out
}

// without returns the packages that are not among those of now. When nobody noted those, nothing is said.
func without(names, now []string) (rest []string) {
	if now == nil {
		return nil
	}
	for _, name := range names {
		if !slices.Contains(now, name) {
			rest = append(rest, name)
		}
	}
	return rest
}

// Only leaves a finding with the packages that its host is not reported with any more. The others are not repaired, and that
// is known already: one that waits is about those that went. See Lowered.
func (p *Pending) Only(next *Inventory) {
	i, n := next.CVE(p.CVE), next.Host(p.Host)
	if i < 0 || n < 0 {
		return
	}
	at := next.Finding(i, n)
	if at < 0 {
		return
	}
	rest := without(p.Packages, next.NamesAt(i, at))
	if len(rest) == 0 || len(rest) == len(p.Packages) && len(rest) == len(p.Programs) {
		return
	}
	p.Packages, p.Present, p.Flawed, p.FlawedAt = rest, "", "", time.Time{} // the next look says what is still there of the rest
	if p.nameless() {
		p.Programs = NoProgram()
		return
	}
	more, all := false, p.Programs
	p.Programs = nil // others can have the list too, so it stays as it is
	for _, x := range all {
		more = more || x.More
		if slices.Contains(rest, x.Name) {
			p.Programs = append(p.Programs, x)
		}
	}
	for _, name := range rest {
		if !slices.ContainsFunc(p.Programs, func(x Program) bool { return x.Name == name }) {
			p.Programs = append(p.Programs, Program{Name: name})
		}
	}
	last := &p.Programs[len(p.Programs)-1]
	last.More = last.More || more
}

// Joined is a finding that goes while a more severe one of the same CVE waits already, from another package. Both have to
// be repaired then, and the higher severity counts.
func (p *Pending) Joined(earlier *Pending) {
	programs := slices.Clone(p.Programs)
	for _, x := range earlier.Programs {
		if !slices.ContainsFunc(programs, func(y Program) bool { return x.Name == y.Name }) {
			programs = append(programs, x)
		}
	}
	since := p.Since
	noted, names := len(p.Packages) > 0 && len(earlier.Packages) > 0, slices.Concat(p.Packages, earlier.Packages)
	higher := max(p.Code, earlier.Code, uint16(max(p.Severity, earlier.Severity))<<7)
	first := min(p.First(), earlier.First())
	last := p.First() + p.Days
	*p = *earlier
	p.Since, p.Programs, p.Code, p.Severity, p.Pkg = since, programs, higher, int(higher>>7), ""
	p.Day, p.Days = time.Unix(int64(last)*86400, 0).UTC().Format(time.DateOnly), last-first
	if p.Packages = nil; noted {
		slices.Sort(names)
		p.Packages = slices.Compact(names)
	}
}

// Outranked tells whether a finding that waits is more severe than what is reported now on its host. See outranks.
func (inv *Inventory) Outranked(p *Pending) bool {
	i, n := inv.CVE(p.CVE), inv.Host(p.Host)
	if i < 0 || n < 0 {
		return false
	}
	at := inv.Finding(i, n)
	return at >= 0 && inv.outranks(p, i, at)
}

// Early returns the findings that wait and are not due yet, on hosts that can be judged. Whether their programs are missing
// is noted from the beginning, so that this does not take more time in the end.
func Early(pending []Pending, next *Inventory, confirmAfter time.Duration) (out []Pending) {
	reports := next.Reporting()
	for _, p := range pending {
		n := next.Host(p.Host)
		if n < 0 || len(p.Programs) == 0 || left(&next.Hosts[n], reports[n]) || next.Hosts[n].HeldSince != "" || next.Behind(&next.Hosts[n]) {
			continue
		}
		if i := next.CVE(p.CVE); (i < 0 || next.Finding(i, n) < 0 || next.Outranked(&p)) && next.ReadAt(&next.Hosts[n]).Before(p.Due(confirmAfter, !reports[n])) {
			out = append(out, p)
		}
	}
	return out
}

// Settle decides about the pending fixes after a new read, those of that read included. A finding that is back was only
// being rewritten; a less severe one can be another package, and then the more severe goes on waiting. Confirmed are those that another complete read of their host, long enough after the first, did not find
// either: now the programs of the host decide, see StillThere. The others go on waiting, and so do those of a host that keeps its earlier findings or that changed since that
// read: it may have the finding again.
func Settle(pending []Pending, next *Inventory, confirmAfter time.Duration) (returned, confirmed []Pending) {
	reports := next.Reporting()
	for _, p := range pending {
		n := next.Host(p.Host)
		if n < 0 || left(&next.Hosts[n], reports[n]) {
			continue
		}
		h := &next.Hosts[n]
		i, at := next.CVE(p.CVE), -1
		if i >= 0 {
			at = next.Finding(i, n)
		}
		if at >= 0 && !next.outranks(&p, i, at) {
			returned = append(returned, p)
		} else if h.HeldSince == "" && !next.Behind(h) && !next.ReadAt(h).Before(p.Due(confirmAfter, !reports[n])) {
			confirmed = append(confirmed, p)
		}
	}
	return returned, confirmed
}

// ByDay groups fixes by the day on which the findings disappeared, which is the day they are recorded for.
func ByDay(fixed []Pending) map[string][]Change {
	out := map[string][]Change{}
	for _, p := range fixed {
		out[p.Day] = append(out[p.Day], p.Change)
	}
	return out
}

// AgentsReporting returns the agents with findings. Those without do not count, because they would hide a half-empty
// index. An agent that got another name is one agent, although it can have findings under both names for a while.
func (inv *Inventory) AgentsReporting() map[string]bool {
	seen := map[string]bool{}
	for n, reports := range inv.Reporting() {
		if reports {
			seen[AgentID(inv.Hosts[n].ID)] = true
		}
	}
	return seen
}

// Dropped tells whether a read has so many fewer agents with findings that it must be a half-empty index. A single one
// may always lose its last finding.
func Dropped(before, now int) bool { return before-now > 1 && now*10 < before*7 }

// LostMany tells whether a complete read has so many fewer agents with findings than the one before that it must be a
// half-empty index. Those that Wazuh does not list any more were removed on purpose and do not count, unless none is left.
// Most is how many had findings at the last read that anybody knows of.
func LostMany(prev, next *Inventory, most int) bool {
	now := len(next.AgentsReporting())
	if !Dropped(most, now) {
		return false
	}
	if prev == nil || next.Agents == nil {
		return true
	}
	left, held := map[string]bool{}, false
	for n, reported := range prev.Reporting() {
		if reported && prev.Hosts[n].HeldSince != "" {
			held = true // it had nothing for days, and that is believed now
			continue
		}
		if reported && !next.gone(next.Host(prev.Hosts[n].ID)) {
			left[AgentID(prev.Hosts[n].ID)] = true
		}
	}
	return len(left) == 0 && !held || Dropped(len(left), now)
}
