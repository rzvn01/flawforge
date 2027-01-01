package triage

import (
	"cmp"
	"errors"
	"math"
	"slices"
	"strings"
	"time"
)

var States = []State{"Needs review", "Investigating", "Remediation required", "Risk accepted", "Not affected", "False positive", "Fixed", "Duplicate", Checked}

// Checked says that somebody has looked at a finding that nobody reports any more without a proof of a repair. It holds
// only until somebody reports the finding again: then the decision before it counts.
const Checked State = "No longer reported"

const (
	stateAccepted = 3
	stateFixed    = 6
	stateGone     = 8
	// LastOpen is the last state that still counts against the deadline.
	LastOpen = 2
	critical = 4
	// Never stands for "no due date".
	Never = math.MaxInt32
)

// Event is one entry of the decision history: a decision, an edit, an approval or a revocation. Entries never change.
type Event struct {
	ID            string   `json:"id"`
	CVE           string   `json:"cve,omitempty"`
	Scope         string   `json:"scope,omitempty"`
	Value         string   `json:"value,omitempty"`
	Severity      Level    `json:"severity,omitempty"`
	MaxSeverity   Level    `json:"maxSeverity,omitempty"`
	Unrated       bool     `json:"unrated,omitempty"` // made for all severities, so also for findings without one
	Half          bool     `json:"halfRated,omitempty" about:"A rule for which somebody saw a finding that one scanner rates and another one reports without a severity. It covers such findings."`
	Listed        *bool    `json:"knownExploited,omitempty" about:"Whether the CVE was known to be exploited when this was decided. Missing when that was not recorded."`
	WithoutFix    []string `json:"withoutFix,omitempty" about:"Of an accepted risk: the IDs of the hosts for which no fixed version was known when this was decided, or * when none was known for any. It awaits review again on such a host once a fix is known. Missing when a fix was known, or when that was not recorded."`
	State         State    `json:"state,omitempty"`
	Reason        string   `json:"reason"`
	Justification string   `json:"justification,omitempty"`
	Owner         string   `json:"owner,omitempty"`
	OwnerGroup    string   `json:"ownerGroup,omitempty"`
	Expires       string   `json:"expires,omitempty"`
	Future        bool     `json:"future"`
	Actor         string   `json:"actor"`
	Name          string   `json:"name,omitempty"`
	Maker         string   `json:"tokenMaker,omitempty" about:"Of an entry that an API token saved: the account that made the token. It cannot approve it."`
	At            string   `json:"at"`
	FixedAt       string   `json:"fixedAt,omitempty"` // or when it was checked
	Checked       bool     `json:"checked,omitempty"` // only in the database: decisions from before 31 December 2026 have it in place of the state Checked
	Count         *int     `json:"count,omitempty"`
	Waiting       bool     `json:"waiting,omitempty"`
	Revokes       string   `json:"revokes,omitempty"`
	Rejected      bool     `json:"rejected,omitempty"`
	Approves      string   `json:"approves,omitempty"`
	ByTeam        bool     `json:"byTeam,omitempty" about:"Somebody made it who sees and decides only on the hosts of the own teams."`
	SamePerson    bool     `json:"samePerson,omitempty"` // an approval: both accounts have the same name or mail address
	Replaces      string   `json:"replaces,omitempty"`
	Batch         string   `json:"batch,omitempty"`
	Hosts         []string `json:"hosts,omitzero"`
	Also          []string `json:"alsoKnownAs,omitempty" about:"With several Wazuh servers, the IDs of these hosts at the further ones, as they were known then. What another server brings to a host later needs a decision of its own."`
}

type Deadlines struct {
	Days          [5]int // by level
	Exploited     int
	CriticalShare int // percent of the time on business-critical hosts
}

// Allowed is the number of days for one finding.
func (d Deadlines) Allowed(level int, exploited, important bool) int {
	days := d.Days[level]
	if exploited {
		days = min(days, d.Exploited)
	}
	if important {
		days = max(1, (days*d.CriticalShare+99)/100)
	}
	return days
}

type Options struct {
	Now         time.Time
	Deadlines   Deadlines
	Own         map[string]*Deadlines // host IDs that a rule gives other days
	Exploited   map[string]bool
	Listed      map[string]string // the day on which an exploited CVE came onto the list, if it is known
	Important   map[string]bool   // host IDs
	VerifyAfter time.Duration
	Approval    bool   // somebody else has to agree when a decision closes findings
	Held        []Held // what decisions for many findings hold, by position
	// Rated has the level that somebody gave a CVE on a host, by the IDs of both. It can only shorten a deadline.
	Rated map[string]map[string]uint8
	// Fixable tells whether a version is known that fixes the finding at a position. Nil when nobody can say.
	Fixable func(p int) bool
}

// Allowed is the number of days for a finding on a host.
func (o *Options) Allowed(host string, level int, exploited bool) int {
	d := o.Own[host]
	if d == nil {
		d = &o.Deadlines
	}
	return d.Allowed(level, exploited, o.Important[host])
}

// AllowedFor is Allowed with the rating that somebody gave the CVE on the host: never more days than without it.
func (o *Options) AllowedFor(cve, host string, level int, exploited bool) int {
	days := o.Allowed(host, level, exploited)
	if up := int(o.Rated[cve][host]); up > level {
		days = min(days, o.Allowed(host, up, exploited))
	}
	return days
}

// Overtaken tells whether nothing says that a CVE was known to be exploited when somebody decided on it: it came onto the
// list later, or the list was not there. An earlier version did not note what was known, so the day decides; on the same
// day nobody can tell.
func (o *Options) Overtaken(e *Event) bool {
	if !o.Exploited[e.CVE] {
		return false
	}
	if e.Listed != nil {
		return !*e.Listed
	}
	at, ok := instant(e.At)
	day := o.Listed[e.CVE]
	return !ok || day == "" || at.UTC().Format(time.DateOnly) <= day
}

// NoFixAnywhere stands for all hosts in Event.WithoutFix, also those that come later.
const NoFixAnywhere = "*"

type Row struct {
	CVE                                                           int // position in Inventory.CVEs
	Top, Total, Pending, Critical, Mask, StatusMask, Overdue, Due int
	ImportantCritical                                             int
	// The same for the hosts that await review only. In the review queue Top, Total, Due and Overdue are these figures
	// and AllHosts keeps the number of all hosts.
	PendingTop, PendingDue, PendingOverdue, AllHosts int
	Exploited                                        bool
}

type HostSum struct {
	N                                            int
	Total, Pending, Critical, Top, Overdue, Open int
}

type EventSum struct{ Covered, Overdue, Due, Unconfirmed int }

type Summary struct {
	Rows, Queue                   []Row
	Hosts                         []HostSum
	Active, Waiting               []*Event
	ByEvent                       map[string]*EventSum
	Applied                       map[int][]*Event // per CVE with decisions, the one in force on each finding
	Unconfirmed, Raised           map[int][]uint32
	Overtaken                     map[int][]uint32 // the risk was accepted before the CVE was known to be exploited
	Repairable                    map[int][]uint32 // the risk was accepted while no fix was known, and one is known now
	Superseded                    map[int][]uint32 // the decision needs a new approval, see supersede
	Passed                        map[int][]uint32 // a decision is about it that does not count for another reason
	Overruled                     []Held           // a single decision is about these too, so that counts
	doubts                        map[int][]*Event // the unconfirmed fixes, in the order of Unconfirmed
	Totals                        [9]int
	BySeverity, OverdueBy, OpenBy [5]int
	ByStatus                      [9][5]int
	ExploitedOverdue              int
	Until                         time.Time // when the next marked fix runs out, zero for none
}

func instant(text string) (time.Time, bool) {
	// An end date without a time means the start of that day.
	layout := time.RFC3339
	if len(text) == len(time.DateOnly) {
		layout = time.DateOnly
	}
	t, err := time.Parse(layout, text)
	return t, err == nil
}

// Ended tells whether the end date of a decision has passed.
func Ended(e *Event, now time.Time) bool {
	t, ok := instant(e.Expires)
	return ok && !t.After(now)
}

// Active returns the decisions in force. A revocation ends a decision and an edit replaces it; an edit that waits for
// approval replaces nothing yet.
func Active(events History, now time.Time) (active, waiting []*Event) {
	approved, gone, settled := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range events.All() {
		if e.Approves != "" {
			approved[e.Approves], settled[e.Approves] = true, true
		}
	}
	for _, e := range events.All() {
		if e.Revokes != "" {
			gone[e.Revokes], settled[e.Revokes] = true, true
		}
		if e.Replaces != "" && (!e.Waiting || approved[e.ID]) {
			gone[e.Replaces] = true
		}
	}
	for _, e := range events.All() {
		if e.Revokes != "" || e.Approves != "" || Ended(e, now) {
			continue
		}
		if (!e.Waiting || approved[e.ID]) && !gone[e.ID] {
			active = append(active, e)
		}
		if e.Waiting && !settled[e.ID] {
			waiting = append(waiting, e)
		}
	}
	return
}

var scopeRank = map[string]int{"all": 1, "os": 2, "group": 3, "image": 4, "selection": 5, "host": 5}

type ruling struct {
	*Event
	state, ceiling, exact int
	doubtful              bool            // said fixed too long ago without the scanner confirming it
	alone                 bool            // said fixed by one person, where decisions need approval
	overtaken             bool            // a risk that was accepted without knowing that it is exploited
	withoutFix            map[string]bool // where an accepted risk had no known fix, see Event.WithoutFix
	checked               time.Time
	after                 []*ruling // newer ones that counted instead and have ended, see supersede
}

// holds tells whether a decision still counts for a finding that is lost like this, or not at all.
func (r *ruling) holds(l *Loss) bool {
	return r.state != stateGone || l != nil && l.Known().Before(r.checked) && !l.SeenSince(r.checked)
}

// unsure tells whether nobody believes any more that a finding is fixed as somebody said. The scanner has some days to
// confirm it. When none reports it any more, none can: then it counts, unless the list of programs has shown the flaw since. But
// it says nothing about a program that came back after it. Where decisions need approval, it does not come back for good, see
// supersede, nor does one person close alone what nobody can check.
func (r *ruling) unsure(l *Loss, h *Host, level int, half bool) bool {
	if r.state != stateFixed || l == nil {
		return r.doubtful
	}
	if l.Waiting != nil && r.checked.Before(l.Waiting.Back) {
		return true
	}
	return r.doubtful && (l.SeenSince(r.checked) || r.alone && !r.checked.Before(l.Known()) || r.superseded(h, level, half))
}

// matches is less strict for a host that is named in the decision: it can have come to Wazuh after that.
func (r *ruling) matches(h *Host) bool {
	return Matches(h, r.Scope, r.Value) || !r.Future && h.called(r.Scope, r.Value) || r.Scope == "host" && slices.Contains(r.Also, h.ID)
}

// knew tells whether whoever decided could see each agent that has the finding on its host. When a second server knows a
// machine with the same name and address, that is probably the same one, but nobody has said so in the decision. Rules for
// all hosts, a group or a system are about hosts that come later, too.
func (r *ruling) knew(owners []string, h *Host) bool {
	if r.Future && r.Scope != "host" {
		return true
	}
	return !slices.ContainsFunc(owners, func(own string) bool {
		return own != h.ID && own != r.Value && !slices.Contains(r.Hosts, own) && !slices.Contains(r.Also, own)
	})
}

// Matches tells whether a host is in the scope of a decision. For selected hosts the list of the decision counts. What
// reports say about a host counts only while Wazuh does not know it: otherwise a report could bring a host under a rule.
func Matches(h *Host, scope, value string) bool {
	if h.By&ByWazuh == 0 && h.Also != nil && h.Also.Apart && (scope == "group" || scope == "os") {
		// What only one of them says would bring what the other one has found under a rule that is not for it.
		all := h.Also.Groups
		if scope == "os" {
			all = h.Also.OSes
		}
		return len(all) == 1 && all[0] == value
	}
	switch scope {
	case "all", "selection":
		return true
	case "host":
		return h.ID == value
	case "image": // any version of it
		return h.Image != nil && h.Image.Name == value
	case "group":
		if h.Group == value {
			return true
		}
	case "os":
		if h.system() == value {
			return true
		}
	}
	return h.By&ByWazuh == 0 && h.called(scope, value)
}

// system is the operating system that rules go by.
func (h *Host) system() string {
	if h.Also != nil && h.Also.OS != "" && h.By&ByWazuh == 0 {
		return h.Also.OS
	}
	return h.OS
}

// called tells whether a report gives a host this group or operating system.
func (h *Host) called(scope, value string) bool {
	return h.Also != nil && (scope == "group" && slices.Contains(h.Also.Groups, value) || scope == "os" && slices.Contains(h.Also.OSes, value))
}

// ScopeRank orders scopes: a smaller scope has a higher rank and wins.
func ScopeRank(scope string) int { return scopeRank[scope] }

// covers is about a finding of a level. Half tells that one of its scanners has no severity for it, see Inventory.Half.
func (r *ruling) covers(level int, half bool) bool {
	if half && !r.Halves() {
		return false
	}
	if r.exact >= 0 {
		return level == r.exact
	}
	return Covers(level, r.ceiling, r.Unrated)
}

// Half tells whether one scanner rates the finding at a position, and another one reports it without a severity.
func (inv *Inventory) Half(p int) bool { return inv.half[p] }

// Halves tells whether a decision covers findings that only a part of their scanners rates. A rule up to a severity does not:
// a report of one scanner would close what another one found and nobody could judge. It does when somebody saw one while
// deciding. Without a rule, the hosts are named, so somebody saw them all.
func (e *Event) Halves() bool {
	return !e.Future || e.Half || e.Unrated || cmp.Or(e.MaxSeverity, e.Severity) == Levels[critical]
}

// Covers tells whether a decision up to a severity is about a finding of a level. One without a severity can turn out to
// be of any: a scanner can take the severity back while the CVE is looked at again. So it needs a decision about
// everything, or about exactly such findings.
func Covers(level, ceiling int, unrated bool) bool {
	if level == 0 {
		return ceiling == 0 || ceiling == critical || unrated
	}
	return level <= ceiling
}

// rulings are the decisions on one CVE in order of precedence: the smaller scope, then fixed hosts before a rule for
// future ones, then the newest.
type rulings struct {
	order  []*ruling
	byHost map[string][]int
	rules  []int
}

func (rs *rulings) pick(h *Host, fits func(*ruling) bool) *ruling {
	best := -1
	for _, k := range rs.byHost[h.ID] {
		if fits(rs.order[k]) {
			best = k
			break
		}
	}
	for _, k := range rs.rules {
		if best >= 0 && k > best {
			break
		}
		if fits(rs.order[k]) {
			best = k
			break
		}
	}
	if best < 0 {
		return nil
	}
	return rs.order[best]
}

func arrange(events History, active []*Event, o Options) (by map[string]*rulings, until time.Time) {
	// An edit keeps the place of the decision it replaces; an approved decision counts from its approval.
	type spot struct {
		at   int
		edit bool
	}
	place := map[string]spot{}
	for i, e := range events.All() {
		if e.Approves != "" {
			if !place[e.Approves].edit {
				place[e.Approves] = spot{at: i}
			}
		} else if before, ok := place[e.Replaces]; ok && e.Replaces != "" {
			place[e.ID] = spot{before.at, true}
		} else {
			place[e.ID] = spot{at: i}
		}
	}
	sorted := slices.Clone(active)
	slices.SortStableFunc(sorted, func(a, b *Event) int { return place[b.ID].at - place[a.ID].at })
	by = map[string]*rulings{}
	for _, e := range sorted {
		rs := by[e.CVE]
		if rs == nil {
			rs = &rulings{byHost: map[string][]int{}}
			by[e.CVE] = rs
		}
		r := &ruling{Event: e, state: slices.Index(States, e.State), exact: -1, ceiling: slices.Index(Levels, e.MaxSeverity)}
		r.overtaken = r.state == stateAccepted && o.Overtaken(e)
		if r.state == stateAccepted && len(e.WithoutFix) > 0 {
			r.withoutFix = make(map[string]bool, len(e.WithoutFix))
			for _, id := range e.WithoutFix {
				r.withoutFix[id] = true
			}
		}
		if e.MaxSeverity == "" {
			r.exact = slices.Index(Levels, e.Severity)
		}
		if r.state == stateGone {
			var ok bool
			if r.checked, ok = instant(e.FixedAt); !ok {
				r.checked, _ = instant(e.At)
			}
		}
		if r.state == stateFixed {
			since, ok := instant(e.FixedAt)
			if !ok {
				since, _ = instant(e.At)
			}
			r.checked, r.alone = since, o.Approval && !e.Waiting
			end := since.Add(o.VerifyAfter)
			if r.doubtful = o.Now.After(end); !r.doubtful && (until.IsZero() || end.Before(until)) {
				until = end
			}
		}
		rs.order = append(rs.order, r)
	}
	for _, rs := range by {
		slices.SortStableFunc(rs.order, func(a, b *ruling) int {
			if d := scopeRank[b.Scope] - scopeRank[a.Scope]; d != 0 {
				return d
			}
			if a.Future != b.Future {
				if a.Future {
					return 1
				}
				return -1
			}
			return 0
		})
		for k, r := range rs.order {
			if r.Future {
				rs.rules = append(rs.rules, k)
				continue
			}
			for _, id := range slices.Concat(r.Hosts, r.Also) {
				rs.byHost[id] = append(rs.byHost[id], k)
			}
		}
	}
	o.supersede(events, active, by)
	return by, until
}

// Summarize applies the decisions to every finding and counts what is left to do.
func Summarize(inv *Inventory, events History, o Options) *Summary {
	s := &Summary{}
	s.Active, s.Waiting = Active(events, o.Now)
	decided, until := arrange(events, s.Active, o)
	s.Until = until
	alone := func(cve string, host *Host) bool {
		rs := decided[cve]
		return rs != nil && rs.pick(host, func(r *ruling) bool { return r.matches(host) }) != nil
	}
	s.count(inv, o, alone, func(i int) func(p uint32, level int) outcome {
		rs := decided[inv.CVEs[i].ID]
		if rs == nil {
			return nil
		}
		return func(p uint32, level int) outcome {
			host := &inv.Hosts[inv.On[p]]
			return rs.judge(host, level, inv.half[int(p)], inv.lost[int(p)], inv.Owners(inv.CVEs[i].ID, host.ID), func() bool { return o.Fixable != nil && o.Fixable(int(p)) })
		}
	})
	return s
}

// Decided applies only the single decisions, as they were at o.Now, to findings of a CVE that are there or were. It gives nil for
// a CVE without one in force. P is the position of a finding, or -1 for one that is not there any more.
func Decided(inv *Inventory, events History, o Options) func(cve string) func(host, level, p int) *Event {
	active, _ := Active(events, o.Now)
	decided, _ := arrange(events, active, o)
	return func(cve string) func(host, level, p int) *Event {
		rs := decided[cve]
		if rs == nil {
			return nil
		}
		return func(n, level, p int) *Event {
			host := &inv.Hosts[n]
			return rs.judge(host, level, inv.half[p], inv.lost[p], inv.Owners(cve, host.ID), func() bool { return o.Fixable != nil && p >= 0 && o.Fixable(p) }).applied
		}
	}
}

// outcome is what the decisions say about a finding.
type outcome struct {
	applied, doubt *Event // the one in force, and one that said it was fixed although it is still reported
	instead        gap
}

// gap is why a decision that is there does not count.
type gap uint8

const (
	isSuperseded gap = iota + 1
	isOvertaken
	isRepairable
	isRaised
	isPassed // a decision is about it that does not count for another reason
)

// judge finds the decision that counts for a finding. Owners are those of Inventory.Owners. Fixable tells whether a fix for it is known.
func (rs *rulings) judge(host *Host, level int, half bool, lost *Loss, owners []string, fixable func() bool) (v outcome) {
	about := func(r *ruling) bool {
		return r.covers(level, half) && r.holds(lost) && r.matches(host) && r.knew(owners, host)
	}
	over := func(r *ruling) bool { return r.state != stateFixed && r.superseded(host, level, half) } // the others run out, see unsure
	old := func(r *ruling) bool { return about(r) && over(r) }
	repairable := func(r *ruling) bool { return (r.withoutFix[NoFixAnywhere] || r.withoutFix[host.ID]) && fixable() }
	fits := func(r *ruling) bool { return !r.overtaken && about(r) && !over(r) && !repairable(r) }
	r := rs.pick(host, fits)
	if r == nil && rs.pick(host, old) != nil {
		v.instead = isSuperseded
	} else if r == nil && rs.pick(host, func(r *ruling) bool { return r.overtaken && about(r) }) != nil {
		v.instead = isOvertaken
	} else if r == nil && rs.pick(host, about) != nil {
		v.instead = isRepairable
	} else if r == nil && rs.pick(host, func(r *ruling) bool { return r.holds(lost) && r.matches(host) && r.knew(owners, host) }) != nil {
		// A decision is there, but a scanner rates the finding higher since, or not at all any more.
		v.instead = isRaised
	} else if r == nil && rs.pick(host, func(r *ruling) bool { return r.matches(host) }) != nil {
		v.instead = isPassed
	}
	if r != nil && r.unsure(lost, host, level, half) {
		v.doubt = r.Event
		r = rs.pick(host, func(r *ruling) bool { return fits(r) && !r.unsure(lost, host, level, half) })
	}
	if r != nil {
		v.applied = r.Event
	}
	return v
}

// Part is the summary for a part of the inventory. What counts for a finding is what counts for it in the whole: decisions
// about other hosts can have a say in that, and somebody who sees only the part must not see it closed while it is open.
// Events is the history of the part. It fails when that has not all decisions that count.
func (s *Summary) Part(whole, part *Inventory, from *Origin, events History, o Options, stand func(e *Event, cve string) string) (*Summary, error) {
	out, own, missing := &Summary{Until: s.Until}, map[string]*Event{}, false
	out.Active, out.Waiting = Active(events, o.Now)
	for _, e := range events.All() {
		own[e.ID] = e
	}
	mine := func(e *Event) *Event {
		if e == nil {
			return nil
		}
		missing = missing || own[e.ID] == nil
		return own[e.ID]
	}
	// A decision for many findings is not in the history of the part: what stands for it there is, one for each CVE.
	standing := func(e *Event, cve string) *Event {
		if e == nil || e.Scope != ManyScope {
			return mine(e)
		}
		x := own[stand(e, cve)]
		missing = missing || x == nil
		return x
	}
	out.count(part, o, nil, func(i int) func(p uint32, level int) outcome {
		cve := int(from.CVEs[i])
		applied := s.Applied[cve]
		if applied == nil {
			return nil
		}
		gaps, doubts := map[uint32]gap{}, map[uint32]*Event{}
		for kind, list := range map[gap][]uint32{isSuperseded: s.Superseded[cve], isOvertaken: s.Overtaken[cve], isRepairable: s.Repairable[cve], isRaised: s.Raised[cve], isPassed: s.Passed[cve]} {
			for _, n := range list {
				gaps[n] = kind
			}
		}
		for k, n := range s.Unconfirmed[cve] {
			doubts[n] = s.doubts[cve][k]
		}
		return func(p uint32, _ int) outcome {
			at := from.Findings[p]
			n := whole.On[at]
			return outcome{standing(applied[at-whole.First[cve]], whole.CVEs[cve].ID), mine(doubts[n]), gaps[n]}
		}
	})
	if missing {
		return nil, errors.New("a decision that counts for some hosts is not in their history")
	}
	return out, nil
}

// count goes through all findings. Rulings returns for a CVE what the decisions say about the finding at a position, or nil
// when there are none.
func (s *Summary) count(inv *Inventory, o Options, alone func(cve string, host *Host) bool, rulings func(cve int) func(p uint32, level int) outcome) {
	s.Passed = map[int][]uint32{}
	s.ByEvent, s.Applied, s.Unconfirmed, s.Raised, s.Overtaken, s.Repairable, s.Superseded, s.doubts = map[string]*EventSum{}, map[int][]*Event{}, map[int][]uint32{}, map[int][]uint32{}, map[int][]uint32{}, map[int][]uint32{}, map[int][]uint32{}, map[int][]*Event{}
	today := int(o.Now.Unix() / 86400)
	important := make([]bool, len(inv.Hosts))
	s.Hosts = make([]HostSum, len(inv.Hosts))
	own := make([]*Deadlines, len(inv.Hosts))
	for n := range inv.Hosts {
		important[n], own[n] = o.Important[inv.Hosts[n].ID], o.Own[inv.Hosts[n].ID]
		s.Hosts[n].N = n
	}
	stat := func(e *Event) *EventSum {
		st := s.ByEvent[e.ID]
		if st == nil {
			st = &EventSum{Due: Never}
			s.ByEvent[e.ID] = st
		}
		return st
	}
	s.Rows = make([]Row, 0, len(inv.CVEs))
	held := o.Held
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		judge := rulings(i)
		row, waiting := Row{CVE: i, Due: Never, Exploited: o.Exploited[c.ID]}, Row{CVE: i, Due: Never, Exploited: o.Exploited[c.ID]}
		var allowed [2][5]int
		for level := range allowed[0] {
			allowed[0][level] = o.Deadlines.Allowed(level, row.Exploited, false)
			allowed[1][level] = o.Deadlines.Allowed(level, row.Exploited, true)
		}
		rated := o.Rated[c.ID]
		first, end := inv.First[i], inv.First[i+1]
		var applied []*Event
		if judge != nil || len(held) > 0 && held[0].P < end {
			applied = make([]*Event, end-first)
			s.Applied[i] = applied
		}
		for p := first; p < end; p++ {
			n, code := inv.On[p], int(inv.Code[p])
			h, level, state := &s.Hosts[n], code>>7, 0
			var st *EventSum
			if judge != nil {
				v := judge(p, level)
				switch v.instead {
				case isSuperseded:
					s.Superseded[i] = append(s.Superseded[i], n)
				case isOvertaken:
					s.Overtaken[i] = append(s.Overtaken[i], n)
				case isRepairable:
					s.Repairable[i] = append(s.Repairable[i], n)
				case isRaised:
					s.Raised[i] = append(s.Raised[i], n)
				case isPassed:
					s.Passed[i] = append(s.Passed[i], n)
				}
				if v.doubt != nil {
					s.Unconfirmed[i] = append(s.Unconfirmed[i], n)
					s.doubts[i] = append(s.doubts[i], v.doubt)
					stat(v.doubt).Unconfirmed++
				}
				if v.applied != nil {
					applied[p-first], state, st = v.applied, slices.Index(States, v.applied.State), stat(v.applied)
					st.Covered++
				}
			}
			for len(held) > 0 && held[0].P <= p {
				x := held[0]
				if held = held[1:]; x.P < p || applied[p-first] != nil && applied[p-first].Scope == ManyScope {
					continue
				}
				// What somebody decided on it alone counts, also when that has lost its hold: the big decision must not catch what the
				// small one let go.
				if alone(c.ID, &inv.Hosts[n]) {
					s.Overruled = append(s.Overruled, x)
					continue
				}
				applied[p-first], state, st = x.By, stateAccepted, stat(x.By)
				st.Covered++
			}
			if state <= LastOpen {
				share := 0
				if important[n] {
					share = 1
				}
				days := allowed[share][level]
				if d := own[n]; d != nil {
					days = d.Allowed(level, row.Exploited, important[n])
				}
				if rated != nil {
					if up := int(rated[inv.Hosts[n].ID]); up > level {
						days = min(days, o.Allowed(inv.Hosts[n].ID, up, row.Exploited))
					}
				}
				until := int(inv.Seen[p]) + days
				late := until < today
				h.Open++
				s.OpenBy[level]++
				row.Due = min(row.Due, until)
				if st != nil {
					st.Due = min(st.Due, until)
				}
				if state == 0 {
					waiting.Due = min(waiting.Due, until)
					if late {
						waiting.Overdue++
					}
				}
				if late {
					row.Overdue++
					h.Overdue++
					s.OverdueBy[level]++
					if row.Exploited {
						s.ExploitedOverdue++
					}
					if st != nil {
						st.Overdue++
					}
				}
			}
			row.StatusMask |= 1 << state
			row.Mask |= 1 << level
			s.Totals[state]++
			s.ByStatus[state][level]++
			s.BySeverity[level]++
			h.Total++
			row.Top = max(row.Top, code)
			h.Top = max(h.Top, code)
			if state == 0 {
				waiting.Top = max(waiting.Top, code)
				row.Pending++
				h.Pending++
				if level == critical {
					row.Critical++
					h.Critical++
					if important[n] {
						row.ImportantCritical++
					}
				}
			}
		}
		row.Total = int(end - first)
		row.PendingTop, row.PendingDue, row.PendingOverdue = waiting.Top, waiting.Due, waiting.Overdue
		s.Rows = append(s.Rows, row)
		if row.Pending > 0 {
			q := row
			q.Top, q.Total, q.Due, q.Overdue, q.AllHosts = waiting.Top, row.Pending, waiting.Due, waiting.Overdue, row.Total
			s.Queue = append(s.Queue, q)
		}
	}
	byPriority := func(a, b Row) int { return Priority(inv, a, b) }
	slices.SortFunc(s.Rows, byPriority)
	slices.SortFunc(s.Queue, byPriority)
	slices.SortFunc(s.Hosts, func(a, b HostSum) int {
		return cmp.Or(b.Critical-a.Critical, b.Pending-a.Pending, CompareText(inv.Hosts[a.N].Name, inv.Hosts[b.N].Name))
	})
}

// Priority orders CVEs by urgency: exploited ones that await review come first, then critical findings on important hosts, then the most critical ones.
func Priority(inv *Inventory, a, b Row) int {
	urgent := func(r Row) int {
		if r.Exploited && r.Pending > 0 {
			return 1
		}
		return 0
	}
	return cmp.Or(urgent(b)-urgent(a), b.ImportantCritical-a.ImportantCritical, b.Critical-a.Critical, b.Top-a.Top, b.Pending-a.Pending, strings.Compare(inv.CVEs[a.CVE].ID, inv.CVEs[b.CVE].ID))
}

// Doubt returns the decision that said a finding was fixed although the scanner still reports it.
func (s *Summary) Doubt(cve, host int) *Event {
	if k := slices.Index(s.Unconfirmed[cve], uint32(host)); k >= 0 {
		return s.doubts[cve][k]
	}
	return nil
}
