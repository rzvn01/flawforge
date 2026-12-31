package app

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// What happens to a decision for many findings after it was saved, and how it is shown.

func (w *World) set(id string) *triage.Set {
	for _, s := range w.sets {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func (w *World) liveSet(id string) *liveSet {
	for _, l := range w.live {
		if l.ID == id {
			return l
		}
	}
	return nil
}

// eventOf is the set as a single decision looks, with its choice in words.
func (w *World) eventOf(s *triage.Set) *triage.Event {
	e := s.Event()
	if s.Choice != nil {
		e.Value = w.choiceText(s.Choice)
	}
	return e
}

// stillFits is what of a list that waits for approval still qualifies, and why the rest does not. Nothing comes in.
func (w *World) stillFits(l *liveSet) (x *picked, gone map[string][]int) {
	gone = map[string][]int{}
	for why, list := range l.fresh {
		gone[why] = slices.Clone(list)
	}
	x = &picked{choice: *l.Choice, left: map[string]int{}}
	asked, decidedOn, decided, last := w.askedFor(l.Set), w.decidedOn(), func(int) bool { return true }, -1
	var found []setSpot
	for k := range l.list {
		if l.out[k] != 0 || l.at[k] == 0 {
			continue
		}
		i, p := w.Inv.CVE(l.Pairs.CVEs[l.list[k].CVE]), l.at[k]-1
		if i != last {
			last, decided = i, decidedOn(i)
		}
		why := ""
		switch {
		case decided(int(p)):
			why = triage.BackDecided
		case asked(i, int(w.Inv.On[p]), p):
			why = triage.BackAsked
		case w.Inv.Lost(int(p)) != nil:
			why = triage.BackLost
		}
		if why != "" {
			gone[why] = append(gone[why], k)
			continue
		}
		found = append(found, setSpot{i, p})
	}
	// A host that is not there has nothing that anybody could look at.
	for k := range l.list {
		if l.out[k] == 0 && l.at[k] == 0 {
			gone[triage.BackGone] = append(gone[triage.BackGone], k)
		}
	}
	w.arrange(x, found)
	return x, gone
}

// ApproveMany puts a set of a colleague in force, without what does not qualify any more. The approver has seen what is left.
func (w *World) ApproveMany(id, fingerprint string, u *User) (*triage.SetEntry, error) {
	s, l := w.set(id), w.liveSet(id)
	if s == nil {
		return nil, fail(notFound, "There is no such decision")
	}
	if l == nil || !s.Asks(w.rules.Now) {
		return nil, fail(conflict, "Already approved, rejected or expired. Refresh first.")
	}
	if s.Actor == u.Actor {
		return nil, fail(denied, "You cannot approve your own decision. Ask a colleague.")
	}
	if !w.mayApprove(u, l.event) {
		return nil, fail(denied, "Only an administrator can approve decisions")
	}
	if err := w.listsKnown(); err != nil {
		return nil, err
	}
	if w.older(s) {
		return nil, fail(conflict, "This server has not read yet what the decision was made with. Nothing was approved. Try again in a minute.")
	}
	x, gone := w.stillFits(l)
	if len(x.list) == 0 {
		return nil, fail(conflict, "Nothing of this list qualifies any more, so there is nothing to approve. Reject it.")
	}
	if fingerprint != x.fingerprint(s.Expires) {
		return nil, fail(conflict, "What this decision would accept has changed since you looked at it. Nothing was approved. Look at the new list first.")
	}
	all := &liveSet{fresh: gone}
	return &triage.SetEntry{ID: newID(), Kind: triage.SetApproved, Set: s.ID, At: w.Now().UTC().Format(timeText), Actor: u.Actor, Name: u.Name, Back: all.backs(), Pairs: &x.pairs}, nil
}

// EndMany revokes a set, or rejects or withdraws one that waits. With undo, it takes back what the same person saved in the last
// ten minutes. What of it is still there awaits review then.
func (w *World) EndMany(id, reason string, undo bool, u *User) (*triage.SetEntry, error) {
	s := w.set(id)
	switch {
	case s == nil:
		return nil, fail(notFound, "There is no such decision")
	case s.Over(w.rules.Now):
		return nil, changed
	case length(reason) > 1000:
		return nil, fail(bad, "Notes can be up to 1,000 characters")
	}
	e := &triage.SetEntry{ID: newID(), Kind: triage.SetEnded, Set: s.ID, At: w.Now().UTC().Format(timeText), Actor: u.Actor, Name: u.Name, Reason: strings.TrimSpace(reason), State: "Revoked"}
	if s.Asks(w.rules.Now) {
		if e.State = "Rejected"; s.Actor == u.Actor {
			e.State = "Withdrawn"
		}
	}
	if undo {
		if at, err := time.Parse(time.RFC3339, s.At); err != nil || s.Actor != u.Actor || w.Now().Sub(at) >= undoTime {
			return nil, fail(conflict, "This can no longer be undone. Revoke the decision instead.")
		}
		e.State = "Undone"
	}
	return e, nil
}

// backWords say why findings are not in force under a set any more.
var backWords = map[string]string{
	triage.BackGone: "no longer reported", triage.BackMachine: "their host has another name now", triage.BackBuild: "their image was built again", triage.BackMoved: "their host moved out of what was chosen",
	triage.BackPackage: "they count for another package, or for one more", triage.BackAnew: "they were found again later", triage.BackHigher: "they are rated higher", triage.BackUnrated: "their rating was taken back", triage.BackExploited: "they are known to be exploited",
	triage.BackLikely: "they are likely to be exploited soon", triage.BackFix: "a fix is known", triage.BackDecided: "someone decided on them alone", triage.BackAsked: "a decision on them alone waits for approval", triage.BackLost: "no scanner reports them any more, and nothing proves a fix",
	triage.BackServer: "their Wazuh server was removed from the settings", triage.BackOther: "another Wazuh server has them on the same host since",
	triage.BackUnknown: "for a reason that this version does not know",
}

// BackCount says how many findings a set does not hold any more, for one reason.
type BackCount struct {
	Why   string `json:"why" about:"gone (no longer reported), machine (the ID belongs to a host with another name), build (of the image), moved (the host, out of what was chosen), package, anew (found again later), higher, unrated, exploited, likely, fix (known now), decided (alone), asked (a decision alone waits), lost (nobody reports it any more, without proof of a fix), server (its Wazuh server was removed), other (another Wazuh server has it on the same host since), unknown."`
	Text  string `json:"text"`
	Count int    `json:"count"`
	At    string `json:"at,omitempty" about:"When it was noted last."`
}

// Ending says how a set ended.
type Ending struct {
	How    string `json:"how" about:"revoked, rejected, withdrawn, undone, expired, expired-without-approval, or unreadable."`
	At     string `json:"at,omitempty"`
	Name   string `json:"name,omitempty"`
	Actor  string `json:"actor,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// ManySet is a decision for many findings as the pages show it.
type ManySet struct {
	ID         string        `json:"id"`
	Choice     triage.Choice `json:"choice"`
	Text       string        `json:"text" about:"The choice in words."`
	State      string        `json:"state" about:"active, waiting (for approval) or ended."`
	Reason     string        `json:"reason"`
	Owner      string        `json:"owner"`
	OwnerGroup string        `json:"ownerGroup,omitempty"`
	Actor      string        `json:"actor"`
	Name       string        `json:"name"`
	At         string        `json:"at"`
	Expires    string        `json:"expires"`
	Again      string        `json:"again,omitempty" about:"The decision that this one goes on from."`
	Count      int           `json:"count" about:"Findings on the list when it was saved."`
	CVEs       int           `json:"cves"`
	Hosts      int           `json:"hosts"`
	Levels     [5]int        `json:"bySeverity"`
	Holds      int           `json:"holds" about:"How many of them are accepted now. For one that waits: how many it would accept."`
	Away       int           `json:"away" about:"How many are on hosts that are not there now."`
	Back       []BackCount   `json:"back" about:"What it no longer covers. That is for good."`
	Approval   *Approval     `json:"approval,omitempty"`
	Ended      *Ending       `json:"ended,omitempty"`
	Own        bool          `json:"own"`
	Undo       bool          `json:"undo" about:"You can still undo it."`
	MayApprove bool          `json:"mayApprove"`
	SamePerson bool          `json:"samePerson,omitempty" about:"You and the person who asks have the same name."`

	Today *ManyPreview `json:"today,omitempty" about:"For one that waits, when it is asked for alone: what approving it would accept. Approving needs its fingerprint."`
	New   *int         `json:"new,omitempty" about:"For one in force, when it is asked for alone: how many other findings fit the same choice now. They await review."`
}

// ManySets lists all of them, the newest first.
func (w *World) ManySets(u *User) []ManySet {
	out := []ManySet{}
	for _, s := range slices.Backward(w.sets) {
		out = append(out, w.setView(s, u))
	}
	return out
}

// OneManySet returns one with what needs a look at all findings, or nil.
func (w *World) OneManySet(id string, u *User) *ManySet {
	s := w.set(id)
	if s == nil {
		return nil
	}
	out := w.setView(s, u)
	l := w.liveSet(id)
	switch {
	case l == nil:
	case out.State == "waiting":
		x, _ := w.stillFits(l)
		out.Today = w.previewOf(x, s.Expires)
	case w.listsKnown() == nil:
		if x, err := w.pick(s.Choice); err == nil {
			n := len(x.list)
			out.New = &n
		}
	}
	return &out
}

func (w *World) setView(s *triage.Set, u *User) ManySet {
	now := w.rules.Now
	out := ManySet{ID: s.ID, State: "ended", Reason: s.Reason, Owner: s.Owner, OwnerGroup: s.OwnerGroup, Actor: s.Actor, Name: s.Name, At: s.At, Expires: s.Expires, Again: s.Again, Count: s.Count, CVEs: s.CVEs, Hosts: s.Hosts, Levels: s.Levels, Back: w.backsOf(s), Own: s.Actor == u.Actor}
	if s.Choice != nil {
		out.Choice, out.Text = *s.Choice, w.choiceText(s.Choice)
	}
	if a := s.Approval; a != nil {
		out.Approval = &Approval{a.Actor, a.Name, a.At, a.SamePerson || sameName(&triage.Event{Actor: a.Actor, Name: a.Name}, &triage.Event{Actor: s.Actor, Name: s.Name})}
	}
	l := w.liveSet(s.ID)
	if l == nil {
		out.Ended = w.endOf(s)
		return out
	}
	out.State, out.Holds, out.Away = "active", l.holds, l.away
	if at, err := time.Parse(time.RFC3339, s.At); err == nil {
		out.Undo = out.Own && w.Now().Sub(at) < undoTime
	}
	if s.Asks(now) {
		out.State, out.MayApprove = "waiting", w.mayApprove(u, l.event)
		out.SamePerson = out.MayApprove && sameName(&triage.Event{Actor: u.Actor, Name: u.Name}, l.event)
	}
	return out
}

func (w *World) endOf(s *triage.Set) *Ending {
	if e := s.Ending; e != nil {
		return &Ending{strings.ToLower(e.State), e.At, e.Name, e.Actor, e.Reason}
	}
	end, err := time.Parse(time.DateOnly, s.Expires)
	switch {
	case err != nil || end.After(w.rules.Now):
		return &Ending{How: "unreadable"}
	case s.Waiting && s.Approval == nil:
		return &Ending{How: "expired-without-approval", At: s.Expires}
	}
	return &Ending{How: "expired", At: s.Expires}
}

func (w *World) backsOf(s *triage.Set) []BackCount {
	count, at := map[string]int{}, map[string]string{}
	out := []BackCount{}
	l := w.liveSet(s.ID)
	fates, when, err := s.Fates()
	if err != nil {
		return out // its state says that it cannot be read
	}
	for k, n := range fates {
		if l != nil {
			n = l.fate(k)
		}
		if n > 0 {
			why := triage.Backs[n-1]
			count[why]++
			at[why] = max(at[why], when[k])
		}
	}
	for _, why := range triage.Backs {
		if count[why] > 0 {
			out = append(out, BackCount{why, backWords[why], count[why], at[why]})
		}
	}
	return out
}

// SetTable is the file of a set: each finding as it was then, and what became of it. It needs nothing of the inventory, so it is
// there also when the hosts are gone.
func (w *World) SetTable(id string) ([][]string, error) {
	s := w.set(id)
	if s == nil {
		return nil, fail(notFound, "There is no such decision")
	}
	list, err := s.Pairs.List()
	if err != nil {
		return nil, err
	}
	fates, when, err := s.Fates()
	if err != nil || len(fates) != len(list) {
		return nil, fail(conflict, "This decision cannot be read, so it holds for nothing")
	}
	what := make([]string, len(list))
	l, rest, at := w.liveSet(id), "", ""
	for k, n := range fates {
		if l != nil {
			n = l.fate(k)
		}
		if n > 0 {
			if what[k] = "Came back: " + backWords[triage.Backs[n-1]]; triage.Backs[n-1] == triage.BackGone {
				what[k] = "No longer reported"
			} else if triage.Backs[n-1] == triage.BackServer {
				what[k] = "Gone with its Wazuh server, which was removed. That is no repair"
			}
		}
	}
	shown := map[[2]string]string{} // the severity that the approver saw
	if s.Approval != nil {
		later, err := s.Approval.Pairs.List()
		if err != nil {
			return nil, err
		}
		for _, x := range later {
			shown[[2]string{s.Approval.Pairs.CVEs[x.CVE], s.Approval.Pairs.Hosts[x.Host].ID}] = string(triage.Levels[x.Level])
		}
	}
	if l == nil {
		end := w.endOf(s)
		rest, at = "In force until the decision ended: "+end.How, end.At
		if s.Waiting && s.Approval == nil {
			rest = "Never in force: " + end.How
		}
	}
	out := setTableHead()
	for k := range list {
		if what[k] == "" {
			what[k], when[k] = rest, at
			if l != nil {
				switch {
				case l.at[k] == 0:
					what[k] = "Its host is not there now"
				case s.Asks(w.rules.Now):
					what[k] = "Waits for approval"
				default:
					what[k] = "Accepted"
				}
			}
		}
		out = append(out, setRow(s.Pairs, &list[k], what[k], when[k], shown[[2]string{s.Pairs.CVEs[list[k].CVE], s.Pairs.Hosts[list[k].Host].ID}]))
	}
	return out, nil
}

func setTableHead() [][]string {
	return [][]string{{"CVE", "Host", "Host ID", "Kind", "Group", "Owner team", "Operating system", "Package", "Severity", "No fix known", "What became of it", "When", "Severity at the approval"}}
}

func setRow(p *triage.Pairs, x *triage.Pair, what, when, approved string) []string {
	h := &p.Hosts[x.Host]
	return []string{p.CVEs[x.CVE], h.Name, h.ID, h.Kind, h.Group, h.Team, h.System, strings.Join(p.Names[x.Names], "; "), string(triage.Levels[x.Level]), yes(x.NoFix), what, when, approved}
}

// ChoiceTable is the list of a choice as a file, to read before it is signed.
func (w *World) ChoiceTable(c *triage.Choice) ([][]string, error) {
	if err := w.listsKnown(); err != nil {
		return nil, err
	}
	x, err := w.pick(c)
	if err != nil {
		return nil, err
	}
	out := setTableHead()
	for k := range x.list {
		out = append(out, setRow(&x.pairs, &x.list[k], "", "", ""))
	}
	return out, nil
}

// numbersOf says how large a set is: "41 CVEs on 96 hosts, 1,204 findings".
func numbersOf(s *triage.Set) string {
	return several(s.CVEs, "CVE") + " on " + several(s.Hosts, "host") + ", " + several(s.Count, "finding")
}

// SetEntries are the lines of the audit trail about the sets.
func (w *World) SetEntries() (out []AuditEntry) {
	for _, s := range w.sets {
		if s.Choice == nil {
			continue
		}
		text, later := w.choiceText(s.Choice)+": "+numbersOf(s), ""
		if a := s.Approval; a != nil {
			later = "approved " + a.At
		}
		if e := s.Ending; e != nil {
			later = strings.TrimPrefix(later+", "+strings.ToLower(e.State)+" "+e.At, ", ")
		}
		line := func(e *triage.SetEntry, what, state, note, refers, later string) {
			ends, hosts := "", ""
			if state != "" {
				ends, hosts = s.Expires, number(s.Hosts)
			}
			out = append(out, AuditEntry{e.At, what, cmp.Or(e.Name, e.Actor), e.Actor, "", triage.ManyScope, text, string(s.Choice.Severity), state, "", note, e.Owner, ends, "", hosts, e.ID, refers, later})
		}
		what := "Decided for many"
		if s.Waiting {
			what += ", needs approval"
		}
		line(s.SetEntry, what, string(accepted), s.Reason, s.Again, later)
		for _, e := range s.Backs {
			var words []string
			for _, b := range e.Back {
				words = append(words, thousands(b.Count)+" "+cmp.Or(backWords[b.Why], backWords[triage.BackUnknown]))
			}
			if note := strings.Join(words, "; "); e.Kind == triage.SetApproved {
				line(e, "Not in the approval any more", "", note, s.ID, "")
			} else {
				line(e, "Findings left a decision for many", "", note, s.ID, "")
			}
		}
		if a := s.Approval; a != nil {
			note := ""
			if a.SamePerson {
				note = "Both accounts have the same name or mail address"
			}
			line(a, "Approved", "", note, s.ID, "")
		}
		if e := s.Ending; e != nil {
			line(e, e.State, "", e.Reason, s.ID, "")
		}
	}
	return out
}

// setRulings are the sets in force for VEX documents: one statement for each CVE, with the reason of the set.
func (w *World) setRulings() (out []Ruling) {
	for _, l := range w.live {
		if !l.InForce(w.rules.Now) {
			continue
		}
		at := l.At
		if l.Approval != nil {
			at = l.Approval.At
		}
		last := int32(-1)
		for k := range l.list {
			if l.out[k] != 0 || l.at[k] == 0 {
				continue
			}
			if x := &l.list[k]; x.CVE != last {
				last = x.CVE
				out = append(out, Ruling{CVE: l.Pairs.CVEs[x.CVE], State: string(accepted), Reason: l.Reason, At: at})
			}
			h, r := &w.Inv.Hosts[w.Inv.On[l.at[k]-1]], &out[len(out)-1]
			r.Hosts = append(r.Hosts, HostName{h.ID, h.Name})
		}
	}
	return out
}

// setsAt are the sets that were in force at some moment.
func (w *World) setsAt(t time.Time) (out []*triage.Set) {
	at := t.UTC().Format(timeText)
	for _, s := range w.sets {
		before := *s
		if before.Ending != nil && before.Ending.At > at {
			before.Ending = nil
		}
		if before.Approval != nil && before.Approval.At > at {
			before.Approval = nil
		}
		if s.At <= at && before.InForce(t) {
			out = append(out, s)
		}
	}
	return out
}

// SetFigures is what a list of decisions says about one for many findings.
type SetFigures struct {
	Findings int `json:"findings" about:"On the list when it was saved."`
	CVEs     int `json:"cves"`
	Hosts    int `json:"hosts"`
	Holds    int `json:"holds" about:"Findings that it accepts now, or would accept."`
}

// setDecisions returns the sets that are not over as entries of the lists of decisions.
func (w *World) setDecisions(search string, u *User, asks bool) (rows []Decision) {
	for _, l := range w.live {
		if l.Asks(w.rules.Now) != asks {
			continue
		}
		e := w.eventOf(l.Set)
		if !contains(search, e.Value, e.Owner, e.Reason, string(e.State), e.Actor, e.Name) && !contains(search, l.Pairs.CVEs...) && !slices.ContainsFunc(l.Pairs.Hosts, func(h triage.SetHost) bool { return contains(search, h.Name) }) {
			continue
		}
		on := map[int32]bool{}
		for k := range l.list {
			if l.out[k] == 0 && l.at[k] > 0 {
				on[l.list[k].Host] = true
			}
		}
		covered := len(on)
		view := w.setView(l.Set, u)
		d := Decision{Event: *e, Label: e.Value, Active: !asks, Waiting: asks, Covered: &covered, Approval: view.Approval, Many: &SetFigures{l.Count, l.CVEs, len(l.Pairs.Hosts), l.holds}, Own: view.Own, MayApprove: view.MayApprove}
		d.SamePerson = view.SamePerson
		if !asks {
			d.Overdue, d.Unconfirmed = new(int), new(int)
		}
		rows = append(rows, d)
	}
	return rows
}

// ManyRef names the set that a finding is accepted with.
type ManyRef struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	CVEs     int    `json:"cves" about:"So many CVEs were accepted together."`
	Findings int    `json:"findings"`
}

func (w *World) manyRef(e *triage.Event) *ManyRef {
	if e == nil || e.Scope != triage.ManyScope {
		return nil
	}
	s := w.set(e.ID)
	return &ManyRef{s.ID, w.choiceText(s.Choice), s.CVEs, s.Count}
}

// askedInSets returns who asks to accept findings with a set that waits for approval, by position.
func (w *World) askedInSets() map[uint32]*waitingFor {
	out := map[uint32]*waitingFor{}
	for _, l := range w.live {
		if !l.Asks(w.rules.Now) {
			continue
		}
		about := waitingView(l.event)
		for k, p := range l.at {
			if p > 0 && l.out[k] == 0 {
				out[p-1] = about
			}
		}
	}
	return out
}

// leftSets says in sentences for a message what left the sets since a moment, those of one team or all.
func (w *World) leftSets(since string, mine func(*triage.Event) bool) (out []string, all int) {
	for _, s := range w.sets {
		if s.Choice == nil || s.Waiting && s.Approval == nil || !mine(s.Event()) {
			continue
		}
		count := map[string]int{}
		fates, when, err := s.Fates()
		if err != nil {
			out = append(out, fmt.Sprintf("%q cannot be read, so all of its findings are open", w.choiceText(s.Choice)))
			continue
		}
		for k, n := range fates {
			// What is gone is not open, and what fell out at the approval was never accepted.
			if n > 0 && when[k] > since && triage.Backs[n-1] != triage.BackGone && (s.Approval == nil || when[k] > s.Approval.At) {
				count[triage.Backs[n-1]]++
				all++
			}
		}
		for _, why := range slices.Sorted(maps.Keys(count)) {
			out = append(out, fmt.Sprintf("%s of %q came back: %s", several(count[why], "accepted finding"), w.choiceText(s.Choice), cmp.Or(backWords[why], backWords[triage.BackUnknown])))
		}
	}
	return out, all
}

// setsInForce and liveEvents are the sets among the single decisions, with their choice in words; the second has those too that
// wait for approval.
func (w *World) setsInForce() (out []*triage.Event) {
	for _, l := range w.live {
		if l.InForce(w.rules.Now) {
			out = append(out, w.eventOf(l.Set))
		}
	}
	return
}

func (w *World) liveEvents() (out []*triage.Event) {
	for _, l := range w.live {
		out = append(out, l.event)
	}
	return
}

func (w *World) setsWaiting() (n int) {
	for _, l := range w.live {
		if l.Asks(w.rules.Now) {
			n++
		}
	}
	return
}

// riskedSets are the sets in the report about a time: those in force at its end, and for those made in it made is called.
func (w *World) riskedSets(p *ReportPeriod, s *scope, end time.Time, mine func(*triage.Event) bool, made func(at string)) (out []Risked) {
	now := p.last == w.today()
	// Where the hosts are now, and what it holds there: the number of accepted findings comes from the same moment.
	there := func(x *triage.Set) int {
		on, l := map[int32]bool{}, w.liveSet(x.ID)
		for k := 0; l != nil && k < len(l.list); k++ {
			if l.out[k] == 0 && l.at[k] > 0 && s.holds(int(w.Inv.On[l.at[k]-1])) {
				on[l.list[k].Host] = true
			}
		}
		return len(on)
	}
	on := func(x *triage.Set) bool {
		if s.Kind == allTeams || s.Kind == "team" && mine(x.Event()) || there(x) > 0 {
			return true
		}
		// Of an earlier day, only the places of the day of the signature are known.
		return x.Pairs != nil && slices.ContainsFunc(x.Pairs.Hosts, func(h triage.SetHost) bool {
			return s.Kind == "group" && h.Group == s.ID || s.Kind == "team" && h.Team == s.ID
		})
	}
	for _, x := range w.sets {
		if x.Choice == nil || !on(x) {
			continue
		}
		at := x.At
		if x.Waiting {
			if at = ""; x.Approval != nil {
				at = x.Approval.At
			}
		}
		made(at)
	}
	in := w.setsAt(end.Add(-time.Second))
	if now {
		in = nil // those that count now, also one of this second
		for _, l := range w.live {
			if l.InForce(w.rules.Now) {
				in = append(in, l.Set)
			}
		}
	}
	for _, x := range in {
		if x.Choice == nil || !on(x) {
			continue
		}
		e := w.eventOf(x)
		r := Risked{Pkg: x.Choice.Package, Severity: x.Choice.Severity, Applies: e.Value, Hosts: x.Hosts, Expires: x.Expires, Owner: cmp.Or(x.Owner, w.Settings.Owners[x.OwnerGroup]), By: w.decidedBy(e), Many: w.manyRef(e)}
		if now {
			if r.Hosts = there(x); r.Hosts == 0 && !(s.Kind == "team" && mine(x.Event())) && s.Kind != allTeams {
				continue // nothing of it is here now
			}
		}
		out = append(out, r)
	}
	return out
}

// setClosings are the sets as the evidence has decisions.
func (w *World) setClosings() (out []closing) {
	as := func(e *triage.SetEntry) *triage.Event {
		if e == nil {
			return nil
		}
		return &triage.Event{ID: e.ID, Actor: e.Actor, Name: e.Name, At: e.At, Reason: e.Reason, State: triage.State(e.State), Revokes: e.Set, SamePerson: e.SamePerson}
	}
	for _, s := range w.sets {
		if s.Choice == nil {
			continue
		}
		c := closing{Event: w.eventOf(s), approval: as(s.Approval), ending: as(s.Ending), start: s.At, many: s}
		if c.ending != nil {
			c.ending.Rejected = s.Waiting && s.Approval == nil
		}
		out = append(out, c)
	}
	return out
}

// setPairs writes the findings that a set named, and which of them it covers now.
func (x *evidence) setPairs(s *sheet, set *triage.Set) {
	list, err := set.Pairs.List()
	if err != nil { // it holds for nothing, and nobody may take the missing lines for an empty decision
		s.row(set.ID, "", "The findings of this decision cannot be read", "", "", "", "")
		return
	}
	l := x.w.liveSet(set.ID)
	for k := range list {
		h, cve := &set.Pairs.Hosts[list[k].Host], set.Pairs.CVEs[list[k].CVE]
		if !x.may(h.ID) {
			continue
		}
		history := h.ID
		if n := x.w.Inv.Exactly(h.ID); n >= 0 {
			history = historyID(&x.w.Inv.Hosts[n])
		}
		s.row(set.ID, key(cve, history), cve, h.ID, h.Name, "yes", yes(l != nil && l.InForce(x.w.rules.Now) && l.out[k] == 0 && l.at[k] > 0))
	}
}
