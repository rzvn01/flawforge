package app

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A number of the report can move without any work: somebody accepts findings, or gives them more time. The report, its
// file and the weekly message say so in the same words, beside the number.

const accepted triage.State = "Risk accepted"

// Parts lead from the open findings at the start of a period to those at its end, with their signs: their sum is the
// difference.
type Parts struct {
	New        int `json:"new"`
	Reopened   int `json:"reopened"`
	Fixed      int `json:"fixed" about:"0 or less. Only with a proof, and when the finding did not come back in this time."`
	CameBack   int `json:"cameBack" about:"0 or less. What was fixed and then found again in this time. The return is in reopened."`
	Unproven   int `json:"unproven" about:"0 or less. What was recorded as fixed without a record of what was seen."`
	Gone       int `json:"gone" about:"A new version of an image or a program is there without the finding, and nobody lists the package."`
	Unreported int `json:"unreported" about:"No scanner reports it any more, and nothing proves a fix."`
	Accepted   int `json:"accepted" about:"Findings whose risk was accepted in this time, below 0, and those whose acceptance ended, above 0."`
	Decided    int `json:"decided" about:"The same for all other decisions that close a finding."`
	Joined     int `json:"joined" about:"What hosts that joined had before."`
	Left       int `json:"left" about:"What went with hosts that left."`
	Closed     int `json:"closed" about:"What is in the other parts and was not open, because a decision had closed it already: above 0 for what went, below 0 for what came."`
	Other      int `json:"other" about:"What nothing explains."`

	mixed bool // the decisions of that time were not recorded, so they are in Other
}

// Accepted are the findings whose risk is accepted now, whatever the period is.
type Accepted struct {
	Findings  int    `json:"findings"`
	Levels    [5]int `json:"levels"`
	Exploited int    `json:"exploited"`
	// Findings that a decision closes in another way.
	Others int `json:"others" about:"Findings that another decision closes, such as not affected."`
	// Those that somebody accepted after the day that the report compares with.
	New int `json:"new"`
}

// signed writes a part with its sign.
func signed(n int, what string) string {
	switch {
	case n > 0:
		return "+" + thousands(n) + " " + what
	case n < 0:
		return "−" + thousands(-n) + " " + what
	}
	return "0 " + what
}

const closedBefore = "already closed by a decision"

// text names the parts. Those that are 0 say nothing, but for the fixes.
func (p *Parts) text() string {
	out := []string{signed(p.Fixed, "fixed")}
	add := func(n int, less, more string) {
		if n < 0 {
			out = append(out, signed(n, less))
		} else if n > 0 {
			out = append(out, signed(n, more))
		}
	}
	add(p.CameBack, "gone and found again later", "")
	add(p.Unproven, "gone without a record of what was seen", "")
	add(p.Gone, "gone with the new version", "gone with the new version")
	add(p.Accepted, "accepted", "not accepted any more")
	add(p.Decided, "closed by other decisions", "not closed by other decisions any more")
	add(p.Unreported, "no longer reported", "no longer reported")
	add(p.Left, "on hosts that left", "on hosts that left")
	add(p.New, "new", "new")
	add(p.Reopened, "came back", "came back")
	add(p.Joined, "on hosts that joined", "on hosts that joined")
	add(p.Closed, closedBefore, closedBefore)
	rest := "other"
	if p.mixed {
		rest += ", with decisions"
	}
	add(p.Other, rest, rest)
	return strings.Join(out, ", ")
}

// countLost counts what is not there any more without a proof that it was repaired. What was found in the same time is not
// among the new ones, so it does not count here either.
func (m *Management) countLost(ctx context.Context, db *store.Store, span store.Span, begin int) error {
	rows, err := db.LeftIn(ctx, span)
	first := max(m.Period.first, begin+1)
	for _, x := range rows {
		if day, ok := dayNumber(x.Day); ok && x.Days != nil && day-*x.Days >= first {
			continue
		}
		if x.Why == triage.WhyNewVersion {
			m.gone += x.N
		} else {
			m.unreported += x.N
		}
	}
	return err
}

func closed(s *store.Standing) int { return total(&s.Findings) - total(&s.Open) }

// explain finds the parts of the difference in open findings. What was recorded at the ends is nil for a day of which only the
// number of open findings is known.
func (m *Management) explain(ctx context.Context, w *World, db *store.Store, begin int) error {
	x := &m.Open
	if x.Then == nil || x.Now == nil {
		return nil
	}
	change := *x.Now - *x.Then
	if !m.fits(x, begin) {
		if change != 0 {
			m.Why = "why is not known, because the figures of these hosts begin later than the history of the fixes"
		}
		return nil
	}
	all := &m.Balance.All
	p := &Parts{New: all.New, Reopened: all.Reopened, Fixed: -all.Fixed, CameBack: -m.Repairs.CameBack, Unproven: -m.Repairs.Unproven, Gone: -m.gone, Unreported: -m.unreported}
	rest := change - p.New - p.Reopened - p.Fixed - p.CameBack - p.Unproven - p.Gone - p.Unreported
	if m.then != nil && m.now != nil {
		then, _ := dayNumber(*x.ThenDay)
		now, _ := dayNumber(*x.NowDay)
		var err error
		if p.Accepted, p.Decided, err = w.decidedBetween(ctx, db, m.Scope, then, now); err != nil {
			return err
		}
		fewer := closed(m.now) - closed(m.then) // that a decision closes
		rest += fewer
		// What was fixed, left or came while a decision closed it is in its own part, and moved nothing that is open.
		p.Closed = -fewer - p.Accepted - p.Decided
	} else {
		p.mixed = true
	}
	// Hosts that joined and left at most explain what the rest leaves room for.
	p.Joined = max(0, min(m.Hosts.JoinedFindings-m.Balance.OnJoined, rest+m.Hosts.LeftFindings))
	if left := rest - p.Joined; left <= 0 && left >= -m.Hosts.LeftFindings {
		p.Left = left
	} else {
		p.Left = -m.Hosts.LeftFindings
	}
	p.Other = rest - p.Joined - p.Left
	if m.Parts = p; *p != (Parts{mixed: p.mixed}) {
		m.Why = p.text()
	}
	return nil
}

// acceptedNow counts the accepted findings, and those that are accepted only since a day.
func (w *World) acceptedNow(s *scope, after string) (a Accepted) {
	begun, states := map[string]string{}, map[string]triage.State{} // when a decision came into force; an edit does not begin it again
	for _, e := range w.Events.All() {
		states[e.ID] = e.State
		switch {
		case e.Approves != "":
			if at, ok := begun[e.Approves]; !ok || at == "" {
				begun[e.Approves] = e.At
			}
		case e.Revokes != "":
		case e.Replaces != "" && states[e.Replaces] == accepted && begun[e.Replaces] != "":
			begun[e.ID] = begun[e.Replaces]
		case e.Waiting:
			begun[e.ID] = ""
		default:
			begun[e.ID] = e.At
		}
	}
	for _, l := range w.live {
		if begun[l.ID] = l.At; l.Approval != nil {
			begun[l.ID] = l.Approval.At
		}
	}
	for i, applied := range w.Sum.Applied {
		_, exploited := w.Exploited[w.Inv.CVEs[i].ID]
		for k, e := range applied {
			p := int(w.Inv.First[i]) + k
			if e == nil || isOpen(e) || !s.holds(int(w.Inv.On[p])) {
				continue
			}
			if e.State != accepted {
				a.Others++
				continue
			}
			a.Findings++
			a.Levels[w.Inv.Code[p]>>7]++
			if exploited {
				a.Exploited++
			}
			if at := begun[e.ID]; after != "" && len(at) >= 10 && at[:10] > after {
				a.New++
			}
		}
	}
	return
}

// rulesOf finds the rules that were in force at both ends of the report, and the day on which each one changed last between
// them.
func rulesOf(ctx context.Context, conf []Configured, db *store.Store, from, to string) (last, now RuleChange, on map[string]string, err error) {
	last, on = RuleChange{after: conf[0].Settings, now: conf[0].Others}, map[string]string{}
	now = last
	begun := false
	err = EachRule(ctx, conf, db, func(x *RuleChange) {
		if !begun {
			last, begun = RuleChange{after: x.before, now: x.old}, true
			now = last
		}
		if len(x.At) < 10 || x.At[:10] > to {
			return
		}
		now = RuleChange{after: x.after, now: x.now}
		if x.At[:10] <= from {
			last = now
			return
		}
		for _, name := range x.Changed {
			on[name] = x.At[:10]
		}
	})
	return last, now, on, err
}

// changedRules says which rules changed between the ends of the report and move a number of it although nobody did
// anything about a finding. A rule that has the same value at both ends moves nothing.
func (w *World) changedRules(ctx context.Context, db *store.Store, s *scope, from, to string) (out, all []string, err error) {
	if len(w.Configured) == 0 {
		return
	}
	last, now, on, err := rulesOf(ctx, w.Configured, db, from, to)
	if err != nil {
		return nil, nil, err
	}
	before, after := last.after, now.after
	day := func(keys ...string) string {
		last := ""
		for _, key := range keys {
			last = max(last, on[key])
		}
		d, _ := dayNumber(last)
		return longDay(d)
	}
	critical := func(x *config.Settings) []bool {
		list := make([]bool, len(w.Inv.Hosts))
		for n := range list {
			list[n] = triage.FactsOf(x.HostContext, &w.Inv.Hosts[n]).Critical
		}
		return list
	}
	old, today := critical(&before), critical(&after)
	moved := false
	for n := range old {
		moved = moved || old[n] != today[n] && s.holds(n)
	}
	text := changedText("sla", &before, &after)
	if text != "" {
		out = append(out, "The deadlines were changed on "+day("sla")+": "+text+".")
	}
	if moved {
		out = append(out, "Which hosts are business-critical was changed on "+day("hostContext")+". They have shorter deadlines.")
	}
	// What the rules for some hosts give them, at both ends. A team rule also moves them when the hosts change their team.
	ruled := func(x *config.Settings) []*triage.Deadlines {
		list, sets := make([]*triage.Deadlines, len(w.Inv.Hosts)), x.RuleDeadlines()
		for n := range list {
			if len(sets) == 0 {
				break
			}
			h := &w.Inv.Hosts[n]
			team := triage.TeamOf(x.HostOwners, h)
			if !has(x.Owners, team) {
				team = ""
			}
			if i := triage.DeadlineRuleOf(x.DeadlineRules, h, team); i > 0 {
				list[n] = &sets[i-1]
			}
		}
		return list
	}
	earlier, later := ruled(&before), ruled(&after)
	other := false
	for n := range earlier {
		a, b := before.SLA.Deadlines(), after.SLA.Deadlines()
		if earlier[n] != nil {
			a = *earlier[n]
		}
		if later[n] != nil {
			b = *later[n]
		}
		// The share of business-critical hosts has its own sentence.
		a.CriticalShare, b.CriticalShare = 0, 0
		other = other || (earlier[n] != nil || later[n] != nil) && a != b && s.holds(n)
	}
	if other {
		if text := changedText("deadlineRules", &before, &after); text != "" {
			out = append(out, "The deadline rules for some hosts were changed on "+day("deadlineRules")+": "+text+".")
		} else {
			out = append(out, "Hosts came under other deadline rules on "+day("deadlineRules", "hostOwners", "owners", "sla")+", for example with another owner team.")
		}
	}
	if len(out) > 0 && to == isoDay(w.today()) {
		out[len(out)-1] += " With the earlier rules, " + several(w.lateUnder(s, before.SLA.Deadlines(), earlier, old), "finding") + " would be past due."
	}
	if s.Kind == "team" && changedText("owners", &before, &after)+changedText("hostOwners", &before, &after) != "" {
		out = append(out, "Which team owns which hosts was changed on "+day("owners", "hostOwners")+": hosts can have come from or gone to another team.")
	}
	all = slices.Clone(out)
	for _, name := range otherNames(last.now, now.now) {
		text := name + " was changed in the configuration on " + day(name)
		out = append(out, text+". Administrators see how in the history of the settings.")
		all = append(all, shortened(text+": "+linesText(last.now[name], now.now[name])+"."))
	}
	if text := w.listedSince(s, from, to); text != "" {
		out, all = append(out, text), append(all, text)
	}
	return out, all, nil
}

// lateUnder counts what would be past due today with other deadlines.
func (w *World) lateUnder(s *scope, normal triage.Deadlines, own []*triage.Deadlines, critical []bool) (late int) {
	today := w.today()
	for _, r := range w.Sum.Rows {
		applied, first := w.Sum.Applied[r.CVE], int(w.Inv.First[r.CVE])
		for p := first; p < int(w.Inv.First[r.CVE+1]); p++ {
			n := int(w.Inv.On[p])
			d := &normal
			if own[n] != nil {
				// The share of business-critical hosts is the one that the earlier rules had.
				x := *own[n]
				x.CriticalShare, d = normal.CriticalShare, &x
			}
			level := int(w.Inv.Code[p] >> 7)
			days := d.Allowed(level, r.Exploited, critical[n])
			if up := w.ratedAt(r.CVE, n); up > level {
				days = min(days, d.Allowed(up, r.Exploited, critical[n]))
			}
			if s.holds(n) && (applied == nil || applied[p-first] == nil || isOpen(applied[p-first])) && int(w.Inv.Seen[p])+days < today {
				late++
			}
		}
	}
	return
}

// changedText says what a change of one setting did, with the earlier and the new value: "Critical 15 to 90 days".
func changedText(key string, before, after *config.Settings) string {
	var out []string
	value := func(name string, a, b any, unit string) {
		x, y := cmp.Or(plainValue(a), "none"), cmp.Or(plainValue(b), "none")
		if x != y {
			out = append(out, strings.TrimSpace(name+" "+x+" to "+y+unit))
		}
	}
	entries := func(a, b []string) {
		if text := linesText(a, b); text != "" {
			out = append(out, text)
		}
	}
	switch key {
	case "sla":
		for i, level := range slices.Backward(triage.Levels) {
			name := strings.ToLower(string(level))
			if i == 0 {
				name = "no severity"
			}
			value(name, before.SLA.Days[level], after.SLA.Days[level], " days")
		}
		value("known exploited", before.SLA.KEV, after.SLA.KEV, " days")
		value("lists of exploited vulnerabilities", listsText(before.SLA.Lists), listsText(after.SLA.Lists), "")
		value("time on business-critical hosts", before.SLA.CriticalShare, after.SLA.CriticalShare, "%")
	case "deadlineRules":
		entries(deadlineLines(before), deadlineLines(after))
	case "owners":
		entries(teamLines(before), teamLines(after))
	case "hostOwners":
		entries(ownerLines(before), ownerLines(after))
	case "hostContext":
		entries(factLines(before), factLines(after))
	case "defaultExpiryDays":
		value("", before.DefaultExpiryDays, after.DefaultExpiryDays, " days")
	case "scanDays":
		value("", before.ScanDays, after.ScanDays, " days")
	case "supportMonths":
		value("", before.SupportMonths, after.SupportMonths, " months")
	case "support":
		entries(supportLines(before), supportLines(after))
	case "maxExpiryDays":
		value("", before.MaxExpiryDays, after.MaxExpiryDays, " days")
	case "notice":
		value("", quoted(before.Notice), quoted(after.Notice), "")
	case "reasonRequired":
		value("", cmp.Or(before.Reason, "off"), cmp.Or(after.Reason, "off"), "")
	case "teamReaderNotes":
		value("", cmp.Or(before.TeamReaderNotes, "hidden"), cmp.Or(after.TeamReaderNotes, "hidden"), "")
	case "askExceptions":
		value("", cmp.Or(before.AskExceptions, "off"), cmp.Or(after.AskExceptions, "off"), "")
	case "approval":
		value("", before.Approval, after.Approval, "")
	case "notify":
		a, b := &before.Notify, &after.Notify
		day := func(n *config.Notify) string {
			if n.Weekday == nil {
				return "off"
			}
			return time.Weekday(*n.Weekday).String()
		}
		on := map[bool]string{true: "on", false: "off"}
		value("messages", on[a.Enabled], on[b.Enabled], "")
		value("hour", strconv.Itoa(a.Hour), strconv.Itoa(b.Hour), " UTC")
		value("days ahead", a.DueDays, b.DueDays, "")
		value("weekly report", day(a), day(b), "")
		value("day of the monthly report", a.MonthDay, b.MonthDay, "")
		value("new findings", cmp.Or(a.New, "off"), cmp.Or(b.New, "off"), "")
		entries(recipientLines(a), recipientLines(b))
	}
	return strings.Join(out, ", ")
}

func plainValue(v any) string {
	if n, ok := v.(int); ok {
		return thousands(n)
	}
	text, _ := v.(string)
	return text
}

func quoted(text string) string {
	if text == "" {
		return ""
	}
	return `"` + text + `"`
}

func teamLines(s *config.Settings) (out []string) {
	for _, id := range slices.Sorted(maps.Keys(s.Owners)) {
		out = append(out, s.Owners[id]+" ("+id+")")
	}
	return
}

func ownerLines(s *config.Settings) (out []string) {
	for _, r := range s.HostOwners {
		out = append(out, r.Match+" = "+cmp.Or(s.Owners[r.Team], r.Team))
	}
	return
}

// deadlineLines are the rules for other deadlines in words.
func deadlineLines(s *config.Settings) (out []string) {
	for _, r := range s.DeadlineRules {
		who := r.Match
		if r.Team != "" {
			who = "team " + cmp.Or(s.Owners[r.Team], r.Team)
		}
		var days []string
		for _, level := range slices.Backward(triage.Levels) {
			name := strings.ToLower(string(level))
			if level == triage.Levels[0] {
				name = "no severity"
			}
			days = append(days, name+" "+thousands(r.Days[level]))
		}
		out = append(out, who+" = "+strings.Join(days, " / ")+" / known exploited "+thousands(r.KEV)+" days")
	}
	return
}

func factLines(s *config.Settings) (out []string) {
	for _, r := range s.HostContext {
		var facts []string
		if r.Critical {
			facts = append(facts, "business-critical")
		}
		if r.Exposed {
			facts = append(facts, "reachable from the internet")
		}
		if r.Control != "" {
			facts = append(facts, "control "+r.Control)
		}
		if r.Window != "" {
			facts = append(facts, "window "+r.Window)
		}
		out = append(out, r.Match+" = "+strings.Join(facts, " + "))
	}
	return
}

func supportLines(s *config.Settings) (out []string) {
	for _, r := range s.Support {
		what := "stays without support until "
		if r.Paid {
			what = "extended support until "
		}
		text := r.Match + " = " + what + r.Until
		if r.Reason != "" {
			text += " (" + r.Reason + ")"
		}
		out = append(out, text)
	}
	return
}

func recipientLines(n *config.Notify) (out []string) {
	for _, r := range n.Recipients {
		text := r.Team + " = " + strings.Join(r.Emails, " ")
		if r.Only != "" {
			text += " (" + r.Only + " only)"
		}
		out = append(out, text)
	}
	for _, r := range n.MonthlyTo {
		out = append(out, r.Team+" = "+strings.Join(r.Emails, " ")+" (monthly only)")
	}
	return
}

// listsText names the lists that say what is known to be exploited.
func listsText(lists string) string {
	switch lists {
	case "eu":
		return "EU"
	case "both":
		return "CISA and EU"
	}
	return "CISA"
}

// settingNames are the names that the page has for the settings.
var settingNames = map[string]string{"sla": "Remediation deadlines", "deadlineRules": "Deadline rules for some hosts", "owners": "Owner teams", "hostOwners": "Hosts of each team", "hostContext": "Host facts", "quietDays": "Days until something that no scanner reports any more may leave", "support": "Extended support", "supportMonths": "Months before support ends", "scanDays": "Days within which a host counts as scanned", "notify": "Notifications", "approval": "Approval",
	"defaultExpiryDays": "Default decision length", "maxExpiryDays": "Longest decision", "notice": "Notice", "reasonRequired": "Reason required", "teamReaderNotes": "Notes and names for people with own teams only", "askExceptions": "Requests for an exception", "appearance": "Appearance", "logo": "Logo", "exploitData": "Exploit data uploaded"}

// listedSince says how many findings have a shorter deadline because their CVE is known to be exploited only since then.
func (w *World) listedSince(s *scope, from, to string) string {
	if to != isoDay(w.today()) {
		return ""
	}
	cves, n := 0, 0
	for _, r := range w.Sum.Rows {
		if x, ok := w.Exploited[w.Inv.CVEs[r.CVE].ID]; !ok || x.Added <= from || x.Added > to {
			continue
		}
		some := 0
		applied, first := w.Sum.Applied[r.CVE], int(w.Inv.First[r.CVE])
		for p := first; p < int(w.Inv.First[r.CVE+1]); p++ {
			host, level := int(w.Inv.On[p]), int(w.Inv.Code[p]>>7)
			if s.holds(host) && (applied == nil || applied[p-first] == nil || isOpen(applied[p-first])) && w.allowedFor(r.CVE, host, level, true) < w.allowedFor(r.CVE, host, level, false) {
				some++
			}
		}
		if n += some; some > 0 {
			cves++
		}
	}
	if n == 0 {
		return ""
	}
	was, has := "were", "have"
	if cves == 1 {
		was = "was"
	}
	if n == 1 {
		has = "has"
	}
	return several(cves, "CVE") + " " + was + " added to the list of known exploited ones in this time: " + several(n, "open finding") + " " + has + " a shorter deadline because of that."
}

// LastDays compares today with the same day a week ago, for the weekly message.
func (w *World) LastDays(ctx context.Context, db *store.Store, days int, team string, keepDays int) (*Management, error) {
	today := w.today()
	p := &ReportPeriod{ID: "dates", first: today - days + 1, last: today}
	p.First, p.Last, p.Name = isoDay(p.first), isoDay(p.last), "in the last "+strconv.Itoa(days)+" days"
	if team == allTeams {
		team = ""
	}
	return w.Management(ctx, db, p, team, "", keepDays)
}
