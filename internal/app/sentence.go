package app

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/triage"
)

// say puts the report into one sentence. It names a reason only when the recorded changes show it.
func (m *Management) say(begin int) string {
	if m.Balance.All.Now == nil && m.Open.Now == nil {
		return "Nothing was recorded " + m.Period.Name + ". The history begins on " + longDay(begin) + "."
	}
	what, x, moves := "critical findings", &m.Critical, &m.Balance.Levels[criticalLevel]
	level := func(c *Cause) int { return c.Critical }
	joined, left, looked := m.Hosts.JoinedCritical, m.Hosts.LeftCritical, m.Looks.Critical
	// Which severity the findings of a team or a group had is recorded for less long than how many were open.
	if x.Then == nil || m.late(x) && m.Open.Then != nil && !m.late(&m.Open) {
		if m.Open.Then != nil {
			what, x, moves = "open findings", &m.Open, &Moves{New: m.Balance.All.New, Reopened: m.Balance.All.Reopened, Fixed: m.Balance.All.Fixed}
			level = func(c *Cause) int { return c.Findings }
			joined, left, looked = m.Hosts.JoinedFindings, 0, m.Looks.Findings
			if p := m.Parts; p != nil {
				left = min(-p.Left, max(0, -p.Left-p.Other)) // the days have all findings of a host, also what a decision closed
			}
			if m.fits(x, begin) {
				moves.Other = new(*x.Now - *x.Then - moves.New - moves.Reopened + moves.Fixed)
			}
		}
	}
	start := func(text string) string {
		if m.Scope.Kind != allTeams {
			return m.Scope.Name + ": " + text
		}
		return string(text[0]-'a'+'A') + text[1:]
	}
	if x.Now == nil {
		what, x = "open findings", &m.Open
	}
	if x.Then == nil {
		// The first day, or a time before it.
		text := start(what + ": " + thousands(*x.Now))
		if m.Overdue.Now != nil && m.Open.Now != nil {
			text += ", and " + thousands(*m.Overdue.Now) + " of " + several(*m.Open.Now, "open finding") + " are past due"
		}
		return text + ". There is no earlier day to compare with yet."
	}
	when := m.Period.Name
	if m.late(x) {
		d, _ := dayNumber(*x.ThenDay)
		when = "since " + longDay(d)
	}
	change := *x.Now - *x.Then
	if change == 0 {
		text := start(what + " stayed at " + thousands(*x.Now) + " " + when)
		if moves.Other != nil && moves.Fixed > 0 {
			text += ": " + thousands(moves.Fixed) + " were fixed, and as many are new or came back"
			if moves.Fixed != moves.New+moves.Reopened {
				text = start(what+" stayed at "+thousands(*x.Now)+" "+when) + ": " + thousands(moves.Fixed) + " were fixed, and " + thousands(moves.New+moves.Reopened) + " are new or came back"
			}
		}
		return text + "." + m.without(what, change, joined, looked)
	}
	verb := " rose by "
	if change < 0 {
		verb = " fell by "
	}
	text := start(what + verb + thousands(max(change, -change)))
	if *x.Then > 0 {
		text += " (" + notify.Percent(max(change, -change), *x.Then) + ")"
	}
	text += " " + when
	if moves.Other == nil {
		return text + "."
	}
	if change < 0 {
		return text + m.fell(moves, level, left, -change) + "." + m.without(what, change, joined, looked)
	}
	return text + m.rose(moves, level, joined, looked, what, change) + "."
}

// headline is the sentence of the report. The change of the critical findings comes first, unless they did not rise and
// something else got worse: nobody should read that all stayed the same while the past-due findings multiplied.
func (m *Management) headline(begin int) string {
	text := m.worst(begin)
	if m.Unreadable != nil {
		return m.Unreadable.text() + " " + text
	}
	return text
}

func (m *Management) worst(begin int) string {
	text := m.say(begin)
	c := &m.Critical
	if c.Then == nil || c.Now == nil || *c.Now > *c.Then {
		return text
	}
	stayed := *c.Now == *c.Then
	for _, x := range []struct {
		name string
		*Compared
	}{{"open findings of known exploited CVEs", &m.Exploited}, {"past-due findings", &m.Overdue}} {
		if x.Then == nil || x.Now == nil {
			continue
		}
		// Beside fewer critical findings, a small rise is no headline.
		by := *x.Now - *x.Then
		if by <= 0 || !stayed && by*20 < *x.Then {
			continue
		}
		when := m.Period.Name
		if m.late(x.Compared) {
			d, _ := dayNumber(*x.ThenDay)
			when = "since " + longDay(d)
		}
		worse := x.name + " rose from " + thousands(*x.Then) + " to " + thousands(*x.Now) + " " + when + ". "
		if m.Scope.Kind != allTeams {
			own := m.Scope.Name + ": "
			rest := strings.TrimPrefix(text, own)
			return own + worse + upper(rest)
		}
		return upper(worse) + text
	}
	return text
}

func upper(text string) string { return strings.ToUpper(text[:1]) + text[1:] }

// late tells whether the earlier end of a figure lies inside the period, because nothing older is recorded.
func (m *Management) late(c *Compared) bool { return c.ThenDay != nil && *c.ThenDay >= m.Period.First }

// fits tells whether a figure and the changes begin at the same time.
func (m *Management) fits(c *Compared, begin int) bool {
	if c.Then == nil || c.Now == nil {
		return false
	}
	d, _ := dayNumber(*c.ThenDay)
	return d < m.Period.first || d <= begin
}

// largest returns the known package with the most changes of one kind.
func largest(from []Cause, count func(*Cause) int) (top *Cause) {
	for i := range from {
		if c := &from[i]; c.Pkg != "" && (top == nil || count(c) > count(top)) {
			top = c
		}
	}
	if top != nil && count(top) == 0 {
		return nil
	}
	return
}

// places counts hosts, images and apps in words. Without kinds, all are hosts.
func places(n int, kinds map[string]int) string {
	if len(kinds) == 0 {
		return several(n, "host")
	}
	return kindsText(kinds)
}

func (c *Cause) places() string { return places(c.Hosts, c.Kinds) }

// join says who joined. A new version of an image is none that nobody knew.
func (m *Management) join() string {
	h := &m.Hosts
	text := places(h.JoinedCount, h.JoinedKinds) + " joined"
	switch h.JoinedVersions {
	case 0:
		return text
	case h.JoinedCount:
		return several(h.JoinedCount, "new version") + " of known images came"
	}
	return text + " (" + thousands(h.JoinedVersions) + " of them new versions of known images)"
}

// newcomers says who brought at least as many findings as the number says, and how many. Nobody saw these before, so
// they hide what happened to the others.
func (m *Management) newcomers(atLeast, joined, looked int) (who string, n int) {
	join := m.join()
	look := listed(m.Looks.Scanners) + " looked at " + kindsText(m.Looks.Kinds) + " for the first time"
	if m.Hosts.JoinedCount == 0 {
		joined = 0
	}
	switch {
	case joined > 0 && joined >= atLeast:
		return join, joined
	case looked > 0 && looked >= atLeast:
		return look, looked
	case joined > 0 && looked > 0 && joined+looked >= atLeast:
		return join + " and " + look, joined + looked
	}
	return "", 0
}

// without says how much a number that did not rise fell apart from the newcomers.
func (m *Management) without(what string, change, joined, looked int) string {
	who, n := m.newcomers(max(1, -change), joined, looked)
	if n == 0 {
		return ""
	}
	return " In this time " + who + "; without these, " + what + " fell by " + thousands(n-change) + "."
}

func (m *Management) rose(x *Moves, count func(*Cause) int, joined, looked int, what string, change int) string {
	if who, n := m.newcomers(change, joined, looked); n > change {
		return ", because " + who + "; without these, " + what + " fell by " + thousands(n-change)
	} else if n > 0 {
		return ", because " + who + "; without these, their number stayed the same"
	}
	came := x.New + x.Reopened + max(0, *x.Other)
	// Whoever looks at more finds more. That was there before.
	join := m.join()
	look := listed(m.Looks.Scanners) + " looked at " + kindsText(m.Looks.Kinds) + " for the first time"
	switch joining := joined > 0 && m.Hosts.JoinedCount > 0; {
	case joining && 2*joined > came:
		more := "seeing more"
		if len(m.Hosts.JoinedKinds) == 0 {
			more = "more hosts"
		} else if kind := onlyKind(m.Hosts.JoinedKinds); kind != "" {
			more = "more " + kind + "s"
		}
		return ", mostly because " + join + "; " + more + " is not worse security"
	case 2*looked > came && looked > 0:
		return ", mostly because " + look + "; seeing more is not worse security"
	case joining && 2*(joined+looked) > came:
		return ", mostly because " + join + " and " + look + "; seeing more is not worse security"
	}
	top := largest(m.New.Packages, count)
	if top == nil {
		return ""
	}
	if 2*count(top) > came {
		return ", mostly because of new findings in " + top.Pkg + " on " + top.places()
	}
	return "; the largest part of the new ones is in " + top.Pkg + ", on " + top.places()
}

const endOfLife = "End of life" // a part of the report

// ManagementTable is the report as rows of a spreadsheet.
func (m *Management) Table() [][]string {
	out := [][]string{{"Part", "Name", "Before", "After", "New", "Came back", "Fixed", "Other", "Hosts", "Note"}}
	row := func(cells ...string) { out = append(out, append(cells, make([]string, 10-len(cells))...)) }
	row("Report", "Summary", "", "", "", "", "", "", "", m.Sentence)
	row("Report", "Period", m.Period.First, m.Period.Last)
	row("Report", "Scope", m.Scope.Name)
	row("Report", "Made", "", m.Made)
	if v := m.Versions; v != nil && v.Again > 0 {
		row("Report", "Counted more than once", "", thousands(v.Open), "", "", "", "", thousands(v.Again), "Open findings on older versions of images, and on other tags of the same build. "+thousands(v.Overdue)+" of them are past due.")
	}
	for _, text := range m.Sources {
		row("Report", "Old data", "", "", "", "", "", "", "", text)
	}
	if m.Since != nil {
		row("Report", "History begins", *m.Since)
	}
	compare := func(name string, c *Compared) {
		note := ""
		if m.late(c) {
			note = "Before: " + *c.ThenDay
		}
		row("Figures", name, optional(c.Then), optional(c.Now), "", "", "", "", "", note)
	}
	compare("Open findings", &m.Open)
	if m.Why != "" {
		row("Figures", "Open findings, why", "", "", "", "", "", "", "", m.Why)
	}
	if p := m.Parts; p != nil {
		for _, x := range []struct {
			name string
			n    int
		}{{"new", p.New}, {"came back", p.Reopened}, {"fixed", p.Fixed}, {"gone and found again later", p.CameBack}, {"gone without a record of what was seen", p.Unproven}, {"gone with the new version", p.Gone}, {"no longer reported", p.Unreported}, {"accepted", p.Accepted}, {"other decisions", p.Decided}, {"hosts that joined", p.Joined}, {"hosts that left", p.Left}, {closedBefore, p.Closed}, {"other", p.Other}} {
			if x.n != 0 {
				row("Change of open findings", x.name, "", number(x.n))
			}
		}
	}
	compare("Critical findings", &m.Critical)
	if m.CriticalOpen != nil {
		row("Figures", "Critical findings, open", "", number(*m.CriticalOpen))
	}
	compare("Known exploited, open", &m.Exploited)
	compare("Past due", &m.Overdue)
	for _, rule := range m.Rules {
		row("Figures", "Changed rules", "", "", "", "", "", "", "", rule)
	}
	for _, x := range m.Next.Support {
		row(endOfLife, x.Name, "", x.last(), "", "", "", "", thousands(x.Hosts), strings.TrimSuffix(x.State+": "+cmp.Or(x.Reason, x.Depends), ": "))
	}
	row("Accepted today", "All", "", number(m.Accepted.Findings))
	for i, level := range slices.Backward(triage.Levels) {
		row("Accepted today", string(level), "", number(m.Accepted.Levels[i]))
	}
	row("Accepted today", "Known exploited", "", number(m.Accepted.Exploited))
	if c := m.Coverage; c != nil {
		row("Figures", "Hosts scanned in the last "+several(c.Days, "day")+", today", "", number(c.Scanned), "", "", "", "", "", c.text())
	}
	if m.Unchecked != nil {
		row("Figures", "Hosts whose system seems unchecked, today", "", number(m.Unchecked.Hosts), "", "", "", "", "", m.Unchecked.text())
	}
	if m.KernelGap > 0 {
		row("Figures", "Hosts on which kernel flaws can be missing, today", "", number(m.KernelGap), "", "", "", "", "", kernelGapText)
	}
	if u := m.Unreadable; u != nil {
		row("Figures", "Stored reports that could not be read", number(u.Then), number(u.Now), "", "", "", "", "", u.text())
	}
	name := "Hosts"
	if onlyKind(m.Hosts.Kinds) != assetKinds[0] && len(m.Hosts.Kinds) > 0 {
		name = "Hosts, images and apps"
	}
	compare(name, &m.Hosts.Compared)
	for _, kind := range assetKinds {
		if n := m.Hosts.Kinds[kind]; n > 0 && name != "Hosts" {
			row("Figures", strings.ToUpper(kind[:1])+kind[1:]+"s today", "", number(n))
		}
	}
	moves := func(name string, x *Moves) {
		row("Findings by severity", name, optional(x.Then), optional(x.Now), number(x.New), number(x.Reopened), number(x.Fixed), optional(x.Other))
	}
	for i := len(m.Balance.Levels) - 1; i >= 0; i-- {
		moves(string(triage.Levels[i]), &m.Balance.Levels[i])
	}
	moves("All", &m.Balance.All)
	m.Repairs.rows(row)
	if m.Rated > 0 {
		row("Ratings of your own", "Open findings rated higher than the scanner reports", "", number(m.Rated))
	}
	for _, c := range m.Fixed.Packages {
		row("Fixed by package", packageName(c.Pkg), "", "", "", "", number(c.Findings), "", number(c.Hosts), number(c.Critical)+" critical")
	}
	for _, c := range m.New.Packages {
		row("New by package", packageName(c.Pkg), "", "", number(c.Findings), "", "", "", number(c.Hosts), number(c.Critical)+" critical")
	}
	kinds := func(kinds map[string]int) string {
		if only := onlyKind(kinds); only == "" && len(kinds) == 0 || only == assetKinds[0] {
			return ""
		}
		return kindsText(kinds)
	}
	row("Hosts", "Joined", "", "", "", "", "", "", number(m.Hosts.JoinedCount), kinds(m.Hosts.JoinedKinds))
	row("Hosts", "Left", "", "", "", "", "", "", number(m.Hosts.LeftCount), kinds(m.Hosts.LeftKinds))
	if m.Looks.Findings > 0 {
		row("First look of a scanner", listed(m.Looks.Scanners), "", "", number(m.Looks.Findings), "", "", "", "", number(m.Looks.Critical)+" critical, on "+kindsText(m.Looks.Kinds))
	}
	for _, s := range m.Choices.ByState {
		row("Decisions", s.State.Shown(), "", number(s.N))
	}
	for _, r := range m.Choices.Risks {
		note := "no end date"
		if r.Expires != "" {
			note = "until " + r.Expires
		}
		note = strings.ToLower(string(r.Severity)) + ", " + note
		if r.Exploited {
			note = "known exploited, " + note
		}
		row("Accepted risks", r.CVE, "", "", "", "", "", "", number(r.Hosts), note)
	}
	for _, s := range m.Next.Steps {
		row("Updates that help most", s.Name, "", "", "", "", "", "", number(s.Hosts), "removes "+several(s.Findings, "finding")+", "+thousands(s.Exploited)+" known exploited, "+thousands(s.Critical)+" critical")
	}
	return out
}

func packageName(pkg string) string {
	if pkg == "" {
		return "Package not recorded"
	}
	return pkg
}

func (m *Management) fell(x *Moves, count func(*Cause) int, left, by int) string {
	// The rest can be small only because other findings came in it.
	gone := x.Fixed + max(left, -*x.Other)
	if 2*left > gone && m.Hosts.LeftCount > 0 {
		text := ", mostly because " + places(m.Hosts.LeftCount, m.Hosts.LeftKinds) + " left"
		switch x.Fixed {
		case 0:
			return text + ", not because of fixes"
		case 1:
			return text + "; 1 was fixed"
		}
		return text + "; " + thousands(x.Fixed) + " were fixed"
	}
	if x.Fixed == 0 {
		return ", but none of them is counted as fixed"
	}
	if 2*x.Fixed < by {
		return ", but only " + thousands(x.Fixed) + " of them are counted as fixed"
	}
	top := largest(m.Fixed.Packages, count)
	if top == nil {
		return ""
	}
	if 2*count(top) > gone {
		return ", mostly because " + top.Pkg + " was updated or removed on " + top.places()
	}
	return "; the largest part of the fixes came from " + top.Pkg + ", updated or removed on " + top.places()
}
