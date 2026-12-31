package app

import (
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Monthly puts the report about a period into a mail for people who do not work with the app.
func (w *World) Monthly(team string, m *Management) *notify.Monthly {
	first, _ := time.Parse(time.DateOnly, m.Period.First)
	link := url.Values{"period": {"dates"}, "from": {m.Period.First}, "to": {m.Period.Last}}
	if team != allTeams {
		link.Set("team", team)
	}
	out := &notify.Monthly{Name: w.TeamName(team), Month: first.Format("January 2006"), Link: "/reports/summary?" + link.Encode(), Sentence: m.Sentence, Why: m.Why, Sources: m.Sources, Rules: m.Rules,
		ThenDay: value(m.Open.ThenDay), NowDay: value(m.Open.NowDay), Today: isoDay(w.today()), FixedAll: several(m.Fixed.Findings, "finding"), NewAll: several(m.New.Findings, "finding")}
	figure := func(name string, then, now *int) notify.Figure {
		f := notify.Figure{Name: name, Then: "–", Now: "–"}
		if then != nil {
			f.Then = thousands(*then)
		}
		if now != nil {
			f.Now = thousands(*now)
		}
		if then != nil && now != nil {
			f.Change = "0"
			if by := *now - *then; by != 0 {
				f.Change = strings.TrimSpace(signed(by, ""))
			}
		}
		return f
	}
	for _, x := range []struct {
		name string
		*Compared
	}{{"Open findings", &m.Open}, {"Critical, also closed by a decision", &m.Critical}, {"Known exploited, open", &m.Exploited}, {"Past due", &m.Overdue}} {
		out.Figures = append(out.Figures, figure(x.name, x.Then, x.Now))
	}
	for i := len(m.Balance.Levels) - 1; i >= 0; i-- {
		if x := &m.Balance.Levels[i]; i > 0 || value(x.Then)+value(x.Now) > 0 {
			out.Levels = append(out.Levels, figure(string(triage.Levels[i]), x.Then, x.Now))
		}
	}
	causes := func(from []Cause) (list []notify.Cause) {
		for i := range from {
			c := &from[i]
			list = append(list, notify.Cause{Pkg: packageName(c.Pkg), Places: c.places(), Critical: thousands(c.Critical), Findings: thousands(c.Findings)})
		}
		return
	}
	out.Fixed, out.New = causes(m.Fixed.Packages), causes(m.New.Packages)
	for i := range m.Next.Steps {
		s := &m.Next.Steps[i]
		version := ""
		for _, v := range s.FixVersions {
			if version != "" && version != v {
				version = "depends on the system"
				break
			}
			version = v
		}
		out.Steps = append(out.Steps, notify.Cause{Pkg: s.Name, Version: version, Places: several(s.Hosts, m.Next.Kind), Critical: thousands(s.Critical), Findings: thousands(s.Findings)})
	}

	if f := &m.Fixes; f.Fixed > 0 {
		out.Deadlines = append(out.Deadlines, "Fixed within the deadline: "+notify.Percent(f.OnTime, f.Fixed)+", "+thousands(f.OnTime)+" of "+thousands(f.Fixed))
	} else {
		out.Deadlines = append(out.Deadlines, "Fixed within the deadline: no fixes")
	}
	if m.Fixes.MedianDays != nil {
		out.Deadlines = append(out.Deadlines, "Median time to fix: "+several(*m.Fixes.MedianDays, "day"))
	}
	if text := m.Repairs.NotFixed.text(); text != "" {
		out.Deadlines = append(out.Deadlines, "Not counted as fixed: "+text)
	}
	if m.Rated > 0 {
		out.Deadlines = append(out.Deadlines, "With a rating of your own that is higher than the one of the scanner: "+several(m.Rated, "open finding")+". Their deadline follows the higher rating")
	}
	if m.Hosts.Now != nil {
		out.Hosts = append(out.Hosts, "Hosts, images and apps at the end: "+thousands(*m.Hosts.Now)+". Joined: "+thousands(m.Hosts.JoinedCount)+". Left: "+thousands(m.Hosts.LeftCount))
	}
	if m.Hosts.JoinedFindings > 0 {
		out.Hosts = append(out.Hosts, "Those that joined brought "+several(m.Hosts.JoinedFindings, "finding")+". Seeing more is not worse security")
	}
	if m.Coverage != nil {
		out.Hosts = append(out.Hosts, "Today "+m.Coverage.text())
	}
	if m.Unchecked != nil {
		out.Hosts = append(out.Hosts, m.Unchecked.text())
	}
	if m.KernelGap > 0 {
		out.Hosts = append(out.Hosts, several(m.KernelGap, "host")+". "+kernelGapText)
	}
	for _, r := range m.Choices.Risks {
		out.Risks = append(out.Risks, notify.Risk{CVE: r.CVE, Pkg: r.Pkg, Severity: string(r.Severity), Hosts: thousands(r.Hosts), Until: r.Expires, Exploited: r.Exploited})
	}
	if more := m.Choices.RiskCount - len(m.Choices.Risks); more > 0 {
		out.RiskCount = strconv.Itoa(more)
	}
	out.Work = m.Next.Work.text()
	late := 0
	for _, n := range m.Next.Overdue {
		late += n
	}
	if late > 0 {
		out.Late = "Past due: " + several(late, "open finding") + " on " + places(m.Next.LateHosts, m.Next.LateKinds) + ". The oldest is " + several(m.Next.Oldest, "day") + " past due."
	}
	out.Support = w.supportLine(team)
	out.Files = []notify.File{{Name: "vulnerability-report-" + first.Format("2006-01") + ".csv", Type: "text/csv", Content: CSV(m.Table())}}
	return out
}

// text says how much of the open work an update can do.
func (x Work) text() string {
	switch left := x.Open - x.Fixable; {
	case x.Open == 0:
		return ""
	case left == 0:
		return "Updates can remove every open finding."
	default:
		return "Updates can remove " + thousands(x.Fixable) + " of " + several(x.Open, "open finding") + " (" + notify.Percent(x.Fixable, x.Open) + "). No update removes the other " + thousands(left) + "."
	}
}
