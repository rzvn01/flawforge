package app

import (
	"maps"
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// CalendarAhead is how many days after today the calendar of deadlines reaches.
const CalendarAhead = 400

// CalendarDay is what a calendar says about one day. It has numbers only.
type CalendarDay struct {
	Day    string
	Due    [5]int // open findings that are due on it, by the position of their severity in triage.Levels
	Ending int    // decisions in force that end on it
}

// Calendar counts for the hosts of one owner team, or of all with an empty team: the open findings that become due on each
// day from today on, those that are past due already, and the decisions that end. A decision counts for a team when it
// holds a finding of one of its hosts today.
func (w *World) Calendar(team string) (days []CalendarDay, overdue [5]int) {
	today := w.today()
	last := today + CalendarAhead
	by := map[int]*CalendarDay{}
	on := func(day int) *CalendarDay {
		if by[day] == nil {
			by[day] = &CalendarDay{Day: isoDay(day)}
		}
		return by[day]
	}
	of := func(host int) bool { return team == "" || w.TeamOf(host) == team }
	for _, r := range w.Sum.Rows {
		if r.Due > last {
			continue
		}
		for p := int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); p++ {
			x := w.finding(r.CVE, p, today, r.Exploited)
			switch {
			case x.state > triage.LastOpen || x.due > last || !of(x.host):
			case x.due < today:
				overdue[x.level]++
			default:
				on(x.due).Due[x.level]++
			}
		}
	}
	ending := map[*triage.Event]int{}
	for cve, applied := range w.Sum.Applied {
		for i, e := range applied {
			if e == nil || e.Expires == "" || !of(int(w.Inv.On[int(w.Inv.First[cve])+i])) {
				continue
			}
			if day, ok := dayNumber(e.Expires); ok && day >= today && day <= last {
				ending[e] = day
			}
		}
	}
	for _, day := range ending {
		on(day).Ending++
	}
	for _, day := range slices.Sorted(maps.Keys(by)) {
		days = append(days, *by[day])
	}
	return days, overdue
}
