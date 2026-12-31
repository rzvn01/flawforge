package app

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Repairs says what was fixed in a time, how long that took, how much of it was in time, and how old the open findings are. Every
// number of fixes is made here: a fix counts when it has a proof and its finding did not come back in the time.
type Repairs struct {
	// The first day from which the fixes of the period are known. Nil when nothing is known of the period.
	From *string `json:"from"`
	// All findings first, then by severity, the highest first.
	Levels []RepairRow `json:"levels"`
	// By the owner team of the host today. Empty for one team, and when there are no teams.
	Teams []RepairRow `json:"teams"`
	NotFixed
	// Findings of the period that are not reported any more, which is no fix. Nil when nothing is known of the period.
	Gone *int `json:"gone"`
	// Findings that are there today and that a decision of a person closes; of these, marked as fixed.
	Decided int `json:"decided"`
	Marked  int `json:"marked"`
}

// NotFixed are the fixes of a time that do not count as fixed.
type NotFixed struct {
	CameBack int `json:"cameBack" about:"Fixes after which the finding was found again in this time. They do not count as fixed."`
	Unproven int `json:"unproven" about:"Fixes without a record of what was seen. They do not count as fixed."`
}

// text names them, or is empty.
func (n NotFixed) text() string {
	var out []string
	if n.CameBack > 0 {
		out = append(out, thousands(n.CameBack)+" found again later")
	}
	if n.Unproven > 0 {
		out = append(out, thousands(n.Unproven)+" without a record of what was seen")
	}
	return strings.Join(out, ", ")
}

// fixes gathers the fixes and the returns of a time.
type fixes struct {
	NotFixed
	all      RepairRow
	levels   [5]RepairRow
	reopened [5]int
}

func (f *fixes) add(x *store.Repair) {
	switch x.Kind {
	case store.Fixed:
		f.all.fixed(x)
		f.levels[x.Severity].fixed(x)
	case store.FoundAgain:
		f.CameBack += x.N
	case store.NoRecord:
		f.Unproven += x.N
	case store.Reopened:
		f.reopened[x.Severity] += x.N
	}
}

// RepairRow is one severity or one team.
type RepairRow struct {
	Name string `json:"name"`
	// Fixes that count, and those of them within the deadline.
	Fixes  int `json:"fixes"`
	InTime int `json:"inTime"`
	// Days from the first day of a finding to its fix, nil without a fix.
	Median *int `json:"median"`
	P90    *int `json:"p90"`
	// Open findings today that are up to 30, 31 to 90, 91 to 180, and more than 180 days old.
	Ages [4]int `json:"ages"`

	days map[int]int
}

const goneHosts = "\x00gone"

// percentile is the number of days within which so many of a hundred fixes were made, nil without any.
func percentile(times map[int]int, of int) *int {
	total, days := 0, make([]int, 0, len(times))
	for d, n := range times {
		total += n
		days = append(days, d)
	}
	slices.Sort(days)
	seen := 0
	for _, d := range days {
		if seen += times[d]; total > 0 && 100*seen >= of*total {
			return &d
		}
	}
	return nil
}

func ageOf(days int) int {
	switch {
	case days <= 30:
		return 0
	case days <= 90:
		return 1
	case days <= 180:
		return 2
	}
	return 3
}

func (r *RepairRow) fixed(x *store.Repair) {
	if r.days == nil {
		r.days = map[int]int{}
	}
	r.days[x.Days] += x.N
	r.Fixes += x.N
	if x.OnTime {
		r.InTime += x.N
	}
}

// median is the number of days within which half of the fixes were made. A mean is pulled up by old findings.
func (r *RepairRow) median() *int { return percentile(r.days, 50) }

func (r *RepairRow) average() *float64 {
	took := 0
	for d, n := range r.days {
		took += d * n
	}
	return share(took, r.Fixes)
}

// repairTimes counts them for a period. Begin is the first day of the figures; the changes can go back further.
func (m *Management) repairTimes(ctx context.Context, w *World, db *store.Store, span store.Span, begin int) error {
	p, s := m.Period, m.Scope
	out := &Repairs{Levels: []RepairRow{}, Teams: []RepairRow{}}
	var sum fixes
	byTeam := s.Kind != "team" && len(w.Settings.Owners) > 0
	teams := map[string]*RepairRow{}
	team := func(id string) *RepairRow {
		if teams[id] == nil {
			teams[id] = &RepairRow{Name: "Hosts that are not there any more"}
			if id != goneHosts {
				teams[id].Name = w.TeamName(id)
			}
		}
		return teams[id]
	}
	if first, err := db.FirstChange(ctx); err != nil {
		return err
	} else if d, ok := dayNumber(first); ok {
		begin = min(begin, d)
	}
	if p.last >= begin {
		out.From = new(isoDay(max(p.first, begin)))
		of := map[string]string{} // team by host ID
		err := db.EachRepair(ctx, span, func(x *store.Repair) {
			if sum.add(x); byTeam && x.Kind == store.Fixed {
				id, ok := of[x.Host]
				if !ok {
					id = goneHosts
					if n := w.hostOf(x.Host); n >= 0 {
						id = w.TeamOf(n)
					}
					of[x.Host] = id
				}
				team(id).fixed(x)
			}
		})
		if err != nil {
			return err
		}
		left, err := db.LeftIn(ctx, span)
		if err != nil {
			return err
		}
		out.Gone = new(int)
		for _, l := range left {
			*out.Gone += l.N
		}
	}
	out.NotFixed = sum.NotFixed
	for i := range sum.levels {
		m.Balance.Levels[i].Fixed, m.Balance.Levels[i].Reopened = sum.levels[i].Fixes, sum.reopened[i]
		m.Fixes.Reopened += sum.reopened[i]
	}
	m.Fixes.Fixed, m.Fixes.OnTime, m.Fixes.MedianDays = sum.all.Fixes, sum.all.InTime, sum.all.median()
	today, marked := w.today(), slices.Index(triage.States, "Fixed")
	for i := range w.Inv.CVEs {
		for q := int(w.Inv.First[i]); q < int(w.Inv.First[i+1]); q++ {
			n := int(w.Inv.On[q])
			if !s.holds(n) {
				continue
			}
			f := w.finding(i, q, today, false)
			if f.state > triage.LastOpen {
				out.Decided++
				if f.state == marked {
					out.Marked++
				}
				continue
			}
			age := ageOf(today - int(w.Inv.Seen[q]))
			sum.all.Ages[age]++
			sum.levels[f.level].Ages[age]++
			if byTeam {
				team(w.TeamOf(n)).Ages[age]++
			}
		}
	}
	finish := func(r *RepairRow, name string) RepairRow {
		r.Name, r.Median, r.P90 = name, r.median(), percentile(r.days, 90)
		return *r
	}
	out.Levels = append(out.Levels, finish(&sum.all, "All"))
	for i := len(sum.levels) - 1; i >= 0; i-- {
		if r := &sum.levels[i]; r.Fixes > 0 || r.Ages != [4]int{} {
			out.Levels = append(out.Levels, finish(r, string(triage.Levels[i])))
		}
	}
	for _, r := range teams {
		out.Teams = append(out.Teams, finish(r, r.Name))
	}
	slices.SortFunc(out.Teams, func(a, b RepairRow) int {
		return cmp.Or(triage.CompareText(a.Name, b.Name), cmp.Compare(a.Name, b.Name))
	})
	m.Repairs = out
	return nil
}

var ageNames = [4]string{"up to 30 days", "31 to 90 days", "91 to 180 days", "more than 180 days"}

// rows writes them into the table of the report. The value is in the column "After".
func (r *Repairs) rows(row func(...string)) {
	if r == nil {
		return
	}
	const fixes, ages = "Time to fix", "Age of open findings today"
	value := func(part, name, value, note string) { row(part, name, "", value, "", "", "", "", "", note) }
	if r.From == nil {
		value(fixes, "All", "", "Not known: the history does not reach into this period")
	} else {
		value(fixes, "Counted from", *r.From, "A fix counts when it has a proof and its finding did not come back in this time")
	}
	for i, x := range slices.Concat(r.Levels, r.Teams) {
		name := x.Name
		if i >= len(r.Levels) {
			name = "Team " + name
		}
		if r.From != nil {
			value(fixes, name+", fixes", strconv.Itoa(x.Fixes), "")
			if x.Fixes > 0 {
				value(fixes, name+", median days", optional(x.Median), "")
				value(fixes, name+", 90th percentile days", optional(x.P90), "")
				value(fixes, name+", within the deadline", notify.Percent(x.InTime, x.Fixes), thousands(x.InTime)+" of "+thousands(x.Fixes))
			}
		}
		for i, n := range x.Ages {
			value(ages, name+", "+ageNames[i], strconv.Itoa(n), "")
		}
	}
	if r.From != nil {
		value("Not counted as fixed", "Found again later", strconv.Itoa(r.CameBack), "")
		value("Not counted as fixed", "No record of what was seen", strconv.Itoa(r.Unproven), "")
		value("Not counted as fixed", "No longer reported", optional(r.Gone), "")
	}
	value("Not counted as fixed", "Closed by a decision, today", strconv.Itoa(r.Decided), thousands(r.Marked)+" of them marked as fixed by a person")
}
