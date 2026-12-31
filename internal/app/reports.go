package app

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// ReportDays is the period of the team figures.
const ReportDays = 30

// noTeam stands for the hosts without an owner team.
const noTeam = "none"

// since is the first day of a period that ends today.
func (w *World) since(days int) string { return isoDay(w.today() - days + 1) }

// lastDays is the same as a time for the changes of all hosts.
func (w *World) lastDays(days int) store.Span {
	return store.Span{First: w.since(days), Last: isoDay(w.today())}
}

// Since is the first of the last days, today included.
func (w *World) Since(days int) string { return w.since(days) }

// TeamFigures are the numbers of one owner team, by the default owner of each host.
type TeamFigures struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Hosts      int            `json:"hosts"` // with images and apps
	Total      int            `json:"total"`
	Open       int            `json:"open"`
	Pending    int            `json:"pending"`
	Critical   int            `json:"critical"`
	Overdue    int            `json:"overdue"`
	KEV        int            `json:"kev"`
	Decisions  int            `json:"decisions"`
	Fixed      int            `json:"fixed"`
	OnTime     int            `json:"ontime"`
	Reopened   int            `json:"reopened"`
	MedianDays *int           `json:"medianDays"`
	Kinds      map[string]int `json:"kinds"` // the hosts, images and apps behind Hosts
	NotFixed
}

// TeamFigures compares the owner teams, the one with the most past-due findings first and the hosts without a team last.
func (w *World) TeamFigures(ctx context.Context, db *store.Store) ([]*TeamFigures, error) {
	by := map[string]*TeamFigures{"": {ID: noTeam, Name: "No owner team", Kinds: map[string]int{}}}
	changes := map[string]*fixes{"": {}}
	for id, name := range w.Settings.Owners {
		by[id], changes[id] = &TeamFigures{ID: id, Name: name, Kinds: map[string]int{}}, &fixes{}
	}
	of := func(n int) string { return w.teams[n] }
	for _, h := range w.Sum.Hosts {
		t := by[of(h.N)]
		t.Hosts++
		t.Kinds[kindOf(&w.Inv.Hosts[h.N])]++
		t.Total += h.Total
		t.Open += h.Open
		t.Pending += h.Pending
		t.Critical += h.Critical
		t.Overdue += h.Overdue
	}
	today := w.today()
	for _, r := range w.Sum.Rows {
		if !r.Exploited {
			continue
		}
		for p := int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); p++ {
			if x := w.finding(r.CVE, p, today, true); x.state <= triage.LastOpen {
				by[of(x.host)].KEV++
			}
		}
	}
	for _, e := range slices.Concat(w.Sum.Active, w.setsInForce()) {
		if t := by[e.OwnerGroup]; t != nil && e.OwnerGroup != "" {
			t.Decisions++
		}
	}
	if err := db.EachRepair(ctx, w.lastDays(ReportDays), func(x *store.Repair) {
		if n := w.hostOf(x.Host); n >= 0 && !w.others[x.Host] {
			changes[of(n)].add(x)
		}
	}); err != nil {
		return nil, err
	}
	out := []*TeamFigures{}
	for id, t := range by {
		f := changes[id]
		t.Fixed, t.OnTime, t.Reopened, t.MedianDays, t.NotFixed = f.all.Fixes, f.all.InTime, total(&f.reopened), f.all.median(), f.NotFixed
		if t.Hosts > 0 || t.Decisions > 0 {
			out = append(out, t)
		}
	}
	last := func(t *TeamFigures) int {
		if t.ID == noTeam {
			return 1
		}
		return 0
	}
	slices.SortFunc(out, func(a, b *TeamFigures) int {
		return cmp.Or(last(a)-last(b), b.Overdue-a.Overdue, triage.CompareText(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

// TeamPage is one team: where it stands, how that developed, and where to start.
type TeamPage struct {
	*TeamFigures
	Days     int             `json:"days"`
	Trend    []store.TeamDay `json:"trend"`
	TopHosts []TopHost       `json:"topHosts"`
}

// TeamPage answers the page of one team, given the figures of all.
func (w *World) TeamPage(ctx context.Context, db *store.Store, teams []*TeamFigures, id string) (*TeamPage, error) {
	i := slices.IndexFunc(teams, func(t *TeamFigures) bool { return t.ID == id })
	if i < 0 {
		return nil, fail(notFound, "This team does not exist any more. Teams shows all that do.")
	}
	trend, err := db.TeamTrend(ctx, id, isoDay(w.today()-89))
	if err != nil {
		return nil, err
	}
	hosts := w.latest(8, func(n int) bool { return cmp.Or(w.teams[n], noTeam) == id })
	return &TeamPage{teams[i], ReportDays, append([]store.TeamDay{}, trend...), hosts}, nil
}

// SeverityFixes says how fast the findings of one severity were fixed.
type SeverityFixes struct {
	Fixed       int      `json:"fixed"`
	MedianDays  *int     `json:"medianDays"`
	AverageDays *float64 `json:"averageDays"`
	OnTime      *float64 `json:"ontime"` // share, from 0 to 1
	Reopened    int      `json:"reopened"`
}

// DayChanges counts one kind of change on one day.
type DayChanges struct {
	Day  string `json:"day"`
	Kind string `json:"kind"`
	N    int    `json:"n"`
}

// Remediation is the report on what was fixed and what came back. A fix counts like in the report between two dates.
type Remediation struct {
	Days        int             `json:"days"`
	Since       string          `json:"since"`
	Recorded    string          `json:"recorded,omitempty" about:"The day of the first fix or return that is noted at all: before it, nothing is known."`
	Fixed       int             `json:"fixed"`
	Reopened    int             `json:"reopened"`
	AverageDays *float64        `json:"averageDays"`
	MedianDays  *int            `json:"medianDays"`
	OnTime      *float64        `json:"ontime"`
	BySeverity  []SeverityFixes `json:"bySeverity"`
	PerDay      []DayChanges    `json:"perDay"`
	Recent      []store.Change  `json:"recent"`
	NotFixed
}

func share(part, of int) *float64 {
	if of == 0 {
		return nil
	}
	v := float64(part) / float64(of)
	return &v
}

// Period returns one of the offered report periods: 30, 90 or 365 days.
func Period(text string) int {
	if n, _ := whole(text); n == 90 || n == 365 {
		return n
	}
	return 30
}

// HistoryOf are the IDs under which the history has the hosts of a team, as the rules give them today, or nil for all hosts.
func (w *World) HistoryOf(team string) []string {
	if team == "" {
		return nil
	}
	if team == noTeam {
		team = ""
	}
	out := []string{}
	for n := range w.Inv.Hosts {
		if w.teams[n] == team {
			id := w.Inv.Hosts[n].ID
			out = append(append(out, id), w.HistoryID(id)...)
		}
	}
	return out
}

// Remediation reports the last days, of all hosts or of those of a team.
func (w *World) Remediation(ctx context.Context, db *store.Store, days int, team string) (*Remediation, error) {
	hosts := w.HistoryOf(team)
	out := &Remediation{Days: days, Since: w.since(days), BySeverity: make([]SeverityFixes, len(triage.Levels)), PerDay: []DayChanges{}}
	var sum fixes
	span := w.lastDays(days)
	span.Hosts = hosts
	if err := db.EachRepair(ctx, span, sum.add); err != nil {
		return nil, err
	}
	perDay, err := db.ChangesByDay(ctx, out.Since, hosts)
	if err != nil {
		return nil, err
	}
	recent, _, err := db.ChangesPage(ctx, out.Since, "", hosts, nil, "", false, 25, 0)
	if err != nil {
		return nil, err
	}
	if out.Recorded, err = db.FirstChange(ctx); err != nil {
		return nil, err
	}
	out.Recent = append([]store.Change{}, recent...)
	for _, d := range perDay {
		out.PerDay = append(out.PerDay, DayChanges(d))
	}
	for i := range out.BySeverity {
		f := &sum.levels[i]
		out.BySeverity[i] = SeverityFixes{f.Fixes, f.median(), f.average(), share(f.InTime, f.Fixes), sum.reopened[i]}
	}
	out.Fixed, out.Reopened, out.NotFixed = sum.all.Fixes, total(&sum.reopened), sum.NotFixed
	out.AverageDays, out.OnTime, out.MedianDays = sum.all.average(), share(sum.all.InTime, sum.all.Fixes), sum.all.median()
	return out, nil
}

// mostChanges keeps the memory for an export within limits.
var mostChanges = 200000

// changeNames are the changes in the words of the page. Only what is called fixed is in the figures of the fixes.
var changeNames = map[string]string{store.Fixed: "Fixed", store.Reopened: "Reopened", store.FoundAgain: "Not counted as fixed: found again later", store.NoRecord: "Not counted as fixed: no record of what was seen"}

// ChangesTable is the list of changes as rows of a spreadsheet: those of one kind, or all, in the order of the list.
func (w *World) ChangesTable(ctx context.Context, db *store.Store, days int, kind, team string, by columns.Filters, sort string, up bool) ([][]string, error) {
	rows, _, err := db.ChangesPage(ctx, w.since(days), kind, w.HistoryOf(team), by, sort, up, mostChanges+1, 0)
	if err != nil {
		return nil, err
	}
	left := len(rows) > mostChanges
	rows = rows[:min(mostChanges, len(rows))]
	out := [][]string{{"Day", "Change", "CVE", "Host", "Group", "Severity", "Days to fix", "Within deadline"}}
	for _, r := range rows {
		took, inTime := "", ""
		if r.Kind == store.Fixed {
			took, inTime = optional(r.Days), "no"
			if value(r.OnTime) > 0 {
				inTime = "yes"
			}
		}
		out = append(out, []string{r.Day, changeNames[r.Kind], r.CVE, r.Name, r.Group, string(triage.Levels[r.Severity]), took, inTime})
	}
	if left {
		which := "first"
		if sort == "" || sort == "day" && !up {
			which = "latest"
		}
		out = append(out, []string{"Only the " + which + " " + number(mostChanges) + " changes are listed. Choose a shorter period for all of them."})
	}
	return out, nil
}

// Attention is what a team should hear about: findings that became past due since the last message, those that are past
// due for longer but were in no message yet, those due soon, and fixes the scanner did not confirm. The findings are
// counted per CVE.
type Attention struct {
	Late, Missed, Soon map[string]int
	Since              string // the day of the last message, empty when that was yesterday or there was none
	Unconfirmed        int
	Unreported         int // open findings that nobody reports any more
	// CVEs that were closed as not affected or false positive before they were known to be exploited, each once.
	Overtaken []string

	lateOn, missedOn, soonOn map[string]map[string]int // the same by kind: hosts, images and apps

	// Which of the open findings of a CVE these are, by the host and the day when they are due.
	isLate, isMissed, isSoon func(cve, host string, due int) bool
}

// noBody is no team: its entry says since when nobody has heard what left the decisions for many findings.
const noBody = ""

func newAttention(since string) *Attention {
	return &Attention{Late: map[string]int{}, Missed: map[string]int{}, Soon: map[string]int{}, Since: since,
		lateOn: map[string]map[string]int{}, missedOn: map[string]map[string]int{}, soonOn: map[string]map[string]int{}}
}

// Attention collects it for all teams in one pass. The key "all" holds everything, "none" the hosts without a team. Told
// is what the messages before have named, nil when there was none.
func (w *World) Attention(dueDays int, at time.Time, told *Told) map[string]*Attention {
	today := int(at.Unix() / 86400)
	last, since := today-1, ""
	if told != nil {
		if day, ok := dayNumber(told.Day); ok && day < last {
			last, since = day, told.Day
		}
	}
	count := func(on map[string]map[string]int, id string, host int) {
		if on[id] == nil {
			on[id] = map[string]int{}
		}
		on[id][kindOf(&w.Inv.Hosts[host])]++
	}
	by := map[string]*Attention{noBody: {Since: told.heardAt(at)}}
	each := func(n int, do func(a *Attention, all bool)) {
		for _, id := range []string{allTeams, w.TeamOf(n)} {
			if by[id] == nil {
				by[id] = newAttention(since)
				late := func(cve, host string, due int) bool { return due < today && !told.named(cve, host, id == allTeams) }
				by[id].isLate = func(cve, host string, due int) bool { return due >= last && late(cve, host, due) }
				by[id].isMissed = func(cve, host string, due int) bool { return due < last && late(cve, host, due) }
				by[id].isSoon = func(_, _ string, due int) bool { return due >= today && due <= today+dueDays }
			}
			do(by[id], id == allTeams)
		}
	}
	w.late(today, func(cve int, x *finding) {
		id, host := w.Inv.CVEs[cve].ID, w.Inv.Hosts[x.host].ID
		each(x.host, func(a *Attention, all bool) {
			switch {
			case told.named(id, host, all):
			case x.due >= last:
				a.Late[id]++
				count(a.lateOn, id, x.host)
			default:
				a.Missed[id]++
				count(a.missedOn, id, x.host)
			}
		})
	})
	for _, r := range w.Sum.Rows {
		if r.Due > today+dueDays {
			continue
		}
		id := w.Inv.CVEs[r.CVE].ID
		for p := int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); p++ {
			if x := w.finding(r.CVE, p, today, r.Exploited); x.due >= today && x.due <= today+dueDays {
				each(x.host, func(a *Attention, _ bool) { a.Soon[id]++; count(a.soonOn, id, x.host) })
			}
		}
	}
	for id, teams := range w.overtakenFacts() {
		for team := range teams {
			if told.heard(id, team) {
				continue
			}
			if by[team] == nil {
				by[team] = newAttention(since)
			}
			by[team].Overtaken = append(by[team].Overtaken, id)
		}
	}
	for n, lost := range w.lostOn {
		if lost > 0 {
			each(n, func(a *Attention, _ bool) { a.Unreported += lost })
		}
	}
	for _, on := range w.Sum.Unconfirmed {
		for _, n := range on {
			each(int(n), func(a *Attention, _ bool) { a.Unconfirmed++ })
		}
	}
	return by
}
