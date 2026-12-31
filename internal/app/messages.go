package app

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Digest writes down what a team should hear about today.
func (w *World) Digest(team string, dueDays int, by map[string]*Attention) *notify.Digest {
	a := by[team]
	if a == nil {
		a = &Attention{}
	}
	d := &notify.Digest{Team: team, Name: w.TeamName(team), DueDays: dueDays, Since: a.Since, Late: w.batch(a.Late, a.lateOn, a.isLate, team), Missed: w.batch(a.Missed, a.missedOn, a.isMissed, team), Soon: w.batch(a.Soon, a.soonOn, a.isSoon, team),
		Unconfirmed: a.Unconfirmed, Unreported: a.Unreported, Unlisted: len(w.Exploited) == 0, Lacking: len(w.Exploited) > 0 && len(w.guarded()) == 0}
	d.Overtaken = slices.Sorted(slices.Values(a.Overtaken))
	limit := isoDay(w.today() + 14)
	mine := func(e *triage.Event) bool {
		// What belongs to a team that was removed goes to those who look after the hosts without one.
		return team == allTeams || e.OwnerGroup == team || team == noTeam && e.OwnerGroup != "" && !has(w.Settings.Owners, e.OwnerGroup)
	}
	for _, e := range slices.Concat(w.Sum.Active, w.setsInForce()) {
		if e.Expires != "" && e.Expires <= limit && mine(e) {
			d.Ending = append(d.Ending, notify.Ending{CVE: cmp.Or(e.CVE, e.Value), State: e.State.Shown(), Expires: e.Expires})
		}
	}
	d.Back, d.CameBack = w.leftSets(cmp.Or(value(by[noBody]).Since, w.Now().Add(-24*time.Hour).UTC().Format(timeText)), mine)
	slices.SortStableFunc(d.Ending, func(a, b notify.Ending) int { return strings.Compare(a.Expires, b.Expires) })
	for _, e := range w.Sum.Waiting {
		if mine(e) {
			d.Waiting++
		}
	}
	for _, l := range w.live {
		if l.Asks(w.rules.Now) && mine(l.event) {
			d.Waiting++
		}
	}
	return d
}

// batch counts findings and names the five CVEs with the most, the more urgent ones first when they have the same number.
func (w *World) batch(byCVE map[string]int, on map[string]map[string]int, counted func(cve, host string, due int) bool, team string) (b notify.Batch) {
	if len(byCVE) == 0 {
		return
	}
	for _, r := range w.Sum.Rows {
		c := &w.Inv.CVEs[r.CVE]
		if n := byCVE[c.ID]; n > 0 {
			b.Findings += n
			b.Top = append(b.Top, notify.CVE{ID: c.ID, Hosts: n, Places: placesUnlessHosts(on[c.ID])})
		}
	}
	slices.SortStableFunc(b.Top, func(a, b notify.CVE) int { return b.Hosts - a.Hosts })
	b.Top = b.Top[:min(5, len(b.Top))]
	for k := range b.Top {
		c := &b.Top[k]
		i := w.Inv.CVE(c.ID)
		c.Pkg, c.Due = w.packagesDue(i, team, counted)
	}
	return
}

// packagesDue names the packages of a CVE on the hosts of a team, only of the open findings that a message counts, and the
// first day on which one of these is due.
func (w *World) packagesDue(cve int, team string, counted func(cve, host string, due int) bool) (names, first string) {
	today, id := w.today(), w.Inv.CVEs[cve].ID
	_, exploited := w.Exploited[id]
	due := triage.Never
	names = w.packagesOn(cve, func(p int) bool {
		host := int(w.Inv.On[p])
		if team != allTeams && w.TeamOf(host) != team {
			return false
		}
		x := w.finding(cve, p, today, exploited)
		if x.state > triage.LastOpen || !counted(id, w.Inv.Hosts[host].ID, x.due) {
			return false
		}
		due = min(due, x.due)
		return true
	})
	return names, value(dueDay(due))
}

// Weekly writes down how a team stands, compared with a week ago. It returns nil for a team without figures. Last is the
// report about the last seven days, which knows why the numbers moved, or nil.
func (w *World) Weekly(team string, teams []*TeamFigures, month *Remediation, trend []store.TeamDay, last *Management) *notify.Weekly {
	out := &notify.Weekly{Team: team, Name: w.TeamName(team), Support: w.supportLine(team)}
	exploited, found := 0, team == allTeams
	for _, t := range teams {
		if team != allTeams && t.ID != team {
			continue
		}
		found = true
		out.Open += t.Open
		out.Overdue += t.Overdue
		out.Pending += t.Pending
		out.Critical += t.Critical
		out.Fixed += t.Fixed
		out.OnTime += t.OnTime
		out.Reopened += t.Reopened
		out.MedianDays = t.MedianDays
		out.NotFixed = t.NotFixed.text()
		exploited += t.KEV
	}
	if !found {
		return nil
	}
	if team == allTeams {
		// A host that is gone since has no team, but its fixes count.
		out.MedianDays, out.Fixed, out.Reopened, out.NotFixed = month.MedianDays, month.Fixed, month.Reopened, month.NotFixed.text()
		out.OnTime = int(math.Round(value(month.OnTime) * float64(month.Fixed)))
	}
	if len(w.Exploited) > 0 {
		out.Exploited = &exploited
	}
	week := isoDay(w.today() - 7)
	for _, day := range trend {
		if day.Day == week {
			out.Before = &notify.Standing{Open: day.Open, Overdue: day.Overdue}
		}
	}
	if last == nil {
		return out
	}
	out.Sentence, out.Sources, out.Rules = last.Sentence, last.Sources, last.Rules
	out.Accepted = &notify.Accepted{Findings: last.Accepted.Findings, Critical: last.Accepted.Levels[criticalLevel]}
	if out.Before != nil && value(last.Open.ThenDay) == week {
		out.Why = last.Why
		if a, b := last.then, last.now; a != nil && b != nil && a.Accepted != nil && b.Accepted != nil {
			out.Accepted.Change = new(total(b.Accepted) - total(a.Accepted))
		}
	}
	return out
}

// placesUnlessHosts counts in words when there are images or apps. With hosts alone, a number says enough.
func placesUnlessHosts(kinds map[string]int) string {
	if onlyKind(kinds) == assetKinds[0] {
		return ""
	}
	return kindsText(kinds)
}

// openOn calls do for the open findings of a CVE.
func (w *World) openOn(cve int, exploited bool, do func(team string, host, due int)) {
	today := w.today()
	for p := int(w.Inv.First[cve]); p < int(w.Inv.First[cve+1]); p++ {
		if x := w.finding(cve, p, today, exploited); x.state <= triage.LastOpen {
			do(cmp.Or(w.teams[x.host], noTeam), x.host, x.due)
		}
	}
}

// OpenExploited lists the exploited CVEs with open findings and the teams that have them.
func (w *World) OpenExploited() (out []notify.Open) {
	for _, r := range w.Sum.Rows {
		if !r.Exploited || r.Due == triage.Never {
			continue
		}
		teams := map[string]bool{}
		w.openOn(r.CVE, true, func(team string, _, _ int) { teams[team] = true })
		out = append(out, notify.Open{ID: w.Inv.CVEs[r.CVE].ID, Teams: sortedKeys(teams)})
	}
	return out
}

// HostTeams lists every team that has hosts, "none" included.
func (w *World) HostTeams() []string {
	teams := map[string]bool{}
	for _, team := range w.teams {
		teams[cmp.Or(team, noTeam)] = true
	}
	return sortedKeys(teams)
}

// Alert collects exploited CVEs for a team. CVEs without open findings on its hosts are left out.
func (w *World) Alert(team string, ids []string) (out []notify.CVE) {
	for _, id := range ids {
		i := w.Inv.CVE(id)
		if i < 0 {
			continue
		}
		c, due, on := notify.CVE{ID: id}, triage.Never, map[string]int{}
		w.openOn(i, true, func(of string, host, until int) {
			if team == allTeams || of == team {
				c.Hosts++
				on[kindOf(&w.Inv.Hosts[host])]++
				due = min(due, until)
			}
		})
		if c.Hosts > 0 {
			c.Due, c.Places = isoDay(due), placesUnlessHosts(on)
			c.Pkg, _ = w.packagesDue(i, team, func(_, _ string, _ int) bool { return true })
			out = append(out, c)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string { return slices.Sorted(maps.Keys(m)) }
