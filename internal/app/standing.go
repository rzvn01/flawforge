package app

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The scopes of a report, as they are stored.
const (
	teamScope  = "team:"
	groupScope = "group:"
)

const criticalLevel = 4

// standings counts the findings for all hosts, every team and every host group in one pass.
func (w *World) standings() map[string]*store.Standing {
	type cell struct{ team, group string }
	at, cells, sums := map[cell]int{}, make([]int, len(w.Inv.Hosts)), []*store.Standing{}
	important := make([]int, len(w.Inv.Hosts))
	for n := range w.Inv.Hosts {
		c := cell{w.TeamOf(n), w.Inv.Hosts[n].Group}
		i, ok := at[c]
		if !ok {
			i = len(sums)
			at[c] = i
			sums = append(sums, &store.Standing{Exploited: new(int), Accepted: new([5]int)})
		}
		cells[n] = i
		sums[i].Hosts++
		if w.facts[n].Critical {
			important[n] = 1
		}
	}
	today := w.today()
	for _, r := range w.Sum.Rows {
		var allowed [2][5]int
		for level := range allowed[0] {
			allowed[0][level] = w.rules.Deadlines.Allowed(level, r.Exploited, false)
			allowed[1][level] = w.rules.Deadlines.Allowed(level, r.Exploited, true)
		}
		first, applied := int(w.Inv.First[r.CVE]), w.Sum.Applied[r.CVE]
		for p := first; p < int(w.Inv.First[r.CVE+1]); p++ {
			n, level := w.Inv.On[p], w.Inv.Code[p]>>7
			s := sums[cells[n]]
			s.Findings[level]++
			if applied != nil && applied[p-first] != nil && !isOpen(applied[p-first]) {
				if applied[p-first].State == accepted {
					s.Accepted[level]++
				}
				continue
			}
			s.Open[level]++
			days := allowed[important[n]][level]
			if d := w.own[n]; d != nil {
				days = d.Allowed(int(level), r.Exploited, important[n] == 1)
			}
			if up := w.ratedAt(r.CVE, int(n)); up > int(level) {
				days = min(days, w.allowed(int(n), up, r.Exploited))
			}
			if int(w.Inv.Seen[p])+days < today {
				s.Late[level]++
			}
			if r.Exploited {
				*s.Exploited++
			}
		}
	}
	out := map[string]*store.Standing{allTeams: {Exploited: new(int), Accepted: new([5]int)}}
	for c, i := range at {
		for _, scope := range []string{allTeams, teamScope + c.team, groupScope + c.group} {
			s, more := out[scope], sums[i]
			if s == nil {
				s = &store.Standing{Exploited: new(int), Accepted: new([5]int)}
				out[scope] = s
			}
			for level := range s.Findings {
				s.Findings[level] += more.Findings[level]
				s.Open[level] += more.Open[level]
				s.Late[level] += more.Late[level]
				s.Accepted[level] += more.Accepted[level]
			}
			*s.Exploited += *more.Exploited
			s.Hosts += more.Hosts
		}
	}
	for _, s := range out {
		s.Unreadable = w.Unreadable // nobody knows which team or group they are about
	}
	if len(w.Exploited) == 0 {
		// Without the list nobody knows how many there are.
		for _, s := range out {
			s.Exploited = nil
		}
	}
	return out
}

// TeamOf is the team of a host. Without one it is "none".
func (w *World) TeamOf(n int) string { return cmp.Or(w.teams[n], noTeam) }

// Standings returns where everything stands now, by "all", "team:" and "group:" with a name.
func (w *World) Standings() map[string]*store.Standing { return w.stands() }

func isOpen(e *triage.Event) bool {
	return e.State == triage.States[0] || e.State == triage.States[1] || e.State == triage.States[triage.LastOpen]
}

// RecordDay saves where everything stands, for comparisons later.
func (w *World) RecordDay(ctx context.Context, db *store.Store, day string) error {
	hosts := make([]store.HostDay, 0, len(w.Inv.Hosts))
	critical := w.criticalOn()
	for _, h := range w.Sum.Hosts {
		x := &w.Inv.Hosts[h.N]
		hosts = append(hosts, store.HostDay{ID: x.ID, Name: x.Name, Group: x.Group, Team: w.TeamOf(h.N), Findings: h.Total, Critical: critical[h.N]})
	}
	return errors.Join(db.RecordStandings(ctx, day, w.stands()), db.RecordHosts(ctx, day, hosts), db.RecordScans(ctx, w.scanDays(day)))
}

// scanDays are the days on which every host was last looked at. For Wazuh that is the last day on which its agent was
// connected, and without the status of the agents the day on which Wazuh was read.
func (w *World) scanDays(day string) []store.ScanDay {
	out := []store.ScanDay{{Day: day}}
	read := w.Inv.WazuhRead()
	for n := range w.Inv.Hosts {
		h := &w.Inv.Hosts[n]
		if h.SeenBy()&triage.ByWazuh != 0 && !read.IsZero() {
			at := read.UTC().Format(time.DateOnly)
			if h.Agent != nil {
				at = h.Agent.LastSeen[:min(10, len(h.Agent.LastSeen))]
			}
			out = append(out, store.ScanDay{Host: h.ID, Scanner: triage.Wazuh, Day: at})
		}
		if h.Also != nil {
			for i := range h.Also.Reports {
				r := &h.Also.Reports[i]
				out = append(out, store.ScanDay{Host: h.ID, Scanner: r.Scanner, Day: r.Scanned.UTC().Format(time.DateOnly)})
			}
		}
	}
	return out
}

// criticalOn counts the critical findings of each host, with and without a decision.
func (w *World) criticalOn() []int {
	out := make([]int, len(w.Inv.Hosts))
	for p, code := range w.Inv.Code {
		if code>>7 == criticalLevel {
			out[w.Inv.On[p]]++
		}
	}
	return out
}

// KeepPackages remembers the packages of the CVEs that a scanner reported before and does not report any more, or nothing
// when there are several. A change without a package of its own gets its name from there. Another scanner may still have them, but
// their fixes are in the history now. What only other scanners know is no part of prev.
func KeepPackages(ctx context.Context, db *store.Store, prev, next *triage.Inventory) error {
	gone := map[string]string{}
	for i := range prev.CVEs {
		if c := &prev.CVEs[i]; next.CVE(c.ID) < 0 {
			if gone[c.ID] = ""; prev.OnePackage(i) {
				gone[c.ID] = c.Pkg
			}
		}
	}
	return db.KeepPackages(ctx, gone)
}

// scope is the part of the fleet that a report is about.
type scope struct {
	Kind string `json:"kind"` // all, team or group
	ID   string `json:"id"`
	Name string `json:"name"`

	key string // as it is stored
	has []bool // by host; nil for all
}

func (s *scope) holds(n int) bool { return s.has == nil || s.has[n] }

// scopeOf finds a team or a host group.
func (w *World) scopeOf(team, group string) (*scope, error) {
	s := &scope{Kind: allTeams, ID: allTeams, Name: "All hosts", key: allTeams}
	switch {
	case team != "" && group != "":
		return nil, fail(bad, "Choose a team or a host group, not both")
	case team != "":
		s.Kind, s.ID, s.Name, s.key = "team", team, w.TeamName(team), teamScope+team
		if _, ok := w.Settings.Owners[team]; !ok && team != noTeam {
			return nil, fail(notFound, "This team does not exist any more. Teams shows all that do.")
		}
	case group != "":
		s.Kind, s.ID, s.Name, s.key = "group", group, group, groupScope+group
	default:
		return s, nil
	}
	s.has = make([]bool, len(w.Inv.Hosts))
	some := false
	for n := range w.Inv.Hosts {
		s.has[n] = team != "" && w.TeamOf(n) == team || group != "" && w.Inv.Hosts[n].Group == group
		some = some || s.has[n]
	}
	if group != "" && !some {
		return nil, fail(notFound, "No host is in this group any more")
	}
	return s, nil
}
