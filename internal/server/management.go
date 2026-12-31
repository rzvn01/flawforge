package server

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// comparisonTime is how long a comparison may work in the database.
var comparisonTime = time.Minute

// managementOf makes the report for the period and the hosts in a request, at most every five minutes the same one.
func (s *Server) managementOf(c *call) (*app.Management, error) {
	p, err := c.PeriodOf(c.q)
	if err != nil {
		return nil, err
	}
	team, group := c.q.Get("team"), c.q.Get("group")
	key := strings.Join([]string{p.ID, p.First, p.Last, team, group}, "\x00")
	m, err := c.summaries.get(key, func() (*app.Management, error) {
		// Each reads the whole history several times. The other connections to the database are for everybody else, and
		// one person with many dates leaves a place for others. The demo has a small history in memory.
		if s.cfg.Live {
			if !s.comparing.enter(c.ctx(), c.user.Actor, reportWait) {
				return nil, errorf(http.StatusServiceUnavailable, "Other comparisons are being made. Try again in a minute.")
			}
			defer s.comparing.leave(c.user.Actor)
		}
		if m, ok := c.summaries.peek(key); ok { // somebody asked for the same meanwhile
			return m, nil
		}
		ctx, cancel := context.WithTimeout(c.ctx(), comparisonTime)
		defer cancel()
		m, err := c.Management(ctx, s.db, p, team, group, s.cfg.HistoryDays)
		if err != nil && ctx.Err() == context.DeadlineExceeded && c.ctx().Err() == nil {
			slog.Warn("A comparison of two dates took too long", "from", p.First, "to", p.Last, "limit", comparisonTime.String())
			return nil, errorf(http.StatusServiceUnavailable, "This comparison takes too long, so it was stopped. Choose a shorter time.")
		}
		if err == nil {
			m.Sources = append(s.unreadable(c), m.Sources...)
		}
		return m, err
	})
	if err == nil && c.user.Admin {
		m = m.ForAdmins()
	}
	return m, err
}

// unreadable says which connections cannot be read, since when, and how much depends on them.
func (s *Server) unreadable(c *call) (out []string) {
	for _, x := range s.connections(c) {
		if x.State != "problem" && x.State != "waits" {
			continue
		}
		name := x.Name
		if x.Scanner != "" && x.Scanner != name {
			name += " (" + x.Scanner + ")"
		}
		text := name + " cannot be read"
		if at, err := time.Parse(time.RFC3339, x.Since); err == nil {
			text = name + " could not be read since " + at.UTC().Format("2 January 2006, 15:04") + " UTC"
		}
		switch x.Assets {
		case 0:
			text += "."
		case 1:
			text += ". What it knows of 1 asset is as old as that."
		default:
			text += ". What it knows of " + strconv.Itoa(x.Assets) + " assets is as old as that."
		}
		out = append(out, text)
	}
	return
}

// closing counts by severity what decisions closed.
type closing struct{ accepted, others [5]int }

// closedBefore counts for every scope what was closed so many days ago, by the decisions that there were then.
func closedBefore(now *state) map[string][]closing {
	out := map[string][]closing{}
	for scope := range now.Standings() {
		out[scope] = make([]closing, scan.DemoDays+1)
	}
	for i, applied := range now.Sum.Applied {
		for k, e := range applied {
			if e == nil || slices.Index(triage.States, e.State) <= triage.LastOpen {
				continue
			}
			p := int(now.Inv.First[i]) + k
			n, level := int(now.Inv.On[p]), now.Inv.Code[p]>>7
			at, err := time.Parse(time.RFC3339, e.At)
			if err != nil {
				continue
			}
			for _, scope := range []string{"all", "team:" + now.TeamOf(n), "group:" + now.Inv.Hosts[n].Group} {
				for ago := 0; ago <= min(scan.DemoDays, int(time.Since(at).Hours()/24)); ago++ {
					if x := &out[scope][ago]; e.State == "Risk accepted" {
						x.accepted[level]++
					} else {
						x.others[level]++
					}
				}
			}
		}
	}
	return out
}

// demoDay makes up what one day ended with, so many days ago. The teams have their figures already.
func (s *Server) demoDay(ctx context.Context, now *state, ago int, teams []store.TeamCount, closed map[string][]closing) error {
	live := now.Standings()
	was := func(scope string, late int) *store.Standing {
		part, done := live[scope], closed[scope][ago]
		out := &store.Standing{Findings: [5]int(scan.DemoPast(part.Findings[:], ago)), Accepted: &done.accepted}
		for i, n := range out.Findings {
			out.Open[i] = max(0, n-done.accepted[i]-done.others[i])
		}
		out.Late = spread(min(late, total(out.Open)), part.Late)
		if part.Exploited != nil {
			n := share(*part.Exploited, total(out.Open), total(part.Open))
			out.Exploited = &n
		}
		return out
	}
	by, late := map[string]*store.Standing{}, 0
	for _, t := range teams {
		late += t.Overdue
		by["team:"+t.Team] = was("team:"+t.Team, t.Overdue)
	}
	all := live["all"]
	for scope, part := range live {
		if !strings.HasPrefix(scope, "team:") {
			by[scope] = was(scope, share(total(part.Late), late, total(all.Late)))
		}
	}
	for n := range now.Inv.Hosts {
		if h := &now.Inv.Hosts[n]; scan.DemoJoined(h) >= ago {
			by["all"].Hosts++
			by["group:"+h.Group].Hosts++
			by["team:"+now.TeamOf(n)].Hosts++
		}
	}
	for _, g := range scan.DemoGone {
		if g.Ago < ago {
			by["all"].Hosts++
			by["group:"+g.Host.Group].Hosts++
			by["team:"+s.demoTeam(&g.Host)].Hosts++
		}
	}
	return s.db.RecordStandings(ctx, demoDate(ago), by)
}

func demoDate(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }

func (s *Server) demoTeam(h *triage.Host) string {
	return cmp.Or(triage.TeamOf(s.base.HostOwners, h), "none")
}

// demoHosts makes up when the hosts joined, and the ones that are gone.
func (s *Server) demoHosts(ctx context.Context, now *state) error {
	joined := map[int][]store.HostDay{}
	for n := range now.Inv.Hosts {
		h := &now.Inv.Hosts[n]
		ago := scan.DemoJoined(h)
		joined[ago] = append(joined[ago], store.HostDay{ID: h.ID, Name: h.Name, Group: h.Group, Team: now.TeamOf(n)})
	}
	for _, g := range scan.DemoGone {
		h := store.HostDay{ID: g.Host.ID, Name: g.Host.Name, Group: g.Host.Group, Team: s.demoTeam(&g.Host), Findings: total(g.Findings), Critical: g.Findings[4]}
		joined[scan.DemoDays] = append(joined[scan.DemoDays], h)
		joined[g.Ago+1] = append(joined[g.Ago+1], h)
	}
	var scans []store.ScanDay
	for ago := range scan.DemoDays + 1 {
		scans = append(scans, store.ScanDay{Day: demoDate(ago)})
	}
	for n := range now.Inv.Hosts {
		h := &now.Inv.Hosts[n]
		if h.Agent == nil || h.Agent.LastSeen == "" {
			continue
		}
		for ago := range scan.DemoJoined(h) + 1 {
			// Now and then a computer was switched off.
			if day := demoDate(ago); day <= h.Agent.LastSeen && (n+ago)%23 != 0 {
				scans = append(scans, store.ScanDay{Host: h.ID, Scanner: triage.Wazuh, Day: day})
			}
		}
	}
	if err := s.db.RecordScans(ctx, scans); err != nil {
		return err
	}
	for ago, hosts := range joined {
		if err := s.db.RecordHosts(ctx, demoDate(ago), hosts); err != nil {
			return err
		}
	}
	return nil
}

func total(by [5]int) (n int) {
	for _, x := range by {
		n += x
	}
	return
}

func share(n, part, whole int) int {
	if whole == 0 {
		return 0
	}
	return n * part / whole
}

// spread divides a number like another one is divided.
func spread(n int, like [5]int) (out [5]int) {
	whole, left, most := total(like), n, 0
	for i, x := range like {
		out[i] = share(x, n, whole)
		left -= out[i]
		if x > like[most] {
			most = i
		}
	}
	out[most] += left
	return
}
