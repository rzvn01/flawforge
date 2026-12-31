package server

import (
	"context"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/feeds"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// openDemo prepares the demo: made-up data in a file, and everybody is the same person.
func (s *Server) openDemo(ctx context.Context) (err error) {
	s.base.Owners, s.base.HostOwners, s.base.HostContext = scan.DemoOwners, scan.DemoHostOwners, scan.DemoHostContext
	if s.db, err = store.OpenSQLite(ctx, s.cfg.Demo.File); err != nil {
		return &stepError{"Database", err}
	}
	saves := s.db.Settings()
	s.uploaded = saves.At(uploads)
	s.auth = auth.Demo(accounts{s.db}, s.cfg.Demo.Admin)
	if s.cfg.Demo.TeamReader {
		s.auth.ShowTeam()
	}
	trend, err := s.db.TeamTrend(ctx, "g-ot", "2000-01-01")
	if err == nil {
		err = s.refresh(ctx, 0)
	}
	if err == nil && len(trend) == 0 {
		err = s.demoTrend(ctx)
	}
	if err != nil {
		s.db.Close()
		return &stepError{"Demo data", err}
	}
	now := s.now.Load()
	s.useChecks(scan.DemoAssessment(now.Inv, time.Now()))
	return nil
}

// demoInventory makes up the fleet, and the first time also what people decided and what changed.
func (s *Server) demoInventory(ctx context.Context) (*store.Snapshot, error) {
	now := time.Now()
	inv := scan.DemoFleet(now)
	if s.cfg.Demo.Benchmark {
		inv = scan.SizedFleet(now, 1500, 38832, 5000000)
	}
	settings, _ := s.settings()
	for actor, username := range map[string]string{"Demo analyst": "analyst@example.org", "Demo colleague": "colleague@example.org"} {
		if err := s.db.SavePerson(ctx, store.Person{Actor: actor, Username: username, At: stamp()}); err != nil {
			return nil, err
		}
	}
	if len(s.db.Events()) == 0 {
		events := scan.DemoEvents(inv, now, settings.Approval != "off")
		if err := s.db.Append(ctx, events[:min(5000, len(events))], 0, ""); err != nil {
			return nil, err
		}
	}
	known, err := s.db.HasChanges(ctx)
	if err != nil {
		return nil, err
	}
	if !known {
		changes := scan.DemoChanges(inv, now, settings.SLA.Deadlines())
		for _, d := range append(changes, scan.DemoFixes(inv, now, settings.SLA.Deadlines(), changes)...) {
			// SQLite is much faster with short statements.
			for part := range slices.Chunk(d.Rows, 40) {
				if err := s.db.AddChanges(ctx, d.Kind, d.Day, part); err != nil {
					return nil, err
				}
			}
		}
	}
	if err := s.demoReports(ctx, inv, now); err != nil {
		return nil, err
	}
	made := scan.DemoFeeds(s.reports.Load().Inventory(inv, s.groups.Of), now)
	next := feeds.Join(nil, nil)
	next.Source, next.Updated = made.Source, store.Stamp(made.Updated)
	next.Exploited, next.Chance = make(map[string]app.Exploit, len(made.KEV)), make(map[string]app.Probability, len(made.EPSS))
	for id, e := range made.KEV {
		next.Exploited[id] = app.Exploit{Added: e.Added, Due: e.Due, Ransomware: e.Ransomware, Name: e.Name}
	}
	for id, p := range made.EPSS {
		next.Chance[id] = app.Probability(p)
	}
	next.EU = &feeds.Part{Kind: "eukev", Date: made.Updated.UTC().Format(time.DateOnly), From: "demo", At: store.Stamp(made.Updated), Exploited: map[string]app.Exploit{}}
	for id, day := range made.EU {
		next.EU.Exploited[id] = app.Exploit{Added: day, Name: "Demo exploited vulnerability"}
	}
	s.mu.Lock()
	s.feeds = next
	s.mu.Unlock()
	s.loadUploads(ctx)
	return &store.Snapshot{Inventory: inv}, nil
}

// demoReports hands in reports of two more scanners, unless there are some.
func (s *Server) demoReports(ctx context.Context, inv *triage.Inventory, now time.Time) error {
	if err := s.syncReports(ctx); err != nil || len(s.reports.Load().All()) > 0 || s.cfg.Demo.Benchmark {
		return err
	}
	s.mu.Lock()
	if s.inventory == nil {
		s.inventory = &store.Snapshot{Inventory: inv}
	}
	s.mu.Unlock()
	// What runs in the cluster and what is in the office comes from the connections that the demo shows, the rest from a
	// person.
	type sender struct{ connection, group string } // the hosts of the fleet keep the group of their agent
	from := map[sender][]parser.Report{}
	devices, servers, cluster := sender{"demo-office", "Network devices"}, sender{"demo-office", "Application servers"}, sender{"demo-cluster", ""}
	for _, r := range scan.DemoReports(inv, now) {
		var by sender
		switch {
		case strings.HasPrefix(r.Asset.OS, "Windows Server"):
			by = servers
		case r.Scanner == "Greenbone":
			by = devices
		case len(r.Asset.Used) > 0:
			by = cluster
		}
		from[by] = append(from[by], r)
	}
	for _, x := range []sender{{}, cluster, devices, servers} {
		by := handedBy{who: "Demo colleague", at: now}
		if x.connection != "" {
			by = handedBy{who: "FlawForge", at: now, from: []string{x.connection}, group: x.group}
		}
		if _, err := s.takeReports(ctx, from[x], by); err != nil {
			return err
		}
	}
	return nil
}

// demoTrend makes up two months of figures per team that lead to those of today.
func (s *Server) demoTrend(ctx context.Context) error {
	now := s.now.Load()
	counts, closed, live := now.TeamCounts(), closedBefore(now), now.Standings()
	past := func(n, days, team int, slope, wave, period float64) int {
		return int(math.Floor(float64(n)*(1+float64(days)*slope+wave*math.Sin(float64(days)/period+float64(team))) + 0.5))
	}
	for d := 1; d <= scan.DemoDays; d++ {
		rows := make([]store.TeamCount, len(counts))
		for i, t := range counts {
			// What was there and not closed by a decision of that time was open.
			open := total([5]int(scan.DemoPast(live["team:"+t.Team].Findings[:], d))) - total(closed["team:"+t.Team][d].accepted) - total(closed["team:"+t.Team][d].others)
			rows[i] = store.TeamCount{Team: t.Team, Open: open, Overdue: min(open, past(t.Overdue, d, i, 0.009, 0.05, 7))}
		}
		if err := s.db.RecordTeams(ctx, time.Now().UTC().AddDate(0, 0, -d).Format(time.DateOnly), rows); err != nil {
			return err
		}
		if err := s.demoDay(ctx, now, d, rows, closed); err != nil {
			return err
		}
	}
	return s.demoHosts(ctx, now)
}
