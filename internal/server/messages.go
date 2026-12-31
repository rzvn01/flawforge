package server

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/notify"
)

// sendMessages is one round of notifications. Every replica makes it; the database gives each message to one of them.
func (s *Server) sendMessages(ctx context.Context) {
	if ctx.Err() != nil || s.now.Load() == nil || s.allStale() || !s.channels.HasMail() && !s.channels.HasWebhook() {
		return
	}
	// The round counts as sent once it has begun, so stopping waits for it.
	ctx = context.WithoutCancel(ctx)
	// A recipient removed on another replica must not get this message.
	if err := s.db.Sync(ctx); err != nil {
		report("Notifications failed", err)
		return
	}
	now := s.fresh()
	plan := now.Settings.Notify
	if !plan.Enabled {
		report("Notifications failed", notify.Pause(ctx, s.db, time.Now()))
		return
	}
	var due map[string]*app.Attention // the same for every team
	var told *app.Told
	r := notify.Round{
		Store: s.db, Sender: s.channels, Plan: plan, Now: time.Now(),
		Digest: func(ctx context.Context, team string, at time.Time) (*notify.Message, error) {
			if due == nil {
				var err error
				if told, err = s.told(ctx); err != nil {
					return nil, err
				}
				due = now.Attention(plan.DueDays, at, told)
			}
			return s.daily(ctx, now, team, plan.DueDays, at, told, due)
		},
		Told: func(ctx context.Context, at time.Time, failed map[string]bool) error {
			if due == nil {
				return nil // there is no recipient
			}
			return s.db.SaveBlob(ctx, toldBlob, now.TellAll(told, at, failed))
		},
		Weekly:  func(ctx context.Context, team string) (*notify.Message, error) { return s.weekly(ctx, now, team) },
		Monthly: func(ctx context.Context, team string) (*notify.Message, error) { return s.monthly(ctx, now, team) },
		Alert: func(ctx context.Context, team string, ids []string) (*notify.Message, error) {
			return s.alert(ctx, now, team, ids)
		},
		New: func(ctx context.Context, team string, ids []string) (*notify.Message, error) {
			return s.newFindings(ctx, now, team, ids)
		},
		Severe: func() []notify.Severe { return now.Severe(plan.New) },
		Before: func(ctx context.Context, ids []string, day string) ([]string, error) {
			return now.HadBefore(ctx, s.db, ids, day)
		},
		Complete: !s.missing(), Scanners: now.Scanners(),

		KEVLoaded: len(now.Exploited) > 0, Teams: now.HostTeams(),
	}
	if r.KEVLoaded {
		r.Exploited = now.OpenExploited()
	}
	report("Notifications failed", r.Run(ctx))
}

// daily writes the daily message to a team. Due has what needs attention, by team, as all hosts have it.
func (s *Server) daily(ctx context.Context, now *state, team string, days int, at time.Time, told *app.Told, due map[string]*app.Attention) (*notify.Message, error) {
	view, err := s.mailView(ctx, now, team)
	if err != nil {
		return nil, err
	}
	if view != now {
		due = view.Attention(days, at, told)
	}
	return view.Digest(team, days, due).Message(s.origin), nil
}

// alert writes the message about exploited vulnerabilities, nil when the team has no open finding of them.
func (s *Server) alert(ctx context.Context, now *state, team string, ids []string) (*notify.Message, error) {
	view, err := s.mailView(ctx, now, team)
	if err != nil {
		return nil, err
	}
	if cves := view.Alert(team, ids); len(cves) > 0 {
		return notify.Alert(cves, s.origin), nil
	}
	return nil, nil
}

// newFindings writes the message about new findings, nil when there is nothing to say.
func (s *Server) newFindings(ctx context.Context, now *state, team string, ids []string) (*notify.Message, error) {
	view, err := s.mailView(ctx, now, team)
	if err != nil {
		return nil, err
	}
	if f := view.Fresh(team, now.Settings.Notify.New, ids); f != nil {
		return f.Message(s.origin), nil
	}
	return nil, nil
}

// mailView is the state from which a message to a team is made. Where there are people who see only the hosts of their
// teams, it is what such a person of this team sees, so that the message names nothing about hosts of others. When that
// cannot be found out or made, there is no message.
func (s *Server) mailView(ctx context.Context, now *state, team string) (*state, error) {
	if team == "all" || team == "none" { // the readers of these see everything
		return now, nil
	}
	if some, err := s.teamReadersSetUp(ctx); err != nil || !some {
		return now, err
	}
	return s.parts.of(ctx, s, now, []string{team})
}

// cannotRead are the sentences about what cannot be read, for a message from a view. They name connections and assets,
// which can be those of others, so a view only says that something is missing.
func (s *Server) cannotRead(ctx context.Context, now, view *state) ([]string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	if err != nil {
		return nil, err
	}
	all := s.unreadable(&call{state: now, r: r, user: &auth.User{}, who: &app.User{}})
	if view != now && len(all) > 0 {
		return []string{"A scanner cannot be read, so the figures can be old."}, nil
	}
	return all, nil
}

const toldBlob = "digest:told"

// told is what the daily messages have named already, nil before the first one.
func (s *Server) told(ctx context.Context) (*app.Told, error) {
	out := &app.Told{}
	saved, err := s.db.LoadBlob(ctx, toldBlob, out)
	if err != nil || saved.IsZero() {
		return nil, err
	}
	return out, nil
}

// monthly writes the report about the last whole month, nil for a team without hosts.
func (s *Server) monthly(ctx context.Context, now *state, team string) (*notify.Message, error) {
	if team != "all" && !slices.Contains(now.HostTeams(), team) {
		return nil, nil
	}
	p, err := now.PeriodOf(url.Values{"period": {"month"}})
	if err != nil {
		return nil, err
	}
	of := team
	if of == "all" {
		of = ""
	}
	view, err := s.mailView(ctx, now, team)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*comparisonTime)
	defer cancel()
	m, err := view.Management(ctx, s.db, p, of, "", s.cfg.HistoryDays)
	if err != nil {
		return nil, err
	}
	sources, err := s.cannotRead(ctx, now, view)
	if err != nil {
		return nil, err
	}
	if view != now {
		m.Rules = nil // the sentences quote settings that name hosts and groups of others
	}
	m.Sources = append(sources, m.Sources...)
	return view.Monthly(team, m).Message(s.origin), nil
}

// weekly writes the weekly report of a team, nil when the team has no figures.
func (s *Server) weekly(ctx context.Context, now *state, team string) (*notify.Message, error) {
	view, err := s.mailView(ctx, now, team)
	if err != nil {
		return nil, err
	}
	teams, err := s.teamFigures(ctx, view)
	if err != nil {
		return nil, err
	}
	// The fixes of all hosts are counted for the message about all only. What is kept of them is shared, so a view never asks.
	month := &app.Remediation{}
	if view == now {
		if month, err = s.remediation(ctx, now, app.ReportDays, ""); err != nil {
			return nil, err
		}
	}
	trend, err := s.db.TeamTrend(ctx, team, time.Now().UTC().AddDate(0, 0, -7).Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	last, err := view.LastDays(ctx, s.db, 7, team, s.cfg.HistoryDays)
	if err != nil {
		return nil, err
	}
	sources, err := s.cannotRead(ctx, now, view)
	if err != nil {
		return nil, err
	}
	if view != now && last != nil {
		last.Rules = nil // see monthly
	}
	if last != nil {
		last.Sources = append(sources, last.Sources...)
	}
	w := view.Weekly(team, teams, month, trend, last)
	if w == nil {
		return nil, nil
	}
	return w.Message(s.origin), nil
}
