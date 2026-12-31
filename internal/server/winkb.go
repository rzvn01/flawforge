package server

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/winkb"
)

// Where the list of Windows builds and their updates is in the database.
const windowsUpdatesBlob = "windows-updates"

// refreshWindowsUpdates returns the job that keeps the list of Windows builds and their updates: it takes what another
// replica or an earlier start has stored, and downloads the months that are missing once a day, and an hour after a
// failure. Only a site that switched it on runs it.
func (s *Server) refreshWindowsUpdates() func(context.Context) {
	var used, tried time.Time
	failed := false
	return func(ctx context.Context) {
		list := &winkb.List{}
		saved, err := s.db.LoadBlob(ctx, windowsUpdatesBlob, list)
		if err != nil {
			report("The stored list of Windows updates could not be read", err)
			return
		}
		if saved.After(used) {
			used = saved
			s.useWindowsUpdates(list.Builds)
		}
		due := saved.Add(s.cfg.Feeds.Every)
		if failed {
			due = tried.Add(time.Hour)
		}
		if time.Now().Before(due) {
			return
		}
		tried = time.Now()
		next, err := winkb.Load(ctx, s.client, cmp.Or(s.cfg.Feeds.WindowsURL, winkb.URL), list, tried)
		if ctx.Err() != nil {
			return
		}
		if failed = err != nil; failed {
			slog.Error("The list of Windows updates could not be downloaded completely. Keeping what was read.", failure(err)...)
			if len(next.Months) == len(list.Months) {
				return
			}
		}
		if err := s.db.SaveBlob(ctx, windowsUpdatesBlob, next); err != nil {
			report("Keeping the list of Windows updates failed", err)
			failed = true
		}
		s.useWindowsUpdates(next.Builds)
		slog.Info("Windows updates loaded", "builds", len(next.Builds), "months", len(next.Months))
	}
}

// useWindowsUpdates takes a list of builds and their updates.
func (s *Server) useWindowsUpdates(builds map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if builds == nil {
		builds = map[string]string{}
	}
	if s.windows != nil && maps.Equal(s.windows, builds) {
		return
	}
	s.windows = builds
	if s.inventory != nil {
		s.use(s.build(s.inventory))
	}
}

// nameWindowsUpdates says which update brings the fixed build, for the packages that are the Windows of their host: it has
// the same name, with or without the build. A program can have a version that looks like a build. Without the list it
// says nothing.
func nameWindowsUpdates(now *state, host string, list []installed) {
	if now.WindowsUpdates == nil {
		return
	}
	n := now.Inv.Host(host)
	if n < 0 {
		return
	}
	os := now.Inv.Hosts[n].OS
	for i := range list {
		p := &list[i]
		if p.Fix == nil || !p.Fix.Exact || p.Pkg != os && !(strings.Contains(p.Pkg, " ") && strings.HasPrefix(os, p.Pkg+" ")) {
			continue
		}
		if kb, windows := winkb.Update(now.WindowsUpdates, p.Fix.Version); windows {
			p.Update = &kb
		}
	}
}
