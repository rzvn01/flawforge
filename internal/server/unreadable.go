package server

import (
	"context"
	"maps"
	"slices"
	"strings"
	"time"
)

// unreadable is a stored report that this version cannot read.
type unreadable struct {
	ID      string `json:"id"`
	Since   string `json:"since,omitempty" about:"When FlawForge noticed it."`
	Name    string `json:"name,omitempty" about:"Of the asset, when that much can be read."`
	Scanner string `json:"scanner,omitempty"`
	CVEs    *int   `json:"cves,omitempty" about:"How many CVEs it has, when that can be read."`
}

func (s *Server) unreadableReports(c *call) (out []unreadable) {
	if !c.user.Admin {
		return nil
	}
	for _, u := range s.reports.Load().Unreadable() {
		out = append(out, unreadable{u.ID, s.damagedSince(damagedReport + u.ID), u.Name, u.Scanner, u.CVEs})
	}
	return out
}

// What cannot be read, and since when, has to be the same after a restart and on all replicas.
const (
	damagedBlob       = "unreadable"
	damagedReport     = "report:"
	damagedConnection = "connection:"
)

func (s *Server) damagedSince(name string) string {
	if since := s.damaged.Load(); since != nil {
		return moment((*since)[name])
	}
	return ""
}

// noteDamaged remembers when each of them was seen first. Kind is the beginning of their names; those of this kind that are
// not in the list are fine again, or gone.
func (s *Server) noteDamaged(ctx context.Context, kind string, ids []string) {
	have := s.damaged.Load()
	if len(ids) == 0 && have != nil && !slices.ContainsFunc(slices.Collect(maps.Keys(*have)), func(name string) bool { return strings.HasPrefix(name, kind) }) {
		return
	}
	s.damagedLock.Lock()
	defer s.damagedLock.Unlock()
	since := map[string]time.Time{}
	if _, err := s.db.LoadBlob(ctx, damagedBlob, &since); err != nil {
		report("Since when something stored cannot be read is not known", err)
		return
	}
	before := maps.Clone(since)
	maps.DeleteFunc(since, func(name string, _ time.Time) bool {
		id, ok := strings.CutPrefix(name, kind)
		return ok && !slices.Contains(ids, id)
	})
	for _, id := range ids {
		if since[kind+id].IsZero() {
			since[kind+id] = time.Now().UTC().Truncate(time.Second)
		}
	}
	s.damaged.Store(&since)
	if !maps.Equal(before, since) {
		report("Since when something stored cannot be read was not saved", s.db.SaveBlob(ctx, damagedBlob, since))
	}
}
