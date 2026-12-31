package store

import (
	"context"
	"net/http"
	"slices"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Decisions for many findings have a table of their own, triage_sets, and what happens to them is in it too: rows are only
// added, and their numbers have no gap. They are no part of the history of the decisions, where each entry is about one CVE.

// ReportsMark is the mark of the reports as they are saved now, empty when there never were any.
func (s *Store) ReportsMark(ctx context.Context) (string, error) {
	found, err := texts(ctx, s, "SELECT mark FROM triage_reports WHERE id=''")
	if err != nil || len(found) == 0 {
		return "", err
	}
	return found[0], nil
}

// Sets returns the entries about decisions for many findings. Their number is the revision that AppendSets asks for.
func (s *Store) Sets() []triage.SetEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clip(s.sets)
}

// SyncSets reads the entries that were saved since the last call.
func (s *Store) SyncSets(ctx context.Context) error {
	s.mu.RLock()
	have, last := len(s.sets), s.lastSet
	s.mu.RUnlock()
	more, lost, err := entries(ctx, s, "triage_sets", have, last, onePart, func(*triage.SetEntry) {})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lost {
		s.sets = nil
	}
	return extend(&s.sets, &s.lastSet, more, "The history of decisions for many findings", "triage_sets")
}

// AppendSets saves entries, all or none. It fails like Append when somebody else saved such an entry since, or a decision:
// decisions is how long that history was. One that is saved in the same moment is no danger, because it comes after that
// number, and a decision on one finding always counts more. Without a version of the inventory, that is not checked.
func (s *Store) AppendSets(ctx context.Context, add []triage.SetEntry, revision, decisions int, version string) error {
	if len(add) == 0 {
		return &Error{http.StatusBadRequest, "Nothing to save"}
	}
	if !s.saving.TryLock() {
		return errBehind
	}
	defer s.saving.Unlock()
	if len(s.Sets()) != revision || len(s.Events()) != decisions {
		return errBehind
	}
	last := ""
	err := s.within(ctx, func(in *Store) error {
		if s.pool != nil && version != "" {
			// The lock keeps a new snapshot out until they are saved.
			found, err := texts(ctx, in, "SELECT 'x' FROM triage_cache WHERE id=1 AND (version=$1 OR previous=$1) FOR SHARE", version)
			if err != nil {
				return err
			}
			if len(found) == 0 {
				return conflict("Inventory changed. Reload and preview again.")
			}
		}
		later, err := texts(ctx, in, "SELECT 'x' FROM triage_events WHERE seq > $1 LIMIT 1", decisions)
		if err != nil {
			return err
		}
		if len(later) > 0 {
			return errBehind
		}
		for i := range add {
			text, err := pack(&add[i])
			if err != nil {
				return err
			}
			last = mark(text)
			err = in.exec(ctx, "INSERT INTO triage_sets(seq,payload) VALUES ($1,$2)", revision+1+i, text)
			if taken(err) {
				return errTaken
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sets) == revision {
		s.sets, s.lastSet = append(s.sets, add...), last
	}
	return nil
}

// leaveSets notes for good that findings left the decisions for many: they were fixed, or nobody reports them any more. It is a
// part of the transaction that records why, so whoever finds them again later cannot find them accepted, whatever happens in
// between and whichever replica looks first. Only what is recorded as saved counts, so it reads what the memory does not have.
func (s *Store) leaveSets(ctx context.Context, rows []triage.Change) error {
	if len(rows) == 0 {
		return nil
	}
	about := make(map[[2]string]bool, len(rows))
	for i := range rows {
		about[[2]string{rows[i].CVE, rows[i].Host}] = true
	}
	return s.noteLeft(ctx, func(log []triage.SetEntry, now time.Time, id func() string) []triage.SetEntry {
		return triage.LeftWith(log, about, now, id)
	})
}

// removeFromSets does the same for hosts whose asset somebody removed: what is handed in again later is open.
func (s *Store) removeFromSets(ctx context.Context, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	gone := make(map[string]bool, len(hosts))
	for _, id := range hosts {
		gone[id] = true
	}
	return s.noteLeft(ctx, func(log []triage.SetEntry, now time.Time, id func() string) []triage.SetEntry {
		return triage.LeftHosts(log, gone, now, id)
	})
}

// noteLeft is the part of a transaction that adds what left the sets, as worked out from all that is saved.
func (s *Store) noteLeft(ctx context.Context, work func([]triage.SetEntry, time.Time, func() string) []triage.SetEntry) error {
	var log []triage.SetEntry
	shared := false
	if s.whole != nil {
		log, shared = s.whole.Sets(), s.whole.pool != nil
	}
	read := func() error {
		more, err := payloads[triage.SetEntry](ctx, s, "SELECT payload FROM triage_sets WHERE seq > $1 ORDER BY seq", len(log))
		log = append(slices.Clip(log), more...)
		return err
	}
	now := time.Now()
	live := func() bool {
		return slices.ContainsFunc(triage.SetsOf(log), func(x *triage.Set) bool { return !x.Over(now) })
	}
	if err := read(); err != nil || !live() {
		return err
	}
	if shared {
		// Who saves such an entry at the same moment waits for this one, and then works it out again.
		if err := s.exec(ctx, "LOCK TABLE triage_sets IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		if err := read(); err != nil {
			return err
		}
	}
	last, err := list(ctx, s, "SELECT COALESCE(MAX(seq),0) FROM triage_sets", func(n *int) []any { return []any{n} })
	if err != nil {
		return err
	}
	if last[0] != len(log) {
		return gap("The history of decisions for many findings", "triage_sets", last[0]+1, len(log))
	}
	for i, e := range work(log, now, func() string { return uuid.New().String() }) {
		if err := s.put(ctx, "INSERT INTO triage_sets(seq,payload) VALUES ($1,$2)", e, len(log)+1+i); err != nil {
			return err
		}
	}
	return nil
}

// LeaveWithServer notes for the decisions for many which findings went with a Wazuh server that somebody removed.
func (s *Store) LeaveWithServer(ctx context.Context, went func(cve, host string) bool) error {
	return s.noteLeft(ctx, func(log []triage.SetEntry, now time.Time, id func() string) []triage.SetEntry {
		return triage.LeftWithServer(log, went, now, id)
	})
}
