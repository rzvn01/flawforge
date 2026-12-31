package store

import (
	"context"
	"slices"
)

// Somebody can rate a CVE higher than the scanners do. That has a table of its own, triage_ratings, like the decisions for
// many findings: rows are only added, and their numbers have no gap. The rating of the scanner is never changed.

// The kinds of the lines of the audit trail about it.
const (
	SeverityRated   = "severity-rated"   // somebody rates a CVE higher than the scanners
	RatingWithdrawn = "rating-withdrawn" // and takes that back
)

// Rating is an entry about a rating of one's own: a new one, or the end of one.
type Rating struct {
	ID       string   `json:"id"`
	CVE      string   `json:"cve"`
	Scope    string   `json:"scope,omitempty"` // "all", "group" or "selection"
	Value    string   `json:"value,omitempty"` // the group
	Hosts    []string `json:"hosts,omitempty"` // the IDs that the chosen hosts had then
	Severity string   `json:"severity,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Actor    string   `json:"actor"`
	Name     string   `json:"name,omitempty"`
	At       string   `json:"at"`
	Ends     string   `json:"ends,omitempty"` // the ID of the rating that is over with this entry
}

// Ratings returns the entries. Their number is the revision that AppendRating asks for.
func (s *Store) Ratings() []Rating {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clip(s.ratings)
}

// SyncRatings reads the entries that were saved since the last call.
func (s *Store) SyncRatings(ctx context.Context) error {
	s.mu.RLock()
	have, last := len(s.ratings), s.lastRating
	s.mu.RUnlock()
	more, lost, err := entries(ctx, s, "triage_ratings", have, last, onePart, func(*Rating) {})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lost {
		s.ratings = nil
	}
	return extend(&s.ratings, &s.lastRating, more, "The history of the ratings of your own", "triage_ratings")
}

// AppendRating saves an entry and the line of the audit trail about it, both or none. It fails like Append when somebody
// else saved such an entry since.
func (s *Store) AppendRating(ctx context.Context, add *Rating, revision int, record *Record) error {
	if !s.saving.TryLock() {
		return errBehind
	}
	defer s.saving.Unlock()
	if len(s.Ratings()) != revision {
		return errBehind
	}
	text, err := pack(add)
	if err != nil {
		return err
	}
	err = s.within(ctx, func(in *Store) error {
		err := in.exec(ctx, "INSERT INTO triage_ratings(seq,payload) VALUES ($1,$2)", revision+1, text)
		if taken(err) {
			return errTaken
		}
		if err != nil {
			return err
		}
		return in.addRecord(ctx, record)
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.ratings) == revision {
		s.ratings, s.lastRating = append(s.ratings, *add), mark(text)
	}
	return nil
}
