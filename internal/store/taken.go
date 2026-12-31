package store

import (
	"context"
	"math"
	"slices"
	"strconv"
	"uuid"
)

// Taken says that a report opened or closed findings, and who brought it. It has a table of its own, apart from what people
// do: a cluster with many images makes many of them, so they go with the history. A finding that is gone from a report can
// still be open, because another scanner has it.
type Taken struct {
	ID    string `json:"id"`
	At    string `json:"at"`
	Actor string `json:"actor"` // an account, a token, or connection: with its ID
	Name  string `json:"name"`

	Scanner string `json:"scanner"`
	Host    string `json:"-"`
	Asset   string `json:"asset"` // its name
	New     int    `json:"new,omitempty"`
	Gone    int    `json:"gone,omitempty"`
	Left    int    `json:"left,omitempty"` // of those that are gone: nothing shows a repair
	Why     string `json:"why,omitempty"`
}

// Why the findings are gone, when they went with the whole asset.
const (
	NotListed = "not-listed" // its source does not list it any more
	Renamed   = "renamed"    // it had a wrong name, and the report has the right one
	LeftOut   = "left-out"   // the settings of its connection leave it out now
)

// addTaken belongs into the transaction that changes the reports.
func (s *Store) addTaken(ctx context.Context, rows []Taken) error {
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			text, err := pack(r)
			if err != nil {
				return err
			}
			args = append(args, uuid.NewV7().String(), r.Host, r.At, text)
		}
		if err := s.exec(ctx, "INSERT INTO triage_taken(id,host,at,payload) VALUES "+tuples(len(part), 4), args...); err != nil {
			return err
		}
	}
	return nil
}

// mostTaken is how many of them are kept, however young they are: a script can hand in one report after the other. Only
// tests change it.
var mostTaken = 200000

func (s *Store) pruneTaken(ctx context.Context, before string) error {
	if err := s.exec(ctx, "DELETE FROM triage_taken WHERE at < $1", before); err != nil {
		return err
	}
	return s.exec(ctx, "DELETE FROM triage_taken WHERE id IN (SELECT id FROM triage_taken ORDER BY at DESC, id DESC LIMIT $1 OFFSET $2)", math.MaxInt32, mostTaken)
}

func (s *Store) taken(ctx context.Context, rest string, args ...any) ([]Taken, error) {
	type row struct{ id, host, payload string }
	rows, err := list(ctx, s.past(), "SELECT id, host, payload FROM triage_taken "+rest, func(r *row) []any { return []any{&r.id, &r.host, &r.payload} }, args...)
	out := make([]Taken, len(rows))
	for i, r := range rows {
		if err := unpack(r.payload, &out[i]); err != nil {
			return nil, err
		}
		out[i].ID, out[i].Host = r.id, r.host
	}
	return out, err
}

// TakenOf returns what reports changed on a host, the newest first. The history can have it under other IDs too.
func (s *Store) TakenOf(ctx context.Context, host string, most int, others ...string) ([]Taken, error) {
	args := []any{host}
	for _, id := range others {
		args = append(args, id)
	}
	return s.taken(ctx, "WHERE host IN "+tuples(1, len(args))+" ORDER BY at DESC, id DESC LIMIT "+strconv.Itoa(most), args...)
}

// LatestTaken returns the newest ones of all hosts, the newest first, and how many there are.
func (s *Store) LatestTaken(ctx context.Context, most int) (rows []Taken, all int, err error) {
	n, err := list(ctx, s.past(), "SELECT COUNT(*) FROM triage_taken", func(n *int) []any { return []any{n} })
	if err != nil || len(n) == 0 || n[0] == 0 {
		return nil, 0, err
	}
	rows, err = s.taken(ctx, "ORDER BY at DESC, id DESC LIMIT "+strconv.Itoa(most))
	return rows, max(n[0], len(rows)), err
}
