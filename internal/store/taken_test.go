package store

import "testing"

// The lines about reports, on both kinds of database: with other IDs of the host, a new ID, and when they are old.
func TestTaken(t *testing.T) {
	most := mostTaken
	t.Cleanup(func() { mostTaken = most })
	takenOn := func(t *testing.T, s *Store) {
		line := func(host, at string, gone int) Taken {
			return Taken{At: at, Actor: "token:x", Name: "x", Scanner: "Trivy", Host: host, Asset: host, Gone: gone}
		}
		c := &ReportsChange{Day: "2026-12-24", Taken: []Taken{line("a", "2026-01-01T10:00:00.000Z", 1), line("b", "2026-12-24T10:00:00.000Z", 2), line("a", "2026-12-24T11:00:00.000Z", 3)}}
		ok(t, s.ChangeReports(t.Context(), c))
		of := func(host string, others ...string) (out []int) {
			for _, r := range must(s.TakenOf(t.Context(), host, 10, others...))(t) {
				out = append(out, r.Gone)
			}
			return
		}
		equal(t, "a", of("a"), []int{3, 1})
		equal(t, "a with b", of("a", "b"), []int{3, 2, 1})
		ok(t, s.ChangeReports(t.Context(), &ReportsChange{Day: "2026-12-24", Before: c.Mark, Renamed: map[string]string{"b": "c"}}))
		equal(t, "the new ID", of("c"), []int{2})
		ok(t, s.PruneChanges(t.Context(), "2026-06-01"))
		equal(t, "after cleaning", of("a"), []int{3})
		rows, all, err := s.LatestTaken(t.Context(), 1)
		ok(t, err)
		equal(t, "the latest", []int{len(rows), all, rows[0].Gone}, []int{1, 2, 3})
		mostTaken = 1
		ok(t, s.PruneChanges(t.Context(), "2026-06-01"))
		mostTaken = most
		equal(t, "no more than the newest are kept", []int{len(of("a")), len(of("c"))}, []int{1, 0})
	}
	t.Run("SQLite", func(t *testing.T) { takenOn(t, demo(t)) })
	t.Run("PostgreSQL", func(t *testing.T) {
		a, _ := two(t)
		takenOn(t, a)
	})
}
