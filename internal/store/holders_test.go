package store

import (
	"fmt"
	"testing"
)

// Who takes care of what, on both kinds of database: the first one gets it, taking over is said aloud, only one's own goes
// back, and all of it has an end.
func TestHolders(t *testing.T) {
	most, often := MostHolders, mostHoldings
	t.Cleanup(func() { MostHolders, mostHoldings = most, often })
	const day = "2026-12-24"
	n := 0
	record := func(actor, kind string) func(int, int) *Record {
		return func(added, dropped int) *Record {
			n++
			return &Record{ID: fmt.Sprint(actor, n), Kind: kind, At: day + "T10:00:00.000Z", Actor: actor, Subject: fmt.Sprint(added, " ", dropped)}
		}
	}
	on := func(t *testing.T, s *Store) {
		MostHolders, mostHoldings = most, often
		ctx := t.Context()
		equal(t, "nothing yet", must(s.HoldersMark(ctx))(t), "")
		row := func(host, actor string) Holder {
			return Holder{Host: host, Actor: actor, Name: actor, At: "2026-12-24"}
		}
		change := func(cve, actor string, c Holding) (int, int) {
			t.Helper()
			before := must(s.HoldersMark(ctx))(t)
			c.Record = record(actor, FindingTaken)
			added, dropped, err := s.ChangeHolders(ctx, cve, actor, day, c)
			ok(t, err)
			if must(s.HoldersMark(ctx))(t) == before {
				t.Error("nobody can see that something has changed")
			}
			return added, dropped
		}
		have := func() (out []string) {
			for _, h := range must(s.Holders(ctx))(t) {
				out = append(out, h.CVE+" "+h.Host+" "+h.Actor)
			}
			return out
		}
		added, _ := change("CVE-1", "ana", Holding{Add: []Holder{row("a", "ana"), row("b", "ana")}})
		equal(t, "taken", added, 2)
		added, _ = change("CVE-1", "ben", Holding{Add: []Holder{row("b", "ben"), row("c", "ben")}})
		equal(t, "the first one keeps it", added, 1)
		equal(t, "who has what", have(), []string{"CVE-1 a ana", "CVE-1 b ana", "CVE-1 c ben"})
		_, dropped := change("CVE-1", "ben", Holding{Drop: [][2]string{{"a", "ben"}, {"c", "ben"}}})
		equal(t, "only one's own", dropped, 1)
		change("CVE-1", "ben", Holding{Drop: [][2]string{{"b", "ana"}}, Add: []Holder{row("b", "ben")}})
		equal(t, "taken over", have(), []string{"CVE-1 a ana", "CVE-1 b ben"})
		equal(t, "lines in the audit trail", len(must(s.Records(ctx))(t)), 4)
		change("CVE-1", "ben", Holding{Drop: [][2]string{{"a", "ben"}}})
		equal(t, "none about nothing", len(must(s.Records(ctx))(t)), 4)

		// Full: what nobody needs goes first, and without that nothing is saved.
		MostHolders = 2
		full := Holding{Add: []Holder{row("a", "ana")}, Record: record("ana", FindingTaken), Prune: func([]Holder) [][3]string { return nil }}
		if _, _, err := s.ChangeHolders(ctx, "CVE-2", "ana", day, full); err == nil {
			t.Error("more than there is room for")
		}
		equal(t, "nothing of it", have(), []string{"CVE-1 a ana", "CVE-1 b ben"})
		full.Prune = func(all []Holder) [][3]string { return [][3]string{{all[1].CVE, all[1].Host, all[1].Actor}} }
		change("CVE-2", "ana", full)
		equal(t, "room", have(), []string{"CVE-1 a ana", "CVE-2 a ana"})

		mostHoldings = 1
		if _, _, err := s.ChangeHolders(ctx, "CVE-3", "ana", day, Holding{Drop: [][2]string{{"a", "ana"}}, Record: full.Record}); err == nil {
			t.Error("one person fills the audit trail")
		}
		if _, _, err := s.ChangeHolders(ctx, "CVE-3", "new", day, Holding{Drop: [][2]string{{"a", "ana"}}, Record: full.Record}); err != nil {
			t.Error("another person has to wait too:", err)
		}
	}
	t.Run("SQLite", func(t *testing.T) { on(t, demo(t)) })
	t.Run("PostgreSQL", func(t *testing.T) {
		a, _ := two(t)
		on(t, a)
	})
}
