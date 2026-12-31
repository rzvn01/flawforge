package store

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A removed program is looked for every day at first and then once a week for a year. Each fix has its turn, and what is
// kept has a limit that never touches the first days.
func TestWhenRemovedProgramsAreLookedFor(t *testing.T) {
	look := func(t *testing.T, s *Store) {
		now := time.Date(2027, 6, 1, 12, 0, 0, 0, time.UTC)
		add := func(ago int) {
			p := triage.Pending{Change: triage.Change{CVE: fmt.Sprint("CVE-2026-", 1000+ago), Host: "001@a", Name: "a", Severity: 2, Day: now.AddDate(0, 0, -ago).Format(time.DateOnly)}}
			ok(t, s.AddChanges(t.Context(), Fixed, p.Day, []triage.Change{p.Change}))
			ok(t, s.AddRemoved(t.Context(), []triage.Pending{p}))
		}
		for ago := range 370 {
			add(ago)
		}
		seen := map[string]int{}
		for day := range 7 {
			rows, err := s.Removed(t.Context(), now.AddDate(0, 0, day), 30)
			ok(t, err)
			if len(rows) > 31+48 {
				t.Errorf("%d are looked for on one day", len(rows))
			}
			for _, r := range rows {
				seen[r.CVE]++
			}
		}
		for ago := range 370 {
			times, want := seen[fmt.Sprint("CVE-2026-", 1000+ago)], ""
			switch {
			case ago <= 24:
				want = "7"
			case ago <= 30:
				want = "2 3 4 5 6 7"
			case ago <= 358:
				want = "1 2"
			case ago > 365:
				want = "0"
			}
			if want != "" && !slices.Contains(strings.Fields(want), fmt.Sprint(times)) {
				t.Errorf("fixed %d days ago: looked for %d times in a week, want %s", ago, times, want)
			}
		}
		count := func() (n int) {
			rows, err := list(t.Context(), s, "SELECT COUNT(*) FROM triage_removed", func(n *int) []any { return []any{n} })
			ok(t, err)
			return rows[0]
		}
		if _, err := s.removed(t.Context(), now.AddDate(0, 0, 6), 30, 100); err != nil {
			t.Fatal(err)
		}
		if n := count(); n != 100 {
			t.Errorf("%d are kept, want the newest 100", n)
		}
		if _, err := s.removed(t.Context(), now, 30, 5); err != nil {
			t.Fatal(err)
		}
		if n := count(); n != 31 {
			t.Errorf("%d are kept, want those of the first days", n)
		}
	}
	t.Run("SQLite", func(t *testing.T) { look(t, demo(t)) })
	t.Run("PostgreSQL", func(t *testing.T) {
		a, _ := two(t)
		look(t, a)
	})
}
