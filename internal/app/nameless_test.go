package app

import (
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The record of one host names no package. The program of the other host is not on this one, and that proves nothing: the
// finding stays open, also when the time to confirm is over, and nobody takes the name for its own.
func TestNoProofFromTheProgramOfAnotherHost(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	begin := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	fleet := func(at time.Time, second bool) *triage.Inventory {
		b := triage.NewBuilder()
		for _, x := range [][2]string{{"003", "other"}, {"001", "curl"}, {"002", ""}} {
			h := &triage.Host{ID: x[0] + "@pc" + x[0], Name: "pc" + x[0], OS: "Ubuntu 22.04.4 LTS", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}
			for _, cve := range []string{"CVE-1", "CVE-stays"} {
				if x[0] == "002" && cve == "CVE-1" && !second || x[0] == "003" && (cve == "CVE-1" || second) {
					continue // the first host is only there later, so that the others have another place
				}
				if err := b.Add(h, &triage.Record{CVE: cve, Severity: "High", Package: x[1], Condition: map[bool]string{true: "Package less than 5"}[x[1] != ""], Seen: begin}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return b.Finish(at)
	}
	inv := fleet(begin, true)
	for _, hours := range []int{1, 26, 60, 200} {
		at := begin.Add(time.Duration(hours) * time.Hour)
		settings := config.Standard()
		next := fleet(at, false)
		installed := func(agents, names []string) map[string]map[string][]string { // curl is not on the second host
			return map[string]map[string][]string{"001": {"curl": {"4"}}, "002": {}, "003": {}}
		}
		if _, err = NewWorld(inv, nil, &settings, nil, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
			t.Fatal(err)
		}
		inv = next
		if rows, _ := db.RecentChanges(t.Context(), "2000-01-01", 100); len(rows) > 0 {
			t.Fatalf("after %d hours it counts as fixed: %+v", hours, rows)
		}
	}
	waiting, err := db.Pending(t.Context())
	if err != nil || len(waiting) != 1 || !slices.Equal(waiting[0].Packages, []string{triage.UnknownPackage}) {
		t.Fatalf("%v %+v", err, waiting)
	}
	kept := inv.Keep(waiting)
	if got := kept.NamesAt(kept.CVE("CVE-1"), kept.Finding(kept.CVE("CVE-1"), kept.Host("002@pc002"))); !slices.Equal(got, []string{triage.UnknownPackage}) {
		t.Errorf("the finding that is kept is said to be in %q", got)
	}
}
