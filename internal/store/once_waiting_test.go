package store

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store/pgtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The table that production has beside triage_pending, as it was made there.
const makesWaitingCopy = "CREATE TABLE triage_waiting (cve TEXT NOT NULL, host TEXT NOT NULL, since TEXT NOT NULL, noted TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (cve, host))"

// What waits stays as it is. Only a finding whose fix has no proof waits again, with all that was noted about it and its first
// day, and its fix leaves the history. After that there is nothing to do any more.
func TestConvertWaiting(t *testing.T) {
	stores := map[string]func(*testing.T) []*Store{"SQLite": func(t *testing.T) []*Store { return []*Store{demo(t)} }}
	if pgtest.Address() != "" {
		stores["PostgreSQL, two replicas"] = func(t *testing.T) []*Store {
			a, b := two(t)
			return []*Store{a, b}
		}
	}
	for name, opened := range stores {
		t.Run(name, func(t *testing.T) {
			ctx, all := t.Context(), opened(t)
			s := all[0]
			ok(t, s.convertWaiting(ctx)) // a new installation has no such table
			ok(t, s.exec(ctx, "DROP TABLE IF EXISTS triage_waiting"))
			ok(t, s.exec(ctx, makesWaitingCopy))
			noted := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
			row := func(cve string) triage.Pending {
				return triage.Pending{Change: triage.Change{CVE: cve, Host: "1@a", Name: "a", Severity: 3, Day: "2026-12-24", Days: 30, Why: "x"}, Since: noted.Add(time.Hour), Noted: noted, Family: "Debian 12",
					Programs: []triage.Program{{Name: "p", Condition: "Package less than 2"}}, Besides: []triage.Program{{Name: "q"}}, Away: 1, AwaySeen: 2, AwayOf: "p"}
			}
			copied := func(p triage.Pending) {
				t.Helper()
				ok(t, s.put(ctx, "INSERT INTO triage_waiting(cve,host,since,noted,payload) VALUES ($1,$2,$3,$4,$5)", p, p.CVE, p.Host, Stamp(p.Since), p.Noted.Format(time.DateOnly)))
			}
			fix := func(cve, day string, proof *triage.Proof) {
				t.Helper()
				ok(t, s.AddChanges(ctx, Fixed, day, []triage.Change{{CVE: cve, Host: "1@a", Name: "a", Severity: 3, Days: 31, Proof: proof}}))
			}
			ok(t, s.AddPending(ctx, []triage.Pending{row("waits")}))
			for _, cve := range []string{"waits", "without a proof", "with a proof", "fixed before", "fixed twice", "closed"} {
				copied(row(cve))
			}
			fix("without a proof", "2026-12-25", nil)
			fix("with a proof", "2026-12-25", &triage.Proof{By: triage.Wazuh})
			fix("fixed before", "2026-12-23", nil)
			fix("fixed twice", "2026-12-23", nil)
			fix("fixed twice", "2026-12-25", nil)
			fix("nothing noted", "2026-12-25", nil)

			for round := range 2 {
				var wait sync.WaitGroup
				failed := make([]error, len(all))
				for i, r := range all {
					wait.Go(func() { failed[i] = r.convertWaiting(context.WithoutCancel(ctx)) })
				}
				wait.Wait()
				for _, err := range failed {
					ok(t, err)
				}
				var waits []string
				for _, p := range must(s.Pending(ctx))(t) {
					waits = append(waits, p.CVE)
					want := row(p.CVE)
					if p.First() != want.First() || !p.Since.Equal(want.Since) || !p.Noted.Equal(noted) || len(p.Besides) != 1 || p.Programs[0].Condition == "" {
						t.Errorf("round %d: something is lost: %+v", round, p)
					}
					if p.CVE != "waits" && (p.Away != 0 || p.AwayOf != "" || p.Why != "") {
						t.Errorf("round %d: nobody has looked at it: %+v", round, p)
					}
				}
				slices.Sort(waits)
				equal(t, fmt.Sprint("waits after round ", round), waits, []string{"fixed twice", "waits", "without a proof"})
				var fixed []string
				for _, c := range must(s.ChangesOfHost(ctx, "1@a", 20))(t) {
					fixed = append(fixed, c.CVE+" "+c.Day)
				}
				slices.Sort(fixed)
				equal(t, fmt.Sprint("fixed after round ", round), fixed, []string{"fixed before 2026-12-23", "fixed twice 2026-12-23", "nothing noted 2026-12-25", "with a proof 2026-12-25"})
			}
			for range 2 {
				ok(t, s.DropWaitingCopy(ctx))
				equal(t, "the table is there", must(s.has(ctx, "triage_waiting"))(t), false)
				ok(t, s.convertWaiting(ctx))
			}
		})
	}
}
