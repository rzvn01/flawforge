package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A finding comes back, and the program stops before the inventory with it is stored. Wazuh deletes the record, so the next
// read does not have it. It waits with the score that was read, although no other host has the CVE. A code in the history
// that does not fit the severity of its row changes nothing: the finding never looks less severe.
func TestWhatWasLostUnseenKeepsItsScore(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const cve, host = "CVE-2027-0001", "001@a"
	score := 7.5
	read := func(at time.Time, back bool) *triage.Inventory {
		b := triage.NewBuilder()
		h := &triage.Host{ID: host, Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
		b.AddHost(h)
		b.Add(h, &triage.Record{CVE: "CVE-2027-0009", Severity: "High", Package: "bash", Condition: "Package less than 6", Seen: at})
		if back {
			b.Add(h, &triage.Record{CVE: cve, Severity: "High", Score: &score, Package: "openssl", Condition: "Package less than 3", Seen: at})
		}
		return b.Finish(at)
	}
	for name, lower := range map[string]bool{"as it was read": false, "the history has the code of a lower severity": true} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddChanges(t.Context(), store.Fixed, "2027-01-08", []triage.Change{{CVE: cve, Host: host, Name: "a", Severity: 3}}); err != nil {
			t.Fatal(err)
		}
		settings := config.Standard()
		record := func(prev, next *triage.Inventory) Recorded {
			w := NewWorld(prev, nil, &settings, nil, nil, 7, 7, func() time.Time { return next.Updated })
			got, err := w.RecordWazuh(t.Context(), db, prev, next, 720*time.Hour, func([]string, []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {"bash": {"5"}, "openssl": {"2"}}}
			}, nil, func(string, string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		prev, with := read(at, false), read(at.Add(time.Hour), true)
		want := with.Code[with.Finding(with.CVE(cve), with.Host(host))]
		if lower {
			// A report found it first on that day, as Critical. The row keeps that severity, and gets the code of Wazuh.
			for _, c := range []triage.Change{{Severity: 4, By: "Trivy"}, {Severity: 3, By: triage.Wazuh, Rated: want}} {
				c.CVE, c.Host, c.Name = cve, host, "a"
				if err := db.AddChanges(t.Context(), store.Reopened, "2027-01-10", []triage.Change{c}); err != nil {
					t.Fatal(err)
				}
			}
			want = 4 << 7
		} else if got := record(prev, with); got.Reopened != 1 {
			t.Fatalf("%s: %+v", name, got)
		}
		// Nobody has stored the inventory with it, so the next read begins with the one before.
		next := read(at.Add(2*time.Hour), false)
		record(prev, next)
		waiting, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		shown := next.Keep(waiting)
		i, n := shown.CVE(cve), shown.Host(host)
		if p := -1; i < 0 || n < 0 {
			t.Errorf("%s: it is not shown, %d wait", name, len(waiting))
		} else if p = shown.Finding(i, n); p < 0 || shown.Code[p] != want {
			t.Errorf("%s: shown at %d with %x, expected %x: %+v", name, p, shown.Code[max(p, 0)], want, waiting)
		}
		db.Close()
	}
}
