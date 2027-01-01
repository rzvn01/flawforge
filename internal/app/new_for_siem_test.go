package app

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A SIEM hears of each finding once, when it is there for the first time. What the first scan of a host brings was there before,
// and what comes back is not new.
func TestNewFindingsForTheSIEM(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	type site = map[string][]string // by host
	for _, on := range []bool{true, false} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		read := func(s site) *triage.Inventory {
			b := triage.NewBuilder()
			for _, id := range []string{"001", "002", "003", "004"} {
				cves, there := s[id]
				if !there {
					continue
				}
				h := &triage.Host{ID: id, Name: "pc" + id, Group: "g", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
				b.AddHost(h)
				for _, cve := range cves {
					b.Add(h, &triage.Record{CVE: cve, Severity: "High", Package: "p" + cve, Condition: "Package less than 3", Seen: at})
				}
			}
			return b.Finish(at)
		}
		settings := config.Standard()
		prev, told := read(site{"001": {"A"}, "002": {"A"}, "003": nil}), 0
		step := func(what string, s site, updated bool, want ...string) {
			t.Helper()
			at = at.Add(time.Hour)
			next := read(s)
			triage.CarrySeen(prev, next, nil)
			record := func() {
				w := NewWorld(prev, nil, &settings, nil, nil, 7, 7, func() time.Time { return at })
				w.ListNew = on
				if _, err := w.Record(t.Context(), db, next, 0, func([]string, []string) map[string]map[string][]string {
					version := "2"
					if updated {
						version = "3"
					}
					out := map[string]map[string][]string{}
					for id := range s {
						out[id] = map[string][]string{"pA": {version}, "pB": {version}, "pC": {version}}
					}
					return out
				}); err != nil {
					t.Fatal(err)
				}
			}
			record()
			record() // the program stopped before the inventory was stored
			prev = next
			rows, err := db.UnsentNew(t.Context(), "", "9999", 100)
			if err != nil {
				t.Fatal(err)
			}
			got := []string{}
			for _, r := range rows[min(told, len(rows)):] {
				got = append(got, r.Change.CVE+" on "+r.Change.Host)
				if r.Change.Name != "pc"+r.Change.Host || r.Change.Pkg != "p"+r.Change.CVE || r.Change.Severity != 3 || r.Type != store.New {
					t.Errorf("%s: %+v", what, r)
				}
			}
			if told = len(rows); !on {
				want = nil
			}
			if slices.Sort(got); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("%s: %v, expected %v", what, got, want)
			}
		}
		step("a CVE comes to one host", site{"001": {"A", "B"}, "002": {"A"}, "003": nil}, false, "B on 001")
		step("and to another one", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": nil}, false, "B on 002")
		step("the first scan of two hosts", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": {"A"}, "004": {"A"}}, false)
		step("one is away for a while", site{"001": {"A"}, "002": {"A", "B"}, "003": {"A"}, "004": {"A"}}, false)
		step("and comes back", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": {"A"}, "004": {"A"}}, false)
		step("one is repaired", site{"001": {"A"}, "002": {"A", "B"}, "003": {"A"}, "004": {"A"}}, true)
		step("and comes back after that", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": {"A"}, "004": {"A"}}, false)
		step("a host is clean", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": nil, "004": {"A"}}, true)
		step("a clean host gets one", site{"001": {"A", "B"}, "002": {"A", "B"}, "003": {"C"}, "004": {"A"}}, false, "C on 003")
	}
}
