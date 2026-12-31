package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Findings wait on a host, and then Wazuh loses all the others of it at once. The host is held, and nothing is judged there for now, also not what
// waits. So the log must not count it among those about which the programs were asked.
func TestHeldHostsAreCountedApart(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	begin := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	fleet := func(at time.Time, has func(host string, i int) bool) *triage.Inventory {
		b := triage.NewBuilder()
		for _, name := range []string{"a", "b"} {
			h := &triage.Host{ID: "00" + name + "@" + name, Name: name, OS: "Ubuntu 22.04"}
			if err := b.AddHost(h); err != nil {
				t.Fatal(err)
			}
			for i := range 100 {
				if !has(name, i) {
					continue
				}
				if err := b.Add(h, &triage.Record{CVE: fmt.Sprint("CVE-", i), Package: fmt.Sprint("p", i), Version: "1", Condition: "Package less than 2", Severity: "High", Seen: begin}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return b.Finish(at)
	}
	inv := fleet(begin, func(string, int) bool { return true })
	round := func(hours int, has func(string, int) bool) Recorded {
		t.Helper()
		at := begin.Add(time.Duration(hours) * time.Hour)
		next, settings := fleet(at, has), config.Standard()
		still := func([]string, []string) map[string]map[string][]string {
			all := map[string][]string{}
			for i := range 100 {
				all[fmt.Sprint("p", i)] = []string{"1"}
			}
			return map[string]map[string][]string{"00a": all, "00b": all}
		}
		triage.HoldRescans(inv, next, still, at)
		r, err := NewWorld(inv, nil, &settings, nil, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, still)
		if err != nil {
			t.Fatal(err)
		}
		inv = next
		return r
	}
	few := func(_ string, i int) bool { return i >= 5 }
	round(1, few)
	if r := round(26, few); r.Waiting != 10 || r.Held != 0 {
		t.Errorf("all are judged: %+v", r)
	}
	if r := round(27, func(host string, i int) bool { return host == "b" && i >= 5 }); r.Waiting != 5 || r.Held != 5 || r.Gone != 0 {
		t.Errorf("one host is held: %+v", r)
	}
	// It is back, with one of those that were gone.
	if r := round(28, func(host string, i int) bool { return i >= 5 || host == "a" && i == 0 }); r.Waiting+r.Held < 9 || r.Held != 0 {
		t.Errorf("it is back: %+v", r)
	}
}
