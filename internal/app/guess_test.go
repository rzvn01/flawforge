package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A finding waits since an earlier version, which noted the packages of its neighbours and not whether its own record named
// one. Nothing here says that it came from any of them, so none of them proves a repair, however many are repaired. It is
// proven when the host itself was seen with a version that has the flaw.
func TestAWaitingRowWithOnlyThePackagesOfItsNeighbours(t *testing.T) {
	const os, host, cve = "Ubuntu 22.04", "001@a", "CVE-2027-0001"
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	h := &triage.Host{ID: host, Name: "a", OS: os, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
	score := 7.5
	if err := b.Add(h, &triage.Record{CVE: "CVE-2027-0009", Severity: "High", Score: &score, Package: "bash", Version: "5", Condition: "Package less than 6", Seen: now}); err != nil {
		t.Fatal(err)
	}
	next := b.Finish(now)
	program := func(name, limit string) triage.Program {
		return triage.Program{Name: name, Condition: limit, Versions: "1.0"}
	}
	const limit, none = "Package less than 2.0", "Package default status"
	for _, c := range []struct {
		what     string
		programs []triage.Program
		looks    []map[string][]string
		fixed    bool
	}{
		{"the package of a neighbour is here, repaired", []triage.Program{program("app", limit)}, []map[string][]string{{"app": {"2.0"}}}, false},
		{"both of them are", []triage.Program{program("app", limit), program("lib", limit)}, []map[string][]string{{"app": {"2.0"}, "lib": {"2.1"}}}, false},
		{"it is here in a higher version, and no limit is known", []triage.Program{program("app", none)}, []map[string][]string{{"app": {"3.0"}}, {"app": {"3.0"}}}, false},
		{"it is updated from a version that nobody can judge", []triage.Program{program("app", limit)}, []map[string][]string{{"app": {"unknown"}}, {"app": {"2.0"}}}, false},
		{"it was here with the flaw, and is repaired now", []triage.Program{program("app", limit)}, []map[string][]string{{"app": {"1.0"}}, {"app": {"2.0"}}}, true},
	} {
		w := &World{Inv: next, Sum: &triage.Summary{}, Now: func() time.Time { return now }}
		rows := []triage.Pending{{Change: triage.Change{CVE: cve, Host: host, Severity: 3, Day: "2027-01-05"}, Since: now.AddDate(0, 0, -5), Family: triage.OSFamily(os), Programs: c.programs}}
		var sure, updated, seen []triage.Pending
		for _, list := range c.looks {
			Noted(next, next, rows)
			sure, updated, seen = w.confirm(rows, nil, next, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": list}
			}, 24*time.Hour, nil, nil)
			if len(seen) > 0 {
				rows = seen
			}
		}
		if len(sure) > 0 != c.fixed || len(updated) > 0 {
			t.Errorf("%s: fixed %d, gone with a new version %d, waiting %+v", c.what, len(sure), len(updated), seen)
		}
	}
}
