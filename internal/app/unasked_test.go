package app

import (
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The list of a host is asked for every few hours, and there are looks in between. They change nothing about what was seen
// last: not the version with the flaw, and not since when a program is missing. Only time goes on.
func TestAHostThatIsNotAsked(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for _, id := range []string{"001@asked", "002@later"} {
		b.AddHost(&triage.Host{ID: id, Name: id[4:], OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}})
	}
	next := b.Finish(now)
	row := func(host string, waits time.Duration) triage.Pending {
		return triage.Pending{Change: triage.Change{CVE: "CVE-2027-1", Host: host}, Family: "Ubuntu 24.04", Since: now.Add(-waits),
			Programs: []triage.Program{{Name: "curl", Condition: "Package less than 2", Versions: "1", Noted: 1}}}
	}
	flawed, missing := row("002@later", time.Hour), row("002@later", time.Hour)
	flawed.Flawed = "curl 1"
	missing.Flawed, missing.Away, missing.AwaySeen, missing.AwayOf = "curl 1", now.Add(-23*time.Hour).Unix(), now.Add(-time.Hour).Unix(), "curl"
	installed := func(agents, _ []string) map[string]map[string][]string {
		out := map[string]map[string][]string{}
		if slices.Contains(agents, "001") {
			out["001"] = map[string][]string{"curl": {"1"}}
		}
		return out
	}
	confirm := func(due, early []triage.Pending) (sure, updated, seen []triage.Pending) {
		w := &World{Now: func() time.Time { return now }, Inv: next, Sum: &triage.Summary{}}
		return w.confirm(due, early, next, installed, 24*time.Hour, nil, nil)
	}

	// Not due yet: another host is asked in the same look.
	sure, updated, seen := confirm(nil, []triage.Pending{flawed, row("001@asked", time.Hour), missing})
	if len(sure)+len(updated) != 0 || len(seen) != 1 || seen[0].Host != "001@asked" || seen[0].Flawed == "" {
		t.Errorf("not due: %+v %+v %+v", sure, updated, seen)
	}

	// Due: it stays as it was, and says that nobody could look when that lasts.
	for _, p := range []triage.Pending{flawed, missing} {
		p.Since = now.Add(-25 * time.Hour)
		sure, updated, seen = confirm([]triage.Pending{p, row("001@asked", 25*time.Hour)}, nil)
		for _, x := range seen {
			if x.Host == p.Host && (x.Flawed != p.Flawed || x.Away != p.Away || x.AwaySeen != p.AwaySeen || x.AwayOf != p.AwayOf) {
				t.Errorf("due: %+v was %+v", x, p)
			}
		}
		if len(sure)+len(updated) != 0 {
			t.Errorf("due: closed %+v %+v", sure, updated)
		}
		p.Since = now.AddDate(0, 0, -60)
		sure, updated, seen = confirm([]triage.Pending{p}, nil)
		if len(sure)+len(updated) != 0 || len(seen) != 1 || !seen[0].Kept.Equal(now) || seen[0].Flawed != p.Flawed || seen[0].Away != p.Away {
			t.Errorf("due for long: %+v %+v %+v", sure, updated, seen)
		}
		// What was shown already goes on, so that it is looked at again.
		p.Kept = now.AddDate(0, 0, -50)
		if _, _, seen = confirm([]triage.Pending{p}, nil); len(seen) != 1 || !seen[0].Since.After(p.Since) || !seen[0].Kept.Equal(p.Kept) {
			t.Errorf("shown for long: %+v", seen)
		}
	}
}
