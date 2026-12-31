package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Who sees only the hosts of a team sees a finding that somebody rated higher as everybody does: with the rating beside
// the one of the scanner, and with the deadline that follows it.
func TestPartHasTheRatingsOfAll(t *testing.T) {
	b := triage.NewBuilder()
	for _, h := range []triage.Host{{ID: "001@one", Name: "one", Group: "ga"}, {ID: "002@two", Name: "two", Group: "gb"}} {
		h.OS, h.Agent = "Ubuntu 24.04", &triage.Agent{Status: "active"}
		b.Add(&h, &triage.Record{CVE: "CVE-1", Package: "openssl", Version: "1", Severity: "Low", Seen: noon.AddDate(0, 0, -20)})
	}
	inv := b.Finish(noon)
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "ga", Team: "a"}, {Match: "gb", Team: "b"}}
	now := func() time.Time { return noon }
	// Only the host of team a is rated. Low has 180 days and Critical 15, and the finding is 20 days old.
	rated := []store.Rating{{ID: "r1", CVE: "CVE-1", Scope: "group", Value: "ga", Severity: "Critical", Reason: "why", Actor: "x", At: "2027-03-01T10:00:00Z"}}
	all := NewWorldRated(rated, inv, nil, nil, nil, &s, nil, nil, 7, 7, now, nil)
	one := func(w *World, id string) CVEHost {
		t.Helper()
		d, err := w.Detail("CVE-1")
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range d.Hosts {
			if h.ID == id {
				return h
			}
		}
		t.Fatal("no finding on", id)
		return CVEHost{}
	}
	for team, late := range map[string]bool{"a": true, "b": false} {
		some, from := all.Inv.Part(all.HostsOf([]string{team}))
		part, err := all.Part([]string{team}, some, from)
		if err != nil || len(some.Hosts) != 1 {
			t.Fatal(team, err, len(some.Hosts))
		}
		id := some.Hosts[0].ID
		whole, own := one(all, id), one(part, id)
		if own.Rated != whole.Rated || own.Due == nil || whole.Due == nil || *own.Due != *whole.Due || own.Overdue != whole.Overdue || own.Code != whole.Code {
			t.Errorf("team %s: rated %q, due %v, overdue %v for the team, and %q, %v, %v for all", team, own.Rated, own.Due, own.Overdue, whole.Rated, whole.Due, whole.Overdue)
		}
		if want := map[bool]triage.Level{true: "Critical"}[late]; whole.Rated != want || whole.Overdue != late {
			t.Errorf("team %s: for all it is rated %q and overdue %v", team, whole.Rated, whole.Overdue)
		}
		if got, want := part.Sum.Hosts[0].Overdue, all.Sum.Hosts[all.byHost[all.Inv.Host(id)]].Overdue; got != want || (got == 1) != late {
			t.Errorf("team %s: %d overdue in the figures of the team, %d in those of all", team, got, want)
		}
		if got, want := part.countRated(func(int) bool { return true }), map[bool]int{true: 1}[late]; got != want {
			t.Errorf("team %s: %d rated findings are counted, want %d", team, got, want)
		}
	}
}
