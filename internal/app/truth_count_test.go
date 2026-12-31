package app

import (
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

var noon = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

// site is one host with the CVE X, first seen so many days ago.
func site(level int, days int) *triage.Inventory {
	b := triage.NewBuilder()
	b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: "Ubuntu 22.04", Group: "g"}, &triage.Record{CVE: "X", Package: "p", Severity: triage.Levels[level], Seen: noon.AddDate(0, 0, -days)})
	return b.Finish(noon)
}

func eventsOf(w *World) (out []triage.Event) {
	for _, e := range w.Events.All() {
		out = append(out, *e)
	}
	return
}

func worldOf(inv *triage.Inventory, s config.Settings, exploited map[string]Exploit, events ...triage.Event) *World {
	return NewWorld(inv, events, &s, exploited, nil, 7, 7, func() time.Time { return noon })
}

func TestTruthDigest(t *testing.T) {
	s := config.Standard()
	due := s.SLA.Deadlines().Allowed(4, false, false)
	for what, days := range map[string]int{"past due since yesterday": due + 1, "no message went out for two days": due + 3, "it came when it was past due already": due + 300} {
		d := worldOf(site(4, days), s, nil).Digest("all", 7, worldOf(site(4, days), s, nil).Attention(7, noon, nil))
		if d.Late.Findings+d.Missed.Findings != 1 {
			t.Errorf("WRONG: %s: a critical finding past due is in no digest, the message says %q", what, d.Message("https://x").Title)
		}
	}
}

// Without the list, deadlines are the longer ones. That cannot be helped here, so the message says it. The server keeps
// the last download for the next start.
func TestTruthNoListOfExploited(t *testing.T) {
	s := config.Standard()
	days := s.SLA.Deadlines().Allowed(2, true, false) + 1
	for want, w := range map[bool]*World{false: worldOf(site(2, days), s, map[string]Exploit{"X": {}}), true: worldOf(site(2, days), s, nil)} {
		if d := w.Digest(allTeams, 7, w.Attention(7, noon, nil)); d.Unlisted != want || (w.Figures(&User{}).Overdue == 1) == want {
			t.Errorf("WRONG: the list is missing: %v, the message says %v, past due %d", want, d.Unlisted, w.Figures(&User{}).Overdue)
		}
	}
}

func acceptedUpTo(level triage.Level) triage.Event {
	return triage.Event{ID: "e", CVE: "X", Scope: "all", Value: "*", Severity: level, MaxSeverity: level, State: "Risk accepted", Expires: "2028-01-01", Future: true, At: "2027-01-01T00:00:00.000Z"}
}

func TestTruthSeverityWithdrawn(t *testing.T) {
	s := config.Standard()
	for level, name := range triage.Levels {
		w := worldOf(site(level, 1), s, nil, acceptedUpTo("Low"))
		open := w.Sum.OpenBy[level] == 1
		if level != 1 && !open {
			t.Errorf("WRONG: a risk was accepted up to Low, and a finding of severity %s is closed by it", name)
		}
	}
}

func TestTruthAcceptedAndExploited(t *testing.T) {
	w := worldOf(site(3, 1), config.Standard(), map[string]Exploit{"X": {}}, acceptedUpTo("High"))
	if len(w.OpenExploited()) == 0 {
		t.Errorf("WRONG: accepted before it was exploited; no alert and not open: %v", w.Sum.OpenBy)
	}
}

func TestTruthRemovedTeam(t *testing.T) {
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "Team A"}, []triage.TeamRule{{Match: "pc", Team: "removed"}}
	w := worldOf(site(4, 500), s, nil)
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range teams {
		list, err := w.List(url.Values{"team": {x.ID}}, &User{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if x.Open != *list.Findings {
			t.Errorf("WRONG: the page Teams says %d open for %s, its list has %d", x.Open, x.ID, *list.Findings)
		}
	}
	if w.Attention(3000, noon, nil)[noTeam] == nil {
		t.Log("WRONG: the message for hosts without a team does not have it either")
		t.Fail()
	}
}

// Fixed, back, and gone again on the day it came back. Then it is there for good.
func TestTruthTwiceOnOneDay(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	x := []triage.Change{{CVE: "X", Host: "h", Name: "h"}}
	for _, c := range [][2]string{{store.Fixed, "2027-03-01"}, {store.Reopened, "2027-03-05"}, {store.Fixed, "2027-03-05"}} {
		if err := db.AddChanges(t.Context(), c[0], c[1], x); err != nil {
			t.Fatal(err)
		}
	}
	if back, _ := db.FixedBefore(t.Context(), x); len(back) != 1 {
		t.Error("WRONG: it is there again, but does not count as reopened: the history ends with fixed")
	}
}

// The clock was a year ahead when a finding went.
func TestTruthClock(t *testing.T) {
	x := newTruth(t, remains, rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"})
	x.list = map[string]map[string][]string{"001": {"Tool": {"4"}}}
	now := x.at
	x.at = now.AddDate(1, 0, 0)
	x.round(0, remains)
	x.at = now
	for range 20 {
		x.round(24, remains)
	}
	if fixed, open := x.round(24, remains); !fixed && !open {
		t.Error("WRONG: three weeks later neither open nor fixed")
	}
}
