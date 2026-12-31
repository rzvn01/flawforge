package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Who asks for a decision, and who marked a fix that no scanner confirmed, is named with the account: the name alone does not
// say who it is. Somebody who sees only some hosts gets neither.
func TestWhoAsksAndWhoMarked(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	event := func(id string, state triage.State, host, actor, name, at string, waiting bool) triage.Event {
		return triage.Event{ID: id, CVE: "CVE-1", Scope: "host", Value: host, Hosts: []string{host}, Severity: "Critical", MaxSeverity: "Critical", State: state, Actor: actor, Name: name, At: at, Waiting: waiting}
	}
	events := []triage.Event{
		event("1", "Fixed", "1", "oid-ann", "Ann", "2027-02-01T10:00:00.000Z", false),
		event("2", "False positive", "2", "oid-bob", "", "2027-02-20T10:00:00.000Z", true),
	}
	w := small("analyst", now)
	w.Settings.Owners = map[string]string{"a": "Team A"}
	w.Settings.HostOwners = []triage.TeamRule{{Match: "web-1", Team: "a"}, {Match: "web-2", Team: "a"}}
	w = NewWorld(w.Inv, events, w.Settings, nil, nil, 7, 7, w.Now)
	is := func(what string, x *World, marked since, asks waitingFor) {
		t.Helper()
		d, err := x.Detail("CVE-1")
		if err != nil {
			t.Fatal(err)
		}
		on := map[string]CVEHost{}
		for _, h := range d.Hosts {
			on[h.ID] = h
		}
		one, err := x.HostPage("1")
		if err != nil {
			t.Fatal(err)
		}
		two, err := x.HostPage("2")
		if err != nil {
			t.Fatal(err)
		}
		for _, got := range []*since{on["1"].Unconfirmed, one.CVEs[0].Unconfirmed} {
			if value(got) != marked {
				t.Errorf("%s, who marked it: %+v instead of %+v", what, got, marked)
			}
		}
		for _, got := range []*waitingFor{on["2"].Waiting, two.CVEs[0].Waiting} {
			if value(got) != asks {
				t.Errorf("%s, who asks: %+v instead of %+v", what, got, asks)
			}
		}
	}
	is("all", w, since{"2027-02-01T10:00:00.000Z", "Ann", "oid-ann"}, waitingFor{"False positive", "", "oid-bob", false})
	cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
	part, err := w.Part([]string{"a"}, cut, from)
	if err != nil {
		t.Fatal(err)
	}
	is("a part", part, since{"2027-02-01T10:00:00.000Z", triage.NameNotShown, "not-shown"}, waitingFor{"False positive", triage.NameNotShown, "not-shown", false})
}
