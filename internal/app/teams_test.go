package app

import (
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A rule names a team that was removed. Its hosts have no team then: in the figures, in every list and in the messages.
func TestHostsOfARemovedTeam(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "Team A"}, []triage.TeamRule{{Match: "pc", Team: "removed"}, {Match: "web", Team: "a"}}
	today := int(now.Unix() / 86400)
	inv := triage.Make([]triage.Host{{ID: "1@pc", Name: "pc"}, {ID: "2@web", Name: "web"}}, map[string][]triage.Finding{"X": {{Host: 0, Level: 4, Day: today - s.SLA.Days["Critical"] - 1}, {Host: 1, Level: 3, Day: today}}})
	events := []triage.Event{{ID: "e", CVE: "X", Scope: "host", Value: "2@web", Hosts: []string{"2@web"}, MaxSeverity: "Critical", State: "Risk accepted", OwnerGroup: "removed", Expires: "2027-03-05", At: "2027-02-01T00:00:00.000Z"}}
	w := NewWorld(inv, events, &s, map[string]Exploit{"X": {Added: "2026-01-01"}}, nil, 7, 7, func() time.Time { return now })
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil || len(teams) != 2 {
		t.Fatal(teams, err)
	}
	for _, x := range teams {
		q := url.Values{"team": {x.ID}}
		list, err := w.List(q, &User{}, false)
		if err != nil || *list.Findings != x.Total || x.Total != 1 {
			t.Errorf("%s has %d findings, the list %d: %v", x.ID, x.Total, *list.Findings, err)
		}
		q.Set("kind", "assets")
		if list, _ = w.List(q, &User{}, false); list.Total != x.Hosts || x.Hosts != 1 {
			t.Errorf("%s has %d hosts, the list %d", x.ID, x.Hosts, list.Total)
		}
	}
	d := w.Digest(noTeam, 3, w.Attention(3, now, nil))
	if d.Late.Findings != 1 || len(d.Ending) != 1 {
		t.Errorf("the message for hosts without a team: %+v", d)
	}
	if open := w.OpenExploited(); len(open) != 1 || len(open[0].Teams) != 1 || open[0].Teams[0] != noTeam || len(w.Alert(noTeam, []string{"X"})) != 1 {
		t.Errorf("the alert: %+v", open)
	}
	if plan, err := w.Plan(url.Values{"team": {noTeam}}); err != nil || plan.Hosts != 1 {
		t.Errorf("the plan: %v", err)
	}
}
