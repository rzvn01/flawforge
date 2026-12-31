package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Where there are team readers, no message to one team names anything about hosts of others, of whatever kind it is.
func TestMessagesToATeamNameNothingOfOthers(t *testing.T) {
	s, _ := twoTeams(t, true)
	// A decision that the team owns, about a host of others, ends soon.
	whole := s.fresh()
	other := ""
	for _, h := range whole.Inv.Hosts {
		if strings.HasPrefix(h.Name, secret) {
			other = h.ID
		}
	}
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "d-theirs", CVE: "CVE-ZZMARK-3", Scope: "host", Value: other, Hosts: []string{other}, State: "Risk accepted", MaxSeverity: "Critical", Severity: "Critical",
		Owner: "Team A", OwnerGroup: "g-a", Actor: "ops", At: store.Stamp(fixedNow().UTC().Add(-time.Minute)), Expires: fixedNow().UTC().AddDate(0, 0, 3).Format(time.DateOnly)}}, whole.Events.Len(), ""))
	now, at, ids := s.fresh(), fixedNow(), []string{}
	for i := range now.Inv.CVEs {
		ids = append(ids, now.Inv.CVEs[i].ID)
	}
	slices.Sort(ids)
	check := func(kind string, m *notify.Message, err error) {
		t.Helper()
		ok(t, err)
		if m == nil {
			t.Logf("%s: no message", kind)
			return
		}
		text := m.Title + " " + m.Text()
		for _, f := range m.Files {
			text += " " + string(f.Content)
		}
		if i := strings.Index(strings.ToLower(text), secret); i >= 0 {
			t.Errorf("%s: %s", kind, text[max(0, i-200):min(len(text), i+100)])
		}
	}
	m, err := s.daily(t.Context(), now, "g-a", 7, at, nil, now.Attention(7, at, nil))
	check("daily", m, err)
	m, err = s.weekly(t.Context(), now, "g-a")
	check("weekly", m, err)
	m, err = s.monthly(t.Context(), now, "g-a")
	check("monthly", m, err)
	m, err = s.alert(t.Context(), now, "g-a", ids)
	check("alert", m, err)
	m, err = s.newFindings(t.Context(), now, "g-a", ids)
	check("new findings", m, err)
	view, err := s.mailView(t.Context(), now, "g-a")
	ok(t, err)
	if view == now || view.Inv.Count() >= now.Inv.Count() {
		t.Error("the messages of a team are not made from what it sees")
	}
	all, err := s.mailView(t.Context(), now, "all")
	ok(t, err)
	if all != now {
		t.Error("the message about everything is made from a part")
	}
}
