package app

import (
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The report says who accepted a risk and who approved that. Somebody who sees only the hosts of some teams reads
// "Not shown" for both, until an administrator shows the names.
func TestWhoAcceptedARisk(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	events := []triage.Event{
		{ID: "1", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", Severity: "Critical", MaxSeverity: "Critical", State: accepted, Reason: "It cannot be updated", Actor: "oid-ann", Name: "Ann Analyst", At: "2027-02-01T10:00:00.000Z", Waiting: true, Hosts: []string{"1", "2"}},
		{ID: "2", Approves: "1", CVE: "CVE-1", Actor: "oid-bob", Name: "Bob Boss", At: "2027-02-02T10:00:00.000Z"},
	}
	const day = "2027-02-01T10:00:00.000Z"
	for notes, team := range map[string][4]string{"": {"not-shown", "Not shown", "not-shown", "Not shown"}, "shown": {"oid-ann", "Ann Analyst", "oid-bob", "Bob Boss"}} {
		s := config.Standard()
		s.Owners, s.HostOwners, s.TeamReaderNotes = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "web-1", Team: "a"}, {Match: "*", Team: "b"}}, notes
		inv := triage.Make([]triage.Host{{ID: "1", Name: "web-1"}, {ID: "2", Name: "db-1"}}, map[string][]triage.Finding{"CVE-1": {{Host: 0, Level: 4, Score: 98}, {Host: 1, Level: 4, Score: 98}}})
		all := NewWorld(inv, events, &s, nil, nil, 7, 7, func() time.Time { return now })
		cut, from := inv.Part(all.HostsOf([]string{"a"}))
		part, err := all.PartWith([]string{"a"}, cut, from, nil)
		if err != nil {
			t.Fatal(err)
		}
		for name, x := range map[string]struct {
			w    *World
			want [4]string
		}{"everybody": {all, [4]string{"oid-ann", "Ann Analyst", "oid-bob", "Bob Boss"}}, "the team": {part, team}} {
			p, _ := x.w.PeriodOf(url.Values{})
			m, err := x.w.Management(t.Context(), db, p, "", "", 730)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Choices.Risks) != 1 {
				t.Fatalf("notes %q, %s: %+v", notes, name, m.Choices)
			}
			by := m.Choices.Risks[0].By
			if by == nil || by.Approval == nil || by.At != day || [4]string{by.Actor, by.Name, by.Approval.Actor, by.Approval.Name} != x.want {
				t.Errorf("notes %q, %s: %+v", notes, name, by)
			}
		}
	}
}
