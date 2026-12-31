package app

import (
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func TestDecidedBy(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	users := map[string]string{"oid-ann": "ann1ex@example.org", "oid-bob": "bob@example.org"}
	events := []triage.Event{
		{ID: "1", CVE: "CVE-1", Scope: "all", Value: "*", Severity: "Critical", MaxSeverity: "Critical", State: accepted, Reason: "It cannot be updated", Actor: "oid-ann", Name: "Ann Analyst", At: "2027-02-01T10:00:00.000Z", Waiting: true, Hosts: []string{"1", "2", "3"}},
		{ID: "2", Approves: "1", CVE: "CVE-1", Actor: "oid-bob", Name: "Bob Boss", At: "2027-02-02T10:00:00.000Z"},
	}
	w := small("any", now, events...)
	w.Username = func(actor string) string { return users[actor] }
	d, err := w.Detail("CVE-1")
	if err != nil {
		t.Fatal(err)
	}
	// Only an administrator gets a username with its domain: it can be the mail address of a person.
	for _, u := range []*User{{Admin: true}, {Edit: true}, nil} {
		ann, bob, whole := "ann1ex", "bob", u != nil && u.Admin
		if whole {
			ann, bob = "ann1ex@example.org", "bob@example.org"
		}
		want := []string{"Ann Analyst", ann, "2027-02-01T10:00:00.000Z", "Bob Boss", bob, "2027-02-02T10:00:00.000Z"}
		table := w.HostTable(d, u, func(string) (string, string) { return "", "" })
		for _, row := range table[1:] {
			if len(row) != len(table[0]) || !slices.Equal(row[len(row)-6:], want) {
				t.Errorf("the hosts of a CVE: %q", row)
			}
		}
		audit := w.Audit(OtherEntries([]RuleChange{{At: "2027-02-03T10:00:00.000Z", Name: "Bob Boss", Actor: "oid-bob"}}, nil), u)
		for i, user := range []string{"Username", ann, bob, bob} {
			if row := audit[i]; len(row) != auditColumns || row[auditColumns-1] != user {
				t.Errorf("line %d of the audit trail: %q", i, row)
			}
		}
		if got := w.person("Ann Analyst", "oid-ann", whole); got != "Ann Analyst ("+ann+")" {
			t.Error(got)
		}
	}
	page, _ := w.HostPage("1")
	for _, c := range page.CVEs {
		if decided := c.ID == "CVE-1"; (c.By != nil) != decided || decided && (c.By.Actor != "oid-ann" || c.By.Approval == nil || c.By.Approval.Actor != "oid-bob") {
			t.Errorf("%s: %+v", c.ID, c.By)
		}
	}
	if got := w.person("", "oid-nobody", true); got != "oid-nobody" {
		t.Error(got)
	}
}
