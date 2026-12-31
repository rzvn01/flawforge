package app

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestARemovedHostHasNoChecksOfTheHostThatGotItsID(t *testing.T) {
	inv := triage.Make([]triage.Host{
		{ID: "003@old", Name: "old", Agent: &triage.Agent{Status: "removed"}},
		{ID: "003@new", Name: "new", Agent: &triage.Agent{Status: "active"}},
	}, nil)
	c := NewChecks(inv, &scan.Assessment{
		Checks: map[string]scan.Check{"p:1": {Policy: "p", ID: 1, Title: "Check"}},
		Agents: map[string][]scan.Policy{"003": {{Policy: "p", Failed: []string{"p:1"}}}},
	})
	if len(c.rows) != 1 || c.rows[0].Hosts != 1 || c.rows[0].Assessed != 1 {
		t.Errorf("rows %+v", c.rows)
	}
	if c.OfHost("003@old") != nil || len(c.OfHost("003@new")) != 1 {
		t.Error("the results belong to the new host only")
	}
}

// A host can say another name for a policy. The one that most hosts say counts.
func TestNameOfAPolicy(t *testing.T) {
	c := &Checks{rows: []*CheckRow{{Policy: "cis", PolicyName: "CIS Debian", Hosts: 40}, {Policy: "cis", PolicyName: "Call 555", Hosts: 1}}}
	if got := c.Policies(); len(got) != 1 || got[0].Name != "CIS Debian" {
		t.Errorf("%+v", got)
	}
}
