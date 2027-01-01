package app

import (
	"testing"
	"time"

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

// Two servers have an agent with the same number, and a third host is known to both of them.
func TestChecksOfSeveralServers(t *testing.T) {
	const one, two = "aaaaaaaa", "bbbbbbbb"
	part := func(key string, hosts ...triage.Host) triage.Part {
		for i := range hosts {
			hosts[i].ID, hosts[i].Agent = triage.OnServer(key, hosts[i].ID), &triage.Agent{Status: "active"}
		}
		return triage.Part{Key: key, Inv: triage.Make(hosts, nil)}
	}
	inv := triage.Combine([]triage.Part{{Inv: triage.Vacant()}, part(one, triage.Host{ID: "001@till", Name: "till"}), part(two, triage.Host{ID: "001@desk", Name: "desk"}, triage.Host{ID: "002@web", Name: "web"})})
	policy := func(key string) []scan.Policy { return []scan.Policy{{Policy: "p", Failed: []string{key}}} }
	early, late := time.Unix(1000, 0), time.Unix(2000, 0)
	of := map[string]*scan.Assessment{
		one: {Updated: late, Checks: map[string]scan.Check{"p:1": {Policy: "p", ID: 1}}, Agents: map[string][]scan.Policy{"001": policy("p:1")}},
		two: {Updated: early, Checks: map[string]scan.Check{"p:1": {Policy: "p", ID: 1}, "p:2": {Policy: "p", ID: 2}}, Agents: map[string][]scan.Policy{"001": policy("p:2")}, Failed: []string{"002"}, Of: 2},
	}
	all := scan.Together(of)
	c := NewChecks(inv, all)
	for host, key := range map[string]string{one + ".001@till": "p:1", two + ".001@desk": "p:2"} {
		if got := c.OfHost(host); len(got) != 1 || got[0].Failed[0].Key != key {
			t.Errorf("%s: %+v", host, got)
		}
	}
	if list := c.UnreadHosts(); len(list) != 1 || list[0].Name != "web" || list[0].Earlier {
		t.Errorf("unread %+v", list)
	}
	if read, of := c.Progress(); read != 2 || of != 3 || !all.Updated.Equal(early) {
		t.Error(read, of, all.Updated)
	}
	if first := (&scan.Assessment{}); scan.Together(map[string]*scan.Assessment{"": first}) != first || scan.Together(nil) != nil {
		t.Error("one server alone is as it was")
	}
}
