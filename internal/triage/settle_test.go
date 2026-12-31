package triage

import (
	"testing"
	"time"
)

// Time alone confirms nothing on a host that is held, or that has changed since it was read. Mostly the question about its
// programs stops a wrong fix there too, but not on a site whose lists of programs nobody may read.
func TestADueFindingOnAHostThatNobodyKnowsNow(t *testing.T) {
	const confirm = 24 * time.Hour
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		what  string
		held  string
		state Reading
		want  int
	}{
		{"read completely", "", Reading{Data: Mark{N: 1}, Look: Mark{N: 1}}, 1},
		{"held", "2027-01-10", Reading{Data: Mark{N: 1}, Look: Mark{N: 1}}, 0},
		{"changed since the read", "", Reading{Data: Mark{N: 1}, Look: Mark{N: 2}}, 0},
		{"some records were added", "", Reading{Data: Mark{N: 1}, Look: Mark{N: 1}, Added: true}, 0},
	} {
		inv := Make([]Host{{ID: "001@a", Name: "a", OS: "Ubuntu 22.04", Agent: &Agent{Status: "active"}, HeldSince: c.held}}, map[string][]Finding{"CVE-2027-0009": {{Host: 0, Level: 2}}})
		c.state.At = now.Unix()
		inv.Updated, inv.Watch = now, &Watch{Agents: map[string]*Reading{"001": &c.state}}
		p := Pending{Change: Change{CVE: "CVE-2027-0001", Host: "001@a"}, Since: now.Add(-3 * confirm)}
		if returned, confirmed := Settle([]Pending{p}, inv, confirm); len(returned) != 0 || len(confirmed) != c.want {
			t.Errorf("%s: %d are confirmed, want %d", c.what, len(confirmed), c.want)
		}
	}
}
