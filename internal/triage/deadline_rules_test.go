package triage

import "testing"

func TestTheFirstDeadlineRuleCounts(t *testing.T) {
	rules := []DeadlineRule{{Team: "a"}, {Match: "web-*"}, {Match: "Web"}}
	for i, c := range []struct {
		host Host
		team string
		rule int
	}{{Host{Name: "web-1", Group: "Web"}, "a", 1}, {Host{Name: "web-1", Group: "Web"}, "b", 2}, {Host{Name: "x", Group: "Web"}, "", 3}, {Host{Name: "db-1", Group: "Databases"}, "", 0}} {
		if got := DeadlineRuleOf(rules, &c.host, c.team); got != c.rule {
			t.Errorf("%d: rule %d, expected %d", i, got, c.rule)
		}
	}
	// What a fix is judged with: the days of the rule, and the share of a business-critical host on top.
	o := Options{Deadlines: Deadlines{Days: [5]int{9, 9, 9, 9, 9}, Exploited: 9, CriticalShare: 50}, Own: map[string]*Deadlines{"1": {Days: [5]int{40, 40, 40, 40, 40}, Exploited: 20, CriticalShare: 50}}, Important: map[string]bool{"1": true}}
	if o.Allowed("1", 4, false) != 20 || o.Allowed("1", 4, true) != 10 || o.Allowed("2", 4, false) != 9 {
		t.Error(o.Allowed("1", 4, false), o.Allowed("1", 4, true), o.Allowed("2", 4, false))
	}
}
