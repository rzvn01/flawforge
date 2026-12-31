package triage

import (
	"testing"
	"time"
)

// Three hosts have the same flaw, which is repaired in 427.20.1. The one with the first kernel of its release has not
// been updated: its finding is lost, and nothing is repaired.
func TestTheFirstPackageOfAReleaseIsBelowItsUpdates(t *testing.T) {
	const os, limit = "Red Hat Enterprise Linux 9.4 (Plow)", "Package less than 5.14.0-427.20.1.el9_4"
	b := NewBuilder()
	for id, v := range map[string]string{"002": "5.14.0-427.13.1.el9_4", "003": "5.14.0-362.8.1.el9_4"} {
		add(t, b, Host{ID: id, Name: id, OS: os}, Record{CVE: "CVE-1", Package: "kernel-tools", Condition: limit, Version: v})
	}
	b.AddHost(&Host{ID: "001", Name: "001", OS: os, Agent: &Agent{Status: "active"}})
	inv := b.Finish(time.Now())
	for version, want := range map[string]Verdict{"5.14.0-427.el9_4": There, "5.14.0-427.20.1.el9_4": Gone, "5.14.0-427.22.1.el9_4": Gone} {
		// The version of this host is not among those that were noted, so that the comparison alone decides.
		p := &Pending{Change: Change{CVE: "CVE-1", Host: "001"}, Programs: []Program{{Name: "kernel-tools", Condition: limit, Versions: "5.14.0-427.13.1.el9_4"}}}
		StillThere(func(yield func(*Pending) bool) { yield(p) }, inv, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"kernel-tools": {version}}}
		}, func(_ *Pending, v Verdict, left Left) {
			if v != want {
				t.Errorf("%s: %d %+v", version, v, left)
			}
		})
	}
}
