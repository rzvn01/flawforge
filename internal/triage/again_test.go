package triage

import (
	"slices"
	"testing"
	"time"
)

// The next look at the same programs says the same as the one before, although it knows by then which version was there.
func TestTheNextLookSaysTheSame(t *testing.T) {
	for _, c := range []struct {
		what, condition string
		versions        string
		list            map[string][]string
		want            Verdict
	}{
		{"with the flaw", "Package less than 2.0", "1.0", map[string][]string{"tool": {"1.0"}}, There},
		{"with the flaw, beside a repaired one", "Package less than 2.0", "1.0", map[string][]string{"tool": {"2.0", "1.0"}}, There},
		{"another version with the flaw", "Package less than 2.0", "1.0", map[string][]string{"tool": {"1.5"}}, There},
		{"the same version, and no limit is known", "", "1.0", map[string][]string{"tool": {"1.0"}}, Unsure},
		{"an earlier one of two that were reported", "", "1.0\n1.5", map[string][]string{"tool": {"1.0"}}, There},
		{"nobody can compare it", "Package less than 2.0", "1.0", map[string][]string{"tool": {"unknown"}}, Unsure},
	} {
		inv := &Inventory{Updated: time.Now(), Hosts: []Host{{ID: "1", OS: "Debian 12"}}}
		p := &Pending{Change: Change{CVE: "CVE-1", Host: "1"}, Packages: []string{"tool"}, Programs: []Program{{Name: "tool", Condition: c.condition, Versions: c.versions}}}
		for look := range 4 {
			StillThere(slices.Values([]*Pending{p}), inv, func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{"1": c.list} }, func(_ *Pending, v Verdict, left Left) {
				if v != c.want || left.Name != "tool" {
					t.Errorf("%s, look %d: %v %+v", c.what, look, v, left)
				}
				p.Program, p.Version, p.Sure = left.Name, left.Version, v == There // see World.confirm
			})
		}
	}
}
