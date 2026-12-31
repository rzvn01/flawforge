package triage

import (
	"slices"
	"testing"
	"time"
)

func askOne(os string, programs []Program, list map[string][]string) (v Verdict, l Left) {
	b := NewBuilder()
	inv := b.Finish(time.Now())
	inv.Hosts = []Host{{ID: "1@l", Name: "l", OS: os}}
	inv.index()
	p := &Pending{Change: Change{CVE: "X", Host: "1@l"}, Programs: programs}
	StillThere(slices.Values([]*Pending{p}), inv, func(_, _ []string) map[string]map[string][]string {
		return map[string]map[string][]string{"1": list}
	}, func(_ *Pending, got Verdict, left Left) { v, l = got, left })
	return
}

// What Wazuh does not report any more is not fixed by a version that says nothing about it.
func TestVersionsThatProveNothing(t *testing.T) {
	for _, c := range []struct {
		what, os string
		p        Program
		list     map[string][]string
	}{
		{"another release of the system", "Ubuntu 22.04", Program{Name: "openssl", Condition: "Package less than 1.1.1f-1ubuntu2.22", Versions: "1.1.1f-1ubuntu2.20"}, map[string][]string{"openssl": {"3.0.2-0ubuntu1.1"}}},
		{"a kernel of another main version", "Ubuntu 24.04", Program{Name: "linux-image-5.15.0-100-generic", Condition: "Package less than 6.8.0-40.40", Versions: "5.15.0-100.110"}, map[string][]string{"linux-image-6.8.0-31-generic": {"6.8.0-31.31"}}},
		{"a pre-release", "Ubuntu 22.04", Program{Name: "django", Condition: "Package less than 4.0.0", Versions: "3.2"}, map[string][]string{"django": {"4.0.0b1"}}},
	} {
		v, l := askOne(c.os, []Program{c.p}, c.list)
		if v == Gone {
			t.Errorf("WRONG FIXED: %s: %s", c.what, l.Proof)
		} else {
			t.Logf("%s: %d %+v", c.what, v, l)
		}
	}
}
