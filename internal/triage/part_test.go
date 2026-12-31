package triage

import (
	"slices"
	"testing"
)

// A part of a list proves what is in it, and nothing by what is missing.
func TestAPartOfAList(t *testing.T) {
	const ubuntu, alma, windows = "Ubuntu 22.04.4 LTS", "AlmaLinux 9.4 (Seafoam Ocelot)", "Microsoft Windows 11 Pro 10.0.26100.4000"
	one := func(name, text, versions string) []Program {
		return []Program{{Name: name, Condition: text, Versions: versions, Noted: notedAll}}
	}
	curl := one("curl", "Package less than 7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.10")
	kernel := one("kernel-core", "Package less than 5.14.0-427.13.1.el9_4", "5.14.0-362.8.1.el9_3")
	chrome := one("Google Chrome", "Package less than 129.0.6668.58", "128.0.6613.84")
	for _, c := range []struct {
		what, os    string
		programs    []Program
		list        map[string][]string
		whole, part Verdict
	}{
		{"updated, but it can be there twice", ubuntu, one("requests", "Package less than 2.32.0", "2.31.0"), map[string][]string{"requests": {"2.32.3"}}, Gone, InPart},
		{"it is there, updated or not", ubuntu, one("requests", "Package less than 2.32.0", "2.31.0"), map[string][]string{"requests": {"2.31.0"}}, There, There},
		{"updated", ubuntu, curl, map[string][]string{"curl": {"7.81.0-1ubuntu1.18"}}, Gone, Gone},
		{"missing, and nothing took its place", ubuntu, curl, map[string][]string{"vim": {"8"}}, Unsure, InPart},
		{"not updated", ubuntu, curl, map[string][]string{"curl": {"7.81.0-1ubuntu1.10"}}, There, There},
		{"one of two is missing", ubuntu, append(slices.Clone(curl), Program{Name: "libcurl4", Condition: "Package less than 7.81.0-1ubuntu1.16", Versions: "7.81.0-1ubuntu1.10", Noted: notedAll}), map[string][]string{"curl": {"7.81.0-1ubuntu1.18"}}, Unsure, InPart},
		{"a package with its version in the name, and the next one", ubuntu, one("linux-tools-6.8.0-31-generic", "Package less than 6.8.0-40.40", "6.8.0-31.31"), map[string][]string{"linux-tools-6.8.0-45-generic": {"6.8.0-45.45"}}, Gone, InPart},
		{"a new kernel; the old one can be missing", alma, kernel, map[string][]string{"kernel-core": {"5.14.0-427.20.1.el9_4"}}, Updated, InPart},
		{"an old kernel", alma, kernel, map[string][]string{"kernel-core": {"5.14.0-362.8.1.el9_3"}}, There, There},
		{"Windows, updated", windows, chrome, map[string][]string{"Google Chrome": {"131.0.6778.86"}}, Gone, Gone},
		{"Windows, not in the list: its user is perhaps not signed in", windows, chrome, map[string][]string{}, Unsure, Unsure},
		{"the system itself needs no list", windows, []Program{{Name: "Microsoft Windows 11 Pro 10.0.26100.2000", Condition: "Package less than 10.0.26100.3000", System: true}}, map[string][]string{}, Gone, Gone},
	} {
		now := Make([]Host{{ID: "1@h", Name: "h", OS: c.os, Agent: &Agent{Status: "active"}}}, nil)
		for _, part := range []bool{false, true} {
			want := c.whole
			if part {
				c.list[PartOfList], c.list[Several], want = nil, []string{"requests"}, c.part
			}
			p := &Pending{Change: Change{CVE: "C", Host: "1@h"}, Programs: slices.Clone(c.programs)}
			StillThere(slices.Values([]*Pending{p}), now, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"1": c.list}
			}, func(_ *Pending, v Verdict, left Left) {
				if v != want {
					t.Errorf("%s, a part %v: %d %+v, expected %d", c.what, part, v, left, want)
				}
			})
		}
	}
}
