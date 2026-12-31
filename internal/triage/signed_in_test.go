package triage

import (
	"slices"
	"testing"
)

// Wazuh can lose a part of a list, and it reads the programs and store apps of a Windows user only while that user is signed
// in. So a missing one proves nothing on any system, while a newer version does, also when the name has the version in it.
func TestMissingPrograms(t *testing.T) {
	const windows, linux = "Microsoft Windows 11 Enterprise 10.0.26100.4061", "Ubuntu 22.04.5 LTS"
	for _, c := range []struct {
		what, os, name, condition, had string
		list                           map[string][]string
		want                           Verdict
	}{
		{"a store app is missing", windows, "App Installer", "Package less than 1.22.11261.0", "1.22.10861.0", map[string][]string{"7-Zip 24.09 (x64)": {"24.09"}}, Unsure},
		{"a program is missing", windows, "Google Chrome", "Package less than 131.0", "130.0.6723.70", map[string][]string{}, Unsure},
		{"it is missing on Linux", linux, "curl", "Package less than 7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.10", map[string][]string{"vim": {"2:8.2"}}, Unsure},
		{"it is missing on macOS", "macOS Sonoma 14.5", "Google Chrome", "Package less than 131.0", "130.0.6723.70", map[string][]string{"Safari": {"17.5"}}, Unsure},
		{"the next one took its place", linux, "linux-tools-5.15.0-100-generic", "Package less than 5.15.0-110.120", "5.15.0-100.110", map[string][]string{"linux-tools-5.15.0-119-generic": {"5.15.0-119.129"}}, Gone},
		{"Java was updated", windows, "Java(TM) SE Development Kit 17.0.10 (64-bit)", "Package less than 17.0.11", "17.0.10.0", map[string][]string{"Java(TM) SE Development Kit 17.0.12 (64-bit)": {"17.0.12.0"}}, Gone},
		{".NET was updated", windows, "Microsoft .NET Runtime - 8.0.10 (x64)", "Package less than 8.0.11", "64.40.23115", map[string][]string{"Microsoft .NET Runtime - 8.0.21 (x64)": {"64.84.33213"}}, Gone},
		{"Python was updated", windows, "Python 3.11.4 (64-bit)", "Package less than 3.11.5", "3.11.4150.0", map[string][]string{"Python 3.11.9 (64-bit)": {"3.11.9150.0"}}, Gone},
		{"7-Zip was updated", windows, "7-Zip 23.01 (x64)", "Package less than 24.07", "23.01", map[string][]string{"7-Zip 24.09 (x64)": {"24.09"}}, Gone},
		{"something quite different is there", windows, "7-Zip 23.01 (x64)", "Package less than 24.07", "23.01", map[string][]string{"PeaZip 10.1.0": {"10.1.0"}}, Unsure},
	} {
		inv := Make([]Host{{ID: "1@h", Name: "h", OS: c.os, Agent: &Agent{Status: "active"}}}, nil)
		p := &Pending{Change: Change{CVE: "CVE-1", Host: "1@h"}, Family: OSFamily(c.os), Packages: []string{c.name}, Programs: []Program{{Name: c.name, Condition: c.condition, Versions: c.had, Noted: notedAll}}}
		for look := range 3 {
			StillThere(slices.Values([]*Pending{p}), inv, func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{"1": c.list} }, func(_ *Pending, v Verdict, left Left) {
				if v != c.want || v == Unsure && (left.Reason != WhySignedIn || !slices.Equal(left.Missing, []string{c.name})) {
					t.Errorf("%s, look %d: %d %+v", c.what, look, v, left)
				}
				if v == Unsure { // see World.confirm
					p.Program, p.Version = left.Name, left.Version
				}
			})
		}
	}
}
