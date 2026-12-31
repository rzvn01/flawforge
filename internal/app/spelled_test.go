package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Windows has the same program under several names: with other capitals, with another version or range of years in it, and
// with or without the kind of processor. The one that is there decides, and not that a name is gone.
func TestProgramsUnderAnotherName(t *testing.T) {
	const vnc, runtime, tool = "ExampleVnc", "Example Runtime 2015 Redistributable (x86) - 14.0.24215", "Example Tool 8.0.21 (x64)"
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		what, os, name, version, limit string
		there                          map[string][]string
		fixed                          bool
	}{
		{"capitals, still with the flaw", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC": {"1.3.0"}}, false},
		{"capitals, repaired", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC": {"1.5.0"}}, true},
		{"both spellings, one with the flaw", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC": {"1.3.0"}, "ExampleVnc": {"1.5.0"}}, false},
		{"without the processor", "Windows 10", vnc + " (32-bit)", "1.2.0", "1.4.0", map[string][]string{"ExampleVNC": {"1.3.0"}}, false},
		{"with the processor", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC (64-bit)": {"1.3.0"}}, false},
		{"not in the list, its user can be signed out", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"Example": {"1"}, "ExampleVncViewer": {"1"}}, false},
		{"not in the list, and another program begins like it", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC Viewer": {"1.3.0"}, "ExampleVNC Server": {"1.2.0"}}, false},
		{"still there, and the newer one is another program", "Windows 10", vnc, "1.2.0", "1.4.0", map[string][]string{"ExampleVNC": {"1.3.0"}, "ExampleVNC Viewer": {"9.0"}}, false},
		{"packages of Linux are exact", "Ubuntu 22.04", "example", "1.2.0", "1.4.0", map[string][]string{"Example": {"1.5.0"}}, false},
		{"a range of years, still with the flaw", "Windows 10", runtime, "14.0.24215", "14.40.33816", map[string][]string{"Example Runtime 2015-2019 Redistributable (x86) - 14.28.29325": {"14.28.29325.2"}}, false},
		{"a range of years, repaired", "Windows 10", runtime, "14.0.24215", "14.40.33816", map[string][]string{"Example Runtime 2015-2022 Redistributable (x86) - 14.42.34433": {"14.42.34433.0"}}, true},
		{"the other processor", "Windows 10", runtime, "14.0.24215", "14.40.33816", map[string][]string{"Example Runtime 2015-2019 Redistributable (x64) - 14.28.29325": {"14.28.29325.2"}}, false},
		{"another program beside it", "Windows 10", runtime, "14.0.24215", "14.40.33816", map[string][]string{"Example Runtime 2015 Minimum - 14.0.24215": {"14.0.24215"}}, false},
		{"version in the name, still with the flaw", "Windows 10", tool, "8.0.21", "8.0.30", map[string][]string{"Example Tool 8.0.27 (x64)": {"8.0.27"}}, false},
		{"version in the name, repaired", "Windows 10", tool, "8.0.21", "8.0.27", map[string][]string{"Example Tool 8.0.27 (x64)": {"8.0.27"}}, true},
		{"an older main version, nobody can tell", "Windows 10", tool, "8.0.21", "8.0.27", map[string][]string{"Example Tool 6.0.3 (x64)": {"6.0.3"}}, false},
		{"a newer main version", "Windows 10", tool, "8.0.21", "8.0.27", map[string][]string{"Example Tool 9.0.1 (x64)": {"9.0.1"}}, true},
	} {
		read := func(day time.Time, records ...triage.Record) *triage.Inventory {
			b := triage.NewBuilder()
			for _, r := range append(records, triage.Record{CVE: "other", Package: "other"}) {
				if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: c.os}, &r); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(day)
		}
		had := read(at.AddDate(0, 0, -3), triage.Record{CVE: "X", Package: c.name, Version: c.version, Condition: "Package less than " + c.limit})
		now := read(at)
		p := triage.Pending{Change: triage.Change{CVE: "X", Host: "001@pc"}, Since: at.AddDate(0, 0, -2), Family: triage.OSFamily(c.os), Packages: []string{c.name}, Programs: had.ProgramsOf("X", &had.Hosts[0])}
		sure, _, seen := confirm([]triage.Pending{p}, now, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.there}
		}, at)
		if (len(sure) == 1) != c.fixed {
			t.Errorf("%s: fixed %v, want %v: %+v", c.what, len(sure) == 1, c.fixed, seen)
		}
	}
}

// What has no number is no version. It is neither higher nor lower than any, so it proves nothing.
func TestVersionsWithoutANumber(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	for _, os := range []string{"Windows 10", "Ubuntu 22.04", "Red Hat Enterprise Linux 9.4", "macOS 15.1", "Alpine Linux 3.20"} {
		for _, condition := range []string{"Package less than 8.0", "Package less than or equal to 7.0", "Package equal to 7.0", "Package default status", ""} {
			for _, noted := range []string{"7.0", ""} {
				for _, there := range []string{"n/a", "unknown", "", "-", "latest", " ", "none"} {
					b := triage.NewBuilder()
					for _, r := range []triage.Record{{CVE: "X", Package: "tool", Version: noted, Condition: condition}, {CVE: "other", Package: "other"}} {
						if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: os}, &r); err != nil {
							t.Fatal(err)
						}
					}
					had := b.Finish(at.AddDate(0, 0, -3))
					b = triage.NewBuilder()
					if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: os}, &triage.Record{CVE: "other", Package: "other"}); err != nil {
						t.Fatal(err)
					}
					p := triage.Pending{Change: triage.Change{CVE: "X", Host: "001@pc"}, Since: at.AddDate(0, 0, -2), Family: triage.OSFamily(os), Packages: []string{"tool"}, Programs: had.ProgramsOf("X", &had.Hosts[0])}
					sure, updated, _ := confirm([]triage.Pending{p}, b.Finish(at), func([]string, []string) map[string]map[string][]string {
						return map[string]map[string][]string{"001": {"tool": {there}}}
					}, at)
					if len(sure)+len(updated) > 0 {
						t.Errorf("%s, %q, noted %q: version %q closes it (fixed %d, updated %d)", os, condition, noted, there, len(sure), len(updated))
					}
				}
			}
		}
	}
}
