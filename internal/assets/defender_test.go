package assets

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// What Microsoft Defender does not list any more is never fixed: its entries expire by themselves, people make exceptions that
// the interface does not tell, and it names no version that repairs something. Critical ones stay open whatever comes.
func TestDefenderFixesNothingByItself(t *testing.T) {
	for _, severity := range []string{"High", "Critical"} {
		defenderFixesNothing(t, severity)
	}
}

func defenderFixesNothing(t *testing.T, severity string) {
	type program struct{ place, name, version string }
	look := func(at time.Time, fresh bool, cve string, list ...program) report.Report {
		m := report.NewMachine("m1", "pc-1.example.org", "Windows 11 24H2", at, fresh)
		for _, p := range list {
			m.Has(p.place, p.name, p.version)
		}
		// Something else is still found, or so much would be gone that nobody believes the report.
		if err := m.Flaw(report.Finding{CVE: "CVE-2026-0002", Package: "other", Installed: "1.0"}, "Low", 0); err != nil {
			t.Fatal(err)
		}
		if cve != "" {
			if err := m.Flaw(report.Finding{CVE: cve, Package: list[0].name, Installed: list[0].version}, severity, 0); err != nil {
				t.Fatal(err)
			}
		}
		r, err := m.Report()
		if err != nil {
			t.Fatal(err)
		}
		return *r
	}
	const cve = "CVE-2026-0001"
	old, higher, other := program{report.InMachine, "tool", "1.0"}, program{report.InMachine, "tool", "2.0"}, program{report.InMachine, "other", "1.0"}
	mine := program{report.InFiles, "tool", "1.0"}
	for _, c := range []struct {
		what  string
		had   program
		now   []program
		fresh bool
		stays bool
	}{
		{"the program is gone", old, []program{other}, true, true},
		{"the machine is silent, and the entry has expired", old, []program{other}, false, true},
		{"the machine is silent, and there is a higher version", old, []program{higher, other}, false, true},
		{"it was in the profile of somebody who is away", mine, []program{other}, true, true},
		{"and another program from files is there", mine, []program{other, {report.InFiles, "another", "3.0"}}, true, true},
		{"another user has a higher version", mine, []program{other, {report.InFiles, "tool", "2.0"}}, true, true},
		{"the same version is there", old, []program{old, other}, true, true},
		{"a higher version, and nobody knows whether it repairs it", old, []program{higher, other}, true, false},
	} {
		b := newBench(t)
		b.take(look(start, true, cve, c.had, other))
		b.take(look(start.Add(24*time.Hour), c.fresh, "", c.now...))
		if got := fixed(b.last); got != "" {
			t.Errorf("%s, %s: fixed %q", c.what, severity, got)
		}
		if stays := b.set.all[0].Lost[cve] != nil; stays != (c.stays || severity == "Critical") {
			t.Errorf("%s, %s: it stays open: %v", c.what, severity, stays)
		}
	}
}
