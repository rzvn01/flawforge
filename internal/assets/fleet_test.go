package assets

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Fleet works out vulnerabilities after it has taken the list of programs, and can have that switched off. So nothing that
// it does not list any more is fixed or leaves the open list, also not after an update of the program or of the system.
func TestFleetFixesNothingByItself(t *testing.T) {
	fixesNothing(t, report.NewFleetHost)
}

func TestCrowdStrikeFixesNothingByItself(t *testing.T) {
	fixesNothing(t, func(id, name, system string, at time.Time, _ bool) *report.Machine {
		return report.NewFalconHost(id, name, system, at)
	})
}

func fixesNothing(t *testing.T, host func(id, name, system string, at time.Time, fresh bool) *report.Machine) {
	type program struct{ name, version string }
	old, higher, other := program{"tool", "1.0"}, program{"tool", "2.0"}, program{"other", "1.0"}
	const cve = "CVE-2026-0001"
	for _, severity := range []string{"High", "Critical", ""} {
		for _, c := range []struct {
			what   string
			now    []program
			system string
			fresh  bool
			rest   bool // something else is still found
		}{
			{"the program is gone", []program{other}, "Ubuntu 24.04", true, true},
			{"a higher version", []program{higher, other}, "Ubuntu 24.04", true, true},
			{"a higher version and no vulnerability at all", []program{higher, other}, "Ubuntu 24.04", true, false},
			{"the host is silent", []program{higher, other}, "Ubuntu 24.04", false, true},
			{"the same version, and processing is off", []program{old, other}, "Ubuntu 24.04", true, false},
			{"another system", []program{higher, other}, "Ubuntu 26.04", true, true},
		} {
			look := func(at time.Time, system string, fresh, rest bool, found string, list ...program) report.Report {
				m := host("fleet-1", "pc-1.example.org", system, at, fresh)
				for _, p := range list {
					m.Has(report.InMachine, p.name, p.version)
				}
				if rest {
					if err := m.Flaw(report.Finding{CVE: "CVE-2026-0002", Package: "other", Installed: "1.0"}, "Low", 0); err != nil {
						t.Fatal(err)
					}
				}
				if found != "" {
					if err := m.Flaw(report.Finding{CVE: found, Package: "tool", Installed: "1.0"}, severity, 0); err != nil {
						t.Fatal(err)
					}
				}
				r, err := m.Report()
				if err != nil {
					t.Fatal(err)
				}
				return *r
			}
			b := newBench(t)
			b.take(look(start, "Ubuntu 24.04", true, true, cve, old, other))
			for day := 1; day <= 40; day++ { // long enough for anything that goes by time or by number of reports
				b.take(look(start.Add(time.Duration(day)*24*time.Hour), c.system, c.fresh, c.rest, "", c.now...))
				if got := fixed(b.last); got != "" {
					t.Fatalf("%s, %q, day %d: fixed %q", c.what, severity, day, got)
				}
				if b.set.all[0].Lost[cve] == nil {
					t.Fatalf("%s, %q, day %d: it left the open list", c.what, severity, day)
				}
			}
		}
	}
}
