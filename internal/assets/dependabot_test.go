package assets

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// An alert that GitHub calls fixed or dismissed, or does not list any more, is no repair: it does not say that it has looked
// at what runs, and it names no installed version.
func TestDependabotFixesNothingByItself(t *testing.T) {
	const cve = "CVE-2026-0001"
	for _, severity := range []string{"low", "critical"} {
		for _, others := range [][]string{nil, {"tool"}, {"another"}} {
			look := func(with bool) report.Report {
				r := report.NewAlerted("acme/shop")
				add := func(a report.Advisory) {
					if err := r.Flaw(a); err != nil {
						t.Fatal(err)
					}
				}
				add(report.Advisory{CVE: "CVE-2026-0002", Package: "kept", Severity: "low"})
				for _, pkg := range others {
					add(report.Advisory{CVE: "CVE-2026-0003", Package: pkg, Fixed: "9.0", Severity: "low"})
				}
				if with {
					add(report.Advisory{CVE: cve, Package: "tool", Fixed: "2.0", Severity: severity})
				} else {
					r.Closed(cve, "tool")
				}
				out, err := r.Report()
				if err != nil {
					t.Fatal(err)
				}
				return *out
			}
			b := newBench(t)
			b.take(look(true))
			for day := 1; day <= 2; day++ {
				b.take(look(false))
				if got := fixed(b.last); got != "" {
					t.Error(severity, others, "fixed", got)
				}
				if b.set.all[0].Lost[cve] == nil {
					t.Error(severity, others, "it does not stay open")
				}
			}
		}
	}
}

// A finding of AWS Inspector that is closed or not listed any more stays open, on an instance and on the same image.
func TestInspectorClosedIsNoRepair(t *testing.T) {
	const cve = "CVE-2026-0001"
	for _, a := range []report.Asset{{Kind: "host", ID: "i-0aaa", Name: "i-0aaa", OS: "UBUNTU 22 04"}, report.Image("123456789012.dkr.ecr.eu-central-1.amazonaws.com/shop:1.0", "sha256:aaaa")} {
		for _, severity := range []string{"low", "critical"} {
			look := func(with bool) report.Report {
				r := report.NewInspected(a)
				add := func(x report.Advisory) {
					if err := r.Flaw(x); err != nil {
						t.Fatal(err)
					}
				}
				add(report.Advisory{CVE: "CVE-2026-0002", Package: "kept", Installed: "1.0-1", Severity: "low"})
				if with {
					add(report.Advisory{CVE: cve, Package: "tool", Installed: "1.0-1", Fixed: "2.0-1", Severity: severity})
				} else {
					r.Closed(cve, "tool")
				}
				out, err := r.Report()
				if err != nil {
					t.Fatal(err)
				}
				return *out
			}
			b := newBench(t)
			b.take(look(true))
			b.take(look(false))
			if got := fixed(b.last); got != "" || b.set.all[0].Lost[cve] == nil {
				t.Error(a.Kind, severity, "fixed", got, "or gone")
			}
		}
	}
}
