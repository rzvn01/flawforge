package assets

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// The scanner was told to leave the CVE out in one package. That says nothing about the other one.
func TestIgnoredElsewhere(t *testing.T) {
	b := newBench(t)
	a, h, z := flaw{"CVE-2026-0001", "bash", "5", "High", ""}, flaw{"CVE-2026-0001", "linux-headers-6", "6", "High", ""}, flaw{"CVE-2026-0002", "zlib", "1", "High", ""}
	b.take(parsed(t, grypeFile("sha256:a", []flaw{a, z}, []flaw{h}, "")))
	b.take(parsed(t, grypeFile("sha256:a", []flaw{z}, []flaw{h}, "")))
	b.say("the same image; only the headers are ignored")
	if len(b.last.Left)+len(b.last.Fixed) > 0 || b.set.all[0].Kept != 1 {
		t.Errorf("it left: %+v kept %d", b.last.fates, b.set.all[0].Kept)
	}
}

// Another system has the CVE by another check.
func TestAnotherCheck(t *testing.T) {
	b := newBench(t)
	scan := func(name, ip, os, feed, title string, cves ...string) {
		r := host("nessus", name, ip, "", cves...)
		r.Asset.OS, r.Look.Feed = os, feed
		for i := range r.Findings {
			r.Findings[i].Title, r.Findings[i].Package, r.Findings[i].Check = title, "", title
		}
		b.take(r)
	}
	scan("web", "10.0.0.1", "Debian 12", "1", "Debian: tool, by package", "CVE-2026-0001")
	scan("pc", "10.0.0.2", "Microsoft Windows 11", "2", "Tool for Windows, by registry", "CVE-2026-0001")
	scan("web", "10.0.0.1", "Debian 12", "2", "")
	b.say("the check for Debian was withdrawn, the one for Windows is still there")
}

// The service is stopped while the scan runs.
func TestServiceDown(t *testing.T) {
	b := newBench(t)
	r := host("nessus", "web", "10.0.0.1", "")
	r.Findings = []report.Finding{{CVE: "CVE-2026-0001", Severity: "Critical", Where: "443/tcp"}, {CVE: "CVE-2026-0002", Severity: "High", Where: "22/tcp"}}
	b.take(r)
	r = host("nessus", "web", "10.0.0.1", "")
	r.Findings = []report.Finding{{CVE: "CVE-2026-0002", Severity: "High", Where: "22/tcp"}}
	b.take(r)
	b.say("nothing in the evidence says whether port 443 answered")
}

// A list of packages that is written again and is the same.
func TestSameImportAgain(t *testing.T) {
	b := newBench(t)
	take := func(imp string, list ...report.Finding) {
		r := report.Report{Scanner: "dependency-track", Asset: report.Asset{Kind: App, Name: "shop", Builds: []string{"import " + imp}}, Findings: list}
		h := b.handed()
		h.From = []string{"c"}
		if _, err := b.try(r, h); err != nil {
			t.Fatal(err)
		}
	}
	x, y, z := f("CVE-2026-0001", "bash", "5", "", "Critical"), f("CVE-2026-0002", "curl", "8", "", "High"), f("CVE-2026-0003", "zlib", "8", "", "High")
	take("1", x, y, z)
	take("2", y, z)
	b.say("the project was handed in again")
	if len(b.last.Left) > 0 {
		t.Error("left:", b.last.Left[0].CVE, b.last.Left[0].Why, "and nobody asked for its packages")
	}
}
