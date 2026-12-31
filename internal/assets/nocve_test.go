package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// What a report leaves out because it has no CVE is counted and named, in the answer and with the stored report.
func TestSkippedEntriesAreNamed(t *testing.T) {
	b := newBench(t)
	r := host("trivy", "web", "", "", "CVE-2026-1")
	r.Skipped, r.NoCVE = 3, []string{"GHSA-aaaa-bbbb-cccc", "<img src=x onerror=alert(1)>\n[a](b)", "GHSA-aaaa-bbbb-cccc", strings.Repeat("x", 100), "\x00"}
	r.Findings = append(r.Findings, report.Finding{CVE: "not a cve!", Package: "p", Severity: "High"})
	const want = "GHSA-aaaa-bbbb-cccc|?img src?x onerror?alert?1?? ?a??b?|xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx|not a cve?"
	got := b.take(r)
	if got.Skipped != 4 || strings.Join(got.NoCVE, "|") != want || got.Findings != 1 || has(b, "host:web") != "1" {
		t.Errorf("%d %q, %d findings, has %s", got.Skipped, got.NoCVE, got.Findings, has(b, "host:web"))
	}
	if a := b.set.All()[0]; a.Skipped != 4 || strings.Join(a.NoCVE, "|") != want {
		t.Errorf("stored: %d %q", a.Skipped, a.NoCVE)
	}

	// Many are counted, and the first ones are named.
	r = host("trivy", "web", "", "", "CVE-2026-1")
	for i := range 3 * report.MostNoCVE {
		r.NoCVE = append(r.NoCVE, fmt.Sprint("GHSA-", i))
	}
	r.Skipped = len(r.NoCVE)
	if got = b.take(r); got.Skipped != 3*report.MostNoCVE || len(got.NoCVE) != report.MostNoCVE || got.NoCVE[report.MostNoCVE-1] != fmt.Sprint("GHSA-", report.MostNoCVE-1) {
		t.Errorf("%d %q", got.Skipped, got.NoCVE)
	}

	// The next report has none: nothing of the one before is left.
	got = b.take(host("trivy", "web", "", "", "CVE-2026-1"))
	if a := b.set.All()[0]; got.Skipped != 0 || got.NoCVE != nil || a.Skipped != 0 || a.NoCVE != nil || len(b.set.All()) != 1 {
		t.Errorf("%d %q, stored %d %q", got.Skipped, got.NoCVE, a.Skipped, a.NoCVE)
	}
}

// A script that adds findings to what a connection fetches gets the same answer.
func TestSkippedEntriesOfAScriptAreNamed(t *testing.T) {
	b := newBench(t)
	fetched := b.handed()
	fetched.From = []string{"c"}
	if _, err := b.try(host("trivy", "web", "", "", "CVE-2026-1"), fetched); err != nil {
		t.Fatal(err)
	}
	r := host("trivy", "web", "", "", "CVE-2026-1", "CVE-2026-2")
	r.Skipped, r.NoCVE = 2, []string{"GHSA-aaaa-bbbb-cccc"}
	r.Findings = append(r.Findings, report.Finding{CVE: "no cve", Package: "p", Severity: "High"})
	script := b.handed()
	script.Script = true
	got, err := b.try(r, script)
	if err != nil || got.Stays == "" || got.New != 1 || got.Skipped != 3 || fmt.Sprint(got.NoCVE) != "[GHSA-aaaa-bbbb-cccc no cve]" || has(b, "host:web") != "1 2" {
		t.Errorf("%+v %v, has %s", got, err, has(b, "host:web"))
	}
}
