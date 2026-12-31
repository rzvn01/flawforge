package assets

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What waits for a person on a host goes on waiting: it can become critical or exploited while it is missing, and it can
// be updated several times. And a finding that is not important in one package can be in another one.
func TestAnUpdatedFindingGoesOnWaiting(t *testing.T) {
	scan := func(version, severity string) report.Report {
		r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: Host, Name: "web", OS: "Red Hat Enterprise Linux 9.4"}, Packages: &report.Packages{Worth: report.Complete}}
		r.Packages.Put("redhat", "zlib", "1.2-1.el9")
		r.Packages.Put("redhat", "kernel", version)
		r.Findings = []report.Finding{f("CVE-2026-2", "zlib", "1.2-1.el9", "", "Low")}
		if severity != "" {
			r.Findings = append(r.Findings, f("CVE-2026-1", "kernel", version, "", severity))
		}
		return r
	}
	const one, two, three = "5.14.0-427.1.el9_4", "5.14.0-427.5.el9_4", "5.14.0-427.9.el9_4"
	exploited := false
	b := newBench(t)
	take := func(r report.Report, days int) {
		h := b.handed()
		h.Calm = &triage.Quiet{Days: 5, Exploited: func(string) bool { return exploited }}
		b.now = b.now.AddDate(0, 0, days)
		if _, err := b.try(r, h); err != nil {
			t.Fatal(err)
		}
	}
	take(scan(one, "Critical"), 0)
	for n, v := range []string{two, two, three, three, three} { // longer than the quiet days
		take(scan(v, ""), 10)
		l := b.set.all[0].Lost["CVE-2026-1"]
		if l == nil || l.Why != triage.WhyUpdated || len(b.last.Fixed)+len(b.last.Left) > 0 {
			t.Fatalf("scan %d: %+v, left %+v", n, l, b.last.Left)
		}
	}

	// It waits as it is not clear, and is exploited when the later build comes.
	b, exploited = newBench(t), false
	take(scan(three, "High"), 0)
	take(scan(two, ""), 0) // a lower one
	exploited = true
	take(scan("5.14.0-427.20.el9_4", ""), 0)
	if l := b.set.all[0].Lost["CVE-2026-1"]; l == nil || l.Why != triage.WhyUpdated {
		t.Errorf("exploited in between: %+v, left %+v", l, b.last.Left)
	}
}
