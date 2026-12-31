package assets

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// A scanner that says for each check when it has looked again closes exactly what these checks had found.
func TestRetested(t *testing.T) {
	type found struct{ cve, check, where string }
	scan := func(at time.Time, os string, retested []report.Retest, list ...found) report.Report {
		h := report.NewHostScan(&report.HostSeen{Scanner: "qualys", ID: "10", Name: "web.example.org", Address: "10.0.0.10", OS: os, Scanned: at, Answered: true, Rights: []string{"local checks"}, RightsKnown: true})
		for _, f := range list {
			if err := h.Flaw([]string{f.cve}, report.Finding{Check: f.check, Where: f.where, Package: "microsoft edge"}, "High", 7.5, false); err != nil {
				t.Fatal(err)
			}
		}
		for _, r := range retested {
			h.Retested(r.Check, []string{r.CVE}, r.At, r.Places...)
		}
		r, err := h.Report()
		if err != nil {
			t.Fatal(err)
		}
		return *r
	}
	whole := func(list ...report.Retest) []report.Retest {
		for i := range list {
			list[i].Places = []string{""}
		}
		return list
	}
	const one, two = "CVE-2026-0001", "CVE-2026-0002"
	day := 24 * time.Hour
	next := start.Add(day)
	for _, c := range []struct {
		what     string
		before   []found
		retested []report.Retest
		os       string
		want     string
	}{
		{"nobody says anything", []found{{one, "100", ""}, {two, "200", ""}}, nil, "Windows 11", ""},
		{"one of them was looked for again", []found{{one, "100", ""}, {two, "200", ""}}, whole(report.Retest{CVE: one, Check: "100", At: next}), "Windows 11", "host:web.example.org 0001"},
		{"another check of the same CVE", []found{{one, "100", ""}}, whole(report.Retest{CVE: one, Check: "200", At: next}), "Windows 11", ""},
		{"one of two checks that had found it", []found{{one, "100", ""}, {one, "200", ""}}, whole(report.Retest{CVE: one, Check: "200", At: next}), "Windows 11", ""},
		{"both of them", []found{{one, "100", ""}, {one, "200", ""}}, whole(report.Retest{CVE: one, Check: "200", At: next}, report.Retest{CVE: one, Check: "100", At: next}), "Windows 11", "host:web.example.org 0001"},
		{"the test was before the report that had it", []found{{one, "100", ""}}, whole(report.Retest{CVE: one, Check: "100", At: start.Add(-time.Hour)}), "Windows 11", ""},
		{"at the same moment", []found{{one, "100", ""}}, whole(report.Retest{CVE: one, Check: "100", At: start}), "Windows 11", ""},
		{"on the port where it was", []found{{one, "100", "443/tcp"}}, []report.Retest{{CVE: one, Check: "100", At: next, Places: []string{"443/tcp"}}}, "Windows 11", "host:web.example.org 0001"},
		{"on one of two ports", []found{{one, "100", "443/tcp"}, {one, "100", "8443/tcp"}}, []report.Retest{{CVE: one, Check: "100", At: next, Places: []string{"443/tcp"}}}, "Windows 11", ""},
		{"on a port, and it was not about one", []found{{one, "100", ""}}, []report.Retest{{CVE: one, Check: "100", At: next, Places: []string{"443/tcp"}}}, "Windows 11", ""},
		{"not on a port, and it was on one", []found{{one, "100", "443/tcp"}}, whole(report.Retest{CVE: one, Check: "100", At: next}), "Windows 11", ""},
		{"no one says where", []found{{one, "100", ""}}, []report.Retest{{CVE: one, Check: "100", At: next}}, "Windows 11", ""},
		{"another machine answers there", []found{{one, "100", ""}}, whole(report.Retest{CVE: one, Check: "100", At: next}), "Ubuntu Linux 24.04", ""},
	} {
		b := newBench(t)
		b.take(scan(start, "Windows 11", nil, c.before...))
		b.take(scan(next, c.os, c.retested))
		if got := fixed(b.last); got != c.want {
			t.Errorf("%s: fixed %q instead of %q", c.what, got, c.want)
		}
	}
}
