package assets

import (
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// The format of a package says how its versions are ordered. What nobody knows, or what the list and the system say
// differently, is no way to a repair that is none, and does not stop a real one.
func TestOrderOfReports(t *testing.T) {
	const alma, stream, dpkg = "AlmaLinux 9.9", "Debian 12", "tool"
	for _, c := range []struct {
		what, os, place, before, now, limit string
		fixed                               bool
	}{
		{"rpm: a number is after a word", alma, "alma", "252-70.el9_9.alma.1", "252-79.el9_9.alma.1", "252-79.el9_9.4.alma.1", false},
		{"rpm: repaired", alma, "alma", "252-79.el9_9.alma.1", "252-79.el9_9.4.alma.1", "252-79.el9_9.4.alma.1", true},
		{"rpm, and nobody names the system", "", "alma", "252-79.el9_9.alma.1", "252-79.el9_9.4.alma.1", "252-79.el9_9.4.alma.1", true},
		{"rpm, and the list is of another system", stream, "alma", "252-70.el9_9.alma.1", "252-79.el9_9.alma.1", "252-79.el9_9.4.alma.1", false},
		{"no format and no system, where the orders disagree", "", "words", "252-70.el9_9.alma.1", "252-79.el9_9.alma.1", "252-79.el9_9.4.alma.1", false},
		{"no format and no system, an ordinary update", "", "words", "1.0-1", "1.0-3", "1.0-2", true},
		{"apk: a preview", "Alpine 3.19.1", "alpine", "0.9-r0", "1.0_rc1-r0", "1.0-r0", false},
		{"apk: repaired", "Alpine 3.19.1", "alpine", "1.0_rc1-r0", "1.0-r0", "1.0-r0", true},
		{"a library on a system with rpm", alma, "python-pkg app", "4.1", "4.2rc1", "4.2", false},
		{"a library, repaired", alma, "python-pkg app", "4.1", "4.2.1", "4.2", true},
		{"a library out of a preview", alma, "python-pkg app", "4.2rc1", "4.2", "4.2", true},
		{"epoch 0 or none, unchanged", alma, "alma", "0:1.0-1.el9", "1.0-1.el9", "0:1.0-2.el9", false},
		{"epoch 0 or none, unchanged, and no limit is known", alma, "alma", "0:1.0-1.el9", "1.0-1.el9", "", false},
		{"epoch 0 or none, repaired", alma, "alma", "0:1.0-1.el9", "1.0-2.el9", "0:1.0-2.el9", true},
	} {
		b := newBench(t)
		for i, v := range []string{c.before, c.now} {
			r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: Host, Name: "web", OS: c.os}, Packages: &report.Packages{Worth: report.Complete}}
			r.Packages.Put(c.place, dpkg, v)
			r.Packages.Put(c.place, "zlib", "1.2-1")
			r.Findings = []report.Finding{f("CVE-2026-2", "zlib", "1.2-1", "", "High")}
			if i == 0 {
				r.Findings = append(r.Findings, f("CVE-2026-1", dpkg, v, c.limit, "High"))
			}
			b.take(r)
		}
		got := len(b.last.Fixed) == 1
		l := b.set.all[0].Lost["CVE-2026-1"]
		if got != c.fixed || l == nil && strings.Contains(c.what, "unchanged") { // the others can leave as a new version
			why := ""
			if l != nil {
				why = l.Why
			}
			t.Errorf("%s: fixed %v, open %q, left %+v", c.what, got, why, b.last.Left)
		}
	}
}
