package assets

import (
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A critical finding leaves with a new image only when nothing was left out. A folder that nobody has looked at is.
func TestCriticalInASkippedFolder(t *testing.T) {
	bad := strings.Replace(vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21"), "HIGH", "CRITICAL", 1)
	one := part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18.0.0"}}, vul("CVE-2026-0002", "react", "18.0.0", ""))
	two := part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}, bad)
	b := newBench(t)
	b.take(parsed(t, trivyParts("sha256:a", one, two)))
	b.take(parsed(t, trivyParts("sha256:b", one)))
	if l := b.set.all[0].Lost["CVE-2026-0001"]; l == nil || l.Why != triage.WhyNotAll || len(b.last.Left)+len(b.last.Fixed) > 0 {
		t.Errorf("the second scan had --skip-dirs two: %+v, left %+v", l, b.last.Left)
	}
}

// A library with a version that looks like one of a system package is a library all the same, and can be in two files.
func TestALibraryWithARevision(t *testing.T) {
	scan := func(build string, files map[string]string, flawed bool) report.Report {
		r := img(build, f("CVE-2026-0002", "zlib", "1", "", "High"))
		r.Packages = &report.Packages{Worth: report.Unknown}
		for file, v := range files {
			r.Packages.Put("npm "+file, "x", v)
		}
		if flawed {
			r.Findings = append(r.Findings, f("CVE-2026-0001", "x", "1.0.0-1", "1.0.0-2", "Medium"))
		}
		return r
	}
	b := newBench(t)
	b.take(scan("sha256:a", map[string]string{"/a/lock": "1.0.0-1", "/b/lock": "1.0.0-1"}, true))
	b.take(scan("sha256:b", map[string]string{"/a/lock": "1.0.0-2"}, false))
	b.say("nobody has looked at /b/lock")
}
