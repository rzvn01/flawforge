package assets

import (
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

func sarifFile(t *testing.T, results string) report.Report {
	t.Helper()
	list, err := report.Parse(strings.NewReader(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"properties":{"imageName":"demo/shop:1.0"},"results":[`+results+`]}]}`), 1<<20)
	if err != nil || len(list) != 1 {
		t.Fatal(results, list, err)
	}
	return list[0]
}

func sarifFinding(cve, pkg, version string) string {
	return `{"ruleId":"` + cve + `","message":{"text":"Package: ` + pkg + `\nInstalled Version: ` + version + `\nFixed Version: 2.0"}}`
}

// What a later SARIF file leaves out is no repair: it has no list of packages and does not say what was looked for.
func TestSARIFMissingIsNoRepair(t *testing.T) {
	for _, later := range []string{sarifFinding("CVE-2026-0002", "other", "1.0"), ""} {
		b := newBench(t)
		b.take(sarifFile(t, sarifFinding("CVE-2026-0001", "libdemo", "1.0")+","+sarifFinding("CVE-2026-0002", "other", "1.0")))
		out := b.take(sarifFile(t, later))
		if want := 2 - min(len(later), 1); out.Gone != 0 || out.Kept != want {
			t.Errorf("after %q: gone %d, kept %d: %+v", later, out.Gone, out.Kept, out)
		}
	}
}

// A file that names no CVE at all proves nothing, also when somebody says that it is complete: the scanners write the
// same file when they looked for something else only.
func TestSARIFWithoutCVEProvesNothing(t *testing.T) {
	for _, later := range []string{`{"ruleId":"DS002","message":{"text":"Runs as root"}}`, ""} {
		b := newBench(t)
		b.take(sarifFile(t, sarifFinding("CVE-2026-0001", "libdemo", "1.0")))
		h := b.handed()
		h.Complete = true
		out, err := b.try(sarifFile(t, later), h)
		if err != nil || out.Gone != 0 || out.Kept != 1 {
			t.Errorf("after %q: gone %d, kept %d, %v: %+v", later, out.Gone, out.Kept, err, out)
		}
	}
}
