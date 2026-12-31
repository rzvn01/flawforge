package report

import (
	"errors"
	"strings"
	"testing"
)

// The fixture is the answer of a real Harbor 2.16 for an image with two platforms.
func TestHarbor(t *testing.T) {
	r, err := Harbor(strings.NewReader(fixture(t, "harbor.json")), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	const want = `trivy "v0.76.1" image "" "" "" "" [] 2026-12-23T12:13 skipped=0 ""
  CVE-2022-37434 "zlib" "1.2.12-r0" "1.2.12-r2" Critical 9.8 - links=1 ""
`
	if got := describe(*r); got != want {
		t.Errorf("%s\ninstead of\n%s", got, want)
	}
	const kind = `"application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0"`
	r, err = Harbor(strings.NewReader(`{`+kind+`:{"generated_at":"2026-01-02T03:04:05Z","vulnerabilities":[{"id":"GHSA-1","package":"a"},{"id":"CVE-2026-0001","package":"a","severity":"Unknown","preferred_cvss":{"score_v3":null,"score_v2":5}},{"id":"CVE-2026-0002","status":"not_affected"}]}}`), 1<<20)
	if err != nil || r.Skipped != 0 || len(r.Findings) != 2 || r.Findings[1].Severity != "Medium" {
		t.Errorf("%+v %v", r, err)
	}
	r, err = Harbor(strings.NewReader(`{`+kind+`:{"vulnerabilities":null}}`), 1<<20)
	if err != nil || len(r.Findings) != 0 {
		t.Errorf("an empty report: %+v %v", r, err)
	}
	if _, err = Harbor(strings.NewReader(`{}`), 1<<20); !errors.Is(err, ErrNoReport) {
		t.Error("no report:", err)
	}
	for _, bad := range []string{``, `<html>`, `{` + kind + `:{}}`, `{` + kind + `:{"vulnerabilities":[{"id":"CVE-2026-0001"`, `{` + kind + `:`} {
		if _, err := Harbor(strings.NewReader(bad), 1<<20); !errors.As(err, new(*Error)) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := Harbor(strings.NewReader(fixture(t, "harbor.json")), 500); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Error(err)
	}
}
