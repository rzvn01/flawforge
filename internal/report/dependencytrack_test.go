package report

import (
	"errors"
	"strings"
	"testing"
)

func onePage(text string, judged bool) (*Report, error) {
	t := NewTrack(1<<20, judged)
	if _, err := t.Page(strings.NewReader(text)); err != nil {
		return nil, err
	}
	return t.Report()
}

func TestDependencyTrack(t *testing.T) {
	const text = `[{"component":{"name":"rack","version":"2.0.5","purl":"pkg:gem/rack@2.0.5"},"vulnerability":{"source":"GITHUB","vulnId":"GHSA-22f2-v57c-j9cx","title":"ReDoS","severity":"MEDIUM","published":1709161046000,"references":"* [https://example.org/1](https://example.org/1)","aliases":[{"cveId":"CVE-2024-25126","ghsaId":"GHSA-22f2-v57c-j9cx"},{"osvId":"X"}]},"analysis":{"isSuppressed":false},"attribution":{"analyzerIdentity":"INTERNAL_ANALYZER"}},
		{"component":{"name":"openssl","group":"debian","version":"3","purl":"pkg:deb/debian/openssl@3"},"vulnerability":{"vulnId":"CVE-2026-0001","severity":"UNASSIGNED","cvssV2BaseScore":9.5,"published":"2026-01-02T00:00:00Z"},"analysis":{"state":"NOT_AFFECTED","isSuppressed":true}},
		{"component":{"name":"x"},"vulnerability":{"vulnId":"OSV-1","severity":"LOW"}}]`
	for judged, want := range map[bool]string{false: `dependency-track ""  "" "" "" "" [] - skipped=0 ""
  CVE-2024-25126 "rack" "2.0.5" "" Medium - 2024-02-28T22:57 links=1 ""
  CVE-2026-0001 "openssl" "3" "" Critical 9.5 2026-01-02T00:00 links=0 ""
  OSV-1 "x" "" "" Low - - links=0 ""
`, true: `dependency-track ""  "" "" "" "" [] - skipped=0 ""
  CVE-2024-25126 "rack" "2.0.5" "" Medium - 2024-02-28T22:57 links=1 ""
  OSV-1 "x" "" "" Low - - links=0 ""
`} {
		r, err := onePage(text, judged)
		if err != nil {
			t.Fatal(err)
		}
		if got := describe(*r); got != want {
			t.Errorf("%s\ninstead of\n%s", got, want)
		}
	}
	if r, err := onePage(`[]`, false); err != nil || len(r.Findings) != 0 {
		t.Error(r, err)
	}
	for _, bad := range []string{``, `{}`, `<html>`, text[:300]} {
		if _, err := onePage(bad, false); !errors.As(err, new(*Error)) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestDependencyTrackPages(t *testing.T) {
	page := func(cve string) string {
		return `[{"component":{"name":"x"},"vulnerability":{"vulnId":"` + cve + `"}},{"component":{"name":"x"},"vulnerability":{"vulnId":"CVE-2026-0001"}}]`
	}
	all := NewTrack(int64(2*len(page("CVE-2026-0001"))), false)
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		if rows, err := all.Page(strings.NewReader(page(cve))); rows != 2 || err != nil {
			t.Fatal(rows, err)
		}
	}
	if r, err := all.Report(); err != nil || len(r.Findings) != 2 {
		t.Error(r, err)
	}
	if _, err := all.Page(strings.NewReader(page("CVE-2026-0003"))); !errors.As(err, new(*Error)) {
		t.Error("all pages together have one limit:", err)
	}
}
