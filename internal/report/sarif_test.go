package report

import (
	"strings"
	"testing"
)

func TestSARIF(t *testing.T) {
	for _, c := range []struct{ file, asset, want string }{
		{"trivy.sarif", "image demo/shop:1.0", "CVE-2026-1001 libdemo 1.2.3 1.2.4 Critical;CVE-2026-1001 libdemo-dev   Critical; skipped=1"},
		{"grype.sarif", "image demo/api:2", "CVE-2026-2001 libdemo 1.0 2.0 High; skipped=1"},
		{"snyk.sarif", "app ", "CVE-2026-3001 demo-lib 4.0.0 4.0.1 Medium;CVE-2026-3002 demo-lib 4.0.0 4.0.1 Medium; skipped=0"},
	} {
		list, err := parse(fixture(t, c.file))
		if err != nil || len(list) != 1 {
			t.Fatal(c.file, list, err)
		}
		r, got := list[0], ""
		for _, f := range r.Findings {
			got += strings.Join([]string{f.CVE, f.Package, f.Installed, f.Fixed, f.Severity}, " ") + ";"
		}
		got += " skipped=" + string(rune('0'+r.Skipped))
		if r.Scanner != "sarif" || r.Asset.Kind+" "+r.Asset.Name != c.asset || got != c.want || r.Partial != "" || r.Packages != nil {
			t.Errorf("%s: %s %q %q %q %v", c.file, r.Scanner, r.Asset.Kind+" "+r.Asset.Name, got, r.Partial, r.Packages)
		}
	}
}

// A file that names nothing, and one of a run that did not finish, say that something can be missing. What was
// suppressed, passed or is said to be gone is no finding and no proof.
func TestSARIFNotComplete(t *testing.T) {
	for _, c := range []struct {
		what, run, want string
		findings, out   int
	}{
		{"nothing", `"results":[]`, "does not say whether", 0, 0},
		{"did not finish", `"invocations":[{"executionSuccessful":false}],"results":[{"ruleId":"CVE-2026-0001"}]`, "did not finish", 1, 0},
		{"left out", `"results":[{"ruleId":"CVE-2026-0001","suppressions":[{"kind":"external"}]},{"ruleId":"CVE-2026-0002","kind":"pass"},{"ruleId":"CVE-2026-0003","baselineState":"absent"}]`, "", 0, 3},
		{"results before the rules", `"results":[{"ruleId":"x"}],"tool":{"driver":{"rules":[{"id":"x","name":"CVE-2026-0001"}]}}`, "", 1, 0},
		{"no CVE named", `"results":[{"ruleId":"DS002","message":{"text":"Runs as root"}},{"ruleId":"GHSA-aaaa-bbbb-cccc"}]`, "does not say whether", 0, 0},
		{"wrong types", `"results":[1,{"ruleId":2},{"ruleIndex":-7},{"ruleIndex":99}]`, "does not say whether", 0, 0},
	} {
		list, err := parse(`{"version":"2.1.0","runs":[{` + c.run + `}]}`)
		if err != nil || len(list) != 1 {
			t.Fatal(c.what, list, err)
		}
		r := list[0]
		if !strings.Contains(r.Partial, c.want) || (c.want == "") != (r.Partial == "") || len(r.Findings) != c.findings || len(r.Ignored) != c.out {
			t.Errorf("%s: %q %d %v", c.what, r.Partial, len(r.Findings), r.Ignored)
		}
	}
	if _, err := parse(`{"version":"2.1.0","runs":[]}`); err == nil {
		t.Error("a file without a run was taken")
	}
}

// Trivy writes one rule for a CVE and the severity of each package in its result. The rule must not make a package look
// milder than its own result says.
func TestSARIFSeverityOfTheResult(t *testing.T) {
	list, err := parse(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"CVE-2026-0001","help":{"text":"Vulnerability CVE-2026-0001\nSeverity: LOW\nPackage: a\nFixed Version: 2"},"properties":{"tags":["vulnerability","security","LOW"]}}]}},"results":[` +
		`{"ruleId":"CVE-2026-0001","message":{"text":"Package: a\nInstalled Version: 1\nVulnerability CVE-2026-0001\nSeverity: LOW\nFixed Version: 2"}},` +
		`{"ruleId":"CVE-2026-0001","message":{"text":"Package: b\nInstalled Version: 1\nVulnerability CVE-2026-0001\nSeverity: CRITICAL\nFixed Version: 2"}},` +
		`{"ruleId":"CVE-2026-0001","message":{"text":"Package: c\nInstalled Version: 1\nFixed Version: 2"}}]}]}`)
	if err != nil || len(list) != 1 || len(list[0].Findings) != 3 {
		t.Fatal(list, err)
	}
	if f := list[0].Findings; f[0].Severity != "Low" || f[1].Severity != "Critical" || f[2].Severity != "Low" {
		t.Errorf("a is %s, b is %s, c is %s", f[0].Severity, f[1].Severity, f[2].Severity)
	}
}
