package report

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// A flaw without a CVE goes by its other name. Only what has none is left out, and the report says how many that were.
func TestEntriesWithoutACVEAreNamed(t *testing.T) {
	const kind = `"application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0"`
	harbor, err := Harbor(strings.NewReader(`{`+kind+`:{"vulnerabilities":[{"id":"GHSA-aaaa-bbbb-cccc","package":"a"},{"id":"CVE-2026-0001","package":"a"},{"id":"","package":"a"}]}}`), 1<<20)
	if err != nil || harbor.Skipped != 1 || len(harbor.NoCVE) != 0 || len(harbor.Findings) != 2 || harbor.Findings[0].CVE != "GHSA-aaaa-bbbb-cccc" {
		t.Errorf("harbor: %+v %v", harbor, err)
	}
	for what, c := range map[string]struct {
		text, want string // the names, and the other names of those with a CVE
		skipped    int
	}{
		"trivy": {`{"SchemaVersion":2,"ArtifactName":"a","Results":[{"Class":"lang-pkgs","Type":"npm","Vulnerabilities":[` +
			`{"VulnerabilityID":"GHSA-aaaa-bbbb-cccc","PkgName":"a","InstalledVersion":"1"},{"VulnerabilityID":"ghsa-aaaa-bbbb-cccc","PkgName":"b","InstalledVersion":"1"},` +
			`{"VulnerabilityID":"GHSA-aaaa-bbbb-cccc","PkgName":"b","InstalledVersion":"1"},{"VulnerabilityID":"","VendorIDs":["RHSA-2026:1"],"PkgName":"b","InstalledVersion":"1"},` +
			`{"VulnerabilityID":"CVE-2026-0001","PkgName":"a","InstalledVersion":"1"},{"VulnerabilityID":"GHSA-dddd-eeee-ffff","VendorIDs":["CVE-2026-0002"],"PkgName":"a","InstalledVersion":"1"}]}]}`,
			"GHSA-aaaa-bbbb-cccc|GHSA-aaaa-bbbb-cccc|RHSA-2026:1|CVE-2026-0001|CVE-2026-0002 GHSA-dddd-eeee-ffff", 0},
		"grype": {`{"matches":[{"vulnerability":{"id":"GHSA-aaaa-bbbb-cccc"},"artifact":{"name":"a","version":"1"}},` +
			`{"vulnerability":{"id":"GHSA-dddd-eeee-ffff"},"relatedVulnerabilities":[{"id":"CVE-2026-0001"}],"artifact":{"name":"a","version":"1"}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
			"GHSA-aaaa-bbbb-cccc|CVE-2026-0001 GHSA-dddd-eeee-ffff", 0},
	} {
		list, err := Parse(strings.NewReader(c.text), 1<<20)
		if err != nil || len(list) != 1 || list[0].Skipped != c.skipped {
			t.Errorf("%s: %v, %+v", what, err, list)
			continue
		}
		var got []string
		for _, f := range list[0].Findings {
			got = append(got, strings.Join(append([]string{f.CVE}, f.Also...), " "))
		}
		if strings.Join(got, "|") != c.want {
			t.Errorf("%s: %q", what, got)
		}
	}
}

// What looks like the name of a flaw is one, and nothing else.
func TestOtherNamesOfFlaws(t *testing.T) {
	for name, want := range map[string]string{"GHSA-aaaa-bbbb-cccc": "GHSA-aaaa-bbbb-cccc", " ghsa-aaaa-bbbb-cccc ": "GHSA-aaaa-bbbb-cccc", "RHSA-2026:1": "RHSA-2026:1", "RUSTSEC-2024-0375": "RUSTSEC-2024-0375", "SNYK-JS-LODASH-1": "SNYK-JS-LODASH-1",
		"CVE-2026-1": "", "cve-2026-0001": "", "TEMP-0000001-ABCDEF": "", "": "", "check 19506": "", "GHSA": "", "-1": "", "a-<b>": "", "GHSA-a/../b": "", "GHSA-" + strings.Repeat("a", 80): "", "GHSA-é": ""} {
		if got := otherID(name); got != want {
			t.Errorf("%q: %q", name, got)
		}
	}
}

// The names come from a file that anybody can have written: few, short, one line each, and counted all the same.
func TestNamesWithoutACVEHaveLimits(t *testing.T) {
	var r Report
	for i := range 30 {
		r.skip(fmt.Sprint("GHSA-", i))
		r.skip(fmt.Sprint("GHSA-", i))
	}
	if r.Skipped != 60 || len(r.NoCVE) != MostNoCVE || r.NoCVE[0] != "GHSA-0" || r.NoCVE[MostNoCVE-1] != fmt.Sprint("GHSA-", MostNoCVE-1) {
		t.Error(r.Skipped, r.NoCVE)
	}
	var hostile Report
	hostile.skip("", " \t\n", "a\x00b\nc "+strings.Repeat("é", 100), "another")
	hostile.skip()
	hostile.skip("", "")
	if name := strings.Join(hostile.NoCVE, "|"); hostile.Skipped != 3 || len(hostile.NoCVE) != 1 || !strings.HasPrefix(name, "a b c é") || len(name) > longestName || !utf8.ValidString(name) {
		t.Errorf("%d %q", hostile.Skipped, hostile.NoCVE)
	}

	// Reports about the same asset are put together. A copy of one keeps its own names.
	var first, other Report
	first.skip("GHSA-0")
	other.skip("X-1")
	other.skip("GHSA-0")
	copied := first
	first.skipped(&other)
	if first.Skipped != 3 || fmt.Sprint(first.NoCVE) != "[GHSA-0 X-1]" || fmt.Sprint(copied.NoCVE) != "[GHSA-0]" || copied.Skipped != 1 {
		t.Error(first.Skipped, first.NoCVE, copied.NoCVE)
	}
	copied.skip("Y-1")
	if fmt.Sprint(first.NoCVE) != "[GHSA-0 X-1]" {
		t.Error("a copy wrote into the names of the other:", first.NoCVE)
	}
	gathered := Report{}
	gathered.Gather(&r)
	gathered.Gather(&other)
	if gathered.Skipped != 62 || len(gathered.NoCVE) != MostNoCVE {
		t.Error(gathered.Skipped, gathered.NoCVE)
	}
}

// Every kind of file: what is left out has a name, and no name is a CVE, because a CVE is never left out.
func TestNoCVEIsLeftOut(t *testing.T) {
	named := 0
	for _, file := range []string{"cyclonedx.json", "greenbone.xml", "grype-image.json", "osv-image.json", "osv-source.json", "scan.nessus", "trivy-cluster.json", "trivy-image.json", "vuls-container.json", "vuls-server.json"} {
		list, err := Parse(strings.NewReader(fixture(t, file)), 64<<20)
		if err != nil || len(list) == 0 {
			t.Errorf("%s: %v", file, err)
			continue
		}
		for _, r := range list {
			if len(r.NoCVE) > min(r.Skipped, MostNoCVE) || r.Skipped > 0 && len(r.NoCVE) == 0 {
				t.Errorf("%s, %s: %d left out, named %q", file, r.Asset.Name, r.Skipped, r.NoCVE)
			}
			for i, name := range r.NoCVE {
				if named++; cveID(name) != "" || name == "" || len(name) > longestName || slices.Contains(r.NoCVE[:i], name) {
					t.Errorf("%s, %s: the name %q in %q", file, r.Asset.Name, name, r.NoCVE)
				}
			}
		}
	}
	if named < 3 {
		t.Error("the files have too few entries without a CVE to show anything:", named)
	}
}

// A result that is no flaw keeps its words: that is all there is to know about it.
func TestOtherResults(t *testing.T) {
	item := func(plugin, severity, name, more string) string {
		return `<ReportItem port="443" svc_name="www" protocol="tcp" severity="` + severity + `" pluginID="` + plugin + `" pluginName="` + name + `" pluginFamily="General">` + more + `</ReportItem>`
	}
	nessus := `<NessusClientData_v2><Report name="r"><ReportHost name="db"><HostProperties><tag name="host-ip">192.0.2.1</tag></HostProperties>` +
		item("15901", "2", "SSL Certificate Expiry", "") + item("15901", "2", "SSL Certificate Expiry", "") + item("1", "0", "An information", "") + item("2", "3", "A flaw", "<cve>CVE-2026-0001</cve>") + `</ReportHost></Report></NessusClientData_v2>`
	greenbone := `<report id="r"><results><result id="1"><name>Weak cipher</name><host>192.0.2.1</host><port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.1"><name>Weak cipher</name></nvt><threat>Medium</threat><severity>5.0</severity></result>` +
		`<result id="2"><name>Only a log</name><host>192.0.2.1</host><port>443/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.2"><name>Only a log</name></nvt><threat>Log</threat><severity>0.0</severity></result></results></report>`
	sarif := `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Linter","rules":[{"id":"S100","shortDescription":{"text":"A password in the code"}}]}},"results":[{"ruleId":"S100","level":"error","message":{"text":"x"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/a.go"}}}]}]}]}`
	for what, c := range map[string]struct {
		text string
		want Other
	}{
		"nessus":    {nessus, Other{"15901", "SSL Certificate Expiry", "Medium", "443/tcp"}},
		"greenbone": {greenbone, Other{"1.3.6.1.4.1.25623.1.0.1", "Weak cipher", "Medium", "443/tcp"}},
		"sarif":     {sarif, Other{"S100", "A password in the code", "", "src/a.go"}},
	} {
		list, err := Parse(strings.NewReader(c.text), 1<<20)
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %v, %+v", what, err, list)
			continue
		}
		got := list[0].Other
		if what == "sarif" && len(got) == 1 {
			got[0].Severity = ""
		}
		if !slices.Equal(got, []Other{c.want}) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	h := NewHostScan(&HostSeen{Scanner: "qualys", Name: "a"})
	if err := h.Flaw(nil, Finding{Check: "38173", Title: "Certificate cannot be trusted", Where: "443/tcp"}, "high", 9.8, false); err != nil {
		t.Fatal(err)
	}
	r, err := h.Report()
	if err != nil || r.Skipped != 1 || !slices.Equal(r.Other, []Other{{"38173", "Certificate cannot be trusted", "Critical", "443/tcp"}}) {
		t.Errorf("%+v, %v", r, err)
	}
	var all Report
	for i := range 2 * MostOther {
		all.others(Other{Check: fmt.Sprint(i), Title: "x"})
	}
	if len(all.Other) != MostOther {
		t.Error(len(all.Other))
	}
}
