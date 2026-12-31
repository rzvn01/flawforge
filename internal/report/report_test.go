package report

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func fixture(t testing.TB, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Only the source of an image knows which version of it is newer.
func TestWhenAnImageWasBuilt(t *testing.T) {
	for _, name := range []string{"trivy-image.json", "grype-image.json"} {
		list, err := parse(fixture(t, name))
		if err != nil || !list[0].Asset.Built.Truncate(time.Second).Equal(time.Date(2026, 11, 30, 7, 0, 0, 0, time.UTC)) {
			t.Error(name, err, list)
		}
	}
	for ref, want := range map[string]string{
		"registry.example.org:5000/shop/web:1.4": "registry.example.org:5000/shop/web 1.4", "registry.example.org:5000/shop/web": "registry.example.org:5000/shop/web ", "web:1@sha256:aa": "web 1", "web@sha256:aa": "web @sha256:aa",
		"/tmp/image.tar": "/tmp/image.tar ", "sha256:aa": "sha256:aa ", "": " ", ":1": ":1 ",
	} {
		if name, tag := Repository(ref); name+" "+tag != want {
			t.Errorf("%q is %q %q, want %q", ref, name, tag, want)
		}
	}
}

func parse(s string) ([]Report, error) { return Parse(strings.NewReader(s), 64<<20) }

// describe writes a report on one line per finding.
func describe(r Report) string {
	a := r.Asset
	var b strings.Builder
	date := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("2006-01-02T15:04")
	}
	fmt.Fprintf(&b, "%s %q %s %q %q %q %q %q %s skipped=%d %q", r.Scanner, r.Version, a.Kind, a.Name, a.Address, a.OS, a.ID, a.Used, date(r.Scanned), r.Skipped, r.Partial)
	if r.NoSignIn != "" {
		fmt.Fprintf(&b, " %q", r.NoSignIn)
	}
	b.WriteByte('\n')
	for _, f := range r.Findings {
		score := "-"
		if f.Score != nil {
			score = strconv.FormatFloat(*f.Score, 'f', -1, 64)
		}
		fmt.Fprintf(&b, "  %s %q %q %q %s %s %s links=%d %q\n", f.CVE, f.Package, f.Installed, f.Fixed, f.Severity, score, date(f.Published), len(f.Links), f.Where)
	}
	return b.String()
}

func TestFormats(t *testing.T) {
	for name, want := range map[string]string{
		"trivy-image.json": `
trivy "0.77.0" image "shop:1.20" "" "Debian 11.3" "sha256:2222222222222222222222222222222222222222222222222222222222222222" [] 2026-12-01T08:30 skipped=1 ""
  CVE-2022-0001 "libssl1.1" "1.1.1n-0" "1.1.1n-1" High 8.7 2022-05-03T16:15 links=2 "layer aaaabbbbcccc"
  CVE-2022-0003 "tar" "1.34" "" Critical 9.8 - links=0 ""
  CVE-2023-10001 "left" "1.0.0" "1.0.1, 2.0.0" Critical - - links=0 "app/package-lock.json"
  CVE-2023-10001 "left" "1.0.2" "" Medium - - links=0 "app/vendor/left/package.json"
  GHSA-dddd-eeee-ffff "right" "3.0.0" "" High - - links=0 "app/package-lock.json"
`,
		"trivy-cluster.json": `
trivy "" image "registry.example.org/web:2" "" "Alpine 3.20.1" "sha256:d1" ["shop/Deployment/web" "shop/CronJob/nightly"] - skipped=0 ""
  CVE-2024-0001 "zlib" "1.3" "1.3.1" High - - links=0 ""
trivy "" host "node-01" "" "Ubuntu 24.04" "" [] - skipped=0 ""
  CVE-2024-0002 "k8s.io/kubelet" "1.30.0" "" Medium - - links=0 "kubelet"
`,
		"operator.json": `
trivy "0.70.0" image "nginx:1.20" "" "Debian 11.3" "sha256:d2" ["shop/ReplicaSet/web-5d9c/nginx" "ops/Job/check/check"] 2026-12-02T08:00 skipped=0 ""
  CVE-2021-0002 "libxml2" "2.9.10" "" High - - links=1 ""
  GHSA-aaaa-bbbb-cccc "x" "1" "" Low - - links=0 ""
  CVE-2021-0001 "curl" "7.74.0-1" "7.74.0-2" Critical 9.8 - links=1 ""
`,
		"grype-image.json": `
grype "0.124.0" image "shop:1.20" "" "Debian 11" "sha256:2222222222222222222222222222222222222222222222222222222222222222" [] 2026-12-01T08:30 skipped=0 ""
  CVE-2022-0001 "libssl1.1" "1.1.1n-0" "1.1.1n-1" Low 7.5 - links=3 "layer aaaabbbbcccc"
  CVE-2023-10001 "left" "1.0.0" "1.0.1" Critical 9.3 - links=2 "/app/node_modules/left/package.json"
  GHSA-dddd-eeee-ffff "right" "3.0.0" "" High - - links=0 ""
`,
		"cyclonedx.json": `
cyclonedx "trivy 0.77.0" image "shop:1.20" "" "Debian 11.3" "sha256:2222" [] 2026-12-01T08:30 skipped=0 ""
  CVE-2022-0001 "libssl1.1" "1.1.1n-0" "1.1.1n-1" Low 7.5 2022-05-03T16:15 links=2 ""
  CVE-2023-10001 "org.example:core" "2.0" "" Critical 9.8 - links=0 "app/core.jar"
  CVE-2023-10005 "org.example:core" "2.0" "" Medium - - links=0 "app/core.jar"
  SNYK-1 "org.example:core" "2.0" "" Unknown - - links=0 "app/core.jar"
`,
		"greenbone.xml": `
greenbone "GMP 22.7" host "web-01.example.org" "192.0.2.10" "Debian GNU/Linux 12" "11111111-0000-4000-8000-000000000010" [] 2026-12-01T08:20 skipped=1 ""
  CVE-2024-1001 "" "2.4.50" "2.4.99" Critical 9.8 - links=1 "443/tcp /usr/sbin/httpd"
  CVE-2024-1002 "" "2.4.50" "2.4.99" Critical 9.8 - links=1 "443/tcp /usr/sbin/httpd"
  CVE-2024-1006 "tool" "1.2" "" Medium 5 - links=0 ""
greenbone "GMP 22.7" host "db-01.example.org" "192.0.2.11" "" "" [] 2026-12-01T08:21 skipped=0 "" "Greenbone could not sign in to this host with SMB"
  CVE-2024-1003 "libssl1.1" "1.1.1k-1" "1.1.1n-0" High 7.5 - links=0 ""
  CVE-2024-1003 "openssl" "1.1.1k-1" "1.1.1n-0" High 7.5 - links=0 ""
greenbone "GMP 22.7" host "192.0.2.12" "192.0.2.12" "" "" [] 2026-12-01T08:22 skipped=0 "" "Greenbone did not sign in to this host"
`,
		"scan.nessus": `
nessus "10.8.3" host "web-01.example.org" "192.0.2.10" "Linux Kernel 6.1 on Debian 12.5" "22222222-0000-4000-8000-000000000010" [] 2026-12-01T08:00 skipped=1 ""
  CVE-2024-1001 "http_server" "2.4.50" "2.4.99" Critical 9.3 2024-03-05T00:00 links=2 "443/tcp https://web-01.example.org/"
  CVE-2024-1002 "http_server" "2.4.50" "2.4.99" Critical 9.3 2024-03-05T00:00 links=2 "443/tcp https://web-01.example.org/"
  CVE-2024-1003 "openssl-libs" "3.0.7-1.el9" "3.0.7-27.el9" High 7.5 - links=0 ""
  CVE-2024-1003 "openssl" "3.0.7-1.el9" "3.0.7-27.el9" High 7.5 - links=0 ""
nessus "10.8.3" host "db-01.example.org" "192.0.2.11" "" "" [] 2026-12-01T09:25 skipped=0 "" "Nessus did not sign in to this host"
nessus "" host "192.0.2.12" "192.0.2.12" "" "" [] - skipped=0 "The scan of this host did not finish" "Nessus did not sign in to this host"
`,
	} {
		t.Run(name, func(t *testing.T) {
			list, err := parse(fixture(t, name))
			if err != nil {
				t.Fatal(err)
			}
			var got strings.Builder
			for _, r := range list {
				got.WriteString(describe(r))
			}
			if got.String() != want[1:] {
				t.Errorf("got\n%s\nwant\n%s", got.String(), want[1:])
			}
		})
	}
}

func TestDescription(t *testing.T) {
	for name, want := range map[string]string{
		"trivy-image.json": "First line.\n\nSecond line.",
		"greenbone.xml":    "The web server is prone to\nmultiple vulnerabilities.\n\nThe following flaws exist:\n- one",
		"scan.nessus":      "The web server is old.",
	} {
		list, err := parse(fixture(t, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := list[0].Findings[0].Description; got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	list, _ := parse(fixture(t, "greenbone.xml"))
	if got := list[0].Findings[2].Description; got != "Uncertain: the quality of detection is 30 %.\n\nThe host carries the product." {
		t.Errorf("%q", got)
	}
}

// The fields of a report can come in any order, and a type nobody expects is no reason to give up.
func TestOrder(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001","PkgName":"a","Severity":7}],"Class":"os-pkgs"}],"ArtifactType":"repository","ArtifactName":"https://git.example.org/a","Metadata":3}`,
			`trivy "" app "https://git.example.org/a" "" "" "" [] - skipped=0 ""` + "\n" + `  CVE-2024-0001 "a" "" "" Unknown - - links=0 ""` + "\n"},
		{`{"vulnerabilities":[{"id":"cve-2024-0001","recommendation":"Upgrade a to version 2","affects":[{"ref":"r"}]},{"id":"CVE-2024-0002","affects":[{"ref":"pkg:npm/%40s/b@1%2B1?x=y"}]},{"id":"CVE-2024-0003"}],"components":[{"bom-ref":"r","name":"a","version":"1"}],"metadata":{"component":{"type":"device","name":"plc-01"}},"bomFormat":"CycloneDX"}`,
			`cyclonedx "" host "plc-01" "" "" "" [] - skipped=0 ""` + "\n" + `  CVE-2024-0002 "@s/b" "1+1" "" Unknown - - links=0 ""` + "\n" + `  CVE-2024-0003 "" "" "" Unknown - - links=0 ""` + "\n" + `  CVE-2024-0001 "a" "1" "2" Unknown - - links=0 ""` + "\n"},
		{`{"source":{"type":"directory","target":"/"},"distro":{"name":"ubuntu","version":"24.04"},"matches":[]}`, `grype "" host "/" "" "Ubuntu 24.04" "" [] - skipped=0 ""` + "\n"},
		{`{"source":{"type":"sbom-file","target":"C:\\work\\shop.json"},"matches":null}`, `grype "" app "shop.json" "" "" "" [] - skipped=0 ""` + "\n"},
		{`{"ArtifactName":"bom.json","ArtifactType":"cyclonedx","Metadata":{"RepoTags":["a:1"]},"Results":[{"Class":"os-pkgs"}]}`, `trivy "" image "a:1" "" "" "" [] - skipped=0 ""` + "\n"},
		{`{"ArtifactName":"/srv","ArtifactType":"filesystem"}`, `trivy "" app "/srv" "" "" "" [] - skipped=0 "Trivy found no packages at all"` + "\n"},
		{`{"bomFormat":"CycloneDX","vulnerabilities":[]}`, `cyclonedx "" app "" "" "" "" [] - skipped=0 "The document does not say whether vulnerabilities were looked for"` + "\n"},
	} {
		list, err := parse(c.in)
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %v %v", c.in, list, err)
			continue
		}
		if got := describe(list[0]); got != c.want {
			t.Errorf("%s:\ngot  %s\nwant %s", c.in, got, c.want)
		}
	}
}

func TestPartial(t *testing.T) {
	whole := fixture(t, "greenbone.xml")
	for _, c := range []struct{ old, new, want string }{
		{"<scan_run_status>Done", "<scan_run_status>Stopped", "The scan did not finish: Stopped"},
		{"<filtered>6", "<filtered>2400", "The file holds only 6 of 2400 results. Export it with the filter rows=-1"},
		{"levels=chml", "levels=ch", "The filter of the export leaves out results: levels=ch"},
		{"levels=chml", "levels=hml", ""},
	} {
		list, err := parse(strings.Replace(whole, c.old, c.new, 1))
		if err != nil || list[0].Partial != c.want {
			t.Errorf("%s: %q %v", c.new, list[0].Partial, err)
		}
	}
}

func TestSignIn(t *testing.T) {
	const greenbone, nessus = "<detail><name>Auth-SSH-Failure</name><value>Port 22</value></detail><detail><name>Auth-SSH-Success</name>", `<tag name="Credentialed_Scan">true</tag>`
	for _, c := range []struct{ file, old, new, want string }{
		{"greenbone.xml", "", "", ""},
		{"greenbone.xml", greenbone, "<detail><name>Auth-SSH-Failure</name>", "Greenbone could not sign in to this host with SSH"},
		{"greenbone.xml", greenbone, "<detail><name>x</name>", "Greenbone did not sign in to this host"},
		{"scan.nessus", "", "", ""},
		{"scan.nessus", nessus, `<tag name="Credentialed_Scan">false</tag>`, "Nessus did not sign in to this host"},
	} {
		text := fixture(t, c.file)
		if !strings.Contains(text, c.old) {
			t.Fatal(c.file, " has changed")
		}
		list, err := parse(strings.Replace(text, c.old, c.new, 1))
		if err != nil || list[0].NoSignIn != c.want || list[0].Partial != "" {
			t.Errorf("%s: %q %q %v", c.new, list[0].NoSignIn, list[0].Partial, err)
		}
	}
}

// Of two scans of the same asset in one file the newer one counts.
func TestHistory(t *testing.T) {
	scan := func(day int, ip, cve string) string {
		return fmt.Sprintf(`<report><gmp/><results><result><host>%s</host><nvt><cve>%s</cve></nvt><severity>5</severity></result></results><scan_end>2026-12-0%dT00:00:00Z</scan_end></report>`, ip, cve, day)
	}
	list, err := parse("<get_reports_response status='200'>" + scan(2, "192.0.2.1", "CVE-2024-0002, NOCVE") + scan(1, "192.0.2.1", "CVE-2024-0001") + scan(3, "192.0.2.1", "CVE-2024-0003") + scan(1, "192.0.2.2", "CVE-2024-0001") + "</get_reports_response>")
	if err != nil || len(list) != 2 || len(list[0].Findings) != 1 || list[0].Findings[0].CVE != "CVE-2024-0003" {
		t.Error(list, err)
	}
	// Two objects about one image come from two scans, but two hosts entries of one Nessus file from one.
	host := func(cve string) string {
		return `<ReportHost name="a"><ReportItem severity="2"><cve>` + cve + `</cve></ReportItem></ReportHost>`
	}
	list, err = parse("<NessusClientData_v2><Report>" + host("CVE-2024-0001") + host("CVE-2024-0002") + host("CVE-2024-0001") + "</Report></NessusClientData_v2>")
	if err != nil || len(list) != 1 || len(list[0].Findings) != 2 {
		t.Error(list, err)
	}
}

func TestPacking(t *testing.T) {
	plain := fixture(t, "trivy-image.json")
	want, err := parse(plain)
	if err != nil {
		t.Fatal(err)
	}
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	z.Write([]byte(plain))
	z.Close()
	utf := func(order func(uint16) []byte) string {
		var b bytes.Buffer
		for _, u := range utf16.Encode([]rune("\ufeff" + plain)) {
			b.Write(order(u))
		}
		return b.String()
	}
	for name, in := range map[string]string{
		"gzip":       packed.String(),
		"utf-8 mark": "\ufeff" + plain,
		"utf-16 le":  utf(func(u uint16) []byte { return []byte{byte(u), byte(u >> 8)} }),
		"utf-16 be":  utf(func(u uint16) []byte { return []byte{byte(u >> 8), byte(u)} }),
		"list":       "\r\n [" + plain + "]\n",
	} {
		got, err := parse(in)
		if err != nil || len(got) != 1 || describe(got[0]) != describe(want[0]) {
			t.Error(name, err)
		}
	}
	xml := strings.Replace(fixture(t, "scan.nessus"), `version="1.0"`, `version="1.0" encoding="ISO-8859-1"`, 1)
	list, err := parse(strings.Replace(xml, "is old", "is \xfcber\x1b old", 1))
	if err != nil || list[0].Findings[0].Description != "The web server is \ufffdber  old." {
		t.Errorf("%q %v", list[0].Findings[0].Description, err)
	}
}

func TestErrors(t *testing.T) {
	var bomb bytes.Buffer
	z := gzip.NewWriter(&bomb)
	z.Write([]byte(`{"SchemaVersion":2,"x":[`))
	zeros := bytes.Repeat([]byte("0,"), 1<<20)
	for range 100 {
		z.Write(zeros)
	}
	z.Close()
	trivy := fixture(t, "trivy-image.json")
	for name, c := range map[string]struct{ in, want string }{
		"empty":          {"", "is empty"},
		"spaces":         {" \n\t ", "is empty"},
		"text":           {"Vulnerability ID,Severity\n", "not a report FlawForge can read"},
		"binary":         {"\x7fELF\x00\x01", "not a report FlawForge can read"},
		"number":         {"[1]", "not a report FlawForge can read"},
		"no list":        {"[]", "not a report FlawForge can read"},
		"other JSON":     {`{"a":1}`, "not a report FlawForge can read"},
		"other XML":      {`<nmaprun/>`, "not a report FlawForge can read"},
		"page":           {"<!DOCTYPE html><html></html>", "web page"},
		"zip":            {"PK\x03\x04", "ZIP"},
		"pdf":            {"%PDF-1.7", "PDF"},
		"cut JSON":       {trivy[:len(trivy)/2], "ends in the middle"},
		"cut XML":        {fixture(t, "greenbone.xml")[:3000], "ends in the middle"},
		"broken JSON":    {`{"SchemaVersion" 2}`, "damaged"},
		"broken XML":     {"<report><a></b></report>", "damaged"},
		"broken gzip":    {"\x1f\x8bnonsense that is no gzip", "compressed file is damaged"},
		"cut gzip":       {bomb.String()[:1000], "compressed file is damaged"},
		"two":            {trivy + trivy, "after the end"},
		"two XML":        {"<report><host><ip>1</ip></host></report><report/>", "after the end"},
		"bomb":           {bomb.String(), "larger than 64 MB"},
		"huge entry":     {`{"SchemaVersion":2,"ArtifactName":"` + strings.Repeat("a", 9<<20) + `"}`, "One entry"},
		"huge text":      {"<report><name>" + strings.Repeat("a", 9<<20), "One entry"},
		"deep JSON":      {`{"SchemaVersion":2,"x":` + strings.Repeat("[", 1<<20), "too deeply"},
		"deep JSON 2":    {`{"x":` + strings.Repeat("[", 1<<20), "damaged"},
		"deep part":      {`{"components":[` + strings.Repeat(`{"components":[`, 1000), "too deeply"},
		"deep XML":       {"<report>" + strings.Repeat("<a>", 1<<20), "too deeply"},
		"deep report":    {strings.Repeat("<report>", 1<<20), "too deeply"},
		"entity":         {`<!DOCTYPE report [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><report>&b;</report>`, "document type"},
		"external":       {`<!DOCTYPE report SYSTEM "file:///etc/passwd"><report/>`, "document type"},
		"unknown entity": {`<report><name>&b;</name></report>`, "damaged"},
		"configuration":  {`{"SchemaVersion":2,"Results":[{"Class":"config"}]}`, "--scanners vuln"},
		"cluster check":  {`{"ClusterName":"a","Resources":[{"Results":[{"Class":"config"}]}]}`, "--scanners vuln"},
		"summary":        {`{"ClusterName":"a","Findings":[]}`, "--report all"},
		"old Trivy":      {`[{"Target":"a","Vulnerabilities":[]}]`, "before 0.20"},
		"Syft":           {`{"artifacts":[]}`, "Syft"},
		"SPDX":           {`{"spdxVersion":"SPDX-2.3"}`, "SPDX"},
		"packages only":  {`{"bomFormat":"CycloneDX","components":[]}`, "packages only"},
		"CycloneDX XML":  {`<bom xmlns="http://cyclonedx.org/schema/bom/1.4"/>`, "as JSON"},
		"other objects":  {`{"apiVersion":"v1","kind":"List","items":[{"kind":"Pod"}]}`, "Pod"},
		"comparison":     {`<report type="delta"/>`, "compares two scans"},
		"refused":        {`<get_reports_response status="404" status_text="Failed to find report"/>`, "Failed to find report"},
		"no hosts":       {`<report><results/></report>`, "names no host"},
		"packed inside":  {`<report format_id="x">` + strings.Repeat("QUJD", 1000) + `</report>`, "another format"},
		"results":        {`<get_results_response/>`, "whole report"},
		"Nessus 1":       {`<NessusClientData/>`, "version 2"},
		"no hosts 2":     {`<NessusClientData_v2/>`, "nothing that was scanned"},
	} {
		list, err := parse(c.in)
		known := new(Error)
		if !errors.As(err, &known) || !strings.Contains(known.Error(), c.want) || list != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type broken struct{ r io.Reader }

var errBroken = errors.New("the connection is gone")

func (b broken) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err == io.EOF {
		err = errBroken
	}
	return n, err
}

// What is wrong with the connection is not the fault of the file.
func TestReadError(t *testing.T) {
	for _, name := range []string{"trivy-image.json", "greenbone.xml"} {
		whole := fixture(t, name)
		if _, err := Parse(broken{strings.NewReader(whole[:2000])}, 1<<20); err != errBroken {
			t.Error(name, err)
		}
	}
	if _, err := Parse(broken{strings.NewReader("\x1f\x8b\x08\x00")}, 1<<20); err != errBroken {
		t.Error(err)
	}
	if _, err := Parse(strings.NewReader(fixture(t, "greenbone.xml")), 2000); err == nil || !strings.Contains(err.Error(), "larger than 1 MB") {
		t.Error(err)
	}
}

func TestMany(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<NessusClientData_v2><Report>`)
	for i := range mostAssets + 1 {
		fmt.Fprintf(&b, `<ReportHost name="h%d"/>`, i)
	}
	if _, err := parse(b.String()); err != errAssets {
		t.Error(err)
	}
	b.Reset()
	b.WriteString(`{"matches":[`)
	for i := range mostOfOne + 1 {
		fmt.Fprintf(&b, `{"vulnerability":{"id":"CVE-2024-%07d"}},`, i)
	}
	if _, err := parse(b.String()); err != errOfOne {
		t.Error(err)
	}
	b.Reset()
	b.WriteString(`<NessusClientData_v2><Report>`)
	for i := range mostFindings/10_000 + 1 {
		fmt.Fprintf(&b, `<ReportHost name="h%d"><ReportItem severity="1">`, i)
		for k := range 10_000 {
			fmt.Fprintf(&b, `<cve>CVE-2024-%07d</cve>`, k)
		}
		b.WriteString(`</ReportItem></ReportHost>`)
	}
	if _, err := parse(b.String()); err != errFindings {
		t.Error(err)
	}
}

func TestImageNames(t *testing.T) {
	for in, want := range map[string]string{
		"nginx": "nginx:latest", "docker.io/library/nginx:1.20": "nginx:1.20", "index.docker.io/grafana/grafana:1": "grafana/grafana:1",
		"localhost:5000/a": "localhost:5000/a:latest", "a:1@sha256:0": "a:1", "a@sha256:0": "a@sha256:0", "": "", "/tmp/shop.tar": "/tmp/shop.tar",
	} {
		if got := imageName(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	a, inside := image("/tmp/shop.tar", "sha256:c", []string{"shop:1"}, nil)
	if a.Name != "shop:1" || a.ID != "sha256:c" || inside != "/tmp/shop.tar" {
		t.Error(a, inside)
	}
	a, inside = image("shop@sha256:2", "sha256:c", nil, []string{"other@sha256:1", "docker.io/library/shop@sha256:2"})
	if a.Name != "shop@sha256:2" || a.ID != "sha256:2" || inside != "" {
		t.Error(a, inside)
	}
	const id = "0584b370e957bf9d09e10f424859a02ab0fda255103f75b3f8c7d410a4e96ed5"
	for asked, want := range map[string]string{"shop:1": "", "docker.io/library/shop:1": "", id[:12]: "", "sha256:" + id: "", "shop": "shop"} {
		if a, inside := image(asked, "sha256:"+id, []string{"shop:1"}, nil); a.Name != "shop:1" || inside != want {
			t.Error(asked, a, inside)
		}
	}
}

func TestInstalled(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []installed
	}{
		{"nothing: here", nil},
		{"  Path              : C:\\Program Files\\Tool\n  Installed version : 1.0\n  Fixed version     : 1.2 / 2.0\n\n  Path : D:\\Tool\n  Installed version : 1.1\n  Fixed version : 1.2",
			[]installed{{version: "1.0", fixed: "1.2 / 2.0", where: `C:\Program Files\Tool`}, {version: "1.1", fixed: "1.2", where: `D:\Tool`}}},
		{"  - Installed package : libssl3_3.0.2-0ubuntu1.1\n  - Fixed package     : libssl3_3.0.2-0ubuntu1.18", []installed{{name: "libssl3", version: "3.0.2-0ubuntu1.1", fixed: "3.0.2-0ubuntu1.18"}}},
		{"Remote package installed : kernel-3.10.0-862.14.4.el7\nShould be : kernel-3.10.0-957.el7", []installed{{name: "kernel", version: "3.10.0-862.14.4.el7", fixed: "3.10.0-957.el7"}}},
		{"Remote package installed : the kernel\nShould be : tool-1.0-1\nInstalled package : tool 1.0\nFixed package : tool_2.0", nil},
		{"Installed package : a_1.0\nFixed package : b_2.0", []installed{{name: "a", version: "1.0"}}},
		{"Installed version: 1.0\nFixed version: None", []installed{{version: "1.0"}}},
		{strings.Repeat("Installed version: 1\n", 1000), slices.Repeat([]installed{{version: "1"}}, mostInstalled)},
	} {
		if got := installedIn(c.in, false); !slices.Equal(got, c.want) {
			t.Errorf("%.80q: %+v", c.in, got)
		}
	}
	for in, want := range map[string]string{"cpe:/a:example:tool:1.2": "tool 1.2", "cpe:2.3:a:example:tool:*:*": "tool ", "p-cpe:/a:debian:debian_linux:libssl3": "libssl3 ", "cpe:/o:linux:linux_kernel": " ", "": " "} {
		if name, version := cpe(in); name+" "+version != want {
			t.Errorf("%s: %s %s", in, name, version)
		}
	}
}

// Nessus writes a package of Debian as name_version and an RPM as name-version-release, in the same two lines. Nothing
// in such a name tells which one it is: a release of Red Hat can have an underscore, and a name of Debian can end in a
// number. Only the family of the plugin says it.
func TestNessusPackageNames(t *testing.T) {
	const debian, redHat = "Debian Local Security Checks", "Red Hat Local Security Checks"
	for _, c := range []struct{ family, output, want string }{
		{debian, "Remote package installed : libssl1.1_1.1.1n-0+deb11u3\nShould be : libssl1.1_1.1.1n-0+deb11u4", "libssl1.1 1.1.1n-0+deb11u3 1.1.1n-0+deb11u4"},
		{debian, "Remote package installed : postgresql-13_13.14-0+deb11u1\nShould be : postgresql-13_13.16-0+deb11u1", "postgresql-13 13.14-0+deb11u1 13.16-0+deb11u1"},
		{debian, "\nRemote package installed : libcurl4_7.74.0-1.3+deb11u7\nShould be : libcurl4_7.74.0-1.3+deb11u11\nRemote package installed : vim_2:8.2.2434-3+deb11u1\nShould be : vim_2:8.2.2434-3+deb11u3\n",
			"libcurl4 7.74.0-1.3+deb11u7 7.74.0-1.3+deb11u11, vim 2:8.2.2434-3+deb11u1 2:8.2.2434-3+deb11u3"},
		{"Ubuntu Local Security Checks", "Remote package installed : gcc-10_10.5.0-1ubuntu1~20.04\nShould be : gcc-10_10.5.0-1ubuntu1~20.04.1", "gcc-10 10.5.0-1ubuntu1~20.04 10.5.0-1ubuntu1~20.04.1"},
		{redHat, "Remote package installed : openssl-1.0.2k-24.el7_9\nShould be                : openssl-1.0.2k-26.el7_9", "openssl 1.0.2k-24.el7_9 1.0.2k-26.el7_9"},
	} {
		item := `<ReportItem port="0" protocol="tcp" severity="3" pluginID="100" pluginName="x" pluginFamily="` + c.family + `"><cve>CVE-2026-0001</cve><plugin_output>` + c.output + `</plugin_output></ReportItem>`
		var got []string
		for _, f := range only(t, nessusFile("", "", item)).Findings {
			got = append(got, f.Package+" "+f.Installed+" "+f.Fixed)
		}
		if strings.Join(got, ", ") != c.want {
			t.Errorf("%s, %q: %q", c.family, c.output, got)
		}
	}
}

// bigReport writes a Greenbone report of about the given size while it is read, and watches the memory.
type bigReport struct {
	size, written int
	hosts, result int
	step          int
	rest          []byte
	peak          uint64
	next          int
}

func (b *bigReport) Read(p []byte) (int, error) {
	for len(b.rest) == 0 {
		switch {
		case b.step == 0:
			b.rest = []byte(`<report id="1"><report id="1"><gmp><version>22.7</version></gmp><scan_run_status>Done</scan_run_status><results>`)
			b.step = 1
		case b.step == 1 && b.written < b.size*2/3:
			b.result++
			host, plugin := b.result%b.hosts, b.result/7%5000
			severity := []string{"0.0", "5.0", "7.5", "9.8"}[b.result%4]
			b.rest = fmt.Appendf(nil, `<result id="%d"><name>Update %d</name><host>192.0.%d.%d<asset asset_id="%d"/><hostname>host-%d.example.org</hostname></host><port>443/tcp</port><nvt oid="1.3.%d"><name>Update %d</name><cvss_base>7.5</cvss_base><tags>summary=Summary of %d. %s|insight=%s|solution=%s</tags><refs><ref type="cve" id="CVE-2024-%d"/><ref type="cve" id="CVE-2023-%d"/><ref type="cve" id="CVE-2022-%d"/><ref type="url" id="https://example.org/%d"/></refs></nvt><severity>%s</severity><qod><value>97</value></qod><description>Installed version: 1.%d
Fixed version: 2.%d
%s</description></result>`, b.result, plugin, host/256, host%256, host, host, plugin, plugin, plugin, strings.Repeat("a text ", 60), strings.Repeat("a flaw ", 100), strings.Repeat("a step ", 60), 10000+plugin, 10000+plugin, 10000+plugin, plugin, severity, plugin, plugin, strings.Repeat("a line\n", 60))
		case b.step == 1:
			b.rest = []byte("</results>")
			b.step = 2
		case b.step == 2 && b.written < b.size:
			b.result++
			host := b.result % b.hosts
			b.rest = fmt.Appendf(nil, `<host><ip>192.0.%d.%d</ip><end>2026-12-01T08:00:00Z</end>%s</host>`, host/256, host%256, strings.Repeat(`<detail><name>App</name><value>cpe:/a:example:tool:1.2</value><source><name>1.3</name></source><extra/></detail>`, 200))
		case b.step == 2:
			b.rest = []byte("</report></report>")
			b.step = 3
		default:
			return 0, io.EOF
		}
	}
	n := copy(p, b.rest)
	b.rest = b.rest[n:]
	if b.written += n; b.written > b.next {
		b.next += 1 << 20
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		b.peak = max(b.peak, m.Sys-m.HeapReleased)
	}
	return n, nil
}

// REPORT_MB=300 checks the size this is made for. It takes some seconds.
func TestMemory(t *testing.T) {
	size, most := 60, 100
	if s, err := strconv.Atoi(os.Getenv("REPORT_MB")); err == nil {
		size = s
	}
	debug.FreeOSMemory()
	b := &bigReport{size: size << 20, hosts: 500}
	start := time.Now()
	list, err := Parse(b, 1<<30)
	if err != nil {
		t.Fatal(err)
	}
	findings := 0
	for _, r := range list {
		findings += len(r.Findings)
	}
	t.Logf("%d MB, %d assets, %d findings: %d MB of memory, %v", b.written>>20, len(list), findings, b.peak>>20, time.Since(start).Round(time.Millisecond))
	if len(list) != 500 || findings == 0 || b.peak>>20 > uint64(most) {
		t.Error("too much memory, or something is missing")
	}
}

func FuzzJSON(f *testing.F) {
	f.Add([]byte(`{"ClusterName":"a","Vulnerabilities":[{"Kind":"Pod","Results":[{"Target":"a (b)","Vulnerabilities":[{"VulnerabilityID":"CVE-2024-0001"}]}]}]}`))
	fuzz(f, "*.json")
}

func FuzzXML(f *testing.F) { fuzz(f, "*[ls]") }

// fuzz looks for a file that is a panic, or a result nobody could use.
func fuzz(f *testing.F, seeds string) {
	files, _ := filepath.Glob("testdata/" + seeds)
	for _, name := range files {
		if raw, err := os.ReadFile(name); err == nil {
			f.Add(raw)
		}
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		list, err := Parse(bytes.NewReader(raw), 1<<20)
		if err != nil {
			if !errors.As(err, new(*Error)) || err.Error() == "" {
				t.Fatalf("not an error of the file: %v", err)
			}
			return
		}
		for _, r := range list {
			if r.Scanner == "" || !slices.Contains([]string{"host", "image", "app"}, r.Asset.Kind) {
				t.Fatalf("%+v", r.Asset)
			}
			seen := map[[3]string]bool{}
			for _, v := range r.Findings {
				key := [3]string{v.CVE, v.Package, v.Installed}
				if cveID(v.CVE) != v.CVE && otherID(v.CVE) != v.CVE || v.CVE == "" || rank(v.Severity) < 0 || seen[key] || len(v.Where) > shortText || len(v.Description) > longText {
					t.Fatalf("%+v", v)
				}
				seen[key] = true
			}
		}
	})
}
