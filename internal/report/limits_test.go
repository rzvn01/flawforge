package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

// What a scan left out must not look as if it was fixed.
func TestNotComplete(t *testing.T) {
	grype := func(set string) string {
		return `{"matches":[],"source":{"type":"image","target":{"userInput":"shop:1"}},"descriptor":{"name":"grype","configuration":{` + set + `}}}`
	}
	greenbone := func(filter, more string) string {
		return `<report><filters><term>` + filter + `</term></filters><result_count>1<full>9</full><filtered>1</filtered>` + more + `</result_count><results><result><host>192.0.2.1</host><nvt oid="1"><cve>CVE-2026-0001</cve></nvt><severity>5.0</severity></result></results></report>`
	}
	trouble := func(more string) string {
		return `<report><results><result><host>192.0.2.1</host><nvt oid="1"><cve>CVE-2026-0001</cve></nvt><severity>5.0</severity></result>` + more
	}
	const usual = "apply_overrides=0 min_qod=70 first=1 rows=-1 sort-reverse=severity result_hosts_only=0 "
	for _, c := range []struct{ what, file, want string }{
		{"grype", grype(`"only-fixed":false,"only-notfixed":false,"ignore-wontfix":"","ignore":[{"reason":""}]`), ""},
		{"grype --only-fixed", grype(`"only-fixed":true`), "--only-fixed"},
		{"grype --only-notfixed", grype(`"only-notfixed":true`), "--only-notfixed"},
		{"grype --ignore-states", grype(`"ignore-wontfix":"wont-fix"`), "wont-fix"},
		{"all levels", greenbone(usual+"levels=chml", "<critical><full>0</full></critical>"), ""},
		{"a version without critical", greenbone(usual+"levels=hml", "<hole><full>0</full></hole>"), ""},
		{"no critical", greenbone(usual+"levels=hml", "<critical><full>0</full></critical>"), "levels=hml"},
		{"no low", greenbone(usual+"levels=chm", ""), "levels=chm"},
		{"only severe", greenbone(usual+"severity&gt;6.9", ""), "severity>6.9"},
		{"a search", greenbone(usual+"openssl", ""), "openssl"},
		{"one host", greenbone(usual+"host=192.0.2.1", ""), "host=192.0.2.1"},
		{"only certain", greenbone("min_qod=95 rows=-1", ""), "min_qod=95"},
		{"a test that took too long", trouble(`</results><errors><count>1</count><error><host>192.0.2.1<asset asset_id=""/></host><port>general/tcp</port><description>NVT timed out after 320 seconds.</description></error></errors></report>`), "NVT timed out"},
		{"trouble on another host", trouble(`</results><errors><error><host>192.0.2.2</host><description>x</description></error></errors></report>`), ""},
		{"trouble among the results", trouble(`<result><host>192.0.2.1</host><threat>Error</threat><severity>-3.0</severity><description>it broke</description></result></results></report>`), "it broke"},
		{"trouble with an image", `<report><results><result><host>192.0.2.1</host><oci_image><name>shop:1</name></oci_image><threat>Error</threat><severity>-3.0</severity><description>it broke</description></result><result><host/><oci_image><name>shop:1</name></oci_image><nvt oid="1"><cve>CVE-2026-0001</cve></nvt><severity>5.0</severity></result></results></report>`, "it broke"},
		{"a dead host", trouble(`</results><host><ip>192.0.2.1</ip><detail><name>Host dead</name><value>1</value></detail></host></report>`), "did not answer"},
	} {
		list, err := parse(c.file)
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %v %v", c.what, list, err)
			continue
		}
		if got := list[0].Partial; (got == "") != (c.want == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", c.what, got)
		}
	}
}

// Of two scans of one host in a file, the newer one counts. When it is not complete, the one before knows more.
func TestTwoScansInOneFile(t *testing.T) {
	scan := func(day int, cve, end, more string) string {
		return fmt.Sprintf(`<report><scan_run_status>%s</scan_run_status><scan_end>2026-12-%02dT00:00:00Z</scan_end><results><result><host>192.0.2.1</host><nvt oid="1"><cve>%s</cve></nvt><severity>5.0</severity></result></results>%s</report>`, end, day, cve, strings.Replace(more, "END", fmt.Sprintf("2026-12-%02dT00:00:00Z", day), 1))
	}
	const signedIn = `<host><ip>192.0.2.1</ip><end>END</end><detail><name>Auth-SSH-Success</name><value>x</value></detail></host>`
	for _, c := range []struct{ what, older, newer, want, noSignIn string }{
		{"both complete", scan(1, "CVE-2026-0001", "Done", signedIn), scan(2, "CVE-2026-0002", "Done", signedIn), "CVE-2026-0002", ""},
		{"the newer one stopped", scan(1, "CVE-2026-0001", "Done", signedIn), scan(2, "CVE-2026-0002", "Stopped", signedIn), "CVE-2026-0002 CVE-2026-0001", ""},
		{"the newer one without sign-in", scan(1, "CVE-2026-0001", "Done", signedIn), scan(2, "CVE-2026-0002", "Done", ""), "CVE-2026-0002 CVE-2026-0001", ""},
		{"the older one stopped, the newer one without sign-in", scan(1, "CVE-2026-0001", "Stopped", signedIn), scan(2, "CVE-2026-0002", "Done", ""), "CVE-2026-0002 CVE-2026-0001", ""},
		{"both without sign-in", scan(1, "CVE-2026-0001", "Done", ""), scan(2, "CVE-2026-0002", "Done", ""), "CVE-2026-0002", "Greenbone did not sign in to this host"},
	} {
		for _, file := range []string{c.older + c.newer, c.newer + c.older} {
			list, err := parse(`<get_reports_response status="200">` + file + `</get_reports_response>`)
			if err != nil || len(list) != 1 {
				t.Fatal(c.what, list, err)
			}
			var got []string
			for _, f := range list[0].Findings {
				got = append(got, f.CVE)
			}
			if strings.Join(got, " ") != c.want || list[0].Scanned.Day() != 2 || (list[0].Partial != "") != strings.Contains(c.what, "one stopped") || list[0].NoSignIn != c.noSignIn {
				t.Errorf("%s: %v %+v", c.what, got, list[0])
			}
		}
	}
}

func TestRoomForTexts(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"ArtifactName":"shop:1","ArtifactType":"container_image","Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"p"}`)
	for i := range 10_000 {
		text := fmt.Sprintf("%05d%s", i, strings.Repeat("x", 3900))
		fmt.Fprintf(&b, `,{"VulnerabilityID":"CVE-2026-1%05d","PkgName":"p","Description":"%s","References":["https://example.org/%d"]}`, i, text, i)
	}
	// One that is there already costs nothing.
	fmt.Fprintf(&b, `,{"VulnerabilityID":"CVE-2026-0002","PkgName":"p","Description":"00000%s"}]}]}`, strings.Repeat("x", 3900))
	list, err := parse(b.String())
	if err != nil {
		t.Fatal(err)
	}
	size, cut, all := 0, 0, list[0].Findings
	for _, f := range all {
		size += len(f.Description)
		if f.Cut {
			cut++
		} else if f.Description == "" && f.CVE != "CVE-2026-0001" {
			t.Fatal("nobody says that something is missing:", f)
		}
	}
	if len(all) != 10_002 || size > mostLong+longText || size < mostLong*9/10 || cut == 0 || all[0].Cut || all[10_001].Description == "" {
		t.Error(len(all), size, cut)
	}
	// Names are not cut: the report is refused.
	b.Reset()
	b.WriteString(`{"ArtifactName":"shop:1","ArtifactType":"container_image","Results":[{"Class":"os-pkgs","Vulnerabilities":[{}`)
	long := strings.Repeat("x", 290)
	for i := range 99_000 {
		fmt.Fprintf(&b, `,{"VulnerabilityID":"CVE-2026-0001","PkgName":"a%06d%s","InstalledVersion":"b%06d%s","FixedVersion":"c%06d%s","Title":"d%06d%s","PkgPath":"e%06d%s"}`, i, long, i, long, i, long, i, long, i, long)
	}
	if _, err := Parse(strings.NewReader(b.String()+"]}]}"), 256<<20); !errors.Is(err, errKept) {
		t.Error(err)
	}
	// The name of the scanned file is a name like the others.
	list, err = parse(`{"ArtifactName":"` + strings.Repeat("x", 100_000) + `","ArtifactType":"cyclonedx","Metadata":{"ImageID":"sha256:1","RepoTags":["shop:1"]},"Results":[{"Class":"os-pkgs","Packages":[{"Name":"p"}]}]}`)
	if err != nil || list[0].Inside == "" || len(list[0].Inside) > 400 {
		t.Error(err, len(list[0].Inside))
	}
}

// Files of a few megabytes that made the reader work for minutes.
func TestTime(t *testing.T) {
	many := func(n int, s string) string { return strings.Repeat(","+s, n)[1:] }
	var ids strings.Builder
	for i := range 100 {
		fmt.Fprintf(&ids, `,{"id":"CVE-2026-1%03d"}`, i)
	}
	for what, file := range map[string]string{
		"affects":            `{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"GHSA-1","references":[` + ids.String()[1:] + `],"recommendation":"` + strings.Repeat("a; ", 100_000) + `","affects":[` + many(150_000, "{}") + `]}]}`,
		"scores of one CVE":  `{"matches":[{"vulnerability":{"id":"GHSA-1"},"relatedVulnerabilities":[` + many(14_000, `{"id":"CVE-2026-0001","cvss":[{},{},{},{},{},{},{},{}]}`) + `]}],"source":{"type":"image","target":{"userInput":"shop:1"}}}`,
		"links":              `{"ArtifactName":"shop:1","ArtifactType":"container_image","Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"X","VendorIDs":[` + strings.ReplaceAll(strings.ReplaceAll(ids.String()[1:], `{"id":`, ""), "}", "") + `],"References":[` + many(60_000, `"https://%zz"`) + `]}]}]}`,
		"one image":          `{"apiVersion":"v1","items":[` + many(30_000, `{"kind":"VulnerabilityReport","report":{"artifact":{"repository":"shop","tag":"1"},"vulnerabilities":[{"vulnerabilityID":"CVE-2026-0001"}]}}`) + `]}`,
		"hosts among images": `<report><results><result><host>192.0.2.1</host><oci_image><name>shop:1</name></oci_image></result></results>` + strings.Repeat(`<host><ip>192.0.2.2</ip></host>`, 50_000) + `</report>`,
	} {
		began := time.Now()
		_, err := parse(file)
		if took := time.Since(began); took > testrace.Time(20*time.Second) {
			t.Errorf("%s: %v", what, took)
		} else {
			t.Log(what, took.Round(time.Millisecond), err)
		}
		if err != nil && !errors.As(err, new(*Error)) {
			t.Error(what, err)
		}
	}
}

// Fields that come again must not add up, and lists that grow must not leave a trace of each step.
func TestNothingAddsUp(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"apiVersion":"v1","kind":"VulnerabilityReport"`)
	for i := range 40 {
		b.WriteString(`,"metadata":{"labels":{"x":""`)
		for k := range 20_000 {
			fmt.Fprintf(&b, `,"%x-%x":""`, i, k)
		}
		b.WriteString(`}}`)
	}
	x := &operator{b: newBuilder()}
	in := &jsonIn{json.NewDecoder(strings.NewReader(b.String() + "}")), &source{}, x.b}
	if err := in.object(func(name string) error { return x.field(in, name) }); err != nil {
		t.Fatal(err)
	}
	if n := len(x.one.metadata.Labels); n > 20_001 {
		t.Error("the labels add up:", n)
	}
	c := newBuilder()
	e, _ := c.start("nessus")
	for i := range 1000 {
		if err := c.add(e, Finding{CVE: "CVE-2026-0001", Installed: "1", Fixed: fmt.Sprint("2.", i)}); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.Findings) != 1 || len(e.Findings[0].Fixed) > shortText || len(c.texts) > 1010 {
		t.Error(len(e.Findings), len(c.texts))
	}
}

// endless repeats something with a number in it until the reader has enough.
func endless(start string, each func(i int) string) io.Reader {
	r, w := io.Pipe()
	go func() {
		out := bufio.NewWriterSize(w, 64<<10)
		out.WriteString(start)
		for i := 0; ; i++ {
			if _, err := out.WriteString(each(i)); err != nil {
				return
			}
		}
	}()
	return r
}

// What is kept has one limit, wherever in the file it comes from.
func TestXMLKeepsLittle(t *testing.T) {
	for what, file := range map[string]io.Reader{
		"hosts beside images":       endless(`<report><results><result><host>192.0.2.1</host><oci_image><name>shop:1</name></oci_image></result></results>`, func(i int) string { return fmt.Sprintf("<host>%d</host>", i) }),
		"tags with many attributes": endless("<report>", func(int) string { return "<a" + strings.Repeat(` xmlns=""`, 700_000) + ">" }),
	} {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		before, stop, most := m.HeapAlloc, make(chan bool), make(chan uint64)
		go func() {
			peak := uint64(0)
			for {
				select {
				case <-stop:
					most <- peak
					return
				case <-time.After(5 * time.Millisecond):
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					peak = max(peak, m.HeapAlloc-min(before, m.HeapAlloc))
				}
			}
		}()
		_, err := Parse(file, 256<<20)
		file.(io.Closer).Close()
		stop <- true
		peak := <-most
		t.Logf("%s: %d MB, %v", what, peak>>20, err)
		if err == nil || peak > 600<<20 {
			t.Error("it takes too much")
		}
	}
}

// An image with a name that only looks like the one of another image must not get a place of its own beside it.
func TestControlCharactersInNames(t *testing.T) {
	list, err := parse(`{"ArtifactName":"shop:1\u0001","ArtifactType":"container_image","Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"a\u0007b"}]}]}`)
	if err != nil || list[0].Asset.Name != "shop:1" || list[0].Findings[0].Package != "a b" {
		t.Errorf("%+v %v", list, err)
	}
}

// What is not needed of an entry can be larger than a value may be, wherever it stands.
func TestBigEntries(t *testing.T) {
	list := "[" + strings.Repeat(`{"path":"/usr/share/a"},`, 100_000) + "{}]"
	if int64(len(list)) < 2*mostValue {
		t.Fatal("too small to prove anything:", len(list))
	}
	for what, c := range map[string]struct{ file, needed, rest string }{
		"grype": {`{"matches":[{"vulnerability":{"id":"CVE-2026-0001"},"artifact":{%s}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
			`"name":"tar","version":"1","type":"apk"`, `"metadata":{"files":` + list + `}`},
		"grype ignored": {`{"ignoredMatches":[{"vulnerability":{"id":"CVE-2026-0002"},"artifact":{%s}}],"matches":[{"vulnerability":{"id":"CVE-2026-0001"},"artifact":{"name":"tar","version":"1"}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
			`"name":"curl","version":"8","type":"apk"`, `"metadata":{"files":` + list + `}`},
		"cyclonedx": {`{"bomFormat":"CycloneDX","components":[{"type":"library","bom-ref":"a","name":"tar","version":"1"}],"vulnerabilities":[{%s}],"metadata":{"component":{"type":"container","name":"a:1"}}}`,
			`"id":"CVE-2026-0001","affects":[{"ref":"a"}]`, `"proofOfConcept":{"supportingMaterial":` + list + `}`},
		"sarif rule": {`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[{%s}]}},"results":[{"ruleId":"R1","message":{"text":"Package: tar\nInstalled Version: 1"}}]}]}`,
			`"id":"R1","name":"CVE-2026-0001"`, `"relationships":` + list},
		"sarif result": {`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy","rules":[]}},"results":[{%s}]}]}`,
			`"ruleId":"CVE-2026-0001","message":{"text":"Package: tar\nInstalled Version: 1"}`, `"codeFlows":` + list},
		"vuls advisory": {strings.Replace(vulsFile(vulsCVE("CVE-2026-0001", `,"affectedPackages":[{"name":"tar"}],"distroAdvisories":[{@}]`), ""), `"packages":{`, `"packages":{"tar":{"name":"tar","version":"1"},`, 1),
			`"severity":"HIGH"`, `"description":"` + strings.Repeat("a change, ", 250_000) + `"`},
	} {
		for _, entry := range []string{c.needed + "," + c.rest, c.rest + "," + c.needed} {
			got, err := parse(strings.NewReplacer("%s", entry, "@", entry).Replace(c.file))
			if err != nil || len(got) != 1 || len(got[0].Findings) != 1 {
				t.Errorf("%s, %.20s: %d %v", what, entry, len(got), err)
				continue
			}
			if f := got[0].Findings[0]; f.CVE != "CVE-2026-0001" || f.Package != "tar" || f.Installed != "1" {
				t.Errorf("%s, %.20s: %+v", what, entry, f)
			}
		}
	}
}

// A list of a million times nothing takes no more memory than its text, and what is usual is read as before.
func TestListsOfNothing(t *testing.T) {
	var list few[struct{ Path string }]
	for text, want := range map[string]string{
		`null`: "[]", `7`: "[]", `{"a":1}`: "[]", `[]`: "[]", `[{"Path":"a"},{"Path":"b"}]`: "[{a} {b}]", `[{"Path":"a"},7,{"Path":"c"}]`: "[{a} {} {c}]",
		`[{"Path":"a"},7` + strings.Repeat(`,{"Path":"b"}`, 5000) + `]`: "[{a} {}" + strings.Repeat(" {b}", mostFew-2) + "]",
	} {
		if err := json.Unmarshal([]byte(text), &list); err != nil || fmt.Sprint(list) != want {
			t.Errorf("%.60s: %.80s %v", text, fmt.Sprint(list), err)
		}
	}
	var whole solid[string]
	if err := json.Unmarshal([]byte(`["",""`+strings.Repeat(`,"b"`, 5000)+`,"",7]`), &whole); err != nil || len(whole) != 5001 || whole[0] != "" || whole[5000] != "b" {
		t.Error(len(whole), err)
	}
	nothing := "[0" + strings.Repeat(",0", 450_000) + "]"
	for _, file := range []string{
		`{"matches":[{"vulnerability":{"id":"CVE-2026-0001"},"artifact":{"name":"a","version":"1","locations":%s}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
		`{"matches":[{"vulnerability":{"id":"CVE-2026-0001","urls":%s},"artifact":{"name":"a","version":"1"}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
		`{"matches":[{"vulnerability":{"id":"CVE-2026-0001"},"relatedVulnerabilities":%s,"artifact":{"name":"a","version":"1"}}],"source":{"type":"image","target":{"userInput":"a:1"}}}`,
		`{"SchemaVersion":2,"ArtifactName":"a","Results":[{"Class":"os-pkgs","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"a","References":%s}]}]}`,
		`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2026-0001","references":%s}],"metadata":{"component":{"type":"container","name":"a:1"}}}`,
		`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2026-0001","affects":%s}],"metadata":{"component":{"type":"container","name":"a:1"}}}`,
		`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2026-0001","affects":[{"ref":"a","versions":%s}]}],"metadata":{"component":{"type":"container","name":"a:1"}}}`,
		`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"CVE-2026-0001","ratings":%s}],"metadata":{"component":{"type":"container","name":"a:1"}}}`,
		`{"apiVersion":"v1","kind":"VulnerabilityReport","metadata":{"name":"a"},"report":{"artifact":{"repository":"a","tag":"1"},"vulnerabilities":[{"vulnerabilityID":"CVE-2026-0001","resource":"a","links":%s}]}}`,
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		got, err := parse(fmt.Sprintf(file, nothing))
		runtime.ReadMemStats(&after)
		if err != nil || len(got) != 1 || len(got[0].Findings) != 1 {
			t.Errorf("%.80s: %v %v", file, got, err)
		}
		if took := (after.TotalAlloc - before.TotalAlloc) >> 20; took > 20 {
			t.Errorf("%.80s: %d MB for 1 MB", file, took)
		}
	}
}
