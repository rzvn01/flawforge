package assets

import (
	"cmp"
	"fmt"
	"math/rand/v2"

	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// parsed reads a report as the app does.
func parsed(t *testing.T, text string) report.Report {
	t.Helper()
	list, err := report.Parse(strings.NewReader(text), 1<<20)
	if err != nil || len(list) != 1 {
		t.Fatal(err, len(list))
	}
	r := list[0]
	if r.Look.Host == "" && (r.Scanner == "greenbone" || r.Scanner == "nessus") {
		r.Look, r.Method = report.Look{Host: "answered", Finished: "yes"}, cmp.Or(r.Method, "a task")
	}
	if r.Look.Host != "" {
		r.Look.Feed = cmp.Or(r.Look.Feed, "1")
	}
	return r
}

type flaw struct{ cve, pkg, version, severity, fix string }

var flaws5 = []flaw{{"CVE-2026-0001", "openssl", "3.0.1", "CRITICAL", "3.0.2"}, {"CVE-2026-0002", "openssl", "3.0.1", "HIGH", "3.0.2"}, {"CVE-2026-0003", "zlib", "1.2", "LOW", ""},
	{"CVE-2026-0004", "curl", "8.1", "CRITICAL", "8.2"}, {"CVE-2026-0005", "bash", "5.1", "MEDIUM", ""}}

// trivyFile is what Trivy writes. The list of packages is left out in the answers of an old version.
func trivyFile(kind, name, id, arch string, packages map[string]string, shown []flaw, ignored []flaw) string {
	var p, v, m []string
	for name, version := range packages {
		p = append(p, fmt.Sprintf(`{"Name":%q,"Version":%q}`, name, version))
	}
	one := func(f flaw) string {
		return fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":%q,"InstalledVersion":%q,"FixedVersion":%q,"Severity":%q}`, f.cve, f.pkg, f.version, f.fix, f.severity)
	}
	for _, f := range shown {
		v = append(v, one(f))
	}
	for _, f := range ignored {
		m = append(m, `{"Type":"vulnerability","Status":"ignored","Statement":"","Source":".trivyignore","Finding":`+one(f)+`}`)
	}
	list := ""
	if packages != nil {
		list = `"Packages":[` + strings.Join(p, ",") + `],`
	}
	if ignored != nil {
		list += `"ExperimentalModifiedFindings":[` + strings.Join(m, ",") + `],`
	}
	return fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":%q,"ArtifactType":%q,"Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageID":%q,"ImageConfig":{"architecture":%q}},"Results":[{"Target":"t","Class":"os-pkgs","Type":"debian",%s"Vulnerabilities":[%s]}]}`,
		name, kind, id, arch, list, strings.Join(v, ","))
}

func grypeFile(id string, shown, ignored []flaw, config string) string {
	list := func(all []flaw) string {
		var out []string
		for _, f := range all {
			out = append(out, fmt.Sprintf(`{"vulnerability":{"id":%q,"severity":%q},"artifact":{"name":%q,"version":%q,"type":"deb"}}`, f.cve, f.severity, f.pkg, f.version))
		}
		return "[" + strings.Join(out, ",") + "]"
	}
	return fmt.Sprintf(`{"matches":%s,"ignoredMatches":%s,"source":{"type":"image","target":{"userInput":"web:1","imageID":%q,"architecture":"amd64"}},"distro":{"name":"debian","version":"12"},"descriptor":{"name":"grype","version":"0.1","configuration":{%s}}}`,
		list(shown), list(ignored), id, config)
}

func greenboneFile(filter string, shown ...flaw) string {
	var out strings.Builder
	for _, f := range shown {
		fmt.Fprintf(&out, `<result id="r"><host>10.0.0.1<hostname>db</hostname></host><port>general/tcp</port><nvt oid="1"><name>n</name><cvss_base>9.0</cvss_base><refs><ref type="cve" id=%q/></refs></nvt><threat>High</threat><severity>9.0</severity><qod><value>80</value></qod></result>`, f.cve)
	}
	return `<report format_id="x"><report id="1"><filters><term>` + filter + `</term></filters><scan_run_status>Done</scan_run_status><task id="t"><target id="g"/></task><results>` + out.String() + `</results><host><ip>10.0.0.1</ip><end>2026-12-03T10:00:00Z</end><detail><name>best_os_txt</name><value>Debian 12</value></detail><detail><name>hostname</name><value>db</value></detail></host></report></report>`
}

func nessusFile(policy, families string, shown ...flaw) string {
	var out strings.Builder
	for i, f := range shown {
		fmt.Fprintf(&out, `<ReportItem port="0" severity="3" pluginID="%d" pluginName="n"><cve>%s</cve><cvss3_base_score>8.0</cvss3_base_score></ReportItem>`, i+1, f.cve)
	}
	return `<NessusClientData_v2><Policy><policyName>` + policy + `</policyName><FamilySelection>` + families + `</FamilySelection></Policy><Report name="r"><ReportHost name="db"><HostProperties><tag name="host-ip">10.0.0.1</tag><tag name="host-fqdn">db</tag><tag name="Credentialed_Scan">true</tag><tag name="HOST_END">Thu Dec  3 10:00:00 2026</tag></HostProperties>` + out.String() + `<ReportItem port="0" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>`
}

// THE list of what makes findings disappear without a repair. Nothing of it may ever count as fixed. A new filter or
// setting of a scanner belongs here.
func TestNothingWithoutARepairIsFixed(t *testing.T) {
	all, packages := flaws5, map[string]string{"openssl": "3.0.1", "zlib": "1.2", "curl": "8.1", "bash": "5.1"}
	without := func(gone func(flaw) bool) (out []flaw) { return slices.DeleteFunc(slices.Clone(all), gone) }
	critical := func(f flaw) bool { return f.severity == "CRITICAL" }
	first, last := flaws5[:1], flaws5[1:]
	const d1, d2 = "sha256:d1", "sha256:d2"
	img := func(id string, shown, ignored []flaw) string {
		return trivyFile("container_image", "web:1", id, "amd64", packages, shown, ignored)
	}
	old := func(id string, shown []flaw) string {
		return trivyFile("container_image", "web:1", id, "amd64", nil, shown, nil)
	}
	folder := func(shown, ignored []flaw, list map[string]string) string {
		return trivyFile("filesystem", "shop", "", "", list, shown, ignored)
	}
	fewer := map[string]string{"zlib": "1.2", "bash": "5.1"}
	for what, c := range map[string]struct{ before, after, why string }{
		"trivy --severity":                    {img(d1, all, nil), img(d1, without(func(f flaw) bool { return f.severity == "LOW" || f.severity == "MEDIUM" }), nil), triage.WhySameBuild},
		"trivy --ignore-unfixed":              {img(d1, all, nil), img(d1, without(func(f flaw) bool { return f.fix == "" }), nil), triage.WhySameBuild},
		"trivy .trivyignore":                  {img(d1, all, nil), img(d1, without(critical), nil), triage.WhySameBuild},
		"trivy .trivyignore, no list":         {old(d1, all), old(d1, without(critical)), triage.WhySameBuild},
		"trivy --show-suppressed":             {img(d1, all, nil), img(d1, without(critical), []flaw{all[0], all[3]}), triage.WhyIgnored},
		"the same in a new build":             {img(d1, all, nil), img(d2, without(critical), nil), triage.WhyStill},
		"the same in a new build, no list":    {old(d1, all), old(d2, last), triage.WhyStill},
		"ignored in a new build, no list":     {old(d1, all), strings.Replace(img(d2, without(critical), []flaw{all[0], all[3]}), `"Packages"`, `"Other"`, 1), triage.WhyIgnored},
		"trivy --pkg-types on a folder":       {strings.Replace(folder(all, nil, packages), `"Type":"debian"`, `"Type":"npm"`, 1), folder([]flaw{all[2], all[4]}, nil, fewer), triage.WhyNotListed},
		"trivy .trivyignore on a folder":      {folder(all, nil, packages), folder(without(critical), nil, packages), triage.WhyStill},
		"trivy on a folder, no list":          {folder(all, nil, nil), folder(without(critical), nil, nil), triage.WhyStill},
		"another platform of the tag":         {img(d1, all, nil), trivyFile("container_image", "web:1", d2, "arm64", nil, all[2:], nil), triage.WhyPlatform},
		"an image without a digest":           {old("", all), old("", without(critical)), triage.WhyStill},
		"a digest that was not known before":  {old("", all), old(d1, without(critical)), triage.WhyStill},
		"corrected database, another version": {img(d1, all, nil), strings.Replace(img(d1, last, nil), `"SchemaVersion":2`, `"SchemaVersion":2,"Trivy":{"Version":"9"}`, 1), triage.WhySameBuild},
		"grype ignore rules":                  {grypeFile(d1, all, nil, ""), grypeFile(d1, last, first, `"ignore":[{"vulnerability":"CVE-2026-0001"}]`), triage.WhyIgnored},
		"grype ignore rules, a new build":     {grypeFile(d1, all, nil, ""), grypeFile(d2, last, first, `"ignore":[{"vulnerability":"CVE-2026-0001"}]`), triage.WhyIgnored},
		"grype --exclude":                     {grypeFile(d1, all, nil, ""), grypeFile(d1, all[2:], nil, `"exclude":["/usr"]`), triage.WhySameBuild},
		"greenbone uncertain results":         {greenboneFile("min_qod=0", all...), greenboneFile("min_qod=70", last...), triage.WhyMethod},
		"nessus another policy":               {nessusFile("Full", "", all...), nessusFile("Web", "", last...), triage.WhyMethod},
		"nessus without a family":             {nessusFile("Full", "<FamilyItem><FamilyName>Debian</FamilyName><Status>enabled</Status></FamilyItem>", all...), nessusFile("Full", "<FamilyItem><FamilyName>Debian</FamilyName><Status>disabled</Status></FamilyItem>", last...), triage.WhyMethod},
	} {
		b := newBench(t)
		b.take(parsed(t, c.before))
		had := b.set.all[0].Findings
		h := b.handed()
		h.Complete = true // also when whoever hands it in says so
		got, err := b.try(parsed(t, c.after), h)
		if err != nil {
			t.Fatal(what, err)
		}
		a := b.set.all[0]
		why := map[string]bool{}
		for _, l := range a.Lost {
			why[l.Why] = true
		}
		for _, x := range b.last.Left {
			why[x.Why] = true
		}
		if had != 5 || len(why) == 0 || len(b.last.Fixed) != 0 || got.Left != got.Gone || got.Kept != len(a.Lost) || got.Findings+got.Gone != 5 {
			t.Errorf("%s: %d before, %d fixed, %+v", what, had, len(b.last.Fixed), got)
		}
		if !why[c.why] || got.Gone > 0 && c.why != triage.WhyIgnored {
			t.Errorf("%s: %v, %d gone, expected %s", what, why, got.Gone, c.why)
		}
	}
}

// What was really repaired counts, or the figures would be worth nothing.
func TestARepairIsFixed(t *testing.T) {
	all, last := flaws5, flaws5[2:]
	packages := map[string]string{"openssl": "3.0.1", "zlib": "1.2", "curl": "8.1", "bash": "5.1"}
	updated := map[string]string{"openssl": "3.0.2", "zlib": "1.2", "curl": "8.1", "bash": "5.1"}
	img := func(id string, list map[string]string, shown []flaw) string {
		return trivyFile("container_image", "web:1", id, "amd64", list, shown, nil)
	}
	newer := map[string]bool{"the same without a list of packages": true, "grype, a new build": true} // nobody shows the packages
	for what, c := range map[string][2]string{
		"a tag that moves to a new build":         {img("sha256:d1", packages, all), img("sha256:d2", updated, last)},
		"the same without a list of packages":     {img("sha256:d1", nil, all), img("sha256:d2", nil, last)},
		"no digest, but another version is there": {img("", packages, all), img("", updated, last)},
		"a folder":                       {trivyFile("filesystem", "shop", "", "", packages, all, nil), trivyFile("filesystem", "shop", "", "", updated, last, nil)},
		"grype, a new build":             {grypeFile("sha256:d1", all, nil, ""), grypeFile("sha256:d2", last, nil, "")},
		"greenbone with the same filter": {greenboneFile("min_qod=70", all...), greenboneFile("rows=-1 min_qod=70", last...)},
		"nessus with the same policy":    {nessusFile("Full", "", all...), nessusFile("Full", "", last...)},
	} {
		b := newBench(t)
		b.take(parsed(t, c[0]))
		got := b.take(parsed(t, c[1]))
		if newer[what] {
			// The critical one stays: a file without a list does not show that all was looked for.
			l := b.set.all[0].Lost["CVE-2026-0001"]
			if got.Gone != 1 || got.Left != 1 || b.last.Left[0].Why != triage.WhyNewVersion || len(b.last.Fixed) != 0 || l == nil || l.Why != triage.WhyNoPackages {
				t.Errorf("%s: %+v, %+v", what, got, b.last.Left)
			}
			continue
		}
		if got.Gone != 2 || len(b.last.Fixed) != 2 || got.Left != 0 {
			t.Errorf("%s: %+v, %d fixed, %+v", what, got, len(b.last.Fixed), b.last.Left)
		}
	}
}

// Whatever comes in whatever order: without another digest nothing is fixed, and with one only what the new build does
// not have in the same version.
func TestRandomImagesAndFixes(t *testing.T) {
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 11))
		b := newBench(t)
		build, versions := 1, map[string]string{"openssl": "3.0.1", "zlib": "1.2", "curl": "8.1", "bash": "5.1"}
		since := map[string]int{} // the build in which each package came
		seenIn := map[string]int{}
		for step := range 15 {
			if r.IntN(3) == 0 {
				build++
				for _, p := range []string{"bash", "curl", "openssl", "zlib"} {
					if r.IntN(3) == 0 {
						versions[p] += ".1"
						since[p] = build
					}
				}
			}
			var shown, ignored []flaw
			for _, f := range flaws5 {
				if f.version != versions[f.pkg] {
					continue // repaired
				}
				switch r.IntN(4) {
				case 0: // some filter
				case 1:
					ignored = append(ignored, f)
				default:
					shown = append(shown, f)
				}
			}
			var list map[string]string
			if r.IntN(2) == 0 {
				list = versions
			}
			got, err := b.try(parsed(t, trivyFile("container_image", "web:1", fmt.Sprint("sha256:", build), "amd64", list, shown, ignored)), b.handed())
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range b.last.Fixed {
				f := flaws5[slices.IndexFunc(flaws5, func(f flaw) bool { return f.cve == x.CVE })]
				if seenIn[x.CVE] == build {
					t.Fatalf("seed %d, step %d: %s counts as fixed in the build that had it", seed, step, x.CVE)
				}
				if list != nil && f.version == versions[f.pkg] {
					t.Fatalf("seed %d, step %d: %s counts as fixed, but the version is the same: %+v", seed, step, x.CVE, got)
				}
			}
			for _, f := range shown {
				seenIn[f.cve] = build
			}
		}
	}
}
