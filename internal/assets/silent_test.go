package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Trivy leaves out without a word a jar or a Python package whose version it cannot read. One that is missing proves
// nothing, whether it was renamed, packed anew or really removed: the file is the same. One that is seen repaired does.
func TestJarsAndPythonThatAreMissing(t *testing.T) {
	type at = [3]string // name, version, file
	const log, other = "org.apache.logging.log4j:log4j-core", "org.slf4j:slf4j-api"
	jar := func(version, folder string) at { return at{log, version, folder + "/log4j-core-" + version + ".jar"} }
	wheel := func(name, version string) at {
		return at{name, version, "usr/lib/python3/site-packages/" + name + "-" + version + ".dist-info/METADATA"}
	}
	many := func(n int) (out []at) {
		for i := range n {
			out = append(out, jar(fmt.Sprintf("2.17.%d", i+1), "app/lib"))
		}
		return out
	}
	lib, web := at{other, "2.0.9", "app/lib/slf4j-api-2.0.9.jar"}, at{other, "2.0.9", "web/lib/slf4j-api-2.0.9.jar"}
	for what, c := range map[string]struct {
		kind, purl  string
		before, now []at // the first one before has the flaw
		fixed       bool
	}{
		"a jar is missing":                             {"jar", "maven", []at{jar("2.14.1", "app/lib"), lib}, []at{lib}, false},
		"a jar is updated":                             {"jar", "maven", []at{jar("2.14.1", "app/lib"), lib}, []at{jar("2.17.1", "app/lib"), lib}, true},
		"it is missing in one of two folders":          {"jar", "maven", []at{jar("2.14.1", "app/lib"), lib, jar("2.14.1", "web/lib"), web}, []at{jar("2.17.1", "app/lib"), lib, web}, false},
		"it is updated in both":                        {"jar", "maven", []at{jar("2.14.1", "app/lib"), lib, jar("2.14.1", "web/lib"), web}, []at{jar("2.17.1", "app/lib"), lib, jar("2.17.1", "web/lib"), web}, true},
		"the good one beside it stays":                 {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), lib}, []at{jar("2.17.1", "app/lib"), lib}, false},
		"the good one beside it is updated":            {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), lib}, []at{jar("2.24.0", "app/lib"), lib}, false},
		"one of two equal ones in a folder is renamed": {"jar", "maven", []at{jar("2.14.1", "app/lib"), {log, "2.14.1", "app/lib/all.jar"}, lib}, []at{jar("2.17.1", "app/lib"), lib}, false},
		"two equal ones in a folder are updated":       {"jar", "maven", []at{jar("2.14.1", "app/lib"), {log, "2.14.1", "app/lib/all.jar"}, lib}, []at{jar("2.17.1", "app/lib"), {log, "2.17.1", "app/lib/all.jar"}, lib}, true},
		// The list does not say which version is in which place, so with several versions nothing is proven.
		"both are updated":                         {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), lib}, []at{jar("2.17.2", "app/lib"), jar("2.24.0", "app/lib"), lib}, false},
		"only the good one is seen in both":        {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), jar("2.17.1", "web/lib"), lib, web}, []at{jar("2.17.1", "app/lib"), jar("2.17.1", "web/lib"), lib, web}, false},
		"the same, and the other place is updated": {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), jar("2.17.1", "web/lib"), lib, web}, []at{jar("2.17.1", "app/lib"), jar("2.24.0", "web/lib"), lib, web}, false},
		"the new one is in another place":          {"jar", "maven", []at{jar("2.14.1", "app/lib"), jar("2.17.1", "app/lib"), lib, web}, []at{jar("2.17.1", "app/lib"), jar("2.24.0", "web/lib"), lib, web}, false},
		"there were more than are noted":           {"jar", "maven", append([]at{jar("2.14.1", "app/lib"), lib}, many(25)...), append([]at{jar("2.24.0", "app/lib"), lib}, many(24)...), false},
		"a Python package is missing":              {"python-pkg", "pypi", []at{wheel("django", "2.14.1"), wheel("six", "1.16.0")}, []at{wheel("six", "1.16.0")}, false},
		"a Python package is updated":              {"python-pkg", "pypi", []at{wheel("django", "2.14.1"), wheel("six", "1.16.0")}, []at{wheel("django", "2.17.1"), wheel("six", "1.16.0")}, true},
	} {
		native := func(id string, list []at, flawed bool) string {
			var packages []string
			for _, p := range list {
				packages = append(packages, fmt.Sprintf(`{"Name":%q,"Version":%q,"FilePath":%q}`, p[0], p[1], p[2]))
			}
			flaw := ""
			if flawed {
				flaw = strings.Replace(vul("CVE-2021-44228", list[0][0], list[0][1], "2.15.0"), `"HIGH"`, `"CRITICAL"`, 1)
			}
			// Another critical one that stays, also without a fix: the report shows that no filter was used.
			system := part_("d", "os-pkgs", "debian", true, [][2]string{{"zlib", "1.2"}}, strings.Replace(vul("CVE-2026-0002", "zlib", "1.2", ""), `"HIGH"`, `"CRITICAL"`, 1))
			return trivyParts(id, system, fmt.Sprintf(`{"Target":"found","Class":"lang-pkgs","Type":%q,"Packages":[%s],"Vulnerabilities":[%s]}`, c.kind, strings.Join(packages, ","), flaw))
		}
		cyclone := func(id string, list []at, flawed bool) string {
			parts := []string{`{"bom-ref":"z","type":"library","name":"zlib","version":"1.2","purl":"pkg:deb/debian/zlib@1.2"}`}
			for i, p := range list {
				group, name, two := strings.Cut(p[0], ":")
				if !two {
					group, name = "", p[0]
				}
				parts = append(parts, fmt.Sprintf(`{"bom-ref":"p%d","type":"library","group":%q,"name":%q,"version":%q,"purl":"pkg:%s/%s@%s","properties":[{"name":"aquasecurity:trivy:FilePath","value":%q}]}`,
					i, group, name, p[1], c.purl, strings.TrimPrefix(group+"/"+name, "/"), p[1], p[2]))
			}
			flaw := `{"id":"CVE-2026-0002","ratings":[{"severity":"critical","score":9.8,"method":"CVSSv31"}],"affects":[{"ref":"z","versions":[{"version":"1.2","status":"affected"}]}]}`
			if flawed {
				flaw += `,{"id":"CVE-2021-44228","ratings":[{"severity":"critical","score":10,"method":"CVSSv31"}],"recommendation":"Upgrade log4j-core to version 2.15.0","affects":[{"ref":"p0","versions":[{"version":"2.14.1","status":"affected"}]}]}`
			}
			return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":"trivy","version":"0.77.0"}]},"component":{"bom-ref":"root","type":"container","name":"web:1","properties":[{"name":"aquasecurity:trivy:ImageID","value":%q}]}},"components":[%s],"vulnerabilities":[%s]}`,
				id, strings.Join(parts, ","), flaw)
		}
		for format, file := range map[string]func(string, []at, bool) string{"JSON": native, "CycloneDX": cyclone} {
			b := newBench(t)
			for i, text := range []string{file("sha256:a", c.before, true), file("sha256:b", c.now, false), file("sha256:c", c.now, false)} {
				h := b.handed()
				h.Name = "web:1"
				if _, err := b.try(parsed(t, text), h); err != nil {
					t.Fatal(what, format, err)
				}
				if i == 0 && len(b.set.all[0].hits) == 0 {
					t.Fatal(what, format, "has no finding at first")
				}
				if i == 1 && strings.Contains(fixed(b.last), "44228") != c.fixed {
					t.Errorf("%s, %s: expected fixed %v, fixed %+v, left %+v", what, format, c.fixed, b.last.Fixed, b.last.Left)
				}
				// A library counts as fixed by what is seen, and the proof says what the report cannot show.
				for _, x := range b.last.Fixed {
					if x.CVE == "CVE-2021-44228" && !strings.Contains(x.Proof.String(), "version cannot be read") {
						t.Errorf("%s, %s: the proof does not say what cannot be known: %s", what, format, x.Proof)
					}
				}
				if i == 2 && len(b.last.Fixed) > 0 {
					t.Errorf("%s, %s: fixed by the same once more: %+v", what, format, b.last.Fixed)
				}
			}
			l := b.set.all[0].Lost["CVE-2021-44228"]
			if (l == nil) != c.fixed || l != nil && l.Why != triage.WhyNotAll && l.Why != triage.WhyNotListed {
				t.Errorf("%s, %s: open with %+v", what, format, l)
			}
		}
	}
}

// The renamed jar goes first: the finding is still reported for the copy that is left, and only a later report has that
// one repaired. The first report has shown two files, and that stays noted while the finding is there.
func TestCopyThatIsGoneBeforeTheUpdate(t *testing.T) {
	type at = [2]string // version, file
	const log = "org.apache.logging.log4j:log4j-core"
	two := []at{{"2.14.1", "app/lib/log4j-core-2.14.1.jar"}, {"2.14.1", "app/lib/all.jar"}}
	one := two[:1]
	new := []at{{"2.17.1", "app/lib/log4j-core-2.17.1.jar"}}
	both := []at{new[0], {"2.17.1", "app/lib/all.jar"}}
	apart := []at{two[0], {"2.14.1", "web/lib/log4j-core-2.14.1.jar"}}
	for what, c := range map[string]struct {
		reports [][]at
		fixed   bool
	}{
		"one of two is renamed, then the other updated": {[][]at{two, one, new}, false},
		"the same, with more reports in between":        {[][]at{two, one, one, one, new}, false},
		"one of two folders, then the other is updated": {[][]at{apart, one, new}, false},
		"both are seen again, repaired":                 {[][]at{two, one, both}, true},
		"there was only one":                            {[][]at{one, one, new}, true},
		"two are updated after a report that has both":  {[][]at{two, two, both}, true},
	} {
		b := newBench(t)
		for i, list := range c.reports {
			var packages []string
			for _, p := range list {
				packages = append(packages, fmt.Sprintf(`{"Name":%q,"Version":%q,"FilePath":%q}`, log, p[0], p[1]))
			}
			// Something else in both folders shows that they were looked at.
			packages = append(packages, `{"Name":"a:b","Version":"1","FilePath":"app/lib/b.jar"}`, `{"Name":"a:b","Version":"1","FilePath":"web/lib/b.jar"}`)
			flaw := ""
			if list[0][0] == "2.14.1" {
				flaw = strings.Replace(vul("CVE-2021-44228", log, "2.14.1", "2.15.0"), `"HIGH"`, `"CRITICAL"`, 1)
			}
			system := part_("d", "os-pkgs", "debian", true, [][2]string{{"zlib", "1.2"}}, strings.Replace(vul("CVE-2026-0002", "zlib", "1.2", ""), `"HIGH"`, `"CRITICAL"`, 1))
			h := b.handed()
			h.Name = "web:1"
			text := trivyParts(fmt.Sprintf("sha256:%d", i), system, fmt.Sprintf(`{"Target":"found","Class":"lang-pkgs","Type":"jar","Packages":[%s],"Vulnerabilities":[%s]}`, strings.Join(packages, ","), flaw))
			if _, err := b.try(parsed(t, text), h); err != nil {
				t.Fatal(what, err)
			}
		}
		if strings.Contains(fixed(b.last), "44228") != c.fixed {
			t.Errorf("%s: expected fixed %v, fixed %+v, left %+v", what, c.fixed, b.last.Fixed, b.last.Left)
		}
		if l := b.set.all[0].Lost["CVE-2021-44228"]; (l == nil) != c.fixed {
			t.Errorf("%s: open with %+v", what, l)
		}
	}
}

// A list that does not say that it is complete closes no finding of a library by a repaired version: an old copy that it
// does not name can be there.
func TestLibrariesOfListsThatAreNotComplete(t *testing.T) {
	part := func(version string) string {
		return fmt.Sprintf(`{"bom-ref":"p","type":"library","group":"org.apache.logging.log4j","name":"log4j-core","version":%q,"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@%s"}`, version, version)
	}
	for _, tool := range []string{"grype", "syft"} {
		b := newBench(t)
		for i, x := range [][2]string{{"CVE-2021-44228", "2.14.1"}, {"CVE-2026-0003", "2.17.1"}} {
			h := b.handed()
			h.Name = "web:1"
			text := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"type":"application","name":%q,"version":"1"}]},"component":{"bom-ref":"root","type":"container","name":"web:1","version":"sha256:%d"}},"components":[%s],"vulnerabilities":[{"id":%q,"ratings":[{"severity":"critical"}],"affects":[{"ref":"p","versions":[{"version":%q,"status":"affected"}]}]}]}`,
				tool, i, part(x[1]), x[0], x[1])
			if _, err := b.try(parsed(t, text), h); err != nil {
				t.Fatal(tool, err)
			}
		}
		if len(b.last.Fixed) > 0 || b.set.all[0].Lost["CVE-2021-44228"] == nil {
			t.Errorf("%s: fixed %+v", tool, b.last.Fixed)
		}
	}
}
