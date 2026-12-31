package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/testrace"
)

func TestOSV(t *testing.T) {
	for name, want := range map[string]string{
		"osv-source.json": `
osv-scanner "" app "" "" "" "" [] - skipped=0 ""
  CVE-2022-31042 "guzzlehttp/guzzle" "6.5.5" "6.5.7, 7.4.4" High 7.5 2022-06-09T23:47 links=2 "/work/shop/composer.lock"
  CVE-2022-31043 "guzzlehttp/guzzle" "6.5.5" "6.5.7, 7.4.4" High 7.5 2022-06-09T23:47 links=2 "/work/shop/composer.lock"
  CVE-2022-24999 "qs" "6.5.2" "6.10.3, 6.9.7, 6.8.3, 6.7.3" High 7.5 2022-11-27T00:30 links=2 "/work/shop/yarn.lock"
  CVE-2022-24999 "qs" "6.7.0" "6.10.3, 6.9.7, 6.8.3, 6.7.3" High 7.5 2022-11-27T00:30 links=2 "/work/shop/yarn.lock"
  CVE-2026-2391 "qs" "6.7.0" "6.14.2" Low 3.7 2026-02-12T17:04 links=2 "/work/shop/yarn.lock"
  GHSA-g98v-hv3f-hcfr "atty" "0.2.14" "" Low - 2021-07-04T12:00 links=1 "/work/ripgrep/Cargo.lock"
  RUSTSEC-2024-0375 "atty" "0.2.14" "" Unknown - 2024-09-25T12:00 links=1 "/work/ripgrep/Cargo.lock"
  CVE-2022-24713 "regex" "1.3.7" "1.5.5" High 7.5 2022-03-08T12:00 links=1 "/work/ripgrep/Cargo.lock"
  CVE-2018-25032 "zlib" "cacf7f1d4e3d44d871b605da3b647f07d718623f" "" High 7.5 2022-03-25T09:15 links=2 "/work/zlib/.git"
  CVE-2026-22184 "zlib" "cacf7f1d4e3d44d871b605da3b647f07d718623f" "" Medium 4.6 2026-01-07T20:25 links=2 "/work/zlib/.git"
`,
		"osv-image.json": `
osv-scanner "" image "" "" "Ubuntu 20.04.6 LTS" "" [] - skipped=0 ""
  CVE-2022-23648 "github.com/containerd/containerd" "1.3.2" "1.4.13, 1.5.10, 1.6.1" High 7.5 2024-08-21T14:30 links=2 "/usr/local/bin/traefik"
  GHSA-5j5w-g665-5m35 "github.com/containerd/containerd" "1.3.2" "1.4.12, 1.5.8" Low 3 2024-08-21T14:30 links=1 "/usr/local/bin/traefik"
  CVE-2026-41991 "gzip" "1.10-0ubuntu4.1" "1.10-0ubuntu4.1+esm1" Medium 4.7 2026-06-29T12:16 links=2 "layer 470b66ea5123"
  CVE-2026-41992 "gzip" "1.10-0ubuntu4.1" "1.10-0ubuntu4.1+esm1" Medium 7.5 2026-06-29T12:16 links=2 "layer 470b66ea5123"
  CVE-2025-4802 "libc6" "2.31-0ubuntu9.17" "2.31-0ubuntu9.18" Medium 7.8 2025-05-28T09:18 links=2 "layer 470b66ea5123"
  CVE-2016-20013 "libc6" "2.31-0ubuntu9.17" "" Low 7.5 2022-02-19T05:15 links=1 "layer 470b66ea5123"
  CVE-2025-6020 "libpam0g" "1.3.1-5ubuntu4.7" "1.3.1-5ubuntu4.7+esm2" Medium 7.8 2026-12-01T00:28 links=2 "layer 470b66ea5123"
  USN-8688-1 "libpam0g" "1.3.1-5ubuntu4.7" "1.3.1-5ubuntu4.7+esm1" Unknown - 2026-08-27T19:43 links=2 "layer 470b66ea5123"
`,
	} {
		list, err := parse(fixture(t, name))
		if err != nil || len(list) != 1 {
			t.Fatal(name, list, err)
		}
		if got := describe(list[0]); got != want[1:] {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, want[1:])
		}
	}
}
func osvReport(pkg, groups, records string) string {
	return `{"results":[{"source":{"path":"/work/go.mod","type":"lockfile"},"packages":[{"package":` + pkg + `,"groups":[` + groups + `],"vulnerabilities":[` + records + `]}]}],"experimental_config":{}}`
}

func TestOSVGroups(t *testing.T) {
	const pkg = `{"name":"a","version":"1.0.0","ecosystem":"Go"}`
	const vector = `"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]`
	fixed := func(ecosystem, name, kind, version string) string {
		return `{"package":{"ecosystem":"` + ecosystem + `","name":"` + name + `"},"ranges":[{"type":"` + kind + `","events":[{"introduced":"0"},{"fixed":"` + version + `"}]}]}`
	}
	for _, c := range []struct {
		what, pkg, groups, records string
		skipped                    int
		want                       []string
	}{
		{"two records about one CVE", pkg, `{"ids":["GO-1","GHSA-1"],"max_severity":"9.8"}`,
			`{"id":"GO-1","affected":[` + fixed("Go", "a", "SEMVER", "1.0.1") + `]},{"id":"GHSA-1","aliases":["CVE-2026-0001"],"affected":[` + fixed("Go", "a", "SEMVER", "1.0.1") + `]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0 1.0.1 Critical 9.8"}},
		{"no CVE", pkg, `{"ids":["GO-1","GHSA-1"]}`, `{"id":"GO-1"},{"id":"GHSA-1"}`, 0, []string{"GHSA-1 a 1.0.0  Unknown -"}},
		{"a CVE with other names", pkg, `{"ids":["CVE-2026-0001"]}`, `{"id":"CVE-2026-0001","aliases":["CVE-2026-0002"]}`, 0, []string{"CVE-2026-0001 a 1.0.0  Unknown -"}},
		{"the CVEs of a distribution", pkg, `{"ids":["DSA-1"]}`, `{"id":"DSA-1","upstream":["CVE-2026-0001","DEBIAN-CVE-2026-0001","CVE-2026-0002"]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0  Unknown -", "CVE-2026-0002 a 1.0.0  Unknown -"}},
		{"the CVEs of an old notice", pkg, `{"ids":["USN-1","X-1"]}`, `{"id":"USN-1","aliases":["X-1"],"related":["CVE-2026-0001","CVE-2026-0002"]},{"id":"X-1","upstream":["CVE-2026-0001"]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0  Unknown -", "CVE-2026-0002 a 1.0.0  Unknown -"}},
		{"related is something else", pkg, `{"ids":["DSA-1"]}`, `{"id":"DSA-1","related":["CVE-2026-0001"]}`, 0, []string{"DSA-1 a 1.0.0  Unknown -"}},
		{"not called", pkg, `{"ids":["GO-1"],"experimental_analysis":{"GO-1":{"called":false}}}`, `{"id":"GO-1","aliases":["CVE-2026-0001"]}`, 0, nil},
		{"not called, without a CVE", pkg, `{"ids":["GO-1"],"experimental_analysis":{"GO-1":{"called":false}}}`, `{"id":"GO-1"}`, 0, nil},
		{"one of two is called", pkg, `{"ids":["GO-1","GO-2"],"experimental_analysis":{"GO-1":{"called":false},"GO-2":{"called":true}}}`, `{"id":"GO-1","aliases":["CVE-2026-0001"]},{"id":"GO-2","aliases":["CVE-2026-0001"]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0  Unknown -"}},
		{"nobody knows whether it is called", pkg, `{"ids":["GO-1"],"experimental_analysis":{"GO-1":{}}}`, `{"id":"GO-1","aliases":["CVE-2026-0001"]}`, 0, []string{"CVE-2026-0001 a 1.0.0  Unknown -"}},
		{"not important", pkg, `{"ids":["X-1"],"max_severity":"9.8","experimental_analysis":{"X-1":{"called":true,"unimportant":true}}}`, `{"id":"X-1","upstream":["CVE-2026-0001"]}`, 0, []string{"CVE-2026-0001 a 1.0.0  Low 9.8"}},
		{"only a word", pkg, `{"ids":["GHSA-1"],"max_severity":""}`, `{"id":"GHSA-1","aliases":["CVE-2026-0001"],"database_specific":{"severity":"MODERATE"}}`, 0, []string{"CVE-2026-0001 a 1.0.0  Medium -"}},
		{"a word and a score", pkg, `{"ids":["GHSA-1"],"max_severity":"9.8"}`, `{"id":"GHSA-1","aliases":["CVE-2026-0001"],"database_specific":{"severity":"LOW"},` + vector + `}`, 0, []string{"CVE-2026-0001 a 1.0.0  Critical 9.8"}},
		{"the score of its own CVE", pkg, `{"ids":["USN-1","U-1","U-2"],"max_severity":"9.8"}`,
			`{"id":"USN-1","upstream":["CVE-2026-0001","CVE-2026-0002","CVE-2026-0003"]},{"id":"U-1","upstream":["CVE-2026-0001"],` + vector + `},{"id":"U-2","upstream":["CVE-2026-0002"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N"}]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0  Critical 9.8", "CVE-2026-0002 a 1.0.0  Low 3.3", "CVE-2026-0003 a 1.0.0  Unknown -"}},
		{"a score of 4.0 only", pkg, `{"ids":["U-1","U-2"],"max_severity":"8.7"}`, `{"id":"U-1","upstream":["CVE-2026-0001"],"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N"}]},{"id":"U-2","upstream":["CVE-2026-0002"]}`, 0,
			[]string{"CVE-2026-0001 a 1.0.0  High 8.7", "CVE-2026-0002 a 1.0.0  Unknown -"}},
		{"no group", pkg, ``, `{"id":"GHSA-2","aliases":["CVE-2026-0002"]},{"id":"GHSA-1","aliases":["CVE-2026-0001"]}`, 0, []string{"CVE-2026-0001 a 1.0.0  Unknown -", "CVE-2026-0002 a 1.0.0  Unknown -"}},
		{"no records", pkg, `{"ids":["GHSA-1"],"aliases":["CVE-2026-0001","GHSA-1"],"max_severity":"7.5"}`, ``, 0, []string{"CVE-2026-0001 a 1.0.0  High 7.5"}},
		{"other packages and releases", `{"name":"glibc","os_package_name":"libc6","version":"1","ecosystem":"Ubuntu:20.04"}`, `{"ids":["USN-1"]}`,
			`{"id":"USN-1","upstream":["CVE-2026-0001"],"affected":[` + fixed("Ubuntu:18.04:LTS", "glibc", "ECOSYSTEM", "2") + `,` + fixed("Ubuntu:20.04:LTS", "glibc", "ECOSYSTEM", "3") + `,` + fixed("Ubuntu:Pro:20.04:LTS", "glibc", "ECOSYSTEM", "4") + `,` + fixed("Ubuntu:20.04:LTS", "tar", "ECOSYSTEM", "5") + `]}`, 0,
			[]string{"CVE-2026-0001 libc6 1 3, 4 Unknown -"}},
		{"commits are no versions", pkg, `{"ids":["GHSA-1"]}`, `{"id":"GHSA-1","aliases":["CVE-2026-0001"],"affected":[` + fixed("Go", "a", "GIT", "abcdef") + `]}`, 0, []string{"CVE-2026-0001 a 1.0.0  Unknown -"}},
		{"licences only", pkg, ``, ``, 0, nil},
	} {
		list, err := parse(osvReport(c.pkg, c.groups, c.records))
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %v %v", c.what, list, err)
			continue
		}
		var got []string
		for _, f := range list[0].Findings {
			score := "-"
			if f.Score != nil {
				score = fmt.Sprint(*f.Score)
			}
			got = append(got, strings.Join([]string{f.CVE, f.Package, f.Installed, f.Fixed, f.Severity, score}, " "))
		}
		if strings.Join(got, "\n") != strings.Join(c.want, "\n") || list[0].Skipped != c.skipped {
			t.Errorf("%s: got\n%s\nskipped %d", c.what, strings.Join(got, "\n"), list[0].Skipped)
		}
	}
}
func TestOSVPackages(t *testing.T) {
	read := func(text string) *Report {
		t.Helper()
		list, err := parse(text)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		return &list[0]
	}
	const old = `{"name":"a","version":"1.0.0","ecosystem":"npm","purl":"pkg:npm/a@1.0.0"}`
	const finding = `"groups":[{"ids":["GHSA-1"]}],"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-0001"]}]`
	report := func(packages string) string {
		return `{"results":[{"source":{"path":"/work/package-lock.json","type":"lockfile"},"packages":[` + packages + `]}],"experimental_config":{}}`
	}
	before := read(report(`{"package":` + old + `,` + finding + `}`))
	if f, p := before.Findings[0], before.Packages; !p.Has(f.Package, f.Installed) || p.Worth != Unknown || p.Lacks("b", nil) || strings.Join(p.Kinds, ", ") != "npm /work/package-lock.json" {
		t.Errorf("affected only: %+v", p)
	}
	after := read(report(`{"package":{"name":"a","version":"1.0.1","ecosystem":"npm","purl":"pkg:npm/a@1.0.1"}},{"package":{"name":"b","version":"2","ecosystem":"npm"}}`))
	if p := after.Packages; len(after.Findings) != 0 || strings.Join(p.Of("a"), " ") != "1.0.1" || p.Has("a", "1.0.0") || !p.Has("b", "2") || p.Worth != Unknown || p.Lacks("c", nil) {
		t.Errorf("repaired, all packages: %+v", p)
	}
	both := read(report(`{"package":` + old + `,` + finding + `},{"package":{"name":"a","version":"1.0.1","ecosystem":"npm"}}`))
	if p := both.Packages; strings.Join(p.Of("a"), " ") != "1.0.0 1.0.1" || both.Findings[0].Installed != "1.0.0" {
		t.Errorf("two versions, one repaired: %+v %+v", p, both.Findings)
	}
	uncalled := read(report(`{"package":` + old + `,"groups":[{"ids":["GHSA-1"],"experimental_analysis":{"GHSA-1":{"called":false}}}]}`))
	if len(uncalled.Findings) != 0 || !uncalled.Packages.Has("a", "1.0.0") {
		t.Errorf("not called, but still there: %+v", uncalled.Packages)
	}
	if p := read(`{"results":[],"experimental_config":{}}`).Packages; p != nil {
		t.Errorf("nothing listed: %+v", p)
	}
	for name, kinds := range map[string]string{"osv-source.json": "crates.io /work/ripgrep/Cargo.lock, git /work/zlib/.git, go /work/calls/go.mod, npm /work/shop/yarn.lock, packagist /work/shop/composer.lock", "osv-image.json": "go /usr/local/bin/traefik, ubuntu"} {
		r := read(fixture(t, name))
		for _, f := range r.Findings {
			for _, v := range strings.Split(f.Installed, ", ") {
				if !r.Packages.Has(f.Package, v) {
					t.Errorf("%s: %s %s is not among the packages", name, f.Package, v)
				}
			}
		}
		if got := strings.Join(slices.Sorted(slices.Values(r.Packages.Kinds)), ", "); got != kinds || r.Ignored != nil || r.Method != "" {
			t.Errorf("%s: kinds %s, %v %q", name, got, r.Ignored, r.Method)
		}
	}
	p := read(fixture(t, "osv-source.json")).Packages
	if strings.Join(p.Of("qs"), " ") != "6.5.2 6.7.0" || strings.Join(p.Of("zlib"), " ") != "cacf7f1d4e3d44d871b605da3b647f07d718623f" {
		t.Errorf("%+v", p)
	}
}

func TestOSVSources(t *testing.T) {
	kinds := func(paths ...string) []string {
		t.Helper()
		var results []string
		for _, p := range paths {
			results = append(results, `{"packages":[{"package":{"name":"a","version":"1","ecosystem":"npm"}}],"source":{"path":"`+p+`","type":"lockfile"}}`)
		}
		list, err := parse(`{"results":[` + strings.Join(results, ",") + `],"experimental_config":{}}`)
		if err != nil || len(list) != 1 || !list[0].Packages.Has("a", "1") {
			t.Fatal(list, err)
		}
		return list[0].Packages.Kinds
	}
	if got := strings.Join(kinds("/b/yarn.lock", "/a/yarn.lock", "/b/yarn.lock"), ", "); got != "npm /b/yarn.lock, npm /a/yarn.lock, npm /b/yarn.lock" {
		t.Error(got)
	}
	long := "/" + strings.Repeat("a", 2*shortText)
	if one := kinds(long); len(one) != 1 || !strings.HasSuffix(one[0], NoPlace) {
		t.Errorf("a path that is too long to be told from others proves nothing: %v", one)
	}
	var paths []string
	for i := range 150 {
		paths = append(paths, fmt.Sprintf("/%d/yarn.lock", i))
	}
	if all := kinds(paths...); len(all) != 150 {
		t.Errorf("many: %v", all)
	}
}

func TestOSVFixes(t *testing.T) {
	versions := func(from, to int) string {
		var out strings.Builder
		for i := from; i < to; i++ {
			fmt.Fprintf(&out, `,{"introduced":"%d.0.0"},{"fixed":"%d.0.10"}`, i, i)
		}
		return out.String()[1:]
	}
	pack := func(version, kind, events string) string {
		return `{"package":{"name":"a","version":"` + version + `","ecosystem":"npm"},"groups":[{"ids":["GHSA-1"]}],"vulnerabilities":[{"id":"GHSA-1","aliases":["CVE-2026-0001"],"affected":[{"ranges":[{"type":"SEMVER","events":[{"fixed":"99.1"}]},{"events":[` + events + `],"type":"` + kind + `"}],"package":{"name":"a","ecosystem":"npm"}}]}]}`
	}
	fits := func(got, want string) bool {
		return got == want || want == "99.1, 1.0.10" && strings.HasPrefix(got, want) && strings.HasSuffix(got, "20.0.10")
	}
	for _, c := range []struct{ what, packages, want string }{
		{"few", pack("1.0.1", "SEMVER", versions(1, 3)), "99.1, 1.0.10, 2.0.10"},
		{"more than is stored", pack("40.0.1", "SEMVER", versions(1, 31)), ""},
		{"more than a text has", pack("55.0.1", "SEMVER", versions(1, 61)), ""},
		{"more than are read", pack("1.0.1", "SEMVER", strings.Repeat(versions(1, 2)+",", 100)+versions(2, 3)), ""},
		{"more ranges than are read", pack("1.0.1", "SEMVER", strings.Repeat(versions(1, 2)+",", 99)+versions(1, 2)+`],"type":"SEMVER"},{"events":[`+versions(2, 3)), ""},
		{"many commits", pack("1.0.1", "GIT", versions(1, 200)), "99.1"},
		{"a long version", pack("1.0.1", "SEMVER", `{"fixed":"1.2.`+strings.Repeat("3", 400)+`"}`), ""},
		{"two versions with their own", pack("1.0.1", "SEMVER", versions(1, 21)) + "," + pack("30.0.1", "SEMVER", versions(30, 51)), "99.1, 1.0.10"},
		{"two versions, the first cut", pack("1.0.1", "SEMVER", versions(1, 61)) + "," + pack("2.0.1", "SEMVER", versions(2, 3)), ""},
	} {
		list, err := parse(`{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[` + c.packages + `]}]}`)
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1+strings.Count(c.packages, `},{"package"`) || !fits(list[0].Findings[0].Fixed, c.want) {
			t.Errorf("%s: %v %v", c.what, list, err)
		}
	}
}

func TestOSVUnimportant(t *testing.T) {
	says := func(release, field, word string) string {
		return `{"ecosystem_specific":{"` + field + `":"` + word + `"},"package":{"name":"glibc","ecosystem":"` + release + `"}}`
	}
	for _, c := range []struct{ what, affected, want string }{
		{"here", says("Debian:13", "urgency", "low") + "," + says("Debian:12", "urgency", "unimportant"), "Low"},
		{"elsewhere", says("Debian:13", "urgency", "unimportant") + "," + says("Debian:12", "urgency", "not yet assigned"), "Critical"},
		{"elsewhere, and nothing here", says("Debian:13", "urgency", "unimportant") + `,{"package":{"name":"glibc","ecosystem":"Debian:12"}}`, "Critical"},
		{"the older field", says("Debian:13", "ubuntu_priority", "low") + "," + says("Debian:12", "ubuntu_priority", "negligible"), "Low"},
		{"nobody says why", `{"ecosystem_specific":null,"package":{"name":"glibc","ecosystem":"Debian:12"}}`, "Low"},
	} {
		list, err := parse(osvReport(`{"name":"glibc","os_package_name":"libc6","version":"1","ecosystem":"Debian:12"}`,
			`{"ids":["DEBIAN-CVE-2026-0001"],"max_severity":"9.8","experimental_analysis":{"DEBIAN-CVE-2026-0001":{"called":true,"unimportant":true}}}`,
			`{"id":"DEBIAN-CVE-2026-0001","upstream":["CVE-2026-0001"],"affected":[`+c.affected+`]}`))
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1 || list[0].Findings[0].Severity != c.want {
			t.Errorf("%s: %v %v", c.what, list, err)
		}
	}
}

func TestOSVManyCVEs(t *testing.T) {
	var ids strings.Builder
	for i := range 700 {
		fmt.Fprintf(&ids, `,"CVE-2026-1%04d","DEBIAN-CVE-2026-1%04d"`, i, i)
	}
	list, err := parse(osvReport(`{"name":"linux"}`, `{"ids":["DSA-1"]}`, `{"id":"DSA-1","upstream":[`+ids.String()[1:]+`]}`))
	if err != nil || len(list[0].Findings) != 700 {
		t.Fatal(len(list), err)
	}
}
func TestOSVLargeRecord(t *testing.T) {
	versions := strings.Repeat(`,"1.2.3-4ubuntu5"`, 200_000)[1:]
	list, err := parse(osvReport(`{"name":"a","ecosystem":"Ubuntu:20.04"}`, `{"ids":["U-1"]}`,
		`{"id":"U-1","upstream":["CVE-2026-0001"],"affected":[{"versions":[`+versions+`],"package":{"name":"a","ecosystem":"Ubuntu:20.04:LTS"},"ranges":[{"events":[{"fixed":"2"}]}]}]}`))
	if err != nil || len(list[0].Findings) != 1 || list[0].Findings[0].Fixed != "2" {
		t.Fatal(list, err)
	}
}

func TestOSVFormat(t *testing.T) {
	const results = `"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[]}]`
	for _, c := range []struct{ what, in, want, refused string }{
		{"nothing found", `{"results":[],"experimental_config":{"licenses":{"summary":false,"allowlist":null}}}`, `osv-scanner "" app "" "" "" "" [] - skipped=0 ""`, ""},
		{"an image without findings", `{"results":[],"experimental_config":{},"image_metadata":{"os":"Debian GNU/Linux 12 (bookworm)","layer_metadata":[]}}`, `osv-scanner "" image "" "" "Debian 12 (bookworm)" "" [] - skipped=0 ""`, ""},
		{"another order", `{"license_summary":[],"image_metadata":{"os":"Alpine Linux v3.11"},` + results + `}`, `osv-scanner "" image "" "" "Alpine 3.11" "" [] - skipped=0 ""`, ""},
		{"wrong types", `{"results":[1,{"source":7,"packages":{"a":1}},{"source":{"type":"os"},"packages":[2,{"package":3,"groups":[4,{"ids":5}],"vulnerabilities":[6,{"id":[],"affected":[7,{"ranges":8}],"severity":9}]}]}],"image_metadata":null}`, `osv-scanner "" app "" "" "" "" [] - skipped=3 ""`, ""},
		{"Semgrep", `{"version":"1.0.0","results":[],"errors":[],"paths":{"scanned":[]}}`, "", "not a report"},
		{"Semgrep with findings", `{"results":[{"check_id":"a","path":"b","extra":{"severity":"ERROR"}}],"errors":[]}`, "", "not a report"},
		{"packages of something else", `{"results":[{"packages":[{"name":"a"}]}]}`, "", "not a report"},
		{"results that are null", `{"results":null,"experimental_config":{}}`, "", "not a report"},
		{"results in an object", `{"results":{"x":1},"experimental_config":{}}`, "", "not a report"},
		{"results as a text", `{"results":"failed","experimental_config":{}}`, "", "not a report"},
		{"no results", `{"experimental_config":{}}`, "", "not a report"},
		{"cut", `{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[{"package":{"name":"a"`, "", "ends in the middle"},
		{"broken", `{"results":[{"source":{"path" "/a"}}]}`, "", "damaged"},
		{"deep", `{"results":[{"source":{"path":"/a"},"x":` + strings.Repeat("[", 10_000), "", "too deeply"},
		{"deep in a record", osvReport(`{}`, ``, `{"affected":[{"versions":`+strings.Repeat("[", 10_000)), "", "too deeply"},
		{"a large text", osvReport(`{}`, ``, `{"details":"`+strings.Repeat("a", 2<<20)+`"}`), "", "One entry"},
	} {
		list, err := parse(c.in)
		if c.refused != "" {
			if !errors.As(err, new(*Error)) || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("%s: %v %v", c.what, list, err)
			}
			continue
		}
		if err != nil || len(list) != 1 || strings.TrimSpace(describe(list[0])) != c.want {
			t.Errorf("%s: %v %v", c.what, list, err)
		}
	}
	for _, name := range []string{"osv-source.json", "osv-image.json"} {
		whole := strings.TrimSpace(fixture(t, name))
		for at := 1; at < len(whole); at += 97 {
			if list, err := parse(whole[:at]); err == nil || !errors.As(err, new(*Error)) {
				t.Fatalf("%s, the first %d bytes: %v %v", name, at, list, err)
			}
		}
	}
}

func TestCVSS3(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H":               9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H":               10,
		"CVSS:3.0/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N":               5.4,
		"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H":               9.1,
		"CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:H/I:N/A:N/E:P/RL:O/RC:C": 4.1,
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N":               1.6,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N":               0,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H":                   0,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H":           0,
		"AV:N/AC:L/Au:N/C:P/I:P/A:P":                                 0,
		"CVSS:3.":                                                    0, "": 0,
	} {
		got := 0.0
		if s := cvss3(vector); s != nil {
			got = *s
		}
		if got != want {
			t.Errorf("%s: %v, not %v", vector, got, want)
		}
	}
}
func TestOSVLimits(t *testing.T) {
	many := func(n int, s string) string { return strings.Repeat(","+s, n)[1:] }
	var cves, ids, records strings.Builder
	for i := range 40_000 {
		fmt.Fprintf(&cves, `,"CVE-2026-%06d"`, i)
	}
	for i := range 100_000 {
		fmt.Fprintf(&ids, `,{"ids":["GHSA-%d"]}`, i)
		fmt.Fprintf(&records, `,{"id":"GHSA-%d","aliases":["CVE-2026-%06d"]}`, i, i)
	}
	const pkg = `{"name":"a","ecosystem":"Go"}`
	for what, c := range map[string]struct {
		in   string
		want error
	}{
		"many records":  {osvReport(pkg, ids.String()[1:], records.String()[1:]), nil},
		"many groups":   {osvReport(pkg, many(1_500_000, `{}`), ``), errKept},
		"many ids":      {osvReport(pkg, many(40, `{"ids":[`+many(300_000, `""`)+`]}`), ``), errKept},
		"many CVEs":     {`{"results":[{"source":{"type":"os"},"packages":[` + many(52, `{"package":{},"groups":[{"ids":["A"]}],"vulnerabilities":[{"id":"A","aliases":[`+cves.String()[1:]+`]}]}`) + `]}]}`, errWork},
		"many packages": {`{"results":[{"source":{"type":"os"},"packages":[` + many(2_100_000, `{}`) + `]}]}`, errWork},
		"many results":  {`{"results":[` + many(2_100_000, `{}`) + `]}`, errWork},
		"many fixes":    {osvReport(pkg, `{"ids":["A"]}`, `{"id":"A","aliases":["CVE-2026-0001"],"affected":[`+many(20_000, `{"package":{"name":"a","ecosystem":"Go"},"ranges":[`+many(10, `{"events":[{"fixed":"1"},{"fixed":"2"},{"fixed":"3"}]}`)+`]}`)+`]}`), nil},
	} {
		began := time.Now()
		_, err := Parse(strings.NewReader(c.in), 256<<20)
		if took := time.Since(began); took > testrace.Time(20*time.Second) {
			t.Errorf("%s: %v", what, took)
		} else {
			t.Log(what, len(c.in)>>20, "MB", took.Round(time.Millisecond), err)
		}
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", what, err)
		}
	}
}
