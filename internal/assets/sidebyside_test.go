package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

func f(cve, pkg, version, fix, severity string) report.Finding {
	return report.Finding{CVE: cve, Package: pkg, Installed: version, Fixed: fix, Severity: severity}
}
func img(id string, list ...report.Finding) report.Report {
	r := image("trivy", "web:1", list...)
	r.Asset.ID = id
	return r
}
func (b *bench) say(what string) {
	b.Helper()
	for _, x := range b.last.Fixed {
		b.Errorf("WRONG FIXED %s: %s %s", what, x.CVE, x.Proof)
	}
	for _, x := range b.last.Left {
		b.Logf("left %s: %s %s %s", what, x.CVE, x.Why, x.Proof)
	}
	for _, a := range b.set.all {
		for cve, l := range a.Lost {
			b.Logf("open %s: %s %s", what, cve, l.Why)
		}
	}
}

func trivyParts(id string, parts ...string) string {
	return fmt.Sprintf(`{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Metadata":{"ImageID":%q},"Results":[%s]}`, id, strings.Join(parts, ","))
}
func part_(target, class, kind string, list bool, pkgs [][2]string, v ...string) string {
	var p []string
	for _, x := range pkgs {
		p = append(p, fmt.Sprintf(`{"Name":%q,"Version":%q}`, x[0], x[1]))
	}
	l := ""
	if list {
		l = `"Packages":[` + strings.Join(p, ",") + `],`
	}
	return fmt.Sprintf(`{"Target":%q,"Class":%q,"Type":%q,%s"Vulnerabilities":[%s]}`, target, class, kind, l, strings.Join(v, ","))
}
func vul(cve, pkg, v, fix string) string {
	return fmt.Sprintf(`{"VulnerabilityID":%q,"PkgName":%q,"InstalledVersion":%q,"FixedVersion":%q,"Severity":"HIGH"}`, cve, pkg, v, fix)
}

// No list of packages (Harbor, Trivy Operator, Dependency-Track). Both versions were there before.
func TestTwoVersionsSideBySide(t *testing.T) {
	const p = "com.fasterxml.jackson.core:jackson-databind"
	b := newBench(t)
	b.take(img("sha256:a", f("CVE-2026-0001", p, "2.9.8", "2.9.9", "Medium"), f("CVE-2026-0002", p, "2.13.0", "2.13.3", "High")))
	b.take(img("sha256:b", f("CVE-2026-0002", p, "2.13.0", "2.13.3", "High")))
	b.say("2.9.8 is still beside 2.13.0; the second scan ran with a severity filter")
}

// The versions of one finding are one text.
func TestSeveralVersionsInOneText(t *testing.T) {
	b := newBench(t)
	b.take(img("sha256:a", f("CVE-2026-0001", "lodash", "4.17.20", "4.17.21", "Medium")))
	b.take(img("sha256:b", f("CVE-2026-0002", "lodash", "4.17.21, 4.17.20", "4.17.22", "High")))
	b.say("the new report names 4.17.20 itself")
}

func TestSeveralVersionsFromHarbor(t *testing.T) {
	item := func(cve, v, fix string) string {
		return fmt.Sprintf(`{"id":%q,"package":"lodash","version":%q,"fix_version":%q,"severity":"High","links":[]}`, cve, v, fix)
	}
	harbor := func(items ...string) report.Report {
		r, err := report.Harbor(strings.NewReader(`{"application/vnd.security.vulnerability.report; version=1.1":{"generated_at":"2026-12-01T00:00:00Z","vulnerabilities":[`+strings.Join(items, ",")+`]}}`), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		r.Asset = report.Image("web:1", "")
		return *r
	}
	one := harbor(item("CVE-2026-0001", "4.17.20", "4.17.21"))
	one.Scanned = one.Scanned.AddDate(-1, 0, 0)
	b := newBench(t)
	b.take(one)
	b.take(harbor(item("CVE-2026-0002", "4.17.21", "4.17.22"), item("CVE-2026-0002", "4.17.20", "4.17.22")))
	b.say("Harbor lists both versions")
}

// One of two versions has no fix.
func TestOneOfTwoVersionsHasNoFix(t *testing.T) {
	b := newBench(t)
	b.take(parsed(t, trivyParts("sha256:a", part_("p", "lang-pkgs", "npm", true, [][2]string{{"x", "1.0.0"}, {"x", "3.0.0"}}, vul("CVE-2026-0001", "x", "1.0.0", "1.0.1"), vul("CVE-2026-0001", "x", "3.0.0", "")))))
	b.take(parsed(t, trivyParts("sha256:b", part_("p", "lang-pkgs", "npm", true, [][2]string{{"x", "3.0.5"}}))))
	b.say("nothing repairs version 3, and --ignore-unfixed was used")
}

// The name has the version in it.
func TestRenamedPackages(t *testing.T) {
	for _, x := range [][2]string{{"linux-image-6.1.0-18-amd64", "linux-image-6.1.0-20-amd64"}, {"libssl3", "libssl3t64"}} {
		b := newBench(t)
		b.take(parsed(t, trivyFile("vm", "web:1", "", "", map[string]string{x[0]: "6.1.76-1", "zlib": "1"}, []flaw{{"CVE-2026-0001", x[0], "6.1.76-1", "MEDIUM", "6.1.90-1"}, {"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil)))
		b.take(parsed(t, trivyFile("vm", "web:1", "", "", map[string]string{x[1]: "6.1.82-1", "zlib": "1"}, []flaw{{"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil)))
		b.say(x[1] + " is there with a version below the fixed one")
	}
}

func TestVersionsThatProveNothing(t *testing.T) {
	for _, x := range [][4]string{{"npm", "1.1.0", "1.2.0", "1.2.0-rc.1"}, {"pypi", "3.2", "4.0.0", "4.0.0b1"}, {"maven", "2.0", "2.15.0", "2.15.0-beta1"},
		{"another Debian", "1.1.1n-0+deb11u4", "1.1.1n-0+deb11u5", "3.0.11-1~deb12u1"}, {"rpm epoch", "1:1.0-1", "1:2.0-1", "1.9-1"}, {"rpm epoch b", "1.0-1", "1:2.0-1", "5.0-1"}} {
		b := newBench(t)
		b.take(parsed(t, trivyFile("vm", "web:1", "", "", map[string]string{"x": x[1], "zlib": "1"}, []flaw{{"CVE-2026-0001", "x", x[1], "MEDIUM", x[2]}, {"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil)))
		b.take(parsed(t, trivyFile("vm", "web:1", "", "", map[string]string{"x": x[3], "zlib": "1"}, []flaw{{"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil)))
		b.say(x[0] + " " + x[3])
	}
}

// Grype names the fixed version of one branch only.
func TestFixOfAnotherBranch(t *testing.T) {
	for _, now := range []string{"10.1.20", "11.0.0"} {
		b := newBench(t)
		for _, v := range []string{"9.0.90", now} {
			r := host("grype", "a", "10.0.0.1", "", "CVE-2026-0002")
			r.Packages = &report.Packages{Worth: report.Complete, Versions: map[string][]string{"p": {"1"}}}
			r.Packages.Put("jar app/lib", "tomcat", v)
			if v != now {
				r.Findings = append(r.Findings, f("CVE-2026-0001", "tomcat", v, "9.0.95", "High"))
			}
			b.take(r)
		}
		b.say("9.0.95 says nothing about " + now)
	}
}

// Updates that everybody calls a repair. Each new doubt has to leave them alone.
func TestOrdinaryUpdatesAreFixed(t *testing.T) {
	type pkgs = map[string][]string
	for _, c := range []struct {
		what, scanner, kind string
		pkg, version, fix   string
		before, now         pkgs // beside the package with the flaw, and after the update
		bare                bool // the report has no list of packages, but another finding names it
	}{
		// Not among them, because it is not certain: a library (curl 8.1, openssl 1.1.1k) without a list of packages, which
		// another finding names in a repaired version. The old one can be there beside it. An image leaves as "new version"
		// with its next build, and Greenbone and Nessus prove the repair by looking again. Nor a kernel on a host: it is
		// installed, and a report does not say whether it runs.
		{"Debian, a security update", "trivy", "debian", "curl", "7.88.1-10+deb12u4", "7.88.1-10+deb12u5", nil, pkgs{"curl": {"7.88.1-10+deb12u5"}}, false},
		{"Debian, the first one", "trivy", "debian", "curl", "7.88.1-10", "7.88.1-10+deb12u1", nil, pkgs{"curl": {"7.88.1-10+deb12u8"}}, false},
		{"Ubuntu", "trivy", "ubuntu", "openssl", "3.0.2-0ubuntu1.14", "3.0.2-0ubuntu1.15", nil, pkgs{"openssl": {"3.0.2-0ubuntu1.18"}}, false},
		{"Red Hat", "trivy", "redhat", "openssl-libs", "1:3.0.7-24.el9", "1:3.0.7-27.el9_4", nil, pkgs{"openssl-libs": {"1:3.0.7-28.el9_4"}}, false},
		{"a module of Red Hat", "trivy", "redhat", "nodejs", "1:18.19.1-1.module+el8.9.0+21156", "1:18.20.2-1.module+el8.9.0+21767", nil, pkgs{"nodejs": {"1:18.20.4-1.module+el8.10.0+22202"}}, false},
		{"Alpine", "trivy", "alpine", "busybox", "1.36.1-r15", "1.36.1-r16", nil, pkgs{"busybox": {"1.36.1-r29"}}, false},
		{"npm, a patch", "trivy", "npm app", "lodash", "4.17.20", "4.17.21", nil, pkgs{"lodash": {"4.17.21"}}, false},
		{"npm, the next main version", "trivy", "npm app", "tar", "4.4.10", "4.4.18, 5.0.10, 6.1.9", nil, pkgs{"tar": {"6.2.1"}}, false},
		{"Go", "trivy", "gomod app", "golang.org/x/net", "v0.17.0", "0.23.0", nil, pkgs{"golang.org/x/net": {"v0.33.0"}}, false},
		{"Python, out of a preview", "trivy", "pip app", "django", "4.0.0a1", "4.0.0b1", nil, pkgs{"django": {"4.0.0"}}, false},
		{"a preview of a later version", "trivy", "npm app", "next", "14.1.0", "14.1.1", nil, pkgs{"next": {"14.2.0-canary.3"}}, false},
		{"a build of Java", "trivy", "jar app", "jdk", "17.0.9-b09", "17.0.10", nil, pkgs{"jdk": {"17.0.10-b06"}}, false},
		{"letters of OpenSSL", "grype", "binary app", "openssl", "1.1.1k", "1.1.1n", nil, pkgs{"openssl": {"1.1.1w"}}, false},
		{"a browser", "grype", "binary app", "firefox", "130.0", "131.0.2", nil, pkgs{"firefox": {"140.0"}}, false},
		{"it is gone", "trivy", "debian", "perl", "5.36.0-7", "", nil, pkgs{}, false},
		{"only the one with the flaw, beside another one", "trivy", "npm app", "x", "1.0.0", "1.0.1", pkgs{"x": {"3.0.0"}}, pkgs{"x": {"1.0.1", "3.0.0"}}, false},
		{"the same with Grype", "grype", "npm app", "x", "1.0.0", "1.0.1", pkgs{"x": {"3.0.0"}}, pkgs{"x": {"1.0.1", "3.0.0"}}, false},
		{"the old copy is removed, the new one stays", "trivy", "npm app", "x", "1.0.0", "", pkgs{"x": {"3.0.0"}}, pkgs{"x": {"3.0.0"}}, false},
		{"the headers of a kernel", "trivy", "debian", "linux-libc-dev", "6.1.76-1", "6.1.90-1", nil, pkgs{"linux-libc-dev": {"6.1.94-1"}}, false},
		{"renamed and repaired", "trivy", "ubuntu", "libssl3", "3.0.10-1ubuntu2", "3.0.13-0ubuntu3.1", nil, pkgs{"libssl3t64": {"3.0.13-0ubuntu3.4"}}, false},
		{"no list, a package of Debian", "trivy", "", "curl", "7.88.1-10+deb12u4", "7.88.1-10+deb12u5", nil, pkgs{"curl": {"7.88.1-10+deb12u5"}}, true},
		{"no list, a package of Red Hat, from the network", "nessus", "", "openssl-libs", "3.0.7-24.el9", "3.0.7-27.el9_4", nil, pkgs{"openssl-libs": {"3.0.7-28.el9_4"}}, true},
	} {
		b := newBench(t)
		take := func(all pkgs, flawed bool) {
			r := host(c.scanner, "a", "10.0.0.1", "", "CVE-2026-0002")
			r.Asset.OS = map[string]string{"debian": "Debian 12.5", "ubuntu": "Ubuntu 22.04", "redhat": "Red Hat Enterprise Linux 9.4", "alpine": "Alpine 3.19.1"}[c.kind]
			if !c.bare {
				r.Packages = &report.Packages{Worth: report.Complete}
				r.Packages.Put(c.kind, "p", "1")
			}
			for name, versions := range all {
				for _, v := range versions {
					if c.bare {
						r.Findings = append(r.Findings, f("CVE-2026-0003", name, v, "", "High"))
					} else {
						r.Packages.Put(c.kind, name, v)
					}
				}
			}
			if flawed {
				r.Findings = append(r.Findings, f("CVE-2026-0001", c.pkg, c.version, c.fix, "High"))
				if !c.bare {
					r.Packages.Put(c.kind, c.pkg, c.version)
				}
			}
			b.take(r)
		}
		take(c.before, true)
		take(c.now, false)
		if got := fixed(b.last); !strings.Contains(got, "0001") {
			why := ""
			if l := b.set.all[0].Lost["CVE-2026-0001"]; l != nil {
				why = l.Why
			}
			t.Errorf("%s: not fixed, %q %+v", c.what, why, b.last.Left)
		}
	}
}

// Without a list, a second version can come without the first one going.
func TestSecondVersionAppears(t *testing.T) {
	b := newBench(t)
	b.take(img("sha256:a", f("CVE-2026-0001", "com.x:jackson", "2.9.8", "2.9.9", "Medium"), f("CVE-2026-0003", "zlib", "1", "", "High")))
	b.take(img("sha256:b", f("CVE-2026-0002", "com.x:jackson", "2.13.0", "2.13.3", "High"), f("CVE-2026-0003", "zlib", "1", "", "High")))
	b.say("2.13.0 came with another library, 2.9.8 is still there, and the scan had a filter")
}

// Packages that Trivy finds by themselves, through its own file. The folder tells whether it has looked at the same place.
func TestLibrariesInFolders(t *testing.T) {
	type at = [3]string // name, version, file
	deep := strings.Repeat("folder/", 60)
	for _, c := range []struct {
		what, kind  string
		before, now []at
		fixed       bool
	}{
		{"npm", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", "app/node_modules/lodash/package.json"}}, true},
		{"npm, with a scope", "node-pkg", []at{{"@x/lodash", "4.17.20", "app/node_modules/@x/lodash/package.json"}}, []at{{"@x/lodash", "4.17.21", "app/node_modules/@x/lodash/package.json"}}, true},
		{"Python", "python-pkg", []at{{"lodash", "4.17.20", "usr/lib/python3/site-packages/lodash-4.17.20.dist-info/METADATA"}}, []at{{"lodash", "4.17.21", "usr/lib/python3/site-packages/lodash-4.17.21.dist-info/METADATA"}}, true},
		{"Java", "jar", []at{{"lodash", "4.17.20", "app/lib/lodash-4.17.20.jar"}}, []at{{"lodash", "4.17.21", "app/lib/lodash-4.17.21.jar"}}, true},
		{"it is removed, its neighbour stays", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}, {"vue", "3.1", "app/node_modules/vue/package.json"}}, []at{{"vue", "3.1", "app/node_modules/vue/package.json"}}, true},
		{"the folder is left out", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}, {"vue", "3.1", "web/node_modules/vue/package.json"}}, []at{{"vue", "3.1", "web/node_modules/vue/package.json"}}, false},
		{"it is left out, and the package is new in another one", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", "web/node_modules/lodash/package.json"}}, false},
		{"one of two folders is left out", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}, {"lodash", "4.17.20", "web/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", "web/node_modules/lodash/package.json"}}, false},
		{"names of folders that are too long, and only their ends differ", "node-pkg", []at{{"lodash", "4.17.20", deep + "a/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", deep + "b/node_modules/lodash/package.json"}}, false},
		{"both have the update", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}, {"lodash", "4.17.20", "web/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", "web/node_modules/lodash/package.json"}, {"lodash", "4.17.21", "app/node_modules/lodash/package.json"}}, true},
		{"only one of them", "node-pkg", []at{{"lodash", "4.17.20", "app/node_modules/lodash/package.json"}, {"lodash", "4.17.20", "web/node_modules/lodash/package.json"}}, []at{{"lodash", "4.17.21", "web/node_modules/lodash/package.json"}, {"lodash", "4.17.20", "app/node_modules/lodash/package.json"}}, false},
	} {
		file := func(id string, list []at, v string) string {
			var packages []string
			for _, p := range list {
				packages = append(packages, fmt.Sprintf(`{"Name":%q,"Version":%q,"FilePath":%q}`, p[0], p[1], p[2]))
			}
			system := part_("d", "os-pkgs", "debian", true, [][2]string{{"zlib", "1.2"}}, vul("CVE-2026-0002", "zlib", "1.2", ""))
			return trivyParts(id, system, fmt.Sprintf(`{"Target":"found","Class":"lang-pkgs","Type":%q,"Packages":[%s],"Vulnerabilities":[%s]}`, c.kind, strings.Join(packages, ","), v))
		}
		b := newBench(t)
		b.take(parsed(t, file("sha256:a", c.before, vul("CVE-2026-0001", c.before[0][0], "4.17.20", "4.17.21"))))
		b.take(parsed(t, file("sha256:b", c.now, "")))
		if got := strings.Contains(fixed(b.last), "0001"); got != c.fixed {
			t.Errorf("%s: fixed %v, left %+v", c.what, got, b.last.Left)
		}
	}
}
