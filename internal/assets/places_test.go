package assets

import (
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// The report before had no list of packages, so nobody knows which kinds it had.
func TestKindsNotKnown(t *testing.T) {
	b := newBench(t)
	os := vul("CVE-2026-0009", "zlib", "1.2", "")
	b.take(parsed(t, trivyParts("sha256:a", part_("d", "os-pkgs", "debian", false, nil, os), part_("package-lock.json", "lang-pkgs", "npm", false, nil, vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21")))))
	b.take(parsed(t, trivyParts("sha256:b", part_("d", "os-pkgs", "debian", true, [][2]string{{"zlib", "1.2"}}, os))))
	b.say("the second scan had --pkg-types os")
}

// A folder is left out, another one of the same kind is there.
func TestSkippedFolder(t *testing.T) {
	b := newBench(t)
	one := part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18.0.0"}}, vul("CVE-2026-0002", "react", "18.0.0", ""))
	two := part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}, vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21"))
	b.take(parsed(t, trivyParts("sha256:a", one, two)))
	b.take(parsed(t, trivyParts("sha256:b", one)))
	b.say("the second scan had --skip-dirs two")
}

// The finding has two places, one without a package.
func TestPlaceWithoutPackage(t *testing.T) {
	b := newBench(t)
	r := host("nessus", "a", "10.0.0.1", "")
	r.Findings = []report.Finding{f("CVE-2026-0001", "openssl", "1.1.1k", "1.1.1n", "High"), f("CVE-2026-0001", "", "", "", "High"), f("CVE-2026-0002", "openssl", "1.1.1k", "1.1.1z", "High")}
	b.take(r)
	r = host("nessus", "a", "10.0.0.1", "")
	r.Look.Finished, r.Partial = "no", "The scan of this host did not finish"
	r.Findings = []report.Finding{f("CVE-2026-0002", "openssl", "1.1.1n", "1.1.1z", "High")}
	b.take(r)
	b.say("nobody has looked at the second place, the scan broke off")
}

// A real repair: another distribution below, with a lower number that has the patch.
func TestNeverRecognised(t *testing.T) {
	b := newBench(t)
	b.take(parsed(t, trivyFile("container_image", "web:1", "sha256:a", "amd64", map[string]string{"curl": "7.88.1-10+deb12u4", "zlib": "1"}, []flaw{{"CVE-2026-0001", "curl", "7.88.1-10+deb12u4", "CRITICAL", "7.88.1-10+deb12u5"}, {"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil)))
	next := strings.Replace(trivyFile("container_image", "web:1", "sha256:b", "amd64", map[string]string{"curl": "7.76.1-26.el9_3.3", "zlib": "1"}, []flaw{{"CVE-2026-0002", "zlib", "1", "HIGH", ""}}, nil), `"debian"`, `"redhat"`, 1)
	b.take(parsed(t, next))
	b.say("another base")
	if a := b.set.all[0]; a.Kept > 0 {
		t.Errorf("a new build, completely scanned, and it says %q for ever", a.Lost["CVE-2026-0001"].Why)
	}
}

// Another machine at an address, known by a name only now.
func TestAddressUsedAgain(t *testing.T) {
	b := newBench(t)
	one := host("nessus", "10.0.0.5", "10.0.0.5", "")
	one.Findings = []report.Finding{f("CVE-2026-0001", "openssl", "1.1.1k", "1.1.1n", "High"), f("CVE-2026-0002", "bash", "4", "", "High")}
	b.take(one)
	two := host("nessus", "printer7", "10.0.0.5", "")
	two.Findings = []report.Finding{f("CVE-2026-0003", "openssl", "3.0.2", "3.0.9", "High")}
	b.take(two)
	b.say("nobody knows whether it is the same machine")
}

// Two builds are in use, one goes. What the other one had is not gone with it.
func TestOneOfTwoBuilds(t *testing.T) {
	b := newBench(t)
	take := func(builds []string, list ...report.Finding) {
		r := img("", list...)
		r.Asset.Builds = builds
		h := b.handed()
		h.From, h.Builds = []string{"c"}, builds
		if _, err := b.try(r, h); err != nil {
			t.Fatal(err)
		}
	}
	x, y := f("CVE-2026-0001", "bash", "5", "", "High"), f("CVE-2026-0002", "curl", "8", "", "High")
	z := f("CVE-2026-0003", "zlib", "8", "", "High")
	take([]string{"@sha256:a", "@sha256:b"}, x, y, z)
	take([]string{"@sha256:b"}, y, z)
	b.say("bash was in build b, which still runs")
	if len(b.last.Left) > 0 {
		t.Error("left:", b.last.Left[0].Why, " and nobody knows which build had it")
	}
}

// No repair is known, and the higher version was beside it all the time.
func TestHigherWasThere(t *testing.T) {
	b := newBench(t)
	r := host("greenbone", "a", "10.0.0.1", "")
	r.Findings = []report.Finding{f("CVE-2026-0001", "php", "7.4", "", "High"), f("CVE-2026-0002", "php", "8.1", "", "High")}
	b.take(r)
	r = host("greenbone", "a", "10.0.0.1", "")
	r.Look.Feed = "2"
	r.Findings = []report.Finding{f("CVE-2026-0002", "php", "8.1", "", "High")}
	b.take(r)
	b.say("php 7.4 beside 8.1")
	if len(b.last.Left) > 0 {
		t.Error("left:", b.last.Left[0].Why)
	}
}

// A folder that nobody has looked at, and the same package repaired in another one, which is new there.
func TestSkippedFolderAndTheSamePackageElsewhere(t *testing.T) {
	b := newBench(t)
	react := vul("CVE-2026-0002", "react", "18.0.0", "")
	two := part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}, vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21"))
	b.take(parsed(t, trivyParts("sha256:a", part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18.0.0"}}, react), two)))
	b.take(parsed(t, trivyParts("sha256:b", part_("one/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"react", "18.0.0"}, {"lodash", "4.17.21"}}, react))))
	b.say("the second scan had --skip-dirs two")
}
