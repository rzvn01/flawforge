package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A finding that is missing for longer: its package moves to another folder, which a later scan leaves out.
func TestLostPackageMoves(t *testing.T) {
	b := newBench(t)
	react := vul("CVE-2026-0002", "react", "18.0.0", "")
	one := func(pkgs ...[2]string) string {
		return part_("one/package-lock.json", "lang-pkgs", "npm", true, append(pkgs, [2]string{"react", "18.0.0"}), react)
	}
	bad := vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21")
	b.take(parsed(t, trivyParts("sha256:a", strings.Replace(one([2]string{"lodash", "4.17.20"}), "[{\"Vul", "["+bad+",{\"Vul", 1))))
	b.take(parsed(t, trivyParts("sha256:b", one(), part_("two/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", "4.17.20"}}))))
	b.say("it is in the other folder now")
	b.take(parsed(t, trivyParts("sha256:c", one())))
	b.say("the third scan had --skip-dirs two, where the second one has seen it")
}

// What an earlier version of the app stored has no places. A real repair must not stay open for ever because of that.
func TestRepairAfterAnUpgrade(t *testing.T) {
	system := func(pkgs ...[2]string) string {
		return part_("d", "os-pkgs", "debian", true, append(pkgs, [2]string{"zlib", "1.2-1"}), vul("CVE-2026-0002", "zlib", "1.2-1", ""))
	}
	lock := func(v string, vulns ...string) string {
		return part_("app/package-lock.json", "lang-pkgs", "npm", true, [][2]string{{"lodash", v}, {"react", "18"}}, vulns...)
	}
	bad := vul("CVE-2026-0001", "lodash", "4.17.20", "4.17.21")
	perl := strings.Replace(vul("CVE-2026-0001", "perl", "5.36-7", ""), "{", `{"Layer":{"Digest":"sha256:aaaabbbbcccc"},`, 1)
	for _, c := range []struct {
		what        string
		before, now []string
		fixed       bool
	}{
		{"a library in a lock file", []string{system(), lock("4.17.20", bad)}, []string{system(), lock("4.17.21")}, true},
		{"the lock file is left out", []string{system(), lock("4.17.20", bad)}, []string{system()}, false},
		{"a package of the system is removed", []string{strings.Replace(system([2]string{"perl", "5.36-7"}), "[{\"Vul", "["+perl+",{\"Vul", 1)}, []string{system()}, true},
		{"the system is left out", []string{strings.Replace(system([2]string{"perl", "5.36-7"}), "[{\"Vul", "["+perl+",{\"Vul", 1), lock("4.17.21")}, []string{lock("4.17.21")}, false},
	} {
		b := newBench(t)
		b.take(parsed(t, trivyParts("sha256:a", c.before...)))
		a := b.set.all[0]
		texts := b.last.texts[a.ID]
		p, err := Packages(b.lists[a.ID].Data)
		if err != nil {
			t.Fatal(err)
		}
		if b.lists[a.ID].Data, err = pack(&report.Packages{Versions: p.Versions, Worth: p.Worth, Kinds: a.View.Kinds}); err != nil { // as before
			t.Fatal(err)
		}
		h := b.handed()
		h.Texts = func(string) ([]byte, error) { return texts, nil }
		if _, err := b.try(parsed(t, trivyParts("sha256:b", c.now...)), h); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(fixed(b.last), "0001"); got != c.fixed {
			t.Errorf("%s: fixed %v, left %+v", c.what, got, b.last.Left)
		}
	}
}

// The versions of one finding in one text, as earlier versions stored them.
func TestOldTextOfSeveralVersions(t *testing.T) {
	b := newBench(t)
	r := img("sha256:a", f("CVE-2026-0001", "x", "1.0.0, 3.0.0", "1.0.1", "High"), f("CVE-2026-0002", "zlib", "1", "", "High"))
	r.Packages = &report.Packages{Worth: report.Complete}
	r.Packages.Put("npm a", "x", "1.0.0")
	r.Packages.Put("npm a", "x", "3.0.0")
	b.take(r)
	r = img("sha256:b", f("CVE-2026-0002", "zlib", "1", "", "High"))
	r.Packages = &report.Packages{Worth: report.Complete}
	r.Packages.Put("npm a", "x", "1.0.1")
	r.Packages.Put("npm a", "x", "3.0.0")
	b.take(r)
	b.say("3.0.0 is still there")
	if l := b.set.all[0].Lost["CVE-2026-0001"]; l == nil || l.Why != triage.WhyStill {
		t.Errorf("%+v", l)
	}
}

// A report that broke off names only the new version of a package.
func TestBrokenReportNamesTheNewVersion(t *testing.T) {
	for _, c := range []struct {
		pkg, before, now, fix string
		fixed                 bool
	}{
		{"lodash", "4.17.20", "4.17.21", "4.17.21", false},                            // the old one can be there too, in what is missing
		{"curl", "7.88.1-10+deb12u4", "7.88.1-10+deb12u5", "7.88.1-10+deb12u5", true}, // it can be there once only
	} {
		b := newBench(t)
		take := func(v, broken string, shown ...report.Finding) {
			r := img("sha256:"+v, shown...)
			r.Partial = broken
			r.Packages = &report.Packages{Worth: report.Complete}
			if broken != "" {
				r.Packages.Worth = report.Unknown
			}
			r.Packages.Put(map[bool]string{true: "debian", false: "npm app/package-lock.json"}[c.fixed], c.pkg, v)
			b.take(r)
		}
		take(c.before, "", f("CVE-2026-0001", c.pkg, c.before, c.fix, "High"), f("CVE-2026-0002", "zlib", "1", "", "High"))
		take(c.now, "it broke off", f("CVE-2026-0002", "zlib", "1", "", "High"))
		if got := strings.Contains(fixed(b.last), "0001"); got != c.fixed || !c.fixed && b.set.all[0].Kept != 1 {
			t.Errorf("%s: fixed %v, kept %d, left %+v", c.pkg, got, b.set.all[0].Kept, b.last.Left)
		}
	}
}

// Grype writes a match for each version, and one of the two has no fix.
func TestGrypeMatchWithoutFix(t *testing.T) {
	match := func(cve, v, fix string) string {
		return fmt.Sprintf(`{"vulnerability":{"id":%q,"severity":"High","fix":{"versions":[%s]}},"artifact":{"name":"foo","version":%q,"type":"npm"}}`, cve, fix, v)
	}
	file := func(id string, matches ...string) string {
		return fmt.Sprintf(`{"matches":[%s],"source":{"type":"image","target":{"userInput":"web:1","imageID":%q}},"descriptor":{"name":"grype","version":"0.1"}}`, strings.Join(matches, ","), id)
	}
	b := newBench(t)
	b.take(parsed(t, file("sha256:a", match("CVE-2026-0001", "1.0", `"1.1"`), match("CVE-2026-0001", "2.0", ""), match("CVE-2026-0002", "2.0", `"3.0"`))))
	b.take(parsed(t, file("sha256:b", match("CVE-2026-0002", "2.0.1", `"3.0"`))))
	b.say("2.0.1 has no fix, and the second report was made with a filter")
}

// The recommendation is about a. Nobody has named a fix for b.
func TestRecommendationForAnotherPackage(t *testing.T) {
	file := func(when, a, b, vulnerabilities string) string {
		return fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"timestamp":"2026-12-0%sT10:00:00Z","tools":{"components":[{"name":"trivy","version":"0.60"}]},"component":{"type":"application","name":"shop"}},"components":[{"bom-ref":"a","type":"library","name":"a","version":%q,"purl":"pkg:deb/debian/a@%s"},{"bom-ref":"b","type":"library","name":"b","version":%q,"purl":"pkg:deb/debian/b@%s"}],"vulnerabilities":[%s]}`, when, a, a, b, b, vulnerabilities)
	}
	other := `{"id":"CVE-2026-0002","ratings":[{"severity":"high"}],"affects":[{"ref":"a"}]}`
	b := newBench(t)
	b.take(parsed(t, file("1", "1.0-1", "1.5-1", `{"id":"CVE-2026-0001","ratings":[{"severity":"high"}],"recommendation":"Upgrade a to version 1.2-1","affects":[{"ref":"a"},{"ref":"b"}]},`+other)))
	b.take(parsed(t, file("2", "1.2-1", "1.6-1", other)))
	b.say("b 1.6-1 has no fix, and the second report was made with a filter")
}
