package assets

import (
	"fmt"
	"strings"
	"testing"
)

// vulsLib is a lock file: its path, and "name version" for each library.
type vulsLib struct {
	path string
	libs []string
}

func vulsScan(day int, name, container, site, packages string, cves string, files ...vulsLib) string {
	var out []string
	for _, l := range files {
		var libs []string
		for _, x := range l.libs {
			n, v, _ := strings.Cut(x, " ")
			libs = append(libs, fmt.Sprintf(`{"Name":%q,"Version":%q}`, n, v))
		}
		out = append(out, fmt.Sprintf(`{"Type":"npm","Libs":[%s],"path":%q}`, strings.Join(libs, ","), l.path))
	}
	in := ""
	if container != "" {
		in = `"container":{"containerID":"c1","name":"` + container + `"},`
	}
	return fmt.Sprintf(`{"jsonVersion":4,"serverName":%q,%s"family":"debian","release":"12","scannedAt":"2026-12-%02dT10:00:00Z","reportedAt":"2026-12-%02dT11:00:00Z","reportedVersion":"v0.43.0","scanMode":"fast","scannedCves":{%s},"packages":{%s},"libraries":[%s],"config":{"scan":{"servers":{%q:{"host":"10.0.0.1"%s}}}}}`,
		name, in, day, day, cves, packages, strings.Join(out, ","), name, site)
}

const vulsBash = `"bash":{"name":"bash","version":"5.2.15","release":"2+b2"}`

func vulsBad(path string) string {
	return `"CVE-2026-1001":{"cveID":"CVE-2026-1001","confidences":[{"score":100}],"libraryFixedIns":[{"key":"npm","name":"lodash","version":"4.17.20","fixedIn":"4.17.21","path":"` + path + `"}]}`
}

const vulsStays = `"CVE-2026-1002":{"cveID":"CVE-2026-1002","confidences":[{"score":100}],"affectedPackages":[{"name":"bash","notFixedYet":true}]}`

func TestVulsLockFiles(t *testing.T) {
	many := func(n int, from int, bad ...vulsLib) (out []vulsLib) {
		for i := range n {
			out = append(out, vulsLib{fmt.Sprintf("/f%d/package-lock.json", from+i), []string{"react 18.0.0"}})
		}
		return append(out, bad...)
	}
	a, b2 := "/a/package-lock.json", "/b/package-lock.json"
	long := "/" + strings.Repeat("folder/", 60)
	old, repaired := []string{"lodash 4.17.20"}, []string{"lodash 4.17.21"}
	for _, c := range []struct {
		what         string
		path         string
		before, now  []vulsLib
		site1, site2 string
		fixed        bool
	}{
		{"repaired", a, []vulsLib{{a, old}}, []vulsLib{{a, repaired}}, "", "", true},
		{"removed, the file is empty", a, []vulsLib{{a, old}}, []vulsLib{{a, nil}}, "", "", true},
		{"fewer files", a, []vulsLib{{a, old}, {b2, []string{"react 18"}}}, []vulsLib{{b2, []string{"react 18"}}}, "", "", false},
		{"fewer files, new in another one", a, []vulsLib{{a, old}, {b2, []string{"react 18"}}}, []vulsLib{{b2, repaired}}, "", "", false},
		{"one of two", a, []vulsLib{{a, old}, {b2, old}}, []vulsLib{{a, repaired}}, "", "", false},
		{"two entries with one name", a, []vulsLib{{a, old}, {a, []string{"react 18"}}}, []vulsLib{{a, []string{"react 18"}}}, "", "", true}, // the same file
		{"no name", "", []vulsLib{{"", old}}, []vulsLib{{"", []string{"react 18"}}}, "", "", false},
		{"names that are too long", long + "a", []vulsLib{{long + "a", old}}, []vulsLib{{long + "b", []string{"react 18"}}}, "", "", false},
		{"more than 90 files before", a, many(95, 0, vulsLib{a, old}), many(95, 0), "", "", false},
		{"more than 90 files now", a, many(3, 0, vulsLib{a, old}), many(95, 0, vulsLib{a, []string{"react 18"}}), "", "", false},
		{"more than 90 files now, and it is not among them", a, many(3, 0, vulsLib{a, old}), many(95, 0), "", "", false},
		{"a file called like a place that has no name yet", "2", []vulsLib{{"2", old}, {b2, []string{"react 18"}}}, []vulsLib{{b2, []string{"react 18"}}, {"/c", []string{"react 18"}}}, "", "", false},
	} {
		b := newBench(t)
		b.take(parsed(t, vulsScan(1, "web-01", "", c.site1, vulsBash, vulsBad(c.path)+","+vulsStays, c.before...)))
		b.take(parsed(t, vulsScan(2, "web-01", "", c.site2, vulsBash, vulsStays, c.now...)))
		if got := strings.Contains(fixed(b.last), "1001"); got != c.fixed {
			why := ""
			if l := b.set.all[0].Lost["CVE-2026-1001"]; l != nil {
				why = l.Why + fmt.Sprintf(" %q", l.Places)
			}
			t.Errorf("%s: fixed %v, %s %+v", c.what, got, why, b.last.Fixed)
		}
	}

	// A container beside its server.
	b := newBench(t)
	b.take(parsed(t, vulsScan(1, "web-01", "app", "", vulsBash, vulsBad(a)+","+vulsStays, vulsLib{a, old})))
	b.take(parsed(t, vulsScan(2, "web-01", "", "", vulsBash, vulsStays, vulsLib{a, repaired})))
	if len(b.last.Fixed) > 0 || len(b.set.all) != 2 {
		t.Errorf("the server says nothing about its container: %+v, %d", b.last.Fixed, len(b.set.all))
	}
}

func TestVulsSites(t *testing.T) {
	bad := `"CVE-2026-1001":{"cveID":"CVE-2026-1001","confidences":[{"score":100}],"wpPackageFixStats":[{"name":"akismet","fixedIn":"5.1"}]}`
	scan := func(day int, root, cves, plugins string) string {
		s := vulsScan(day, "web-01", "", `,"wordpress":{"docRoot":"`+root+`"}`, vulsBash, cves+vulsStays)
		return strings.Replace(s, `"libraries":[`, `"WordPressPackages":[`+plugins+`],"libraries":[`, 1)
	}
	for _, c := range []struct {
		what, before, now, plugins string
		fixed                      bool
	}{
		{"repaired", "/var/www/a", "/var/www/a", `{"name":"akismet","version":"5.1"}`, true},
		{"another site", "/var/www/a", "/var/www/b", `{"name":"akismet","version":"5.1"}`, false},
		{"another site without it", "/var/www/a", "/var/www/b", `{"name":"hello","version":"1"}`, false},
		{"nobody names the site", "", "", `{"name":"hello","version":"1"}`, false},
	} {
		b := newBench(t)
		b.take(parsed(t, scan(1, c.before, bad+",", `{"name":"akismet","version":"5.0"}`)))
		b.take(parsed(t, scan(2, c.now, "", c.plugins)))
		if got := strings.Contains(fixed(b.last), "1001"); got != c.fixed {
			t.Errorf("%s: fixed %v, left %+v, lost %+v", c.what, got, b.last.Left, b.set.all[0].Lost)
		}
	}
}

// OSV-Scanner never says that its list is complete, so only looking at the same file again could tell, and it does not.
func TestOSVFiles(t *testing.T) {
	file := func(day int, sources ...string) string {
		return fmt.Sprintf(`{"results":[%s],"experimental_config":{"licenses":{"summary":false,"allowlist":null}}}`, strings.Join(sources, ","))
	}
	source := func(path, name, version, cve string) string {
		v := ""
		if cve != "" {
			v = fmt.Sprintf(`,"groups":[{"ids":[%q],"aliases":[%q],"max_severity":"7.5"}],"vulnerabilities":[{"id":%q,"affected":[{"package":{"ecosystem":"npm","name":%q},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0-2"}]}]}]}]`, cve, cve, cve, name)
		}
		return fmt.Sprintf(`{"source":{"path":%q,"type":"lockfile"},"packages":[{"package":{"name":%q,"version":%q,"ecosystem":"npm"}%s}]}`, path, name, version, v)
	}
	stays := source("/s/package-lock.json", "react", "18.0.0", "CVE-2026-1002")
	b := newBench(t)
	take := func(text string) {
		r := parsed(t, text)
		r.Asset.Name = "shop"
		b.take(r)
	}
	take(file(1, stays, source("/a/package-lock.json", "x", "1.0.0-1", "CVE-2026-1001"), source("/b/package-lock.json", "x", "1.0.0-1", "CVE-2026-1001")))
	take(file(2, stays, source("/a/package-lock.json", "x", "1.0.0-2", "")))
	if len(b.last.Fixed)+len(b.last.Left) > 0 || b.set.all[0].Lost["CVE-2026-1001"] == nil {
		t.Errorf("nobody has looked at /b: %+v, %+v", b.last.Fixed, b.last.Left)
	}
}
