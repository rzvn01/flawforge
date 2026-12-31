package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func vulsFile(cves, more string) string {
	return `{"jsonVersion":4,"serverName":"web-01","family":"debian","release":"11.0","scannedAt":"2026-12-20T10:00:00Z","reportedAt":"2026-12-20T11:00:00Z","reportedVersion":"v0.43.0","scannedCves":{` + cves + `},"packages":{"bash":{"name":"bash","version":"5.1","release":"2"},"perl":{"version":"5.32"}}` + more + `}`
}

func vulsCVE(id, more string) string { return `"` + id + `":{"cveID":"` + id + `"` + more + `}` }

const vulsBash = `,"confidences":[{"score":100}],"affectedPackages":[{"name":"bash","fixedIn":"5.2"}]`

func TestVuls(t *testing.T) {
	for name, want := range map[string]string{
		"vuls-server.json": `
vuls "0.43.0" host "web-01" "192.0.2.10" "Debian 11.0" "" [] 2026-12-23T20:17 skipped=1 ""
  CVE-2022-0778 "libssl1.1" "1.1.1k-1+deb11u1" "1.1.1k-1+deb11u2" High 7.5 2022-03-15T17:15 links=8 ""
  CVE-2005-2541 "tar" "1.34+dfsg-1" "" High 7 2005-08-10T04:00 links=4 ""
  CVE-2020-28500 "lodash" "4.17.15" "4.17.21" Medium 5.3 2021-02-15T11:15 links=4 "/srv/app/package-lock.json"
  CVE-2021-41773 "" "" "" Critical 9.8 2021-10-05T09:15 links=5 "cpe:/a:apache:http_server:2.4.49"
`,
		"vuls-container.json": `
vuls "0.43.0" app "shop@web-01" "" "Alpine 3.16.0" "" [] 2026-12-23T20:17 skipped=0 ""
  CVE-2022-2097 "libcrypto1.1" "1.1.1o-r0" "1.1.1q-r0" Medium 5.3 2022-07-05T11:15 links=7 ""
  CVE-2022-2097 "libssl1.1" "1.1.1o-r0" "1.1.1q-r0" Medium 5.3 2022-07-05T11:15 links=7 ""
  CVE-2022-37434 "zlib" "1.2.12-r1" "1.2.12-r2" Critical 9.8 2022-08-05T07:15 links=6 ""
`,
	} {
		file := fixture(t, name)
		var sorted map[string]any
		if err := json.Unmarshal([]byte(file), &sorted); err != nil {
			t.Fatal(err)
		}
		other, _ := json.Marshal(sorted)
		for i, file := range []string{file, string(other), "[" + file + "]"} {
			list, err := parse(file)
			if err != nil || len(list) != 1 {
				t.Fatal(name, i, list, err)
			}
			got := list[0]
			if i == 1 {
				if len(got.Findings) != strings.Count(want, "  CVE-") || got.Partial != "" || got.Findings[0].Installed == "" {
					t.Errorf("%s sorted:\n%s", name, describe(got))
				}
			} else if describe(got) != want[1:] {
				t.Errorf("%s %d:\n%s", name, i, describe(got))
			}
		}
	}
}

func TestVulsTakesNoOther(t *testing.T) {
	files, _ := filepath.Glob("testdata/*.*")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		list, _ := parse(string(raw))
		for _, r := range list {
			if ours := strings.HasPrefix(filepath.Base(file), "vuls-"); ours != (r.Scanner == "vuls") {
				t.Errorf("%s: %s", file, r.Scanner)
			}
		}
	}
}

func TestVulsSeverity(t *testing.T) {
	for _, c := range []struct{ what, contents, want string }{
		{"the highest of all sources", `"nvd":[{"cvss3Score":7.5,"cvss3Severity":"HIGH"}],"redhat_api":[{"cvss3Score":9.1}]`, "Critical 9.1"},
		{"version 4 before a higher version 3", `"nvd":[{"cvss3Score":9.8}],"mitre":[{"cvss40Score":6.3}]`, "Medium 6.3"},
		{"version 3 before a higher version 2", `"nvd":[{"cvss2Score":9.3},{"cvss3Score":5.5}]`, "Medium 5.5"},
		{"only version 2", `"nvd":[{"cvss2Score":7.8}]`, "High 7.8"},
		{"words are version 3", `"debian_security_tracker":[{"cvss3Severity":"low|high"}],"nvd":[{"cvss3Score":5.5}]`, "High 5.5"},
		{"words before version 2", `"ubuntu_api":[{"cvss3Severity":"negligible"}],"nvd":[{"cvss2Score":7.8}]`, "Low 7.8"},
		{"a word that says nothing", `"debian_security_tracker":[{"cvss3Severity":"unimportant"}]`, "Unknown -"},
		{"a source with a name of its own", `"trivy:ghsa":[{"cvss3Severity":"CRITICAL"}]`, "Critical -"},
		{"a source that Vuls does not ask", `"debian":[{"cvss3Score":9.9}]`, "Unknown -"},
		{"no score that exists", `"nvd":[{"cvss3Score":1e300},{"cvss3Score":-4}]`, "Unknown -"},
		{"nothing", ``, "Unknown -"},
	} {
		list, err := parse(vulsFile(vulsCVE("CVE-2026-0001", vulsBash+`,"cveContents":{`+c.contents+`}`), ""))
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
			t.Errorf("%s: %v %v", c.what, list, err)
			continue
		}
		f := list[0].Findings[0]
		got := string(f.Severity) + " -"
		if f.Score != nil {
			got = fmt.Sprint(f.Severity, " ", *f.Score)
		}
		if got != c.want {
			t.Errorf("%s: %s, not %s", c.what, got, c.want)
		}
	}
	list, err := parse(vulsFile(vulsCVE("CVE-2026-0001", vulsBash+`,"distroAdvisories":[{"severity":"Important"},{"severity":"Low"}]`), ""))
	if err != nil || list[0].Findings[0].Severity != "High" {
		t.Error("advisory:", list, err)
	}
}

func TestVulsRefuses(t *testing.T) {
	never := func(s string) string { return strings.Replace(s, "2026-12-20T11", "0001-01-01T00", 1) }
	empty := strings.NewReplacer(`"bash":{"name":"bash","version":"5.1","release":"2"},"perl":{"version":"5.32"}`, "")
	for _, c := range []struct{ what, file, want string }{
		{"scan only", never(vulsFile("", "")), `Run "vuls report"`},
		{"no answer", never(vulsFile("", `,"errors":["Failed to SSH\n  at x.go"]`)), "web-01: Failed to SSH"},
		{"a container without answer", never(vulsFile("", `,"container":{"containerID":"1","name":"shop"},"errors":["x"]`)), "shop@web-01: x"},
		{"no list", strings.Replace(vulsFile("", ""), `"scannedCves":{}`, `"scannedCves":null`, 1), "no list of CVEs"},
		{"new since", vulsFile(vulsCVE("CVE-2026-0001", vulsBash+`,"diffStatus":"+"`), ""), "compares two scans"},
		{"nothing new", empty.Replace(vulsFile("", "")), "no CVEs and no packages"},
		{"only a version", `{"jsonVersion":4}`, "not"},
	} {
		list, err := parse(c.file)
		if err == nil {
			t.Errorf("%s: %v", c.what, list)
			continue
		}
		text := err.Error()
		var e *Error
		if errors.As(err, &e) {
			text = e.Text + " " + e.Quoted
			if strings.Contains(e.Text, "web-01") || strings.Contains(e.Text, "SSH") {
				t.Errorf("%s: words of the file in the text: %q", c.what, e.Text)
			}
		}
		if !strings.Contains(text, c.want) {
			t.Errorf("%s: %q", c.what, text)
		}
	}
}

func TestVulsNotComplete(t *testing.T) {
	one := vulsCVE("CVE-2026-0001", vulsBash+`,"cveContents":{"nvd":[{"cvss3Score":7.5}]}`)
	low := one + "," + vulsCVE("CVE-2026-0002", `,"confidences":[{"score":85}],"affectedPackages":[{"name":"bash","notFixedYet":true}]`)
	report := func(set string) string { return `,"config":{"report":{` + set + `}}` }
	scan := func(set string) string {
		return `,"config":{"scan":{"servers":{"db-01":{"scanModules":["port"]},"web-01":{` + set + `}}}}`
	}
	kernel := func(family, release, name, version, build string) string {
		return strings.NewReplacer(`"debian"`, `"`+family+`"`, `"perl":{"version":"5.32"}`, fmt.Sprintf(`%q:{"version":%q,"release":%q}`, name, version, build)).
			Replace(vulsFile(one, `,"runningKernel":{"release":"`+release+`","rebootRequired":true}`))
	}
	mode := func(family, more string) string {
		return strings.Replace(vulsFile(one, `,"scanMode":"fast offline mode"`+more), `"debian"`, `"`+family+`"`, 1)
	}
	for _, c := range []struct{ what, file, want string }{
		{"all", vulsFile(one, ""), ""},
		{"an error", vulsFile(one, `,"errors":["Failed to look\n at x.go:1"]`), "problem with this: Failed to look"},
		{"an error without words", vulsFile(one, `,"errors":[""]`), "no description"},
		{"a warning about support", vulsFile(one, `,"warnings":["Standard OS support is EOL"]`), ""},
		{"a warning", vulsFile(one, `,"warnings":["Standard OS support is EOL","Failed to analyze library /srv/x:\n at x.go:1"]`), "Failed to analyze library /srv/x"},
		{"-cvss-over", vulsFile(one, report(`"cvssScoreOver":7`)), "-cvss-over=7"},
		{"-cvss-over for the screen only", vulsFile(low, report(`"cvssScoreOver":7`)), ""},
		{"-cvss-over left nothing", vulsFile("", report(`"cvssScoreOver":7`)), "-cvss-over=7"},
		{"-ignore-unfixed", vulsFile(one, report(`"ignoreUnfixed":true`)), "-ignore-unfixed"},
		{"-ignore-unfixed for the screen only", vulsFile(low, report(`"ignoreUnfixed":true`)), ""},
		{"-ignore-unscored-cves", vulsFile(one, report(`"ignoreUnscoredCves":true`)), "-ignore-unscored-cves"},
		{"-ignore-unscored-cves for the screen only", vulsFile(low, report(`"ignoreUnscoredCves":true`)), ""},
		{"-confidence-over", vulsFile(one, report(`"confidenceScoreOver":90`)), "-confidence-over=90"},
		{"-confidence-over for the screen only", vulsFile(low, report(`"confidenceScoreOver":90`)), ""},
		{"the usual confidence", vulsFile(one, report(`"confidenceScoreOver":80`)), ""},
		{"all modules", vulsFile(one, scan(`"scanModules":["ospkg","lockfile"],"findLock":true`)), ""},
		{"no packages", vulsFile(one, scan(`"scanModules":["lockfile"]`)), "the packages of the system"},
		{"no lock files", vulsFile(one, scan(`"scanModules":["ospkg"],"lockfiles":["/srv/x"]`)), "the lock files"},
		{"no lock files wanted", vulsFile(one, scan(`"scanModules":["ospkg"]`)), ""},
		{"no WordPress", vulsFile(one, scan(`"scanModules":["ospkg"],"wordpress":{"docRoot":"/srv"}`)), "WordPress"},
		{"old kernel of Debian", kernel("debian", "5.10.0-8-amd64", "linux-image-5.10.0-8-amd64", "5.10.46", "4"), ""},
		{"old kernel of Debian is gone", kernel("debian", "5.10.0-8-amd64", "linux-image-5.10.0-9-amd64", "5.10.70", "1"), "5.10.0-8-amd64 still runs"},
		{"old kernel of Red Hat", kernel("redhat", "5.14.0-70.el9.x86_64", "kernel-core", "5.14.0", "70.el9"), ""},
		{"old kernel of Red Hat is gone", kernel("redhat", "5.14.0-70.el9.x86_64", "kernel-core", "5.14.0", "362.el9"), "after a reboot"},
		{"old kernel of SUSE", kernel("suse.linux.enterprise.server", "5.14.21-150400.22-default", "kernel-default", "5.14.21", "150400.22.1"), ""},
		{"kernel of a container", strings.Replace(kernel("debian", "5.10.0-8-amd64", "x", "1", ""), `"packages"`, `"container":{"containerID":"1","name":"shop"},"packages"`, 1), ""},
		{"offline", mode("debian", ""), ""},
		{"offline Windows", mode("windows", ""), "missing updates"},
		{"offline Raspbian", mode("raspbian", ""), "Raspbian"},
		{"offline with a pom.xml", mode("debian", `,"libraries":[{"path":"/srv/pom.xml","libs":[]}]`), "pom.xml"},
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

func TestVulsIgnores(t *testing.T) {
	cves := strings.Join([]string{
		vulsCVE("CVE-2026-0001", vulsBash),
		vulsCVE("CVE-2026-0002", `,"confidences":[{"score":10},{"score":50}],"cpeURIs":["cpe:/o:maker:router:1.0"]`),
		vulsCVE("CVE-2026-0003", `,"affectedPackages":[{"name":"perl"}]`),
		vulsCVE("CVE-2026-0004", `,"affectedPackages":[{"name":"perl"},{"name":"bash"}]`),
		vulsCVE("CVE-2026-0005", `,"wpPackageFixStats":[{"name":"forms","fixedIn":"2"}]`),
		vulsCVE("CVE-2026-0006", `,"windowsKBFixedIns":["KB1","KB2"]`),
		vulsCVE("DLA-1-1", vulsBash),
	}, ",")
	const plugins = `,"WordPressPackages":[{"name":"forms","version":"1.9"}]`
	set := func(set string) string { return plugins + `,"config":{"report":{` + set + `}}` }
	for _, c := range []struct{ what, more, want string }{
		{"nothing", plugins, "1 bash 5.1-2 5.2, 3 perl 5.32 , 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
		{"less certain ones wanted", set(`"confidenceScoreOver":20`), "1 bash 5.1-2 5.2, 2   , 3 perl 5.32 , 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
		{"a CVE", set(`"servers":{"web-01":{"ignoreCves":["CVE-2026-0001","x"]}}`), "3 perl 5.32 , 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
		{"a package", set(`"servers":{"web-01":{"ignorePkgsRegexp":["(","^perl"]}}`), "1 bash 5.1-2 5.2, 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
		{"in a container only", set(`"servers":{"web-01":{"containers":{"shop":{"ignoreCves":["CVE-2026-0001"]}}}}`), "1 bash 5.1-2 5.2, 3 perl 5.32 , 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
		{"in this container", set(`"servers":{"web-01":{"ignoreCves":["CVE-2026-0003"],"containers":{"shop":{"ignoreCves":["CVE-2026-0001"]}}}}`) + `,"container":{"containerID":"1","name":"shop"}`, "3 perl 5.32 , 4 perl 5.32 , 4 bash 5.1-2 , 5 forms 1.9 2, 6   KB1, KB2"},
	} {
		list, err := parse(vulsFile(cves, c.more))
		if err != nil || len(list) != 1 || list[0].Skipped != 1 || list[0].Partial != "" {
			t.Errorf("%s: %v %v", c.what, list, err)
			continue
		}
		var got []string
		for _, f := range list[0].Findings {
			got = append(got, strings.TrimPrefix(f.CVE, "CVE-2026-000")+" "+f.Package+" "+f.Installed+" "+f.Fixed)
			if (f.CVE == "CVE-2026-0002") != strings.HasPrefix(f.Description, "Uncertain") {
				t.Errorf("%s: %s %q", c.what, f.CVE, f.Description)
			}
		}
		if s := strings.Join(got, ", "); s != c.want {
			t.Errorf("%s: %s", c.what, s)
		}
	}
}

func TestVulsAssets(t *testing.T) {
	const pseudo = `{"jsonVersion":4,"serverName":"router","family":"pseudo","reportedAt":"2026-12-20T11:00:00Z","scannedCves":{}}`
	const trivy = `{"jsonVersion":4,"serverName":"registry.example.org/shop","family":"alpine","release":"3.16","scannedVia":"trivy","reportedAt":"0001-01-01T00:00:00Z","scannedCves":{},"Optional":{"TRIVY_IMAGE_NAME":"registry.example.org/shop","TRIVY_IMAGE_TAG":"1.2"}}`
	for _, c := range []struct{ what, file, want string }{
		{"one address", vulsFile("", `,"serverUUID":"1-2","ipv4Addrs":["192.0.2.1"],"ipv6Addrs":["2001:db8::1","2001:db8::2"]`), `host "web-01" "192.0.2.1" "1-2"`},
		{"several addresses", vulsFile("", `,"ipv4Addrs":["192.0.2.1","172.17.0.1"],"ipv6Addrs":["2001:db8::1"]`), `host "web-01" "" ""`},
		{"the address of the settings", vulsFile("", `,"ipv4Addrs":["172.17.0.1","192.0.2.1"],"config":{"scan":{"servers":{"web-01":{"host":"192.0.2.1"}}}}`), `host "web-01" "192.0.2.1" ""`},
		{"an address of something before it", vulsFile("", `,"ipv4Addrs":["172.17.0.1","192.0.2.1"],"config":{"scan":{"servers":{"web-01":{"host":"192.0.2.9"}}}}`), `host "web-01" "" ""`},
		{"no address", vulsFile("", `,"ipv4Addrs":["x"]`), `host "web-01" "" ""`},
		{"a container", vulsFile("", `,"serverUUID":"1-2","ipv4Addrs":["192.0.2.1"],"container":{"containerID":"1","name":"shop","image":"shop:1"}`), `app "shop@web-01" "" ""`},
		{"a device", pseudo, `host "router" "" ""`},
		{"an image of Trivy", trivy, `image "registry.example.org/shop:1.2" "" ""`},
	} {
		list, err := parse(c.file)
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %v %v", c.what, list, err)
			continue
		}
		a := list[0].Asset
		if got := fmt.Sprintf("%s %q %q %q", a.Kind, a.Name, a.Address, a.ID); got != c.want {
			t.Errorf("%s: %s", c.what, got)
		}
	}
	list, err := parse("[" + vulsFile("", "") + "," + pseudo + "]")
	if err != nil || len(list) != 2 {
		t.Error("two servers:", list, err)
	}
}

func TestVulsBroken(t *testing.T) {
	whole := fixture(t, "vuls-server.json")
	for i := 0; i < len(whole)-2; i += 997 {
		if list, err := parse(whole[:i]); err == nil {
			t.Fatalf("cut at %d: %v", i, list)
		}
	}
	for _, more := range []string{`,"errors":5`, `,"family":[]`, `,"config":7`, `,"container":"x"`, `,"ipv4Addrs":{"a":1}`, `,"packages":[1]`, `,"libraries":[5]`, `,"runningKernel":[]`} {
		if list, err := parse(vulsFile(vulsCVE("CVE-2026-0001", vulsBash), more)); err == nil && len(list[0].Findings) != 1 {
			t.Errorf("%s: %v", more, list)
		}
	}
	for _, more := range []string{`,"confidences":[{"score":1e400}]`, `,"confidences":[{"score":-1}]`, `,"confidences":[{"score":"x"}]`, `,"confidences":5`, `,"cveContents":{"nvd":[{"cvss3Score":"9"}]}`, `,"cveContents":[[[]]]`, `,"affectedPackages":[{"name":5}]`, `,"affectedPackages":null`} {
		if list, err := parse(vulsFile(vulsCVE("CVE-2026-0001", more), "")); err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
			t.Errorf("%s: %v %v", more, list, err)
		}
	}
}

func TestVulsBig(t *testing.T) {
	source := `{"cveID":"CVE-2026-0001","summary":"` + strings.Repeat("x", 2000) + `","cvss3Score":7.5,"cpes":["` + strings.Repeat(`cpe:/a:x:y:1","`, 5000) + `"],"references":[{"link":"https://example.org/"}]}`
	cve := func(i int) string {
		return vulsCVE(fmt.Sprintf("CVE-2026-%04d", i), vulsBash+`,"cveContents":{"nvd":[`+strings.Repeat(source+",", 19)+source+`]}`) + ","
	}
	if int64(len(cve(1))) < mostValue {
		t.Fatal("too small to prove anything:", len(cve(1)))
	}
	const count = 60
	start, end, _ := strings.Cut(vulsFile("@", ""), "@")
	parts := []io.Reader{strings.NewReader(start)}
	for i := range count {
		parts = append(parts, strings.NewReader(cve(i+1)))
	}
	parts = append(parts, strings.NewReader(vulsCVE("CVE-2026-9999", vulsBash)+end))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	list, err := Parse(io.MultiReader(parts...), 256<<20)
	if err != nil || len(list) != 1 || len(list[0].Findings) != count+1 || list[0].Findings[0].Installed != "5.1-2" {
		t.Fatal(len(list), err)
	}
	parts = nil
	runtime.GC()
	runtime.ReadMemStats(&after)
	if kept := int64(after.HeapAlloc) - int64(before.HeapAlloc); kept > 4<<20 {
		t.Error("keeps", kept)
	}
	runtime.KeepAlive(list)
}

// Only the version and the release of a package count. What else is in its entry, such as the text of its changelog, must not matter.
func TestVulsBigPackage(t *testing.T) {
	log := `"changelog":{"contents":"` + strings.Repeat("a change, ", 250_000) + `","method":"ChangelogExactMatch"}`
	if int64(len(log)) < 2*mostValue {
		t.Fatal("too small to prove anything:", len(log))
	}
	for what, entry := range map[string]string{
		"changelog last":  `"name":"bash","version":"5.1","release":"2",` + log,
		"changelog first": log + `,"release":"2","version":"5.1","name":"bash"`,
	} {
		file := strings.Replace(vulsFile(vulsCVE("CVE-2026-0001", vulsBash), ""), `"packages":{"bash":{`, `"packages":{"curl":{"name":"curl","version":"8","release":""},"bash":{`+entry+`},"old":{`, 1)
		list, err := Parse(strings.NewReader(file), 16<<20)
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
			t.Errorf("%s: %d %v", what, len(list), err)
			continue
		}
		if r := list[0]; r.Findings[0].Installed != "5.1-2" || r.Packages.Worth != Complete || !r.Packages.Has("bash", "5.1-2") || !r.Packages.Has("curl", "8") {
			t.Errorf("%s: %+v %+v", what, r.Findings[0], r.Packages)
		}
	}
}

func TestVulsPatterns(t *testing.T) {
	var patterns, cves []string
	for i := range 1000 {
		patterns = append(patterns, fmt.Sprintf(`"(a?){200}%d"`, i))
	}
	for i := range 3000 {
		cves = append(cves, vulsCVE(fmt.Sprintf("CVE-2026-%05d", i), fmt.Sprintf(`,"affectedPackages":[{"name":"%s%d"}]`, strings.Repeat("a", 180), i)))
	}
	list, err := parse(vulsFile(strings.Join(cves, ","), `,"config":{"report":{"servers":{"web-01":{"ignorePkgsRegexp":[`+strings.Join(patterns, ",")+`]}}}}`))
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
}

func vulsRead(t *testing.T, what, file string) Report {
	t.Helper()
	list, err := parse(file)
	if err != nil || len(list) != 1 {
		t.Fatal(what, list, err)
	}
	return list[0]
}

func TestVulsPackages(t *testing.T) {
	one := vulsCVE("CVE-2026-0001", vulsBash)
	two := one + "," + vulsCVE("CVE-2026-0002", `,"affectedPackages":[{"name":"perl","notFixedYet":true}],"cveContents":{"nvd":[{"cvss3Score":5}]}`)
	before := vulsRead(t, "before", vulsFile(two, "")).Packages
	if before == nil || before.Worth != Complete || fmt.Sprint(before.Kinds) != "[debian]" || !before.Has("bash", "5.1-2") || !before.Has("perl", "5.32") {
		t.Fatalf("%+v", before)
	}

	filtered := vulsRead(t, "filtered", vulsFile(one, ""))
	if p := filtered.Packages; len(filtered.Findings) != 1 || !p.Has("perl", "5.32") || p.Lacks("perl", before.Places("perl")) {
		t.Errorf("a filter without a trace: %+v", p)
	}
	removed := strings.Replace(vulsFile(one, ""), `,"perl":{"version":"5.32"}`, "", 1)
	if p := vulsRead(t, "removed", removed).Packages; !p.Lacks("perl", before.Places("perl")) || p.Lacks("bash", before.Places("bash")) {
		t.Errorf("removed: %+v", p)
	}
	updated := strings.Replace(vulsFile(one, ""), "5.32", "5.36", 1)
	if p := vulsRead(t, "updated", updated).Packages; p.Lacks("perl", before.Places("perl")) || p.Has("perl", "5.32") || !p.Has("perl", "5.36") {
		t.Errorf("updated: %+v", p)
	}

	for _, c := range []struct{ family, kept, gone string }{
		{"debian", "linux-image-5.10.0-8-amd64 linux-libc-dev bpftool libcpupower1 usbip", "kernel perl2"},
		{"ubuntu", "linux-modules-6.8.0-31-generic linux-tools-common bpftool", "linuxptp"},
		{"redhat", "kernel kernel-core kernel-headers kernel-rt-core", "linux-firmware gpg-pubkey"},
		{"suse.linux.enterprise.server", "kernel-default", "bpftool"},
		{"alpine", "", "linux-lts kernel"},
	} {
		p := vulsRead(t, c.family, strings.Replace(vulsFile(one, ""), `"debian"`, `"`+c.family+`"`, 1)).Packages
		for _, name := range strings.Fields(c.kept) {
			if p.Lacks(name, p.Kinds) {
				t.Errorf("%s: %s is said to be gone", c.family, name)
			}
		}
		for _, name := range strings.Fields(c.gone) {
			if !p.Lacks(name, p.Kinds) {
				t.Errorf("%s: %s can be there: %+v", c.family, name, p)
			}
		}
	}

	real := vulsRead(t, "server", fixture(t, "vuls-server.json"))
	for _, f := range real.Findings {
		if f.Where != "" && f.Package == "" {
			continue
		}
		if !real.Packages.Has(f.Package, f.Installed) {
			t.Errorf("%s: %s %s is not in the list", f.CVE, f.Package, f.Installed)
		}
	}
}

func TestVulsLibraries(t *testing.T) {
	lock := func(path, libs string) string {
		return `{"Type":"npm","Libs":[` + libs + `],"path":"` + path + `"}`
	}
	const lodash, minimist = `{"Name":"lodash","Version":"4.17.15"}`, `{"Name":"minimist","Version":"1.2.0"}`
	file := func(list ...string) string { return vulsFile("", `,"libraries":[`+strings.Join(list, ",")+`]`) }
	before := vulsRead(t, "both", file(lock("/a/package-lock.json", lodash), lock("/b/package-lock.json", minimist))).Packages
	if before.Worth != Complete || len(before.Kinds) != 3 || !before.Has("lodash", "4.17.15") {
		t.Fatalf("%+v", before)
	}
	if p := vulsRead(t, "one unread", file(lock("/a/package-lock.json", lodash))).Packages; p.Lacks("minimist", before.Places("minimist")) {
		t.Error("a lock file that is missing proves that its libraries are gone")
	}
	if p := vulsRead(t, "library gone", file(lock("/a/package-lock.json", ""), lock("/b/package-lock.json", minimist))).Packages; !p.Lacks("lodash", before.Places("lodash")) || p.Lacks("minimist", before.Places("minimist")) {
		t.Errorf("%+v", p)
	}
	var many []string
	for i := range 200 {
		many = append(many, lock(fmt.Sprintf("/%d/package-lock.json", i), lodash))
	}
	for what, list := range map[string][]string{
		"many lock files": many,
		"a long path":     {lock("/"+strings.Repeat("a", 400), lodash)},
		"a pom.xml":       {`{"Type":"pom","Libs":[` + lodash + `],"path":"/a/pom.xml"}`},
		"a jar":           {`{"Type":"jar","Libs":[` + lodash + `],"path":"/a/a.jar"}`},
	} {
		if p := vulsRead(t, what, file(list...)).Packages; p.Worth == Complete || !p.Has("lodash", "4.17.15") {
			t.Errorf("%s: %s", what, p.Worth)
		}
	}
}

func TestVulsListIsWorth(t *testing.T) {
	one := vulsCVE("CVE-2026-0001", vulsBash+`,"cveContents":{"nvd":[{"cvss3Score":7.5}]}`)
	scan := func(set string) string { return `,"config":{"scan":{"servers":{"web-01":{` + set + `}}}}` }
	for _, c := range []struct {
		what, file string
		want       Worth
	}{
		{"all", vulsFile(one, ""), Complete},
		{"a warning about support", vulsFile(one, `,"warnings":["Standard OS support is EOL"]`), Complete},
		{"a filter of CVEs", vulsFile(one, `,"config":{"report":{"cvssScoreOver":7}}`), Complete},
		{"a warning", vulsFile(one, `,"warnings":["Failed to analyze library /srv/x"]`), Unknown},
		{"an error", vulsFile(one, `,"errors":["x"]`), Unknown},
		{"no packages wanted", vulsFile(one, scan(`"scanModules":["lockfile"]`)), Unknown},
		{"fields left out by the scan", vulsFile(one, scan(`"ignoredJSONKeys":["warnings"]`)), Unknown},
		{"fields left out by the report", vulsFile(one, `,"config":{"report":{"servers":{"web-01":{"ignoredJSONKeys":["errors"]}}}}`), Unknown},
		{"vuls server", strings.Replace(vulsFile(one, ""), `"reportedVersion":"v0.43.0"`, `"reportedVersion":""`, 1), Unknown},
		{"another system", strings.Replace(vulsFile(one, ""), `"debian"`, `"freebsd"`, 1), Unknown},
		{"changed from Trivy", vulsFile(one, `,"scannedVia":"trivy"`), Unknown},
	} {
		if p := vulsRead(t, c.what, c.file).Packages; p == nil || p.Worth != c.want || !p.Has("bash", "5.1-2") {
			t.Errorf("%s: %+v", c.what, p)
		}
	}
	if p := vulsRead(t, "device", `{"jsonVersion":4,"serverName":"router","family":"pseudo","reportedAt":"2026-12-20T11:00:00Z","reportedVersion":"v0.43.0","scannedCves":{`+vulsCVE("CVE-2026-0001", `,"cpeURIs":["cpe:/o:maker:router:1.0"]`)+`}}`); p.Packages != nil || p.Findings[0].Package != "" || p.Findings[0].Where != "cpe:/o:maker:router:1.0" {
		t.Errorf("a device: %+v", p)
	}
}

func TestVulsIgnoredAndMethod(t *testing.T) {
	cves := vulsCVE("CVE-2026-0001", vulsBash) + "," + vulsCVE("CVE-2026-0002", `,"affectedPackages":[{"name":"perl"}]`)
	report := func(set string) string { return `,"config":{"report":{"servers":{"web-01":{` + set + `}}}}` }
	for _, c := range []struct{ what, file, want string }{
		{"nothing", vulsFile(cves, ""), "[]"},
		{"found and ignored", vulsFile(cves, report(`"ignoreCves":["CVE-2026-0001","CVE-2026-0009"]`)), "[CVE-2026-0001]"},
		{"a package", vulsFile(cves, report(`"ignorePkgsRegexp":["^perl"]`)), "[CVE-2026-0002]"},
		{"already taken out of the file", vulsFile(cves, report(`"ignoreCves":["CVE-2026-0009","CVE-2026-0008"]`)), "[CVE-2026-0008 CVE-2026-0009]"},
	} {
		if got := fmt.Sprint(vulsRead(t, c.what, c.file).Ignored); got != c.want {
			t.Errorf("%s: %s", c.what, got)
		}
	}

	scan := func(set string) string { return `,"config":{"scan":{"servers":{"web-01":{` + set + `}}}}` }
	if m := vulsRead(t, "", vulsFile(cves, "")).Method; m != "" {
		t.Error("a method that the file does not name:", m)
	}
	known := map[string]string{}
	for _, more := range []string{
		`,"scanMode":"fast mode"`, `,"scanMode":"deep mode"`,
		scan(`"cpeNames":["cpe:/a:x:y:1"]`), scan(`"cpeNames":["cpe:/a:x:y:2"]`), scan(`"lockfiles":["/a"]`), scan(`"findLock":true`),
		scan(`"scanModules":["ospkg"]`), scan(`"containers":{"shop":{"cpes":["cpe:/a:x:y:1"]}}`),
		`,"config":{"report":{"confidenceScoreOver":20}}`, `,"config":{"report":{"ignoreUnfixed":true}}`, report(`"ignorePkgsRegexp":["^x"]`),
	} {
		m := vulsRead(t, more, vulsFile(cves, more)).Method
		if known[m] != "" || m == "" {
			t.Errorf("%s has the method of %q", more, known[m])
		}
		known[m] = more
	}
	a := vulsRead(t, "", vulsFile(cves, scan(`"cpeNames":["cpe:/a:x:y:1","cpe:/a:x:y:2"],"host":"192.0.2.1"`))).Method
	if b := vulsRead(t, "", vulsFile(cves, scan(`"host":"192.0.2.2","cpeNames":["cpe:/a:x:y:2","cpe:/a:x:y:1"]`))).Method; a != b {
		t.Error("the order or the address changes the method")
	}
}

func TestVulsTwice(t *testing.T) {
	const unsure = `:{"confidences":[{"score":10}],"affectedPackages":[{"name":"bash"}]}`
	const sure = `:{"confidences":[{"score":100}],"affectedPackages":[{"name":"bash"},{"name":"perl"}]}`
	const ignore = `,"config":{"report":{"servers":{"web-01":{"ignorePkgsRegexp":["^perl"]}}}}`
	for _, cves := range []string{`"CVE-2026-0001"` + unsure + `,"cve-2026-0001"` + sure, `"CVE-2026-0001"` + sure + `,"cve-2026-0001"` + unsure} {
		for _, more := range []string{"", ignore} {
			list, err := parse(vulsFile(cves, more))
			if err != nil || len(list) != 1 || len(list[0].Findings) != 2 {
				t.Error(cves, more, list, err)
				continue
			}
			for _, f := range list[0].Findings {
				if strings.Contains(f.Description, "Uncertain") {
					t.Error("one entry is sure:", cves, f.Description)
				}
			}
		}
	}
}

func TestVulsWrittenAgain(t *testing.T) {
	cve := vulsCVE("CVE-2026-0001", vulsBash+`,"cveContents":{"nvd":[{"cvss3Score":9.8,"cweIDs":["CWE-79","NVD-CWE-noinfo"]}]}`)
	for _, c := range []struct {
		what, cves, more string
		partial          bool
	}{
		{"all", cve, `,"cweDict":{"79":{"en":{}}}`, false},
		{"no list", cve, "", false},
		{"one is gone", cve, `,"cweDict":{"79":{},"20":{}}`, true},
		{"all are gone", "", `,"cweDict":{"79":{}}`, true},
		{"written with a low confidence", vulsCVE("CVE-2026-0002", `,"confidences":[{"score":10}],"cveContents":{"nvd":[{"cweIDs":["CWE-79"]}]}`), `,"cweDict":{"79":{}}`, false},
	} {
		list, err := parse(vulsFile(c.cves, c.more))
		if err != nil || len(list) != 1 || strings.Contains(list[0].Partial, "more CVEs than this file") != c.partial {
			t.Error(c.what, list, err)
			continue
		}
		if p := list[0].Packages; p.Worth != Complete || !p.Has("perl", "5.32") {
			t.Errorf("%s: %+v", c.what, p)
		}
	}
}

func TestVulsLocalhost(t *testing.T) {
	for _, name := range []string{"localhost", "LocalHost", "localhost.localdomain", "127.0.0.1", "::1"} {
		for _, more := range []string{"", `,"container":{"containerID":"1","name":"shop"}`, `,"ipv4Addrs":["192.0.2.1"]`} {
			list, err := parse(strings.ReplaceAll(vulsFile("", more), "web-01", name))
			if err != nil || len(list) != 1 || list[0].Asset.Name != "" || (list[0].Asset.Address != "") != strings.Contains(more, "ipv4") {
				t.Error(name, more, list, err)
			}
		}
	}
}

// A file can have thousands of documents, so all of them together have the work of one for the patterns.
func TestVulsPatternsOfAllDocuments(t *testing.T) {
	b := newBuilder()
	i := &vulsIgnored{patterns: []string{"^(a?){500}b"}}
	name := strings.Repeat("a", shortText)
	runs := 0
	for ; b.steps <= vulsSteps && runs < 10_000; runs++ {
		i.matcher(b)(name + fmt.Sprint(runs))
		if b.parts > vulsPatterns {
			break
		}
	}
	if runs == 0 || runs == 10_000 {
		t.Fatal("the documents do not share the work:", runs, b.parts, b.steps)
	}
	parts, steps := b.parts, b.steps
	if i.matcher(b)(name) || b.parts != parts || b.steps != steps {
		t.Error("more work after the limit:", b.parts-parts, b.steps-steps)
	}
}
