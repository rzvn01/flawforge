package assets

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestEvidence(t *testing.T) {
	good := report.Look{Host: "answered", Finished: "yes", Rights: []string{"ssh"}, RightsKnown: true, Machine: []string{"mac:1", "os:linux"}, Feed: "2026"}
	net := func(change func(*View)) *View {
		v := &View{At: start, Scanner: "Nessus", Method: "task a", Look: good, Name: "db", Address: "10.0.0.1", OS: "Debian 12"}
		if change != nil {
			change(v)
		}
		return v
	}
	img := func(change func(*View)) *View {
		v := &View{At: start, Scanner: "Trivy", Builds: []string{"@sha256:a"}, Platform: "amd64"}
		if change != nil {
			change(v)
		}
		return v
	}
	const yes, no, unknown = triage.Yes, triage.No, triage.Unknown
	for _, c := range []struct {
		what         string
		now, before  *View
		thing, build triage.Sameness
		not          string
	}{
		{"the same look", net(nil), net(nil), yes, unknown, ""},
		{"nobody knows how it was before", net(nil), nil, unknown, unknown, triage.WhyUnproven},
		{"another task", net(func(v *View) { v.Method = "task b" }), net(nil), yes, unknown, triage.WhyMethod},
		{"no method", net(func(v *View) { v.Method = "" }), net(func(v *View) { v.Method = "" }), yes, unknown, triage.WhyMethod},
		{"it did not answer", net(func(v *View) { v.Not = triage.WhyNotLooked }), net(nil), yes, unknown, triage.WhyNotLooked},
		{"the file does not say", net(func(v *View) { v.Look.Finished = "" }), net(nil), yes, unknown, triage.WhyNotLooked},
		{"no sign-in", net(func(v *View) { v.NoSignIn = "no" }), net(nil), yes, unknown, triage.WhyRights},
		{"fewer rights", net(func(v *View) { v.Look.Rights = nil }), net(nil), yes, unknown, triage.WhyRights},
		{"the account may do less", net(func(v *View) { v.Look.Limited = "no sudo" }), net(nil), yes, unknown, triage.WhyRights},
		{"as limited as before", net(func(v *View) { v.Look.Limited = "no sudo" }), net(func(v *View) { v.Look.Limited = "no sudo" }), yes, unknown, ""},
		{"older checks", net(func(v *View) { v.Look.Feed = "2025" }), net(nil), yes, unknown, triage.WhyMethod},
		{"another card", net(func(v *View) { v.Look.Machine = []string{"mac:2"} }), net(nil), no, unknown, ""},
		{"another system", net(func(v *View) { v.OS, v.Look.Machine = "Microsoft Windows 11", nil }), net(nil), no, unknown, ""},
		{"another address, the same card", net(func(v *View) { v.Address = "10.0.0.2" }), net(nil), yes, unknown, ""},
		{"another address, the ID alone", net(func(v *View) { v.Address, v.Own, v.Look.Machine = "10.0.0.2", "id", nil }), net(func(v *View) { v.Own = "id" }), no, unknown, ""},
		{"another name at the address", net(func(v *View) { v.Name, v.Look.Machine = "x", nil }), net(nil), unknown, unknown, ""},
		{"its name without the domain", net(func(v *View) { v.Name, v.Look.Machine = "db.example.org", nil }), net(func(v *View) { v.Look.Machine = nil }), yes, unknown, ""},
		{"the address as a name, and then a name", net(func(v *View) { v.Look.Machine = nil }), net(func(v *View) { v.Name, v.Look.Machine = "10.0.0.1", nil }), unknown, unknown, ""},
		{"the same image", img(nil), img(nil), yes, yes, ""},
		{"another build", img(func(v *View) { v.Builds = []string{"@sha256:b"} }), img(nil), yes, no, ""},
		{"no digest", img(func(v *View) { v.Builds = []string{report.NoBuild} }), img(nil), yes, unknown, ""},
		{"another platform", img(func(v *View) { v.Builds, v.Platform = []string{"@sha256:b"}, "arm64" }), img(nil), no, unknown, ""},
	} {
		e := evidence(c.now, c.before, nil)
		if e.Thing != c.thing || e.Build != c.build || e.NotLooked != c.not || e.Looked != (c.not == "") {
			t.Errorf("%s: thing %d build %d looked %v %q", c.what, e.Thing, e.Build, e.Looked, e.NotLooked)
		}
	}
}

// The packages of a report are stored for later, and never mixed up with those of another one.
func TestStoredPackages(t *testing.T) {
	b := newBench(t)
	r := parsed(t, trivyFile("container_image", "web:1", "sha256:a", "amd64", map[string]string{"curl": "8", "zlib": "1.2"}, flaws5[2:3], nil))
	b.take(r)
	a := b.set.all[0]
	list := b.last.lists[a.ID]
	if a.View == nil || list == nil || list.Name != a.View.List || a.View.Worth != report.Complete || fmt.Sprint(a.View.Kinds) != "[debian]" {
		t.Fatalf("%+v %+v", a.View, list)
	}
	p, err := Packages(list.Data)
	if err != nil || !p.Has("curl", "8") || p.Worth != report.Complete || p.Lacks("curl", nil) || !p.Lacks("bash", []string{"debian"}) {
		t.Errorf("%+v %v", p, err)
	}
	c := b.set.Change()
	if m := c.missing(a, c.index(a), "CVE-2026-0003"); len(m.Packages) != 1 || fmt.Sprintf("%+v", m.Packages[0]) != "{Name:zlib Version:1.2 Fixed: Branch:false Beside:[]}" || m.More || fmt.Sprint(placesOf(p, m)) != "[debian]" {
		t.Errorf("%+v", m)
	}
	later := &View{At: start.Add(time.Hour), Scanner: "Trivy", Builds: []string{"sha256:b"}}
	p.Versions["zlib"] = []string{"1.3"}
	if got := triage.Judge(c.missing(a, c.index(a), "CVE-2026-0003"), evidence(later, a.View, p)); got.Word != triage.FateNewVersion {
		t.Errorf("a new build with a higher version, and no fixed version is known: %+v", got)
	}
	if p, err := Packages(nil); p != nil || err != nil {
		t.Error(p, err)
	}
}

// A check that the scanner has withdrawn finds nothing either. Only the same checks, or somebody else who is still found
// to have it, show that it was looked for.
func TestWithdrawnChecks(t *testing.T) {
	scan := func(b *bench, name, address, feed string, cves ...string) Result {
		r := host("greenbone", name, address, "", cves...)
		r.Look.Feed = feed
		return b.take(r)
	}
	b := newBench(t)
	scan(b, "a", "10.0.0.1", "20260101", "CVE-2026-1", "CVE-2026-2")
	scan(b, "b", "10.0.0.2", "20260101", "CVE-2026-1")
	if got := scan(b, "a", "10.0.0.1", "20260102"); got.Kept != 2 || len(b.last.Fixed) != 0 || b.set.all[0].Lost["CVE-2026-1"].Why != triage.WhyCheck {
		t.Errorf("newer checks: %+v", got)
	}
	scan(b, "b", "10.0.0.2", "20260102", "CVE-2026-1")
	if got := scan(b, "a", "10.0.0.1", "20260102"); got.Kept != 1 || len(b.last.Fixed) != 1 || b.last.Fixed[0].CVE != "CVE-2026-1" {
		t.Errorf("found on another host: %+v", got)
	}
}

// The CVE is found on another host, but by the check for another system. The one that had found it here can have been
// withdrawn. When two had found it, both have to be there still.
func TestAnotherCheckOfTheSameCVE(t *testing.T) {
	scan := func(b *bench, name, address, feed string, checks ...string) Result {
		r := host("nessus", name, address, "")
		r.Look.Feed = feed
		for i, check := range checks {
			r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-1", Package: fmt.Sprint("p", i), Severity: "High", Check: check})
		}
		return b.take(r)
	}
	for _, c := range []struct {
		what        string
		here, there string
		fixed       int
	}{
		{"the same check", "1", "1", 1},
		{"another check", "1", "2", 0},
		{"one of two", "1, 2", "1", 0},
		{"both", "1, 2", "2, 1", 1},
		{"it is not known which", "", "1", 0},
		{"nobody knows which one there", "1", "", 0},
		{"neither is known", "", "", 0},
		{"one of two has no ID", "1, ?", "1, ?", 0},
	} {
		b := newBench(t)
		scan(b, "a", "10.0.0.1", "20260101", c.here)
		scan(b, "b", "10.0.0.2", "20260102", c.there)
		scan(b, "a", "10.0.0.1", "20260102")
		scan(b, "a", "10.0.0.1", "20260102") // what is remembered about it is still there for the second one
		n := len(b.last.Fixed)
		if c.fixed == 1 {
			n = 1 - b.set.all[0].Kept
		}
		if n != c.fixed || b.set.all[0].Kept != 1-c.fixed {
			t.Errorf("%s: %d fixed, %d kept", c.what, n, b.set.all[0].Kept)
		}
	}
	// It survives being stored.
	var x checks
	x.note("1, 2", "CVE-2026-1")
	x.note("1", "CVE-2026-2")
	data, err := json.Marshal(x)
	var y checks
	if err != nil || json.Unmarshal(data, &y) != nil || fmt.Sprint(y) != fmt.Sprint(x) || len(y.byCVE()["CVE-2026-1"]) != 2 {
		t.Errorf("%s %v", data, y)
	}
}

// The pages say who has lost a finding, unless another scanner still has it.
func TestLosses(t *testing.T) {
	b := newBench(t)
	b.take(host("greenbone", "a", "10.0.0.1", "", "CVE-2026-1", "CVE-2026-2"))
	b.take(host("nessus", "a", "10.0.0.1", "", "CVE-2026-2"))
	r := host("greenbone", "a", "10.0.0.1", "")
	r.NoSignIn, r.Method = "no", "another task"
	b.take(r)
	inv := b.set.Inventory(nil, func(_, _, own string) string { return own })
	b.set.FindLost(inv)
	at := func(cve string) *triage.Loss { return inv.Lost(inv.Finding(inv.CVE(cve), inv.Host("host:a"))) }
	if l := at("CVE-2026-1"); l == nil || l.By != "Greenbone" || l.Why != triage.WhyMethod || l.Since.IsZero() || !inv.HasLost(inv.CVE("CVE-2026-1")) {
		t.Error(l)
	}
	if l := at("CVE-2026-2"); l != nil || inv.HasLost(inv.CVE("CVE-2026-2")) {
		t.Error("Nessus has it:", l)
	}
}

// What nobody finds for long, although complete scans look for it, may leave. It is never fixed, and what matters most
// never leaves like this.
func TestQuietDays(t *testing.T) {
	const critical, exploited, usual = "CVE-2026-1", "CVE-2026-2", "CVE-2026-3"
	run := func(days int, every time.Duration, scans int) (*bench, []triage.Change) {
		b := newBench(t)
		r := host("nessus", "a", "10.0.0.1", "", exploited, usual)
		r.Findings = append(r.Findings, report.Finding{CVE: critical, Severity: "Critical"})
		r.Look.Feed = "1"
		b.take(r)
		var left []triage.Change
		for range scans {
			next := host("nessus", "a", "10.0.0.1", "")
			next.Look.Feed = "2" // nobody knows whether it still has the checks
			h := b.handed()
			h.Calm = &triage.Quiet{Days: days, Exploited: func(cve string) bool { return cve == exploited }}
			b.now = b.now.Add(every - 24*time.Hour)
			if _, err := b.try(next, h); err != nil {
				t.Fatal(err)
			}
			left = append(left, b.last.Left...)
			if len(b.last.Fixed) > 0 {
				t.Fatal("fixed without a proof", b.last.Fixed)
			}
		}
		return b, left
	}
	b, left := run(30, 8*24*time.Hour, 6)
	if len(left) != 1 || left[0].CVE != usual || left[0].Why != triage.WhyQuiet || left[0].Proof.Scans < 3 || b.set.all[0].Kept != 2 {
		t.Errorf("%+v, %d kept", left, b.set.all[0].Kept)
	}
	for what, c := range map[string][3]int{"too early": {30, 8, 3}, "only two scans": {30, 40, 2}, "switched off": {0, 8, 12}} {
		if _, left := run(c[0], time.Duration(c[1])*24*time.Hour, c[2]); len(left) != 0 {
			t.Errorf("%s: %+v", what, left)
		}
	}
}

// What had the flaw and is listed again in the same version is still there, however long the scanner says nothing about it.
func TestQuietDaysWhileTheVersionIsStillThere(t *testing.T) {
	const cve = "CVE-2026-3"
	for _, listed := range []bool{true, false} {
		b := newBench(t)
		scan := func(cves ...string) report.Report {
			r := host("nessus", "a", "10.0.0.1", "", append(cves, "CVE-2026-1", "CVE-2026-2")...)
			for i := range r.Findings {
				r.Findings[i].Installed = "1.0"
				if r.Findings[i].CVE != cve {
					r.Findings[i].Package = "another" // or they would show that this one is still there
				}
			}
			if listed {
				r.Packages = &report.Packages{Worth: report.Complete, Versions: map[string][]string{"p": {"1.0"}}}
			}
			return r
		}
		b.take(scan(cve))
		left, out := 0, []triage.Change(nil)
		for range 6 {
			next, h := scan(), b.handed()
			next.Look.Feed = "2"
			h.Calm = &triage.Quiet{Days: 30, Exploited: func(string) bool { return false }}
			b.now = b.now.Add(7 * 24 * time.Hour)
			if _, err := b.try(next, h); err != nil {
				t.Fatal(err)
			}
			left += len(b.last.Left) + len(b.last.Fixed)
			out = append(append(out, b.last.Left...), b.last.Fixed...)
		}
		if gone := left > 0; gone == listed {
			t.Errorf("listed again: %v, left: %v, %+v, for %+v", listed, gone, b.set.all[0].Lost[cve], out)
		}
	}
}

// A person has joined hosts with several network cards, for which the scanners name other addresses. Such a join closes
// nothing, whatever the other one says, and both addresses can be seen.
func TestJoinedByNameClosesNothing(t *testing.T) {
	b := newBench(t, agent("001", "web", "10.0.0.1", "active")) // CVE-2026-1 is known in Wazuh
	b.take(host("nessus", "web", "10.0.0.2", "", "CVE-2026-2", "CVE-2026-3"))
	b.join(0, "001@web")
	b.take(host("greenbone", "web", "10.9.9.9", ""))
	b.join(1, "001@web")
	for _, cves := range [][]string{nil, {"CVE-2026-9"}, nil} {
		r := host("greenbone", "web", "10.9.9.9", "", cves...)
		r.Packages = &report.Packages{Worth: report.Complete}
		if got := b.take(r); got.Host != "001@web" {
			t.Fatal("not joined:", got)
		}
		for _, x := range append(b.last.Fixed, b.last.Left...) {
			if x.CVE != "CVE-2026-9" {
				t.Error("closed what another scanner has reported:", x)
			}
		}
		if has(b, "001@web") != "1 2 3" && has(b, "001@web") != "1 2 3 9" {
			t.Error(has(b, "001@web"))
		}
	}
	addresses := map[string]bool{}
	for _, s := range describe(b.wazuh, b.set.all, scanners(b.set.all), groupOf).Also.Reports {
		addresses[s.Address] = true
	}
	if !addresses["10.0.0.2"] || !addresses["10.9.9.9"] {
		t.Error(addresses)
	}
}

// What went with too much else stays until something proves the repair, most of it is back, or somebody says that nothing
// was left out. That a little of it comes back, or that a report between them could not tell, changes nothing.
func TestTooMuchGoneStaysDoubtful(t *testing.T) {
	img := func(id string, numbers ...int) report.Report {
		var shown []flaw
		for _, n := range numbers {
			shown = append(shown, flaw{cve: fmt.Sprintf("CVE-2026-%04d", n), pkg: fmt.Sprintf("p%d", n), version: "1", severity: "HIGH"})
		}
		return parsed(t, trivyFile("container_image", "web:1", id, "amd64", nil, shown, nil))
	}
	all := []int{1, 2, 3, 4, 5, 6, 7, 8}
	for _, c := range []struct {
		what     string
		reports  []report.Report
		complete bool // the last one
		open     string
		left     int
	}{
		{"one of eight comes back", []report.Report{img("sha256:b", 8), img("sha256:c", 2, 8)}, false, "0001 0002 0003 0004 0005 0006 0007 0008", 0},
		{"one after the other", []report.Report{img("sha256:b", 8), img("sha256:c", 2, 8), img("sha256:d", 2, 3, 8)}, false, "0001 0002 0003 0004 0005 0006 0007 0008", 0},
		{"the same build in between", []report.Report{img("sha256:b", 8), img("sha256:b", 8), img("sha256:c", 2, 8)}, false, "0001 0002 0003 0004 0005 0006 0007 0008", 0},
		{"it went from the same build", []report.Report{img("sha256:a", 8), img("sha256:c", 2, 8)}, false, "0001 0002 0003 0004 0005 0006 0007 0008", 0},
		{"most of it is back", []report.Report{img("sha256:b", 8), img("sha256:c", 2, 3, 4, 5, 8)}, false, "0002 0003 0004 0005 0008", 3},
		{"someone says that nothing was left out", []report.Report{img("sha256:b", 8), img("sha256:c", 2, 8)}, true, "0002 0008", 6},
	} {
		b := newBench(t)
		b.take(img("sha256:a", all...))
		for i, r := range c.reports {
			h := b.handed()
			h.Complete = c.complete && i == len(c.reports)-1
			if _, err := b.try(r, h); err != nil {
				t.Fatal(err)
			}
			if len(b.last.Fixed) > 0 {
				t.Errorf("%s: fixed without a proof: %+v", c.what, b.last.Fixed)
			}
		}
		if got := has(b, "image:web:1"); got != c.open || len(b.last.Left) != c.left {
			t.Errorf("%s: open %s, left %d", c.what, got, len(b.last.Left))
		}
	}
}

// A filter takes a whole sort at once, whatever the scanner is called. That is asked about and not taken as gone with the
// new version.
func TestAFilterOfAnyScanner(t *testing.T) {
	for scanner, option := range map[string]string{"trivy": "--ignore-unfixed", "grype": "--only-fixed", "cyclonedx": "a filter"} {
		first, second := image(scanner, "web:1"), image(scanner, "web:1")
		first.Asset.ID, second.Asset.ID = "sha256:a", "sha256:b"
		for i := range 90 {
			f := report.Finding{CVE: fmt.Sprintf("CVE-2026-%d", 1000+i), Package: fmt.Sprint("p", i), Installed: "1", Severity: "High"}
			if i >= 30 {
				f.Fixed = "2"
				second.Findings = append(second.Findings, f)
			}
			first.Findings = append(first.Findings, f)
		}
		b := newBench(t)
		b.take(first)
		got := b.take(second)
		if got.Kept != 30 || got.Gone != 0 || !strings.Contains(got.Partial, option) || b.set.all[0].Lost["CVE-2026-1000"].Why != triage.WhyShrunk {
			t.Errorf("%s: %+v", scanner, got)
		}
	}
}

// The list names a package without its version, and the tag has no digest. That proves nothing, and what is open must not
// leave. In the second case another version in use has the package as before.
func TestAnOpenFindingNeverLeaves(t *testing.T) {
	fix := "3.0.9, 3.1.1"
	file := func(tag, list string, numbers ...int) report.Report {
		var v []string
		for _, i := range numbers {
			v = append(v, fmt.Sprintf(`{"VulnerabilityID":"CVE-2026-%d","PkgName":"openssl","InstalledVersion":"3.0.%d","FixedVersion":"%s","Severity":"HIGH"}`, 1000+i, i, fix))
		}
		return parsed(t, `{"SchemaVersion":2,"ArtifactName":"shop:`+tag+`","ArtifactType":"container_image","Metadata":{"OS":{"Family":"debian","Name":"12"},"RepoTags":["shop:`+tag+`"]},"Results":[{"Target":"s","Class":"os-pkgs","Type":"debian","Packages":[`+list+`],"Vulnerabilities":[`+strings.Join(v, ",")+`]}]}`)
	}
	var all []int
	for i := range 35 {
		all = append(all, i)
	}
	b := newBench(t)
	b.take(file("1", `{"Name":"openssl"}`, all...))
	if got := b.take(file("1", `{"Name":"openssl"}`, all[:5]...)); got.Kept != 30 || got.Gone != 0 || len(b.last.Fixed)+len(b.last.Left) != 0 {
		t.Errorf("%+v, %d fixed, %d left", got, len(b.last.Fixed), len(b.last.Left))
	}

	// Tag 1 has the package in the old version, and its scan leaves the flaw out. Tag 2 is repaired.
	b, fix = newBench(t), "3.0.9"
	stored := map[string][]byte{}
	take := func(list ...report.Report) {
		c, h := b.set.Change(), b.handed()
		b.now = b.now.Add(24 * time.Hour)
		h.Now, h.Complete, h.Texts = b.now, true, func(id string) ([]byte, error) { return stored[id], nil }
		for i := range list {
			if _, err := c.Take(&list[i], h); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Settle(); err != nil {
			t.Fatal(err)
		}
		b.save(c)
		for id, data := range c.texts {
			stored[id] = data
		}
	}
	at := func(r report.Report, build string) report.Report { r.Asset.ID = build; return r }
	const old, repaired = `{"Name":"openssl","Version":"3.0.7"},{"Name":"openssl","Version":"1.1.1"}`, `{"Name":"openssl","Version":"3.0.9"}`
	take(at(file("1", old), "sha256:a"), at(file("1-alpine", old, 7), "sha256:b"))
	take(at(file("1-alpine", repaired), "sha256:c"))
	one := func() *Asset {
		return b.set.all[slices.IndexFunc(b.set.all, func(a *Asset) bool { return a.Name == "shop:1" })]
	}
	first := one()
	if len(b.last.Fixed)+len(b.last.Left) != 0 || first.Kept != 1 || first.Findings != 1 || first.Lost["CVE-2026-1007"] == nil || first.Lost["CVE-2026-1007"].Why != triage.WhyStill || len(stored[first.ID]) == 0 {
		t.Errorf("%d fixed, %d left, kept %d, %+v", len(b.last.Fixed), len(b.last.Left), first.Kept, first.Lost)
	}
	if at := first.Lost["CVE-2026-1007"]; fmt.Sprint(at.Places) != "[debian]" || fmt.Sprint(at.Beside) != "map[openssl:[1.1.1]]" {
		t.Errorf("where it stays: %+v", at)
	}
	take(at(file("1", old), "sha256:a")) // scanned again, it stays
	if len(b.last.Fixed)+len(b.last.Left) != 0 || one().Kept != 1 {
		t.Errorf("again: %d fixed, %d left, kept %d", len(b.last.Fixed), len(b.last.Left), one().Kept)
	}
	take(at(file("1", repaired), "sha256:d"))
	if len(b.last.Fixed) != 1 || one().Kept != 0 {
		t.Errorf("repaired there too: %d fixed, kept %d", len(b.last.Fixed), one().Kept)
	}
}

// The same name at two addresses can be two machines, so a rule for the system or group of one is not for the other, also
// when an earlier version or a person has joined them.
func TestJoinedByNameAndRules(t *testing.T) {
	for _, c := range []struct {
		what, address, os string
		matches           bool
	}{
		{"another address, another system", "10.9.9.9", "Lab OS", false},
		{"another address, the same system", "10.9.9.9", "Debian 12", true},
		{"the same address", "10.0.0.2", "Lab OS", true},
	} {
		b := newBench(t)
		one := host("nessus", "web", "10.0.0.2", "", "CVE-2026-2")
		one.Asset.OS = "Debian 12"
		two := host("greenbone", "web", c.address, "", "CVE-2026-3")
		two.Asset.OS = c.os
		b.take(one)
		b.take(two)
		if b.set.all[0].Host != b.set.all[1].Host {
			b.join(1, b.set.all[0].Host)
		}
		h := describe(nil, b.set.all, scanners(b.set.all), groupOf)
		if len(b.set.all) != 2 || b.set.all[0].Host != b.set.all[1].Host {
			t.Fatal(c.what, "not joined")
		}
		if triage.Matches(&h, "os", "Debian 12") != c.matches || triage.Matches(&h, "os", c.os) != c.matches {
			t.Errorf("%s: %+v", c.what, h.Also)
		}
	}
}

// Another host shows the ID of a scanner that belongs to one which has not been scanned for long. That is no repair.
func TestTheSameAgentAtAnotherAddress(t *testing.T) {
	scan := func(address string, cves ...string) report.Report {
		r := host("nessus", "pc", address, "uuid", cves...)
		r.Look.Machine = []string{"agent:uuid"}
		return r
	}
	b := newBench(t)
	b.take(scan("10.0.0.1", "CVE-2026-1"))
	b.now = b.now.Add(40 * 24 * time.Hour)
	b.take(scan("10.0.0.2"))
	if len(b.last.Fixed) != 0 || len(b.last.Left) != 1 || b.last.Left[0].Why != triage.WhyMachine {
		t.Errorf("fixed %+v, left %+v", b.last.Fixed, b.last.Left)
	}
	b = newBench(t) // a critical one stays until somebody says so
	grave := scan("10.0.0.1", "CVE-2026-1")
	grave.Findings[0].Severity = "Critical"
	b.take(grave)
	b.now = b.now.Add(40 * 24 * time.Hour)
	b.take(scan("10.0.0.2"))
	if len(b.last.Fixed)+len(b.last.Left) != 0 || b.set.all[0].Kept != 1 {
		t.Errorf("critical: fixed %+v, left %+v", b.last.Fixed, b.last.Left)
	}
	b = newBench(t)
	b.take(scan("10.0.0.1", "CVE-2026-1"))
	b.take(scan("10.0.0.1"))
	if len(b.last.Fixed) != 1 {
		t.Error("at the same address it is a repair")
	}
}

// A later build for the same release of a distribution is a new version, although nobody says that it repairs the flaw.
// What is important stays open on a host until a person closes it, and says from which version to which it went.
func TestALaterBuildOfADistribution(t *testing.T) {
	scan := func(kind, build, version, severity string) report.Report {
		r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: kind, Name: "web", ID: build}, Packages: &report.Packages{Worth: report.Complete}}
		r.Packages.Put("redhat", "kernel", version)
		r.Packages.Put("redhat", "zlib", "1.2-1.el9")
		r.Findings = []report.Finding{{CVE: "CVE-2026-2", Package: "zlib", Installed: "1.2-1.el9", Severity: "Low"}} // or else all would be gone at once
		if severity != "" {
			r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-1", Package: "kernel", Installed: version, Severity: severity})
		}
		return r
	}
	const old, later, other = "5.14.0-687.54.1.el9_8", "5.14.0-687.65.1.el9_8", "5.14.0-700.1.el10_1"
	for _, c := range []struct {
		what, kind, version, severity string
		calm                          *triage.Quiet
		left                          bool
		why                           string
	}{
		{"a host", Host, later, "High", nil, true, triage.WhyNewVersion},
		{"critical", Host, later, "Critical", nil, false, triage.WhyUpdated},
		{"exploited", Host, later, "High", &triage.Quiet{Exploited: func(string) bool { return true }}, false, triage.WhyUpdated},
		{"no one knows what is exploited", Host, later, "High", &triage.Quiet{}, false, triage.WhyUpdated},
		{"not exploited", Host, later, "High", &triage.Quiet{Exploited: func(string) bool { return false }}, true, triage.WhyNewVersion},
		{"for another release", Host, other, "High", nil, false, triage.WhyUnclear},
		{"a new build of an image", Image, later, "Critical", nil, true, triage.WhyNewVersion}, // the low one shows that nothing was left out
	} {
		b := newBench(t)
		for i, r := range []report.Report{scan(c.kind, "sha256:a", old, c.severity), scan(c.kind, "sha256:b", c.version, "")} {
			if c.kind == Host {
				r.Asset.ID = ""
			}
			h := b.handed()
			h.Calm = c.calm
			if _, err := b.try(r, h); err != nil {
				t.Fatal(c.what, i, err)
			}
		}
		if len(b.last.Fixed) > 0 {
			t.Errorf("%s counts as fixed: %s", c.what, b.last.Fixed[0].Proof)
		}
		a := b.set.all[0]
		switch l := a.Lost["CVE-2026-1"]; {
		case c.left && (len(b.last.Left) != 1 || b.last.Left[0].Why != c.why):
			t.Errorf("%s: left %+v, lost %+v", c.what, b.last.Left, l)
		case !c.left && (l == nil || l.Why != c.why):
			t.Errorf("%s: left %+v, lost %+v", c.what, b.last.Left, l)
		case c.why == triage.WhyUpdated && !strings.Contains(l.Seen, "kernel "+old+" is now "+later):
			t.Errorf("%s: %q", c.what, l.Seen)
		}
	}
}

// A critical finding leaves with a new build of an image only when the report shows that it looked for all it did before.
func TestWhatIsImportantInANewImage(t *testing.T) {
	const all = report.Severities | report.WithoutFix
	type f = report.Finding
	low, critical := f{CVE: "CVE-2026-1001", Package: "a", Installed: "1", Severity: "Low"}, f{CVE: "CVE-2026-1002", Package: "b", Installed: "1", Severity: "Critical"}
	fixable := f{CVE: "CVE-2026-1003", Package: "c", Installed: "1", Fixed: "2", Severity: "High"}
	debian := func(kind string) *report.Packages {
		p := &report.Packages{Worth: report.Complete}
		p.Put(kind, "a", "1")
		p.Put(kind, "c", "1")
		return p
	}
	withB := debian("debian")
	withB.Put("debian", "b", "1")
	updated := debian("debian")
	updated.Put("debian", "b", "2") // nobody has said which version repairs it
	for _, c := range []struct {
		what          string
		before, after report.Report
		from          string // the connection of the first and of the second one
		sure          report.Sorts
		leaves        bool
	}{
		{"handed in, with lists", report.Report{Packages: withB, Findings: []f{low, critical, fixable}}, report.Report{Packages: updated, Findings: []f{low, fixable}}, " ", 0, true},
		{"only what has a fix", report.Report{Packages: withB, Findings: []f{low, critical, fixable}}, report.Report{Packages: updated, Findings: []f{fixable}}, " ", 0, false},
		{"handed in, without lists", report.Report{Findings: []f{low, critical, fixable}}, report.Report{Findings: []f{low, fixable}}, " ", 0, false},
		{"the same connection", report.Report{Findings: []f{low, critical, fixable}}, report.Report{Findings: []f{low, fixable}}, "x x", all, true},
		{"the same one, only what has a fix", report.Report{Findings: []f{low, critical, fixable}}, report.Report{Findings: []f{fixable}}, "x x", 0, false},
		{"another connection", report.Report{Findings: []f{low, critical, fixable}}, report.Report{Findings: []f{low, fixable}}, "x y", all, false},
		{"a scan that broke off", report.Report{Findings: []f{low, critical, fixable}}, report.Report{Partial: "it stopped", Findings: []f{low, fixable}}, "x x", all, false},
	} {
		b := newBench(t)
		from := strings.Split(c.from, " ")
		for i, r := range []report.Report{c.before, c.after} {
			r.Scanner, r.Asset = "trivy", report.Asset{Kind: Image, Name: "web:1", ID: []string{"sha256:a", "sha256:b"}[i]}
			h := b.handed()
			if from[i] != "" {
				h.From, h.Sure = from[i:i+1], c.sure
			}
			if _, err := b.try(r, h); err != nil {
				t.Fatal(c.what, err)
			}
		}
		l := b.set.all[0].Lost[critical.CVE]
		if len(b.last.Fixed) > 0 || (l == nil) != c.leaves || c.leaves != slices.ContainsFunc(b.last.Left, func(x triage.Change) bool { return x.CVE == critical.CVE && x.Why == triage.WhyNewVersion }) {
			t.Errorf("%s: fixed %+v, left %+v, lost %+v", c.what, b.last.Fixed, b.last.Left, l)
		}
	}
}

// A report about a host lists the kernels that are installed. The repaired one does nothing before the host starts again.
func TestAKernelInAReport(t *testing.T) {
	for _, c := range []struct {
		kind, pkg, severity string
		fixed               bool
		left                bool
	}{
		{Host, "kernel-core", "High", false, true}, {Host, "kernel-core", "Critical", false, false}, {Host, "kernel-headers", "Critical", true, false}, {Image, "kernel-core", "Critical", true, false},
	} {
		b := newBench(t)
		for i, version := range []string{"5.14.0-1.el9", "5.14.0-3.el9"} {
			r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: c.kind, Name: "web"}, Packages: &report.Packages{Worth: report.Complete}}
			if c.kind == Image {
				r.Asset.ID = fmt.Sprint("sha256:", i)
			}
			r.Packages.Put("redhat", c.pkg, version)
			r.Packages.Put("redhat", "zlib", "1-1.el9")
			r.Findings = []report.Finding{{CVE: "CVE-2026-2", Package: "zlib", Installed: "1-1.el9", Severity: "Low"}}
			if i == 0 {
				r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-1", Package: c.pkg, Installed: version, Fixed: "5.14.0-2.el9", Severity: c.severity})
			}
			b.take(r)
		}
		l := b.set.all[0].Lost["CVE-2026-1"]
		if (len(b.last.Fixed) == 1) != c.fixed || (len(b.last.Left) == 1) != c.left || (l != nil) != (!c.fixed && !c.left) || l != nil && (l.Why != triage.WhyKernelSeen || l.Seen == "") {
			t.Errorf("%+v: fixed %+v, left %+v, lost %+v", c, b.last.Fixed, b.last.Left, l)
		}
	}
}

// The settings of a connection have changed, and the host does not answer. Nobody has looked at it with the new ones.
func TestOtherSettingsAndNoAnswer(t *testing.T) {
	b := newBench(t)
	take := func(r report.Report, quiet bool) {
		h := b.handed()
		h.From, h.Quiet = []string{"c"}, quiet
		if _, err := b.try(r, h); err != nil {
			t.Fatal(err)
		}
	}
	take(host("greenbone", "web", "10.0.0.1", "", "CVE-2026-1", "CVE-2026-2"), false)
	silent := host("greenbone", "web", "10.0.0.1", "")
	silent.Look.Host, silent.Look.Finished, silent.Partial = "silent", "", "It did not answer"
	take(silent, true)
	if a := b.set.all[0]; a.Kept != 2 || len(b.last.Left)+len(b.last.Fixed) > 0 || !a.Quiet {
		t.Errorf("kept %d, left %+v, fixed %+v, quiet %v", a.Kept, b.last.Left, b.last.Fixed, a.Quiet)
	}
	take(host("greenbone", "web", "10.0.0.1", "", "CVE-2026-1"), false)
	if a := b.set.all[0]; a.Kept != 0 || len(b.last.Fixed) > 0 || len(b.last.Left) != 1 || b.last.Left[0].Why != triage.WhySettings {
		t.Errorf("the first complete one: kept %d, left %+v, fixed %+v", a.Kept, b.last.Left, b.last.Fixed)
	}
}

// Above the limit the packages of a CVE are left out. That the others were repaired says nothing about those.
func TestMorePackagesThanAreKept(t *testing.T) {
	for _, n := range []int{mostPackages - 1, mostPackages + 1} {
		one := image("trivy", "web:1", report.Finding{CVE: "CVE-2026-9999", Package: "stays", Installed: "1-1", Severity: "Low"})
		one.Asset.ID = "sha256:a"
		two := image("trivy", "web:1", one.Findings[0])
		two.Asset.ID = "sha256:b"
		one.Asset.OS, two.Asset.OS = "Debian 12", "Debian 12"
		one.Packages, two.Packages = &report.Packages{Worth: report.Complete}, &report.Packages{Worth: report.Complete}
		one.Packages.Put("debian", "stays", "1-1")
		two.Packages.Put("debian", "stays", "1-1")
		for i := range n {
			name := fmt.Sprint("p", i)
			one.Findings = append(one.Findings, report.Finding{CVE: "CVE-2026-1", Package: name, Installed: "1-1", Fixed: "2-1", Severity: "High"})
			one.Packages.Put("debian", name, "1-1")
			two.Packages.Put("debian", name, "2-1")
		}
		b := newBench(t)
		b.take(one)
		b.take(two)
		if fixed := len(b.last.Fixed) == 1; fixed != (n < mostPackages) {
			t.Errorf("%d packages: fixed %v, %+v", n, fixed, b.last.Left)
		}
	}
}

// A change that begins before midnight and is saved after it. The age and the day belong together, or the first day of what
// left would move.
func TestAChangeOverMidnight(t *testing.T) {
	b := newBench(t)
	one := image("trivy", "web:1", report.Finding{CVE: "CVE-2026-1", Package: "p", Installed: "1", Severity: "Low"}, report.Finding{CVE: "CVE-2026-2", Package: "q", Installed: "1", Severity: "Low"}, report.Finding{CVE: "CVE-2026-3", Package: "r", Installed: "1", Severity: "Low"})
	two := image("trivy", "web:1", one.Findings[1:]...)
	one.Asset.ID, two.Asset.ID = "sha256:a", "sha256:b"
	b.take(one)
	h := b.handed()
	h.Now = time.Date(2026, 12, 20, 23, 59, 59, 0, time.UTC)
	h.Judge = func(c *triage.Change, _ *triage.Host, seen int) { c.Days = int(h.Now.Unix()/86400) - seen }
	c := b.set.Change()
	if _, err := c.Take(&two, h); err != nil {
		t.Fatal(err)
	}
	rows, err := c.Rows(h.Now.Add(2 * time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if rows.Day != "2026-12-20" || len(rows.Left) != 1 {
		t.Errorf("%s %+v", rows.Day, rows.Left)
	}
}
