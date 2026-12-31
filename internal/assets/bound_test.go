package assets

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// site is what people and connections have found: a host with a critical finding and a high one, another host, and an image.
func site(t *testing.T, age int, list bool) *bench {
	b := newBench(t)
	hand := func(r *report.Report) {
		c := b.set.Change()
		if _, err := c.Take(r, calm(b, false)); err != nil {
			t.Fatal(err)
		}
		b.save(c)
	}
	b.now = b.now.AddDate(0, 6, 0)
	hand(scanOf("db-9", "one", "10.0.0.19", b.now.AddDate(0, 0, -age), "CVE-2026-1", "CVE-2026-2"))
	hand(scanOf("other", "two", "10.0.0.20", b.now.AddDate(0, 0, -age), "CVE-2026-3"))
	hand(imageOf("shop:1", "d1", b.now.AddDate(0, 0, -age), list, "1", "CVE-2026-5", "CVE-2026-6"))
	return b
}

// calm is what the server knows: which CVEs are exploited, and after how many days something leaves.
func calm(b *bench, bound bool) *Handed {
	h := b.handed()
	h.Bound, h.Script = bound, bound
	h.Calm = &triage.Quiet{Days: 7, Exploited: func(string) bool { return false }}
	return h
}

func levelOf(cve string) string {
	if n := cve[len(cve)-1] - '0'; n%2 == 1 {
		return "Critical"
	}
	return "High"
}

func scanOf(name, own, address string, at time.Time, cves ...string) *report.Report {
	r := &report.Report{Scanner: "nessus", Scanned: at, Asset: report.Asset{Kind: Host, Name: name, ID: own, Address: address, OS: "Debian 12"}, Look: report.Look{Host: "answered", Finished: "yes", Feed: "1"}}
	for _, cve := range cves {
		r.Findings = append(r.Findings, report.Finding{CVE: cve, Severity: levelOf(cve), Check: "check of " + cve})
	}
	return r
}

func imageOf(name, build string, at time.Time, list bool, version string, cves ...string) *report.Report {
	r := &report.Report{Scanner: "trivy", Scanned: at, Asset: report.Asset{Kind: Image, Name: name, ID: build, OS: "Debian 12", Used: []string{"shop/Deployment/web"}}}
	if list {
		r.Packages = &report.Packages{Worth: report.Complete, Kinds: []string{"deb"}}
		r.Packages.Put("deb", "base", "1")
	}
	for _, cve := range cves {
		r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Installed: version, Fixed: "2", Severity: levelOf(cve)})
		if list {
			r.Packages.Put("deb", "p", version)
		}
	}
	return r
}

// openNow returns the CVEs that are open on some host or in some version of an image.
func openNow(c *Set) map[string]bool {
	out, flaws, images := map[string]bool{}, c.book.all(), map[string]bool{}
	for _, a := range c.all {
		if a.Kind == Image {
			name, _ := report.Repository(a.shownName())
			images[name] = true
			continue
		}
		for cve := range marks(flaws, a) {
			out[cve] = true
		}
	}
	all := families(c.all)
	for name := range images {
		for cve := range inUse(flaws, lineUp(all[name])) {
			out[cve] = true
		}
		for _, v := range lineUp(all[name]) {
			for _, a := range v.assets {
				for cve := range a.Stays {
					out[cve] = true
				}
			}
		}
	}
	return out
}

// Who may not close findings hands in up to four reports, in any order: about other hosts, addresses, builds and tags, old
// and new, with and without a list of packages, and says of them that nothing was left out. No critical finding leaves the
// open ones without a proof.
func TestWhateverIsHandedInWithoutTheRight(t *testing.T) {
	closed, kept := 0, 0
	for seed := range uint64(6000) {
		r := rand.New(rand.NewPCG(seed, 9))
		any := func(list ...string) string { return list[r.IntN(len(list))] }
		b := site(t, []int{1, 40}[r.IntN(2)], r.IntN(2) == 0)
		open, told, critical := openNow(b.set), []string{}, map[string]bool{"CVE-2026-1": true, "CVE-2026-3": true, "CVE-2026-5": true} // said once
		for range 1 + r.IntN(4) {
			b.now = b.now.Add(time.Duration(1+r.IntN(20*24)) * time.Hour)
			h, at := calm(b, true), b.now.Add(-time.Duration([]int{0, 0, 3, 35 * 24}[r.IntN(4)])*time.Hour)
			h.Complete, h.Approval = r.IntN(2) == 0, r.IntN(2) == 0
			var x *report.Report
			some := func(all ...string) []string {
				return slices.DeleteFunc(all, func(string) bool { return r.IntN(4) > 0 })
			}
			list, version := r.IntN(3) == 0, any("1", "2")
			if r.IntN(2) == 0 {
				x = scanOf(any("db-9", "other", "new"), any("one", "two", "three", ""), any("10.0.0.19", "10.0.0.20", "10.0.0.99", ""), at, some("CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-9")...)
				x.Asset.OS, x.Look.Feed = any("Debian 12", "Debian 12", "Windows 11", ""), any("1", "2", "")
				h.Name = any("", "", "db-9", "other")
			} else {
				x = imageOf(any("shop:1", "shop:1", "shop:2", "shop:3"), any("d1", "d2", "d3", ""), at, list, version, some("CVE-2026-5", "CVE-2026-6", "CVE-2026-9")...)
				if r.IntN(3) == 0 {
					x.Asset.Used = nil
				}
				if r.IntN(2) == 0 {
					x.Asset.Built = at.Add(-time.Hour)
				}
			}
			for i := range x.Findings {
				if r.IntN(3) == 0 {
					x.Findings[i].Severity = "Low"
				}
			}
			if r.IntN(4) == 0 {
				x.Ignored = append(some("CVE-2026-1", "CVE-2026-3"), any("CVE-2026-5", "CVE-2026-5 p"))
			}
			told = append(told, fmt.Sprintf("%s %s %q at %q, %s, scanned %s, list %v, %d findings, ?name=%s, complete %v, approval %v, ignored %v", x.Scanner, x.Asset.Name, x.Asset.ID, x.Asset.Address, x.Asset.OS, at.Format(time.DateOnly), x.Packages != nil, len(x.Findings), h.Name, h.Complete, h.Approval, x.Ignored))
			called := []string{}
			for _, f := range x.Findings {
				if f.Severity == "Critical" {
					called = append(called, f.CVE)
				}
			}
			c := b.set.Change()
			if _, err := c.Take(x, h); err != nil { // it can be refused
				continue
			}
			if err := c.Settle(); err != nil {
				t.Fatal(err)
			}
			b.save(c)
			now := openNow(b.set)
			for cve := range open {
				if now[cve] || !critical[cve] {
					kept++
					continue
				}
				closed++
				fixed := slices.ContainsFunc(c.Fixed, func(x triage.Change) bool { return x.CVE == cve && x.Proof != nil })
				ignored := !h.Approval && slices.ContainsFunc(c.Left, func(x triage.Change) bool { return x.CVE == cve && x.Why == triage.WhyIgnored })
				if !fixed && !ignored {
					t.Fatalf("seed %d: %s is not open any more, and nothing shows a repair: left %+v\n%s", seed, cve, c.Left, strings.Join(told, "\n"))
				}
			}
			for _, cve := range called {
				critical[cve] = true
			}
			open = now
		}
	}
	if closed < 100 || kept < 10000 {
		t.Error("nearly nothing happened:", closed, kept)
	}
}

// The answer to an upload names what stays although its sender says that nothing was left out, and the finding says why.
func TestCompleteWithoutTheRightAndWithoutAList(t *testing.T) {
	for _, c := range []struct {
		what         string
		bound        bool
		list         bool
		open, answer string
	}{
		{"by a token, without a list", true, false, "CVE-2026-5", "1 critical, known exploited or unrated finding stays open: the report has no list of all packages, so nothing proves a fix. Trivy names all packages with --list-all-pkgs"},
		{"by a token, with a list that does not name the package", true, true, "CVE-2026-5", ""},
		{"by somebody with the right", false, false, "", ""},
	} {
		b := site(t, 1, false)
		h := calm(b, c.bound)
		h.Complete = true
		out, err := b.try(*imageOf("shop:1", "d2", b.now.Add(time.Hour), c.list, "2"), h)
		if err != nil {
			t.Fatal(err)
		}
		open := ""
		for _, a := range b.set.all {
			if a.Kind == Image {
				for cve, l := range a.Lost {
					if open += cve; l.Why != map[bool]string{false: triage.WhyNoPackages, true: triage.WhyNotAll}[c.list] {
						t.Error(c.what, l.Why)
					}
				}
			}
		}
		if open != c.open || out.Stays != c.answer || len(b.last.Fixed) != 0 {
			t.Errorf("%s: open %q, answer %q, fixed %v", c.what, open, out.Stays, b.last.Fixed)
		}
		for _, x := range b.last.Left {
			if x.Why != triage.WhyNewVersion {
				t.Error(c.what, "leaves as", x.Why)
			}
		}
	}
}

// Another address ends nothing by itself, however old the scan before is and whoever else is at the earlier one.
func TestAnotherAddressWithoutTheRight(t *testing.T) {
	for _, bound := range []bool{true, false} {
		for _, days := range []int{1, 40} {
			b := site(t, days, false)
			for i, x := range []*report.Report{scanOf("db-9", "one", "10.0.0.99", b.now), scanOf("other", "two", "10.0.0.19", b.now), scanOf("db-9", "one", "10.0.0.99", b.now)} {
				x.Scanned = b.now.Add(24 * time.Hour)
				if _, err := b.try(*x, calm(b, bound)); err != nil {
					t.Fatal(err)
				}
				now := openNow(b.set)
				if !now["CVE-2026-1"] || bound && !now["CVE-2026-2"] {
					t.Errorf("bound %v, scanned %d days ago, report %d: %v", bound, days, i+1, now)
				}
				if !bound && i == 2 && now["CVE-2026-2"] {
					t.Error("another host is at the address, and somebody who may close findings has said so:", now)
				}
			}
			if !bound {
				continue
			}
			b.now = b.now.AddDate(0, 0, 31) // now nobody has answered there for long
			x := scanOf("db-9", "one", "10.0.0.99", b.now)
			if _, err := b.try(*x, calm(b, true)); err != nil {
				t.Fatal(err)
			}
			if now := openNow(b.set); !now["CVE-2026-1"] || now["CVE-2026-2"] {
				t.Error("a month later:", now)
			}
		}
	}
}

// What a connection fetches keeps its rule: a report that broke off closes nothing, and what a new build does not have any
// more has gone with the new version and is not fixed. Harbor lists no packages.
func TestHarborClosesNothingAsFixed(t *testing.T) {
	fetch := func(b *bench, build, partial string, cves ...string) *Change {
		x := imageOf("shop:7", build, b.now.Add(time.Hour), false, "1", cves...)
		x.Partial = partial
		h := calm(b, false)
		h.From, h.Builds, h.Sure = []string{"harbor"}, []string{build}, report.Severities|report.WithoutFix
		if _, err := b.try(*x, h); err != nil {
			t.Fatal(err)
		}
		return b.last
	}
	b := newBench(t)
	b.now = b.now.AddDate(0, 6, 0)
	fetch(b, "d1", "", "CVE-2026-5", "CVE-2026-6")
	for _, build := range []string{"d1", "d2"} {
		if c := fetch(b, build, "Harbor could not scan all platforms of this image"); len(c.Fixed)+len(c.Left) != 0 || len(openNow(b.set)) != 2 {
			t.Errorf("broken off, build %s: fixed %v, left %v, open %v", build, c.Fixed, c.Left, openNow(b.set))
		}
	}
	c := fetch(b, "d3", "")
	if len(c.Fixed) != 0 || len(c.Left) != 2 || len(openNow(b.set)) != 0 {
		t.Errorf("a new build without them: fixed %v, left %v, open %v", c.Fixed, c.Left, openNow(b.set))
	}
	for _, x := range c.Left {
		if x.Why != triage.WhyNewVersion {
			t.Error("leaves as", x.Why)
		}
	}
}

// The first answer says how many important findings can leave when the same person says that the report is complete.
func TestTheNumberBeforeItIsComplete(t *testing.T) {
	for _, bound := range []bool{false, true} {
		b := site(t, 1, false)
		out, err := b.try(*imageOf("shop:1", "d2", b.now.Add(time.Hour), false, "2"), calm(b, bound))
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{false: 1, true: 0}[bound]; b.last.CanLeave(out.ID) != want || out.Kept != 2 || b.last.ByWord() != nil {
			t.Errorf("bound %v: %+v", bound, out)
		}
		h := calm(b, bound)
		h.Complete = true
		if _, err := b.try(*imageOf("shop:1", "d3", b.now.Add(time.Hour), false, "2"), h); err != nil {
			t.Fatal(err)
		}
		if got, want := fmt.Sprint(b.last.ByWord()), map[bool]string{false: "[{image:shop shop:1 1}]", true: "[]"}[bound]; got != want {
			t.Errorf("bound %v: by word %s, left %v", bound, got, b.last.Left)
		}
	}
}

// A newer tag that somebody calls complete takes the findings of the one before with it, and they are counted too. That one
// report had called the finding low does not hide it.
func TestTheWordAboutAnEarlierVersion(t *testing.T) {
	b := site(t, 1, false)
	low := imageOf("shop:1", "d1", b.now.Add(time.Hour), false, "1", "CVE-2026-5")
	low.Findings[0].Severity = "Low"
	if _, err := b.try(*low, calm(b, true)); err != nil {
		t.Fatal(err)
	}
	h := calm(b, false)
	h.Complete = true
	next := imageOf("shop:2", "d2", b.now.Add(time.Hour), false, "2")
	next.Asset.Built = b.now
	old := *imageOf("shop:1", "d1", b.now.Add(2*time.Hour), false, "1", "CVE-2026-5")
	old.Asset.Used = nil // it does not run any more
	old.Findings[0].Severity = "Low"
	if _, err := b.try(old, calm(b, true)); err != nil {
		t.Fatal(err)
	}
	next.Scanned = b.now.Add(time.Hour)
	if _, err := b.try(*next, h); err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(b.last.ByWord()); got != "[{image:shop shop:2 1}]" {
		t.Errorf("by word %s, left %+v, fixed %+v, open %v", got, b.last.Left, b.last.Fixed, openNow(b.set))
	}
}

// Two newer tags that show the same, one handed in with a token and one by a person, and then the tag before them does not run
// any more: only the word of the person counts, in either order.
func TestTheSameFromATokenAndAPerson(t *testing.T) {
	for _, order := range [][]bool{{true, false}, {false, true}, {true, true}} {
		b := site(t, 1, false)
		for i, bound := range order {
			h := calm(b, bound)
			h.Complete = true
			x := imageOf(fmt.Sprint("shop:", i+2), "d2", b.now.Add(time.Hour), false, "2")
			x.Asset.Built = b.now
			if _, err := b.try(*x, h); err != nil {
				t.Fatal(err)
			}
		}
		old := imageOf("shop:1", "d1", b.now.Add(time.Hour), false, "1", "CVE-2026-5")
		old.Asset.Used = nil
		if _, err := b.try(*old, calm(b, true)); err != nil {
			t.Fatal(err)
		}
		if open, person := openNow(b.set)["CVE-2026-5"], slices.Contains(order, false); open == person {
			t.Errorf("tokens %v: open %v", order, open)
		}
	}
}

// A connection reads less since the tag before was read, and then a newer tag comes. That the newer one does not have a finding
// is no repair: a critical one stays open, and the others leave because less is read.
func TestANewerTagWhenLessIsRead(t *testing.T) {
	for _, less := range []bool{false, true} {
		b := newBench(t)
		b.now = b.now.AddDate(0, 6, 0)
		fetch := func(tag, looks string, runs bool, cves ...string) {
			x := imageOf(tag, "d"+tag, b.now.Add(time.Hour), false, "1", cves...)
			x.Asset.Built = b.now
			if !runs {
				x.Asset.Used = nil
			}
			h := calm(b, false)
			h.From, h.Builds, h.Looks, h.Sure = []string{"one"}, []string{"d" + tag}, []string{"one " + looks + " ns"}, report.Severities|report.WithoutFix
			if _, err := b.try(*x, h); err != nil {
				t.Fatal(err)
			}
		}
		fetch("shop:1", "all", true, "CVE-2026-5", "CVE-2026-6")
		fetch("shop:1", "all", false, "CVE-2026-5", "CVE-2026-6")
		fetch("shop:2", map[bool]string{false: "all", true: "certain"}[less], true)
		open, why := openNow(b.set), map[string]string{}
		for _, x := range b.last.Left {
			why[x.CVE] = x.Why
		}
		want := map[string]string{"CVE-2026-5": triage.WhyNewVersion, "CVE-2026-6": triage.WhyNewVersion}
		if less {
			want = map[string]string{"CVE-2026-6": triage.WhySettings}
		}
		if len(b.last.Fixed) != 0 || open["CVE-2026-5"] != less || open["CVE-2026-6"] || fmt.Sprint(why) != fmt.Sprint(want) {
			t.Errorf("less is read %v: open %v, left %v, fixed %v", less, open, why, b.last.Fixed)
		}
	}
}
