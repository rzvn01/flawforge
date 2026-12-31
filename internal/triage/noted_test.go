package triage

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type noteFleet struct {
	*testing.T
	b *Builder
}

func newNoteFleet(t *testing.T) *noteFleet { return &noteFleet{t, NewBuilder()} }

func (f *noteFleet) has(host, os, pkg, version, text string) {
	f.Helper()
	add(f.T, f.b, Host{ID: host + "@h", Name: "h", OS: os, Agent: &Agent{Status: "active"}}, Record{CVE: "X", Package: pkg, Version: version, Condition: text})
}

func (f *noteFleet) done(hosts ...[2]string) *Inventory {
	f.Helper()
	for _, h := range hosts {
		if err := f.b.AddHost(&Host{ID: h[0] + "@h", Name: "h", OS: h[1], Agent: &Agent{Status: "active"}}); err != nil {
			f.Fatal(err)
		}
	}
	return f.b.Finish(time.Now())
}

// asEarlier is how f07242f stores a finding that waits: it does not know the mark, and leaves out what is too long.
func asEarlier(t *testing.T, list []Program) (out []Program) {
	t.Helper()
	text, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	var fields []map[string]any
	if err := json.Unmarshal(text, &fields); err != nil {
		t.Fatal(err)
	}
	for _, x := range fields {
		delete(x, "noted")
	}
	if text, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(text, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func judged(now *Inventory, host string, programs []Program, list map[string][]string) (out Verdict, why string) {
	p := &Pending{Change: Change{CVE: "X", Host: host + "@h"}, Programs: programs}
	StillThere(slices.Values([]*Pending{p}), now, func([]string, []string) map[string]map[string][]string {
		return map[string]map[string][]string{host: list}
	}, func(_ *Pending, v Verdict, left Left) { out, why = v, left.Why })
	return out, why
}

// A real update closes a finding, however many versions a fleet has. What is not updated stays open.
func TestManyVersionsAndARealUpdate(t *testing.T) {
	kernel := []string{"kernel", "kernel-core", "kernel-modules", "kernel-modules-core", "kernel-tools", "kernel-tools-libs", "kernel-headers", "kernel-devel", "kernel-devel-matched", "bpftool", "python3-perf"}
	for _, c := range []struct {
		os       string
		packages []string
		versions int
		version  func(i int) string
		limit    string
		repaired string
	}{
		{"Red Hat Enterprise Linux 8.9 (Ootpa)", kernel, 9, func(i int) string { return fmt.Sprintf("4.18.0-513.%d.1.el8_9", 5+i) }, "4.18.0-553.8.1.el8_10", "4.18.0-553.16.1.el8_10"},
		{"Red Hat Enterprise Linux 8.9 (Ootpa)", kernel, 40, func(i int) string { return fmt.Sprintf("4.18.0-513.%d.1.el8_9", 5+i) }, "4.18.0-553.8.1.el8_10", "4.18.0-553.8.1.el8_10"},
		{"AlmaLinux 9.4 (Seafoam Ocelot)", kernel, 12, func(i int) string { return fmt.Sprintf("5.14.0-362.%d.1.el9_3", 10+i) }, "5.14.0-427.13.1.el9_4", "5.14.0-427.20.1.el9_4"},
		{"Rocky Linux 9.4 (Blue Onyx)", kernel, 40, func(i int) string { return fmt.Sprintf("5.14.0-362.%d.1.el9_3", 10+i) }, "5.14.0-427.13.1.el9_4", "5.14.0-427.20.1.el9_4"},
		{"Microsoft Windows 11 Pro 10.0.26100.1", []string{"Google Chrome"}, 180, func(i int) string { return fmt.Sprintf("128.0.6613.%d", 10+i) }, "129.0.6668.58", "131.0.6778.86"},
		{"Microsoft Windows 11 Pro 10.0.26100.1", []string{"Google Chrome"}, 700, func(i int) string { return fmt.Sprintf("128.0.6613.%d", 10+i) }, "129.0.6668.58", "129.0.6668.58"},
		{"Ubuntu 22.04.4 LTS", []string{"curl"}, 600, func(i int) string { return fmt.Sprintf("7.81.0-1ubuntu1.%d", 1+i) }, "7.81.0-1ubuntu1.900", "7.81.0-1ubuntu1.900"},
	} {
		what := fmt.Sprintf("%s, %d versions of %d packages", c.os, c.versions, len(c.packages))
		f := newNoteFleet(t)
		for i := range c.versions {
			for _, pkg := range c.packages {
				f.has(fmt.Sprintf("%03d", i+1), c.os, pkg, c.version(i), "Package less than "+c.limit)
			}
		}
		prev, now := f.done(), newNoteFleet(t).done([2]string{"001", c.os})
		if IsKernel(c.packages[0]) { // the repaired one runs too, or else it stays open
			now.Hosts[0].Agent.Kernel = &Uname{Release: c.repaired + ".x86_64"}
		}
		list := func(v string) map[string][]string {
			out := map[string][]string{}
			for _, pkg := range c.packages {
				out[pkg] = []string{v}
			}
			return out
		}
		stored := prev.ProgramsOf("X", &prev.Hosts[prev.Host("001@h")])
		size := 0
		for _, p := range stored {
			size += len(p.Versions)
			if p.Noted == notedSome || p.Noted == notedBefore {
				t.Errorf("%s: %s is marked %d", what, p.Name, p.Noted)
			}
		}
		if size > 2000+len(stored)*leastRoom {
			t.Errorf("%s: %d bytes for one finding", what, size)
		}
		if v, why := judged(now, "001", slices.Clone(stored), list(c.repaired)); v != Gone {
			t.Errorf("%s: updated, and it stays open: %s", what, why)
		}
		for _, i := range []int{0, c.versions / 2, c.versions - 1} {
			if v, _ := judged(now, "001", slices.Clone(stored), list(c.version(i))); v == Gone {
				t.Errorf("%s: %s counts as repaired", what, c.version(i))
			}
		}
		one := list(c.repaired)
		if last := c.packages[len(c.packages)-1]; len(one) > 1 {
			one[last] = []string{c.version(0)}
			if v, _ := judged(now, "001", slices.Clone(stored), one); v == Gone {
				t.Errorf("%s: %s was not updated", what, last)
			}
		}
	}
}

// What was said when the finding was there holds for it. Today, only hosts with another branch or a lower limit have it.
func TestTheLimitOfTodayIsLower(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	for _, versions := range []int{1, 40, 900} {
		f := newNoteFleet(t)
		for i := range versions {
			f.has(fmt.Sprintf("%03d", i+2), os, "chrome", fmt.Sprintf("4.4.%d", i), "Package less than 5.0")
		}
		f.has("001", os, "chrome", "4.5", "Package less than 5.0")
		prev := f.done()
		f = newNoteFleet(t)
		f.has("002", os, "chrome", "3.9", "Package less than 4.0")
		now := f.done([2]string{"001", os})
		stored := prev.ProgramsOf("X", &prev.Hosts[prev.Host("001@h")])
		for what, programs := range map[string][]Program{"stored now": stored, "stored by an earlier version": asEarlier(t, stored), "stored by an earlier version without the list": withoutLists(stored)} {
			for version, fixed := range map[string]bool{"4.5": false, "4.9": false, "5.0": true, "5.1": true} {
				if v, why := judged(now, "001", slices.Clone(programs), map[string][]string{"chrome": {version}}); (v == Gone) != fixed {
					t.Errorf("%d versions, %s, %s: %d %s", versions, what, version, v, why)
				}
			}
			if v, _ := judged(now, "001", slices.Clone(programs), map[string][]string{}); v != Unsure {
				t.Errorf("%d versions, %s: a package that is only missing proves nothing", versions, what)
			}
		}
	}
}

func withoutLists(list []Program) []Program {
	list = slices.Clone(list)
	for i := range list {
		list[i].Versions, list[i].Noted = "", notedBefore
	}
	return list
}

// A version was reported although no limit explains that. It is noted however long the list is, and when even that is too
// much, nothing counts as repaired by comparison.
func TestVersionsThatNoLimitExplains(t *testing.T) {
	const os, limit = "AlmaLinux 9.4 (Seafoam Ocelot)", "Package less than 3.0.7-25.el9_4"
	for _, c := range []struct{ below, above int }{{3, 1}, {900, 1}, {900, 20}, {900, 900}} {
		f := newNoteFleet(t)
		for i := range c.below {
			f.has(fmt.Sprintf("%04d", i+1000), os, "openssl-libs", fmt.Sprintf("3.0.6-%d.el9_4", i+1), limit)
		}
		for i := range c.above {
			f.has(fmt.Sprintf("%04d", i+3000), os, "openssl-libs", fmt.Sprintf("3.0.7-%d.el9_4", i+27), limit)
		}
		prev, now := f.done(), newNoteFleet(t).done([2]string{"3000", os})
		stored := prev.ProgramsOf("X", &prev.Hosts[prev.Host("3000@h")])
		for i := range c.above {
			own := fmt.Sprintf("3.0.7-%d.el9_4", i+27)
			if v, _ := judged(now, "3000", slices.Clone(stored), map[string][]string{"openssl-libs": {own}}); v == Gone {
				t.Errorf("%+v: %s was reported and counts as repaired", c, own)
			}
		}
		if cut := stored[0].Noted == notedSome; cut != (c.above == 900) {
			t.Errorf("%+v: marked %d, %d bytes", c, stored[0].Noted, len(stored[0].Versions))
		}
		// With a few that contradict the limit among hundreds that do not, the comparison is still good.
		if v, why := judged(now, "3000", slices.Clone(stored), map[string][]string{"openssl-libs": {"3.0.7-2000.el9_4"}}); (v == Gone) != (c.above < 21 && c.below > c.above) {
			t.Errorf("%+v: a real update: %d %s", c, v, why)
		}
	}
	// Without a limit, nothing is ever repaired by comparison.
	f := newNoteFleet(t)
	for i := range 700 {
		f.has(fmt.Sprintf("%04d", i+1000), os, "openssl-libs", fmt.Sprintf("3.0.7-%d.el9_4", i+1), "Package default status")
	}
	prev, now := f.done(), newNoteFleet(t).done([2]string{"1000", os})
	stored := prev.ProgramsOf("X", &prev.Hosts[prev.Host("1000@h")])
	for _, programs := range [][]Program{stored, asEarlier(t, stored), withoutLists(stored)} {
		for _, version := range []string{"3.0.7-1.el9_4", "3.0.7-350.el9_4", "3.0.7-9000.el9_4"} {
			if v, _ := judged(now, "1000", slices.Clone(programs), map[string][]string{"openssl-libs": {version}}); v == Gone {
				t.Errorf("no limit, %s counts as repaired", version)
			}
		}
	}
}

// Two branches have limits, and a version of the one was reported by the limit of the other. The list knows it, or says that
// it does not know all of these.
func TestAVersionThatOnlyAnotherBranchExplains(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	f := newNoteFleet(t)
	f.has("001", os, "tomcat", "9.0.95", "Package less than 10.1.25")
	for i := range 700 {
		f.has(fmt.Sprintf("%03d", i+2), os, "tomcat", fmt.Sprintf("8.%d.%d", i/10, i%10), "Package less than 9.0.90")
	}
	prev, now := f.done(), newNoteFleet(t).done([2]string{"001", os})
	stored := prev.ProgramsOf("X", &prev.Hosts[prev.Host("001@h")])
	if v, _ := judged(now, "001", slices.Clone(stored), map[string][]string{"tomcat": {"9.0.95"}}); v == Gone {
		t.Errorf("the version that was reported counts as repaired; marked %d", stored[0].Noted)
	}
	if v, why := judged(now, "001", slices.Clone(stored), map[string][]string{"tomcat": {"10.1.26"}}); v != Gone {
		t.Error("above both limits:", why)
	}
}

// The mark goes through the snapshot. A list without one is whole, unless it is empty or as long as can be.
func TestTheMarkIsStored(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	f := newNoteFleet(t)
	for i := range 900 {
		f.has(fmt.Sprintf("%03d", i+1), os, "curl", fmt.Sprintf("8.0.0-%d", i+1), "Package less than 7.0")
	}
	inv := f.done()
	if got := inv.CVEs[0].Conditions[0]; got.Noted != notedSome || len(got.Versions) > mostVersions {
		t.Fatalf("marked %d, %d bytes", got.Noted, len(got.Versions))
	}
	back, err := Decode(encoded(inv))
	if err != nil {
		t.Fatal(err)
	}
	if a, b := inv.CVEs[0].Conditions[0], back.CVEs[0].Conditions[0]; !a.Equal(b) {
		t.Errorf("%v\n%v", a, b)
	}
	if x := (Program{Name: "a", Noted: notedAll}); asEarlier(t, []Program{x})[0].Noted != notedBefore {
		t.Error("the mark is not lost")
	}
	for _, c := range []struct {
		versions string
		noted    Noted
		want     Noted
	}{{"1\n2", notedAll, notedAll}, {"1\n2", notedSome, notedSome}, {"1\n2", notedBefore, notedAll}, {"", notedBefore, notedNever}, {strings.Repeat("1", mostVersions-99), notedBefore, notedNever}} {
		if got := (&Words{Versions: c.versions, Noted: c.noted}).mark(); got != c.want {
			t.Errorf("%d bytes, %d: %d", len(c.versions), c.noted, got)
		}
	}
	// A list of an earlier version that is as long as can be was cut without a word.
	w := &Words{Pkg: "curl", Family: "Ubuntu 22.04", Text: "Package less than 7.0", Versions: strings.Repeat("8.0.0-1\n", 498) + "8.0.0-2"}
	if text, noted := w.versionsFor(1<<20, false); text != "" || noted != notedBefore {
		t.Errorf("%d bytes, marked %d", len(text), noted)
	}
}

// A finding of an earlier version gets what is known today beside what was noted for it, and nothing that was noted is lost.
func TestWhatWasNotedIsJoined(t *testing.T) {
	const os, family = "Ubuntu 22.04.4 LTS", "Ubuntu 22.04"
	f := newNoteFleet(t)
	f.has("002", os, "curl", "6.1", "Package less than 7.0")
	inv := f.done([2]string{"001", os})
	h := &inv.Hosts[inv.Host("001@h")]
	for _, c := range []struct {
		what         string
		old          Program
		versions     string
		noted        Noted
		text, others string
	}{
		{"its list was left out", Program{Name: "curl", Condition: "Package less than 7.0"}, "", notedBefore, "Package less than 7.0", ""},
		{"it has a list", Program{Name: "curl", Condition: "Package less than 7.0", Versions: "6.0"}, "6.0\n6.1", notedAll, "Package less than 7.0", ""},
		{"it says what is missing", Program{Name: "curl", Condition: "Package less than 7.0", Versions: "6.0", Noted: notedSome}, "6.0\n6.1", notedSome, "Package less than 7.0", ""},
		{"it had a higher limit", Program{Name: "curl", Condition: "Package less than 8.0", Versions: "6.0", Noted: notedAll}, "6.0\n6.1", notedAll, "Package less than 8.0", "Package less than 7.0"},
	} {
		got := inv.Renewed("X", h, []Program{c.old})
		if len(got) != 1 || got[0].Versions != c.versions || got[0].Noted != c.noted || got[0].Condition != c.text || got[0].Others != c.others {
			t.Errorf("%s: %+v", c.what, got)
		}
	}
	// A cut list of versions that the limit explains still shows two, because a single one is taken for that of the host.
	w := Words{Pkg: "curl", Family: family, Text: "Package less than 6.0.500", Noted: notedAll}
	for i := range 200 {
		w.sawVersion(fmt.Sprintf("6.0.%d", i))
	}
	if list, noted := w.versionsFor(leastRoom, false); len(linesOf(list)) != 2 || noted != notedAll {
		t.Errorf("%q, marked %d", list, noted)
	}
	// On another release of the system, the limit stands for versions that are not in the list any more.
	list, noted := w.versionsFor(leastRoom, false)
	x := &Program{Name: "curl", Condition: w.Text, Versions: list + "\n" + strings.Repeat("6.0.1\n", 10), Noted: noted}
	if got := x.highest(true, OrderOf(family)); got != "6.0.500" {
		t.Errorf("highest %q", got)
	}
	if x.Noted = notedSome; x.highest(false, OrderOf(family)) != "" {
		t.Error("a higher one can be missing")
	}
}

// A version that others are still reported with counts as reported, also when the list of versions was cut and lacks it.
func TestAVersionThatOthersStillHave(t *testing.T) {
	const os = "Ubuntu 22.04.4 LTS"
	f := newNoteFleet(t)
	for i := range 900 {
		f.has(fmt.Sprintf("%03d", i+1), os, "curl", fmt.Sprintf("7.81.0-1ubuntu1.%d", i+1), "Package less than 7.81.0-1ubuntu1.950")
	}
	inv, missing := f.done(), 0
	for i := range 900 {
		v := fmt.Sprintf("7.81.0-1ubuntu1.%d", i+1)
		if !hasLine(inv.CVEs[0].Conditions[0].Versions, v) {
			missing++
		}
		if !inv.Reports("X", "curl", v) {
			t.Fatalf("%s counts as reported by nobody", v)
		}
	}
	if missing == 0 {
		t.Error("the list was not cut, so this shows nothing")
	}
	if inv.Reports("X", "curl", "7.81.0-1ubuntu1.950") || inv.Reports("X", "wget", "7.81.0-1ubuntu1.1") {
		t.Error("nobody has these")
	}
}

// Test versions wrote a line "…" into a list that was cut, and no mark. Such a list is no better than one that was left out.
func TestAListWithDots(t *testing.T) {
	const os = "Microsoft Windows 11 Pro 10.0.26100.1"
	f := newNoteFleet(t)
	f.has("002", os, "Google Chrome", "127.0.1.1", "Package less than 130.0.1.1")
	now := f.done([2]string{"001", os})
	h := &now.Hosts[now.Host("001@h")]
	dots := Program{Name: "Google Chrome", Condition: "Package less than 130.0.1.1", Versions: "128.0.1.1\n…"}
	for what, c := range map[string]struct {
		program Program
		want    Verdict
	}{
		"with dots":                {dots, Unsure},
		"only dots":                {Program{Name: dots.Name, Condition: dots.Condition, Versions: "…"}, Unsure},
		"joined with today's":      {now.Renewed("X", h, []Program{dots})[0], Unsure},
		"left out by f07242f":      {Program{Name: dots.Name, Condition: dots.Condition}, Unsure},
		"a whole list of f07242f":  {Program{Name: dots.Name, Condition: dots.Condition, Versions: "128.0.1.1"}, Gone},
		"a whole list, and marked": {Program{Name: dots.Name, Condition: dots.Condition, Versions: "128.0.1.1", Noted: notedAll}, Gone},
	} {
		if got, why := judged(now, "001", []Program{c.program}, map[string][]string{dots.Name: {"131.0.1.1"}}); got != c.want {
			t.Errorf("%s: verdict %d, want %d: %s", what, got, c.want, why)
		}
	}
	if got := (&Program{Name: "curl", Versions: "6.0\n…"}).highest(false, Dpkg); got != "" {
		t.Errorf("highest %q, and a higher one can be missing", got)
	}
	w := &Words{Pkg: "curl", Family: "Ubuntu 22.04", Text: "Package less than 7.0", Versions: "6.0\n…"}
	if list, noted := w.versionsFor(1000, false); list != "" || noted != notedBefore {
		t.Errorf("from a stored inventory: %q, marked %d", list, noted)
	}
}

// An earlier version left out a long list of versions. After a real update the finding stays open, and the page can say why.
func TestARowWithoutItsListSaysWhy(t *testing.T) {
	const os = "Microsoft Windows 11 Pro 10.0.26100.1"
	now := newNoteFleet(t).done([2]string{"001", os})
	for versions, reason := range map[string]string{"": WhyNotAllNoted, "128.0.1.1": ""} {
		p := &Pending{Change: Change{CVE: "X", Host: "001@h"}, Family: OSFamily(os), Programs: []Program{{Name: "Google Chrome", Condition: "Package less than 130.0.1.1", Versions: versions}}}
		StillThere(slices.Values([]*Pending{p}), now, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"Google Chrome": {"131.0.1.1"}}}
		}, func(_ *Pending, v Verdict, left Left) {
			if (v == Gone) != (reason == "") || left.Reason != reason {
				t.Errorf("versions %q: verdict %d, %+v", versions, v, left)
			}
		})
	}
}

// Nobody knows what the lists of versions of an earlier inventory lack. A complete read makes new ones, and one host that it
// cannot replace must not take the old doubt over to all the others. For itself the doubt stays, whatever is read later.
func TestAHostThatIsKeptDoesNotSpoilTheLists(t *testing.T) {
	const windows, text = "Microsoft Windows Server 2019 Standard 10.0.17763.6414", "Package less than 130.0"
	for name, way := range map[string]How{"held": Hold, "changing": Grow} {
		f := newNoteFleet(t)
		f.has("001", windows, "Browser", "129.0", text)
		f.has("002", windows, "Browser", "128.0", text)
		inv := f.done()
		for i := range inv.CVEs[0].Conditions {
			w := *inv.CVEs[0].Conditions[i].Words
			w.Noted = markOf(&moreText{Versions: w.Versions}, &Watch{Notes: marksSince}) // as after an update of FlawForge
			inv.CVEs[0].Conditions[i].Words = &w
		}
		for round := 1; round <= 3; round++ {
			f = newNoteFleet(t)
			f.has("001", windows, "Browser", "129.0", text)
			part := f.done([2]string{"002", windows}) // the record of this one is missing
			how := make([]How, len(part.Hosts))
			how[part.Host("002@h")] = way
			inv, _ = Merge(inv, part, how, true)
			// What is stored says the same.
			var err error
			if inv, err = Decode(encoded(inv)); err != nil {
				t.Fatal(err)
			}
			for host, expected := range map[string]Verdict{"001": Gone, "002": Unsure} {
				n := inv.Host(host + "@h")
				if inv.Finding(inv.CVE("X"), n) < 0 {
					t.Fatalf("%s, read %d: %s lost its finding", name, round, host)
				}
				programs := inv.ProgramsOf("X", &inv.Hosts[n])
				if v, why := judged(newNoteFleet(t).done(), host, programs, map[string][]string{"Browser": {"131.0"}}); v != expected {
					t.Errorf("%s, read %d: the update on %s gives %d (%s), expected %d", name, round, host, v, why, expected)
				}
			}
			// A read of a single other host changes nothing for the one that is kept.
			f = newNoteFleet(t)
			f.has("001", windows, "Browser", "129.0", text)
			one := f.done()
			inv, _ = Merge(inv, one, make([]How, len(one.Hosts)), false)
		}
		f = newNoteFleet(t)
		f.has("001", windows, "Browser", "129.0", text)
		f.has("002", windows, "Browser", "128.0", text)
		all := f.done()
		inv, _ = Merge(inv, all, make([]How, len(all.Hosts)), true)
		if v, why := judged(newNoteFleet(t).done(), "002", inv.ProgramsOf("X", &inv.Hosts[inv.Host("002@h")]), map[string][]string{"Browser": {"131.0"}}); v != Gone {
			t.Errorf("%s: after a read of everything, the update gives %d (%s), expected %d", name, v, why, Gone)
		}
	}
}

// The only host that ever had the CVE with a version above the limit is kept, and that version was cut from the list. When
// another host gets the same one, nothing proves a repair. A short list was never cut, whatever its mark says.
func TestAKeptHostWhoseVersionWasCut(t *testing.T) {
	const windows, text = "Microsoft Windows Server 2019 Standard 10.0.17763.6414", "Package less than 130.0"
	var long []string
	for i := 0; len(strings.Join(long, "\n")) < mostVersions/2-20; i++ {
		long = append(long, fmt.Sprintf("129.0.%d", i))
	}
	for _, c := range []struct {
		what, versions string
		noted          Noted
		expected       Verdict
	}{
		{"half full", strings.Join(long, "\n"), notedBefore, Unsure},
		{"half full, and it says so", strings.Join(long, "\n"), notedSome, Unsure},
		{"nothing is left of it", "", notedBefore, Unsure},
		{"a line for those that are missing", "129.0\n…", notedBefore, Unsure},
		{"short", "128.0\n129.0", notedBefore, Gone},
	} {
		f := newNoteFleet(t)
		f.has("001", windows, "Browser", "129.0", text)
		f.has("002", windows, "Browser", "131.0", text)
		inv := f.done()
		w := *inv.CVEs[0].Conditions[0].Words
		w.Versions, w.Noted = c.versions, markOf(&moreText{Versions: c.versions, Noted: c.noted}, &Watch{Notes: marksSince})
		inv.CVEs[0].Conditions[0].Words = &w
		update := func(host, version string, expected Verdict) {
			t.Helper()
			if v, why := judged(inv, host, inv.ProgramsOf("X", &inv.Hosts[inv.Host(host+"@h")]), map[string][]string{"Browser": {version}}); v != expected {
				t.Errorf("%s: %s with %s gives %d (%s), expected %d", c.what, host, version, v, why, expected)
			}
		}
		for range 2 {
			f = newNoteFleet(t)
			f.has("001", windows, "Browser", "129.0", text)
			part := f.done([2]string{"002", windows})
			how := make([]How, len(part.Hosts))
			how[part.Host("002@h")] = Hold
			inv, _ = Merge(inv, part, how, true)
			update("001", "131.0", c.expected)
			update("002", "132.0", Unsure)
		}
		// Now everything is read, so the list has all versions again.
		f = newNoteFleet(t)
		f.has("001", windows, "Browser", "129.0", text)
		f.has("002", windows, "Browser", "131.0", text)
		all := f.done()
		inv, _ = Merge(inv, all, make([]How, len(all.Hosts)), true)
		update("001", "131.0", There)
		update("001", "132.0", Gone)
	}
}
