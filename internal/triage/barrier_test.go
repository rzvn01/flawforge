package triage

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// The version with which a finding was reported is still installed. Then nothing was repaired, whatever the comparison
// says: here the limit is wrong for the version of this host, so that it calls that one repaired.
func TestTheReportedVersionIsStillInstalled(t *testing.T) {
	for _, x := range []struct{ os, name, limit, own, others, next string }{
		{"Red Hat Enterprise Linux 9.4 (Plow)", "openssl-libs", "3.0.7-25.el9_4", "3.0.7-27.el9_4", "3.0.7-6.el9_4\n3.0.7-18.el9_4\n3.0.7-24.el9_4", "3.0.7-29.el9_4"},
		{"Ubuntu 24.04", "libssl3t64", "3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", "3.0.13-0ubuntu3.1\n3.0.13-0ubuntu3.2\n3.0.13-0ubuntu3.3", "3.0.13-0ubuntu3.6"},
		{"Microsoft Windows 11 Pro 10.0.22631.4317", "Some server", "2.4.60", "2.4.61", "2.4.56\n2.4.57\n2.4.58", "2.4.62"},
	} {
		b := NewBuilder()
		h := &Host{ID: "001", Name: "a", OS: x.os, Agent: &Agent{Status: "active"}}
		b.AddHost(h)
		inv := b.Finish(time.Now())
		for _, asked := range []string{"", linesOf(x.others)[0], x.own} { // when somebody had looked at the programs before
			for version, want := range map[string]Verdict{x.own: Unsure, x.next: Gone} {
				p := &Pending{Change: Change{CVE: "CVE-1", Host: h.ID}, Version: asked, Programs: []Program{{Name: x.name, Condition: "Package less than " + x.limit, Versions: x.others + "\n" + x.own}}}
				StillThere(func(yield func(*Pending) bool) { yield(p) }, inv, func([]string, []string) map[string]map[string][]string {
					return map[string]map[string][]string{"001": {x.name: {version}}}
				}, func(_ *Pending, v Verdict, left Left) {
					// With a lower one from when somebody asked, something was updated, and no more is known.
					if v != want && !(v == Updated && version == x.own && asked == linesOf(x.others)[0]) {
						t.Errorf("%s %s, asked before %q: verdict %d %+v", x.name, version, asked, v, left)
					}
				})
			}
		}
	}
}

// The version with which a finding was reported is still installed. Then it is never fixed, whatever the comparison of
// versions says: here it is broken on purpose and calls everything repaired.
func TestJudgeKeepsTheSameVersion(t *testing.T) {
	broken := func(*Flawed, Present) (has, sure bool) { return false, true }
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		what    string
		pkg     string
		there   []string // versions of the package
		related []Present
		fixed   bool // when the comparison alone decides
	}{
		{"it is there", "kernel", []string{"5.14.0-427.el9_4"}, nil, false},
		{"beside a newer one", "kernel", []string{"5.14.0-427.20.1.el9_4", "5.14.0-427.el9_4"}, nil, false},
		{"under a name that follows", "kernel", nil, []Present{{"kernel", "5.14.0-427.el9_4"}}, false},
		{"only a newer one", "kernel", []string{"5.14.0-427.20.1.el9_4"}, nil, true},
	} {
		for _, all := range []bool{false, true} { // of a source without places, and with them
			for _, looked := range []bool{false, true} {
				p := &report.Packages{Worth: report.Complete, All: all}
				for _, v := range c.there {
					p.Put("redhat", c.pkg, v)
				}
				m := &Missing{Kinds: []string{"redhat"}, Packages: []Flawed{{Name: c.pkg, Version: "5.14.0-427.el9_4", Fixed: "5.14.0-427.20.1.el9_4"}}}
				e := &Evidence{At: at, Thing: Yes, Looked: looked, Packages: p, Holds: broken, Release: Yes}
				if c.related != nil {
					e.Related = map[string][]Present{c.pkg: c.related}
				}
				if got := Judge(m, e); (got.Word == FateFixed) != c.fixed || !c.fixed && (got.Word != FateOpen || got.Why != WhyStill) {
					t.Errorf("%s: %d %q", c.what, got.Word, got.Why)
				}
			}
		}
	}
}

// A report says in which format a package is. That counts more than the system, and a library is not one of the system.
func TestTheFormatOfAPackageDecidesTheOrder(t *testing.T) {
	const ga, limit = "5.14.0-427.el9_4", "5.14.0-427.20.1.el9_4"
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		place      string
		system     Order
		now, fixed string
		want       Fate
	}{
		{"redhat", AnyOrder, ga, limit, FateOpen},
		{"rpm", Dpkg, ga, limit, FateOpen},
		{"redhat", AnyOrder, "5.14.0-427.22.1.el9_4", limit, FateFixed},
		{"alpine", AnyOrder, "1.0_rc1-r0", "1.0-r0", FateOpen},
		{"alpine", AnyOrder, "1.0-r1", "1.0-r0", FateFixed},
		{"debian", AnyOrder, "1.0-1", "1.0.0-1", FateOpen},
		{"pacman", AnyOrder, "1.0a-1", "1.0-1", FateOpen}, // nobody knows
		{"npm app/package.json", Rpm, "130.0.0", "130.0", FateFixed},
		{"npm app/package.json", Dpkg, "2.0.0-rc.1", "2.0.0", FateOpen},
	} {
		p := &report.Packages{Worth: report.Complete, All: true}
		p.Put(c.place, "thing", c.now)
		m := &Missing{Kinds: []string{c.place}, Packages: []Flawed{{Name: "thing", Version: "0.1-1", Fixed: c.fixed}}}
		if got := Judge(m, &Evidence{At: at, Thing: Yes, Packages: p, Release: Yes, Order: c.system}); got.Word != c.want {
			t.Errorf("%s: %s and the limit %s: %d %q", c.place, c.now, c.fixed, got.Word, got.Why)
		}
	}
	several := &report.Packages{Worth: report.Complete, All: true}
	several.Put("rpm", "thing", "1")
	several.Put("deb", "thing", "1")
	if got := (&Evidence{Packages: several, Order: Rpm}).orderOf("thing", &Missing{}); got != AnyOrder {
		t.Error("two formats:", got)
	}
}
