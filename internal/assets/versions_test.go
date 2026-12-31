package assets

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestLines(t *testing.T) {
	for tag, want := range map[string]string{"1.4.2": "#", "v1.4.2": "#", "1.4": "#", "20261223": "#", "1.4.2-3f9c2ab": "#", "3f9c2ab": "#", "deadbeef": "#", "1.4.2-alpine": "#-alpine", "1.4.2-alpine3.20": "#-alpine#-#",
		"main-12": "main-#", "main-3f9c2ab": "main-#", "MAIN_12": "main-#", "latest": "latest", "1.4.2-rc1": "#-rc#", "@sha256:aa": "@", "": ""} {
		if got := lineOf(tag); got != want {
			t.Errorf("%q is in line %q, want %q", tag, got, want)
		}
	}
	for tag, want := range map[string]string{"v1.4.2-alpine": "[1 4 2]", "1.4": "[1 4]", "main-12": "[]", "3f9c2ab": "[]", "99999999999999999999": "[]"} {
		if got := fmt.Sprint(numberOf(tag)); got != want {
			t.Errorf("%q has number %s, want %s", tag, got, want)
		}
	}
}

// shelf has one image and says what it looks like in short words.
type shelf struct {
	*bench
	fixed, back, left []string
	done              map[string]bool // fixed and not back since, as the database knows it
	since0            map[string]int  // the first day of what left without a repair, the same
}

func newShelf(t *testing.T) *shelf {
	return &shelf{bench: newBench(t), done: map[string]bool{}, since0: map[string]int{}}
}

const web = "registry.example.org/shop/web:"

type seen struct {
	scanner, tag, build string
	made                int // the day on which it was built, 0 when nobody says; counted like the days of the bench
	cves                string
	partial             bool
	runs                bool
	after               []string
	bare                bool   // the report has no list of packages
	maybe               bool   // nobody says that nothing was left out
	silent              string // flaws that it does not name, although their packages are there as before
}

func (s *shelf) day(n int) time.Time { return start.AddDate(0, 0, n) }

func (s *shelf) change(day int, do func(c *Change, h *Handed)) {
	s.Helper()
	s.now = s.day(day)
	h := s.handed()
	h.Judge = func(c *triage.Change, _ *triage.Host, seen int) { c.Days = int(h.Now.Unix()/86400) - seen }
	h.LeftOf = func(host string) (map[string]int, error) {
		if host+":" != "image:"+web {
			return nil, nil
		}
		return maps.Clone(s.since0), nil
	}
	c := s.set.Change()
	do(c, h)
	s.save(c)
	s.fixed, s.back, s.left = nil, nil, nil
	for _, x := range c.Left {
		if x.Host != strings.TrimSuffix("image:"+web, ":") {
			s.Error("left under", x.Host)
		}
		s.left = append(s.left, x.CVE[9:]+" "+x.Why)
		if first, ok := s.since0[x.CVE]; !ok || int(s.now.Unix()/86400)-x.Days < first {
			s.since0[x.CVE] = int(s.now.Unix()/86400) - x.Days
		}
	}
	for _, x := range c.Fixed {
		if x.Host != strings.TrimSuffix("image:"+web, ":") {
			s.Error("fixed under", x.Host)
		}
		s.fixed = append(s.fixed, fmt.Sprint(x.CVE[9:], " after ", x.Days))
		s.done[x.CVE] = true
		delete(s.since0, x.CVE)
	}
	all := map[string]bool{}
	for _, image := range c.Arrived() {
		all[image] = true
	}
	c.Back(all)
	for _, x := range c.Reopened {
		if s.done[x.CVE] {
			s.back = append(s.back, x.CVE[9:])
		}
		s.done[x.CVE] = false
	}
}

func (s *shelf) hand(c *Change, h *Handed, x seen) {
	s.Helper()
	r := image(cmp.Or(x.scanner, "trivy"), web+x.tag)
	r.Asset.ID, r.Scanned = x.build, s.now
	if x.made != 0 {
		r.Asset.Built = s.day(x.made)
	}
	if x.partial {
		r.Partial = "it stopped"
	}
	if x.runs {
		r.Asset.Used = []string{"shop/Deployment/web"}
	}
	if !x.bare {
		r.Packages = &report.Packages{Worth: report.Complete, Kinds: []string{"deb"}}
	}
	for _, cve := range strings.Fields(x.cves) { // each has a package of its own, and an update removes the flaw
		r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-" + cve, Package: "p" + cve, Installed: "1", Fixed: "2", Severity: "High"})
	}
	for _, cve := range strings.Fields(x.cves + " " + x.silent) {
		if !x.bare {
			r.Packages.Put("deb", "p"+cve, "1")
		}
	}
	with := *h
	with.Complete = !x.maybe
	with.After = nil
	if x.runs && x.made == 0 { // a cluster says so
		with.From, with.Sure = []string{"cluster"}, report.Severities|report.WithoutFix
	}
	for _, tag := range x.after {
		with.After = append(with.After, web+tag)
	}
	if _, err := c.Take(&r, &with); err != nil {
		s.Fatal(err)
	}
}

func (s *shelf) scan(day int, list ...seen) {
	s.Helper()
	s.change(day, func(c *Change, h *Handed) {
		for _, x := range list {
			s.hand(c, h, x)
		}
	})
}

func (s *shelf) asset(tag string) *Asset {
	for _, a := range s.set.all {
		if a.Name == web+tag {
			return a
		}
	}
	s.Fatal("no", tag)
	return nil
}

func (s *shelf) is(what, fixed, back string, left ...string) {
	s.Helper()
	if got := strings.Join(s.left, ", "); got != strings.Join(left, ", ") {
		s.Errorf("%s: left %q, want %q", what, got, left)
	}
	if got := strings.Join(s.fixed, ", "); got != fixed {
		s.Errorf("%s: fixed %q, want %q", what, got, fixed)
	}
	if got := strings.Join(s.back, ", "); got != back {
		s.Errorf("%s: back %q, want %q", what, got, back)
	}
}

// since tells for each finding of a tag on which day it was seen first.
func (s *shelf) since(tag string) string {
	var out []string
	for _, a := range s.set.all {
		if a.Name == web+tag {
			for _, h := range a.hits {
				out = append(out, fmt.Sprintf("%s:%d", s.set.flaws[h.Flaw].CVE[9:], int(h.Seen)-int(start.Unix()/86400)))
			}
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

func (s *shelf) days(tag, want string) {
	s.Helper()
	if got := s.since(tag); got != want {
		s.Errorf("%s has %q, want %q", tag, got, want)
	}
}

func TestVersions(t *testing.T) {
	s := newShelf(t)
	s.scan(1, seen{tag: "1.4.1", build: "a", made: 1, cves: "1 2"})
	s.scan(2, seen{tag: "1.4.2", build: "b", made: 2, cves: "1 3"})
	s.is("a newer version without it", "2 after 1", "")
	s.days("1.4.2", "1:1 3:2")
	s.scan(3, seen{tag: "1.4.3", build: "c", made: 3, cves: "1 2"})
	s.is("gone and back", "3 after 1", "2")
	s.days("1.4.3", "1:1 2:3")
	s.scan(4, seen{tag: "1.4.3", build: "c", made: 3, cves: "2"})
	s.is("a new scan of the same build", "", "")
	s.days("1.4.3", "1:1 2:3") // it stays open: nobody can have repaired it there
	s.change(5, func(c *Change, h *Handed) { c.Leave(c.Get(s.asset("1.4.1").ID), h) })
	s.is("an old tag that leaves", "", "")
	s.change(6, func(c *Change, h *Handed) { c.Remove(c.Get(s.asset("1.4.3").ID), h) })
	s.is("somebody removes the newest one", "", "")

	s = newShelf(t)
	s.scan(9, seen{tag: "1.4.2", build: "b", made: 2, cves: "1"}, seen{tag: "1.4.1", build: "a", made: 1, cves: "1 2"})
	s.scan(10, seen{tag: "1.4.0", build: "0", made: 0, cves: "3"})
	s.is("all of it was there before", "", "")

	s = newShelf(t)
	s.scan(1, seen{tag: "1.3.8", build: "a", made: 1, cves: "1"}, seen{tag: "1.3.8-alpine", build: "aa", made: 1, cves: "1"})
	s.scan(2, seen{tag: "1.4.0", build: "b", made: 2})
	s.is("the other line has it still", "", "")
	s.scan(3, seen{tag: "1.3.9-alpine", build: "ab", made: 3})
	s.is("both lines are without it", "1 after 2", "")
	s.scan(4, seen{tag: "1.3.9", build: "c", made: 4, cves: "1"})
	s.is("an old line goes on", "", "1")
	s.days("1.3.9", "1:1")
	s.scan(5, seen{tag: "1.4.1", build: "d", made: 5})
	s.is("it does not follow the old line", "", "")
	s.scan(6, seen{tag: "1.3.10", build: "e", made: 6})
	s.is("now the old line too", "1 after 5", "")

	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1", runs: true})
	s.scan(2, seen{tag: "2", build: "b", made: 2})
	s.is("the old one runs", "", "")
	s.scan(3, seen{tag: "1", build: "a", made: 1, cves: "1"})
	s.is("it does not run any more", "1 after 2", "")
	s.scan(4, seen{tag: "1", build: "a", made: 1, cves: "1", runs: true})
	s.is("back to the old one", "", "1")
	s.change(5, func(c *Change, h *Handed) { c.Leave(c.Get(s.asset("1").ID), h) })
	s.is("it leaves", "1 after 4", "")

	// A cluster says only what runs in the place of what.
	s = newShelf(t)
	s.scan(1, seen{tag: "x", build: "a", cves: "1", runs: true}, seen{tag: "y", build: "o", runs: true})
	s.scan(2, seen{tag: "z", build: "b", cves: "2", runs: true, after: []string{"x"}})
	s.is("both run", "", "")
	s.change(2, func(c *Change, h *Handed) { c.Leave(c.Get(s.asset("x").ID), h) })
	s.is("another one took its place", "1 after 1", "")
	s.change(3, func(c *Change, h *Handed) { c.Leave(c.Get(s.asset("z").ID), h) })
	s.is("stopped, with nothing in its place", "", "")

	// What a script handed in under the name of the old one is about any build.
	s = newShelf(t)
	s.scan(1, seen{tag: "x", build: "a", cves: "1"})
	s.scan(2, seen{tag: "z", build: "b", runs: true, after: []string{"x"}})
	s.is("nobody knows where that build is", "", "")

	// latest has another build now, and one of the builds has several tags.
	s = newShelf(t)
	s.scan(1, seen{tag: "1.0", build: "a", made: 1, cves: "1"}, seen{tag: "latest", build: "a", made: 1, cves: "1"})
	s.scan(2, seen{tag: "1.1", build: "b", made: 2})
	s.is("latest is still the old build", "", "")
	s.scan(3, seen{tag: "latest", build: "b", made: 2})
	s.is("latest moves", "1 after 2", "")

	// What nobody can know is not fixed.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1"}, seen{scanner: "grype", tag: "1", build: "a", made: 1, cves: "1 2"})
	s.scan(2, seen{tag: "2", build: "b", made: 2})
	s.is("Grype has not looked yet", "", "")
	s.scan(3, seen{scanner: "grype", tag: "2", build: "b", made: 2, partial: true})
	s.is("Grype broke off", "", "")
	s.scan(4, seen{scanner: "grype", tag: "2", build: "b", made: 2, cves: "2"})
	s.is("Grype has only one of them", "1 after 3", "")
	s.days("2", "2:1")

	// Without a list of packages nobody shows what was repaired. The first day stays, as it does for whatever was not fixed.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1", bare: true})
	s.scan(2, seen{tag: "2", build: "b", made: 2, bare: true})
	s.is("gone with the new version", "", "", "1 new-version")
	s.scan(3, seen{tag: "3", build: "c", made: 3, cves: "1", bare: true})
	s.is("it was never fixed", "", "")
	s.days("3", "1:1")

	// The package is there as before, so the flaw stays open in the version that has it, until that leaves.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1 2"})
	s.scan(2, seen{tag: "2", build: "b", made: 2, silent: "1"})
	s.is("one was repaired, one is left out", "2 after 1", "")
	if v := versionsOf(s.set.all)["image:"+web+"1"]; v.Older || v.Newest || v.Unproven != 1 || s.asset("1").Stays["CVE-2026-1"] != "same-version" {
		t.Errorf("%+v %v", v, s.asset("1").Stays)
	}
	s.scan(3, seen{tag: "3", build: "c", made: 3, silent: "1"})
	s.is("still", "", "")
	s.scan(4, seen{tag: "4", build: "d", made: 4})
	s.is("now it is repaired", "1 after 3", "")
	if v := versionsOf(s.set.all)["image:"+web+"1"]; !v.Older || v.Unproven != 0 {
		t.Errorf("%+v", v)
	}
	// Too much was gone at once. The next version has a little of it again, but most is missing as before.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1 2 3 4 5 6 7 8", bare: true})
	s.scan(2, seen{tag: "1", build: "b", made: 2, cves: "8", bare: true, maybe: true})
	s.is("too much at once", "", "")
	s.scan(3, seen{tag: "2", build: "c", made: 3, cves: "2 8", bare: true, maybe: true})
	s.is("a little of it in the next version", "", "")
	s.scan(4, seen{tag: "3", build: "d", made: 4, cves: "2 3 4 5 8", bare: true, maybe: true})
	s.is("most of it is back", "", "", "1 new-version", "6 new-version", "7 new-version")

	// Two lines end at the same time, and only one of them shows a repair. The weaker one counts.
	s = newShelf(t)
	s.scan(1, seen{tag: "1.0", build: "a", made: 1, cves: "1"}, seen{tag: "1.0-alpine", build: "b", made: 1, cves: "1"})
	s.scan(2, seen{tag: "1.1", build: "c", made: 2}, seen{tag: "1.1-alpine", build: "d", made: 2, bare: true})
	s.is("one of two is proven", "", "", "1 new-version")

	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1"})
	s.scan(2, seen{tag: "2", build: "b", made: 2, silent: "1"})
	s.change(3, func(c *Change, h *Handed) { c.Leave(c.Get(s.asset("1").ID), h) })
	s.is("nobody lists it any more", "", "")
	s.days("2", "1:1") // it is open in the version that has the package as before

	// The newer version was built before anybody had looked at the old one, and its scan broke off. Nothing leaves in silence.
	s = newShelf(t)
	s.scan(10, seen{tag: "1", build: "a", made: 1, cves: "1"})
	s.scan(11, seen{tag: "2", build: "b", made: 5, partial: true, bare: true})
	s.is("it says nothing", "", "")
	if v := versionsOf(s.set.all)["image:"+web+"1"]; v.Older || v.Unproven != 1 {
		t.Errorf("%+v", v)
	}

	// The same with a scan that looked. The old one is replaced, and that is no fix: it was repaired before anybody knew.
	s = newShelf(t)
	s.scan(10, seen{tag: "1", build: "a", made: 1, cves: "1"})
	s.scan(11, seen{tag: "2", build: "b", made: 5})
	s.is("repaired before", "", "", "1 new-version")
	if v := versionsOf(s.set.all)["image:"+web+"1"]; !v.Older || v.Unproven != 0 {
		t.Errorf("%+v", v)
	}

	// It stays open in the old one, because the scan of the next one broke off. When a later one has it again, its deadline
	// goes on and does not start anew.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: 1, cves: "1 2"})
	s.scan(5, seen{tag: "2", build: "b", made: 5, cves: "2", partial: true, bare: true})
	s.scan(6, seen{tag: "2", build: "b", made: 5, cves: "2", partial: true, bare: true})
	s.is("it stays", "", "")
	s.scan(9, seen{tag: "3", build: "c", made: 9, cves: "1 2"})
	s.days("3", "1:1 2:1")

	// Times that are none, and no time at all.
	s = newShelf(t)
	s.scan(1, seen{tag: "1", build: "a", made: -20000, cves: "1"})
	s.scan(2, seen{tag: "2", build: "b", made: 9000})
	s.is("made-up times", "", "")
	s.scan(3, seen{tag: "3", build: "c", cves: "1"})
	s.days("3", "1:3")
	s.scan(4, seen{tag: "4", build: "d", cves: "1"})
	s.days("4", "1:3")
}

// naive is the same, thought out again in the simplest way. It is told which tag is in which line instead of reading it.
type naive struct {
	tags map[string]*naiveTag
}

type naiveTag struct {
	line   string
	number int
	build  string
	made   int
	known  int // the day of the first report
	runs   bool
	has    map[string]int  // since when
	silent map[string]bool // flaws of this build that no report names, although their packages are there
	names  map[string]bool // flaws that its reports have; more in has are open without a report
	stays  map[string]bool // what the newer version does not have, and nobody shows a repair
}

func (n *naive) clone() *naive {
	out := &naive{map[string]*naiveTag{}}
	for name, x := range n.tags {
		y := *x
		y.has, y.stays = maps.Clone(x.has), maps.Clone(x.stays)
		out.tags[name] = &y
	}
	return out
}

func (n *naive) before(name string) string {
	x, best := n.tags[name], ""
	for _, other := range slices.Sorted(maps.Keys(n.tags)) {
		if y := n.tags[other]; y.line == x.line && y.made < x.made && y.number <= x.number {
			if b := n.tags[best]; b == nil || y.number > b.number || y.number == b.number && y.made >= b.made {
				best = other
			}
		}
	}
	return best
}

// earlier is the version before, or for the first of a line the latest one that was made before.
func (n *naive) earlier(name string) string {
	if b := n.before(name); b != "" {
		return b
	}
	x, best := n.tags[name], ""
	for _, other := range slices.Sorted(maps.Keys(n.tags)) {
		if y := n.tags[other]; y.made < x.made && (best == "" || y.made > n.tags[best].made) {
			best = other
		}
	}
	return best
}

func (n *naive) replaced(name string) bool {
	x := n.tags[name]
	for other := range n.tags {
		if b := n.tags[n.before(other)]; b != nil && b.line == x.line && b.build == x.build {
			return true
		}
	}
	return false
}

func (n *naive) open() map[string][]string {
	out := map[string][]string{}
	for name, x := range n.tags {
		for cve := range x.has {
			if x.runs || !n.replaced(name) || x.stays[cve] {
				out[cve] = append(out[cve], name)
			}
		}
	}
	return out
}

// shows is what a build says about a flaw that it does not have in its report.
func (x *naiveTag) shows(cve string, bare bool) string {
	switch {
	case x.silent[cve]:
		if bare {
			return "new-version" // nobody can see that the package is there
		}
		return "same-version"
	case bare:
		return "new-version"
	}
	return "fixed"
}

var order = []string{"same-version", "new-version", "fixed"}

// newer is the best that one of the versions in use shows about a flaw of an earlier one, or nothing.
func (n *naive) newer(than, cve string, bare bool) (best string) {
	old := n.tags[than]
	for name, x := range n.tags {
		if !x.runs && n.replaced(name) || x.made <= old.known {
			continue
		}
		for b := n.before(name); b != ""; b = n.before(b) {
			if y := n.tags[b]; y.line == old.line && y.build == old.build {
				if says := x.shows(cve, bare); slices.Index(order, says) > slices.Index(order, best) {
					best = says
				}
			}
		}
	}
	return best
}

// hold works out what stays open in the versions that were replaced.
func (n *naive) hold(before map[string][]string, bare bool) {
	counts := map[string]bool{}
	for name, x := range n.tags {
		if x.runs || !n.replaced(name) {
			for cve := range x.has {
				counts[cve] = true
			}
		}
	}
	for name, x := range n.tags {
		x.stays = map[string]bool{}
		if x.runs || !n.replaced(name) {
			continue
		}
		for cve := range x.has {
			if !counts[cve] && slices.Contains(before[cve], name) && slices.Contains([]string{"same-version", ""}, n.newer(name, cve, bare)) {
				x.stays[cve] = true
			}
		}
	}
}

func TestRandomVersions(t *testing.T) {
	for seed := range uint64(100) {
		r := rand.New(rand.NewPCG(seed, 7))
		s, model := newShelf(t), &naive{map[string]*naiveTag{}}
		type build struct {
			id     string
			made   int
			cves   map[string]bool
			tags   map[string]bool
			silent map[string]bool
		}
		bare := seed%4 == 1 // a source without lists of packages, such as a registry
		leftSince := map[string]int{}
		builds := map[string]*build{} // the latest of each stream
		next := map[string]int{}
		done := map[string]bool{}
		for day := 1; day < 40; day++ {
			was := model.clone()
			var scans []seen
			gone := ""
			switch action := r.IntN(10); {
			case action < 6: // a new build in one of the streams, under one, two or three tags
				stream := []string{"1.3", "1.4", "main", "alpine"}[r.IntN(4)]
				b := &build{id: fmt.Sprint(stream, "@", day), made: day, cves: map[string]bool{}, tags: map[string]bool{}, silent: map[string]bool{}}
				if old := builds[stream]; old != nil {
					b.cves = maps.Clone(old.cves)
					for cve := range old.silent {
						if r.IntN(2) == 0 {
							b.silent[cve] = true
						}
					}
				}
				for range r.IntN(3) {
					cve := fmt.Sprint(1 + r.IntN(6))
					if b.cves[cve] = !b.cves[cve]; !b.cves[cve] {
						delete(b.cves, cve)
						if r.IntN(3) == 0 {
							b.silent[cve] = true // not repaired, only left out
						}
					} else {
						delete(b.silent, cve)
					}
				}
				next[stream]++
				number, tag, line := next[stream], fmt.Sprint(stream, "-", next[stream]), stream
				switch stream {
				case "1.3", "1.4":
					tag, line = fmt.Sprint(stream, ".", number), "release"
					number += map[string]int{"1.3": 3000, "1.4": 4000}[stream]
				case "alpine":
					tag = fmt.Sprint("1.4.", number, "-alpine")
				}
				b.tags[tag] = true
				model.tags[tag] = &naiveTag{line: line, number: number, known: day}
				if line == "release" && r.IntN(3) == 0 {
					b.tags["latest"] = true
					if model.tags["latest"] == nil {
						model.tags["latest"] = &naiveTag{line: "latest", known: day}
					}
				}
				builds[stream] = b
				for name := range b.tags {
					x := model.tags[name]
					before := maps.Clone(x.has)
					x.build, x.made, x.has, x.silent = b.id, day, map[string]int{}, b.silent
					x.names = maps.Clone(b.cves)
					for cve, since := range before {
						if !b.cves[cve] && x.shows(cve, bare) == "same-version" {
							x.has[cve] = since // the new build has the package as before
						}
					}
					for cve := range b.cves {
						if since, ok := before[cve]; ok {
							x.has[cve] = since
						} else if x.has[cve] = day; leftSince[cve] > 0 {
							x.has[cve] = min(day, leftSince[cve])
						}
					}
				}
			case action < 8: // something starts or stops
				if names := slices.Sorted(maps.Keys(model.tags)); len(names) > 0 {
					x := model.tags[names[r.IntN(len(names))]]
					x.runs = !x.runs
				}
			case action == 8: // one leaves
				if names := slices.Sorted(maps.Keys(model.tags)); len(names) > 1 {
					gone = names[r.IntN(len(names))]
					delete(model.tags, gone)
				}
			}
			for name, x := range model.tags {
				if old := was.tags[name]; old != nil && old.build == x.build && old.runs == x.runs && r.IntN(5) > 0 {
					continue // only some are scanned again
				}
				scans = append(scans, seen{tag: name, build: x.build, made: x.made, cves: strings.Join(slices.Sorted(maps.Keys(x.names)), " "), runs: x.runs, bare: bare, silent: strings.Join(slices.Sorted(maps.Keys(x.silent)), " ")})
			}
			// New findings take over the days of the version before, or of any older one for the first of a line, and
			// all tags of a build have the same.
			byAge := slices.SortedFunc(maps.Keys(model.tags), func(a, b string) int { return cmp.Compare(model.tags[a].made, model.tags[b].made) })
			for _, name := range slices.Concat(byAge, byAge) { // twice, for the tags of one build
				x := model.tags[name]
				if old := was.tags[name]; old != nil && old.build == x.build {
					continue
				}
				from := []string{model.before(name)}
				for other, y := range model.tags {
					if b := model.before(other); from[0] == "" && y.build == x.build {
						from[0] = b
					}
				}
				if from[0] == "" {
					for other, y := range model.tags {
						if y.made < x.made && (from[0] == "" || y.made > model.tags[from[0]].made) {
							from[0] = other
						}
					}
				}
				for other, y := range model.tags {
					if y.build == x.build && other != name || from[0] != "" && y.build == model.tags[from[0]].build {
						from = append(from, other)
					}
				}
				// What still stays open in one that was replaced earlier is no new finding either.
				for b, met := from[0], map[string]bool{}; b != "" && !met[b]; b = model.earlier(b) {
					met[b] = true
					for cve := range model.tags[b].stays {
						if mine, ok := x.has[cve]; ok && x.names[cve] {
							x.has[cve] = min(mine, model.tags[b].has[cve])
						}
					}
				}
				for _, other := range from {
					if y := model.tags[other]; y != nil {
						for cve, since := range y.has {
							if mine, ok := x.has[cve]; ok {
								x.has[cve] = min(mine, since)
							}
						}
					}
				}
			}
			r.Shuffle(len(scans), func(i, j int) { scans[i], scans[j] = scans[j], scans[i] })
			s.change(day, func(c *Change, h *Handed) {
				if gone != "" {
					for _, a := range slices.Clone(s.set.all) {
						if a.Name == web+gone {
							c.Leave(c.Get(a.ID), h)
						}
					}
				}
				for _, x := range scans {
					s.hand(c, h, x)
					if seed%3 == 0 { // the same from another scanner
						x.scanner = "grype"
						s.hand(c, h, x)
					}
				}
			})
			before := was.open()
			if len(scans) > 0 || gone != "" {
				model.hold(before, bare)
			}
			after := model.open()
			withGone := model.clone()
			if gone != "" {
				withGone.tags[gone] = was.tags[gone]
			}
			var fixed, back, left []string
			for _, cve := range slices.Sorted(maps.Keys(before)) {
				if after[cve] != nil {
					continue
				}
				worst, since := "fixed", day
				for _, name := range before[cve] {
					x, old := model.tags[name], was.tags[name]
					since = min(since, old.has[cve])
					says := ""
					if x != nil && x.build != old.build { // the tag has another build now
						says = x.shows(cve, bare)
					} else {
						says = withGone.newer(name, cve, bare)
					}
					if slices.Index(order, says) < slices.Index(order, worst) {
						worst = says
					}
				}
				stays := false
				for name, x := range model.tags { // builds in use can have the package, although nobody says so: it is open there
					if worst != "" && !bare && x.silent[cve] && (x.runs || !model.replaced(name)) {
						x.has[cve], stays = since, true
					}
				}
				if stays {
					continue
				}
				switch worst {
				case "fixed":
					fixed = append(fixed, fmt.Sprint(cve, " after ", day-since))
					done[cve] = true
					delete(leftSince, cve)
				case "":
				default:
					left = append(left, cve+" "+worst)
					if first := leftSince[cve]; first == 0 || since < first {
						leftSince[cve] = since
					}
				}
			}
			for _, cve := range slices.Sorted(maps.Keys(after)) {
				if before[cve] == nil {
					if done[cve] {
						back = append(back, cve)
					}
					done[cve] = false
				}
			}
			s.is(fmt.Sprint("seed ", seed, " day ", day), strings.Join(fixed, ", "), strings.Join(back, ", "), left...)
			for name, x := range model.tags {
				var want []string
				for _, cve := range slices.Sorted(maps.Keys(x.has)) {
					want = append(want, fmt.Sprint(cve, ":", x.has[cve]))
				}
				s.days(name, strings.Join(want, " "))
			}
			of := versionsOf(s.set.all)
			for name, x := range model.tags {
				i := of["image:"+web+name]
				if i.Older != (model.replaced(name) && !x.runs && len(x.stays) == 0) || i.Unproven != len(x.stays) || i.Runs != x.runs || i.Name+":" != web {
					t.Errorf("seed %d day %d: %s is %+v", seed, day, name, i)
				}
			}
			for name := range model.tags { // of each build in use, one stands for all
				x, stands := model.tags[name], 0
				for other, y := range model.tags {
					if i := of["image:"+web+other]; y.build == x.build && !i.Older && i.As == "" {
						stands++
					}
				}
				if i := of["image:"+web+name]; !i.Older && stands != 1 {
					t.Errorf("seed %d day %d: %d stand for %s", seed, day, stands, x.build)
				}
			}
			if t.Failed() {
				t.Log("before", before["1"], "after", after["1"], "gone", gone)
				for _, x := range scans {
					t.Logf("scan %+v", x)
				}
				for name, x := range was.tags {
					t.Logf("was %s %+v", name, *x)
				}
				for name, x := range model.tags {
					t.Logf("%s %+v", name, *x)
				}
				return
			}
		}
	}
}
