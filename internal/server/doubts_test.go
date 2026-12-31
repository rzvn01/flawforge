package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// filtering is a source whose scanner can be told to leave something out.
type filtering struct {
	*testing.T
	on     []*Server
	toy    *toy
	now    time.Time // of the scans
	hidden parser.Sorts
	rounds int
	bare   bool // the reports have no list of packages, as those of Harbor
	scans  int
}

const oneImage = 25 + 25 + 5 // low, without a fix (medium), high

func newFiltering(t *testing.T, images int) *filtering {
	x := &filtering{}
	x.fill(t, images)
	return x
}

func (x *filtering) fill(t *testing.T, images int) {
	on, of := withToys(t, "toy-images", 2, "East")
	x.T, x.on, x.toy, x.now = t, on, of["East"], time.Now().Add(-40*time.Hour)
	for i := range images {
		x.scan(i)
	}
	x.fetch()
}

func imageName(i int) string { return fmt.Sprint("shop-", i, ":1") }

// scan has the scanner look at an image. Without are the sorts that a new build does not have. The list of packages shows
// also what a filter hides.
func (x *filtering) scan(i int, without ...parser.Sorts) {
	x.now = x.now.Add(time.Minute)
	r := imageReport(imageName(i), fmt.Sprint("build ", i, " ", len(without)), x.now)
	add := func(n int, level int, severity, fixed string) {
		sort := parser.Severity(level)
		if fixed == "" {
			sort |= parser.WithoutFix
		}
		gone := x.hidden
		for _, s := range without {
			gone |= s
		}
		for k := range n {
			f := finding(fmt.Sprintf("CVE-2026-%d%d%03d", level, i, k), severity, "1", fixed)
			f.Package = "program of " + f.CVE
			if gone&sort == 0 {
				r.Findings = append(r.Findings, f)
			}
			if (gone&^x.hidden)&sort == 0 {
				r.Packages.Put("deb", f.Package, f.Installed)
			}
		}
	}
	add(25, 1, "Low", "2")
	add(25, 2, "Medium", "")
	add(5, 3, "High", "2")
	if x.bare {
		r.Packages = nil
	}
	x.scans++
	x.toy.units[imageName(i)] = &toyUnit{x.scans, "ns/Deployment/" + imageName(i) + "/c", "", []parser.Report{r}}
}

// fetch has one replica after the other ask the source.
func (x *filtering) fetch() *fetched {
	x.Helper()
	x.rounds++
	s := x.on[x.rounds%2]
	ok(x.T, s.syncReports(x.Context()))
	f := fetchNow(x.T, s, "East")
	if f.Problem != "" {
		x.Fatal(f.Problem, f.Do)
	}
	for _, s := range x.on {
		ok(x.T, s.syncReports(x.Context()))
	}
	return f
}

// is checks how many findings an image shows on both replicas, how many of them wait, and how many of a sort are fixed.
func (x *filtering) is(what string, i, open, kept int) {
	x.Helper()
	for _, s := range x.on {
		a := s.asset(imageName(i))
		if a == nil || a.Kept != kept || len(s.openOn(imageName(i))) != open || (a.Partial != "") != (kept > 0) {
			x.Errorf("%s: image %d has %d findings instead of %d: %+v", what, i, len(s.openOn(imageName(i))), open, a)
		}
	}
}

func (x *filtering) fixed(what string, level, i, want int) {
	x.Helper()
	x.past(what, "fixed", level, i, want)
}

// left is the same for what is gone with a new version.
func (x *filtering) left(what string, level, i, want int) {
	x.Helper()
	x.past(what, "unreported", level, i, want)
}

func (x *filtering) past(what, kind string, level, i, want int) {
	x.Helper()
	n := 0
	for k := range 25 {
		rows, err := x.on[0].db.HistoryOfCVE(x.Context(), fmt.Sprintf("CVE-2026-%d%d%03d", level, i, k), 100)
		ok(x.T, err)
		for _, r := range rows {
			if r.Kind == kind {
				n++
			}
		}
	}
	if n != want {
		x.Errorf("%s: %d %s on image %d instead of %d", what, n, kind, i, want)
	}
}

func (x *filtering) asks(what string, f *fetched, sorts ...string) {
	x.Helper()
	var got []string
	for _, d := range f.Result.Doubts {
		got = append(got, d.Sort)
	}
	if fmt.Sprint(got) != fmt.Sprint(sorts) {
		x.Errorf("%s: it asks about %v instead of %v", what, got, sorts)
	}
}

const low = parser.Sorts(1 << 1)

// The list of packages of a new build shows at once that they are gone, whatever the other images have.
func TestOneImageIsRebuiltWithAList(t *testing.T) {
	x := newFiltering(t, 4)
	x.scan(1, low)
	x.asks("a rebuild is no question", x.fetch())
	x.is("the list shows it", 1, oneImage-25, 0)
	x.fixed("the list shows it", 1, 1, 25)
	x.left("the list shows it", 1, 1, 0)
}

// One image is built anew while the others stay as they are. No report lists its packages.
func TestOneImageIsRebuilt(t *testing.T) {
	x := &filtering{bare: true}
	x.fill(t, 4)
	x.scan(1, low)
	x.asks("a rebuild is no question", x.fetch())
	x.is("nobody has looked at another one since", 1, oneImage, 25)
	x.fixed("not yet", 1, 1, 0)
	x.scan(2)
	x.fetch()
	x.is("another image shows that low ones are looked for", 1, oneImage-25, 0)
	x.fixed("nobody shows a repair", 1, 1, 0)
	x.left("without a person", 1, 1, 25)
	x.is("the other one", 2, oneImage, 0)
	// Nothing at all is left. The scans before and after it are in the same round.
	x.scan(0)
	x.scan(3, low|parser.WithoutFix|parser.Severities)
	x.scan(2)
	x.asks("nothing is left", x.fetch())
	x.is("nothing is left", 3, 0, 0)
	x.left("low", 1, 3, 25)
	x.left("without a fix", 2, 3, 25)
}

// Somebody sets a filter for all images.
func TestFilterForAll(t *testing.T) {
	for _, c := range []struct {
		hidden parser.Sorts
		sort   string
		level  int
	}{{low, "low", 1}, {parser.WithoutFix, "without-fix", 2}} {
		x := newFiltering(t, 4)
		x.hidden = c.hidden
		x.scan(0)
		x.scan(1)
		x.asks(c.sort+", at the first two", x.fetch(), c.sort)
		x.scan(2)
		x.scan(3)
		f := x.fetch()
		x.asks(c.sort+", at all", f, c.sort)
		if d := f.Result.Doubts[0]; d.Images != 4 || !strings.HasPrefix(d.Text, "No report has findings ") || !strings.Contains(d.Text, x.now.UTC().Format(time.DateOnly)) && !strings.Contains(d.Text, x.now.Add(-time.Hour).UTC().Format(time.DateOnly)) {
			t.Errorf("%+v", d)
		}
		for i := range 4 {
			x.scan(i)
		}
		x.asks(c.sort+", again", x.fetch(), c.sort)
		for i := range 4 {
			x.is(c.sort, i, oneImage, 25)
			x.fixed(c.sort, c.level, i, 0)
		}

		// An administrator says that it is right, on one replica. The other one asks the source next.
		me := &person{t: t}
		me.v1(x.on[0], "POST /connections/East/confirm", object{"sort": "high"}, 409)
		if text := fmt.Sprint(me.v1(x.on[1], "GET /connections", nil, 200)); !strings.Contains(text, "No report has findings") {
			t.Error("the other replica does not ask: ", text)
		}
		me.v1(x.on[0], "POST /connections/East/confirm", object{"sort": c.sort}, 202)
		for _, s := range x.on {
			if text := fmt.Sprint(me.v1(s, "GET /connections", nil, 200)); strings.Contains(text, "No report has findings") {
				t.Error("it is still asked: ", text)
			}
		}
		x.on[0].link("East").pressed.Store(false)
		x.rounds = 0
		x.asks("confirmed", x.fetch())
		for i := range 4 {
			// The image is the same, so nobody can have repaired it. It stays open, now for this reason.
			if a := x.on[0].asset(imageName(i)); len(x.on[0].openOn(imageName(i))) != oneImage || len(a.Lost) != 25 || a.Asks != 0 {
				t.Errorf("confirmed: image %d has %d, %d of them lost, and asks for %v", i, len(x.on[0].openOn(imageName(i))), len(a.Lost), a.Asks)
			}
			x.fixed("confirmed, but the image is the same", c.level, i, 0)
		}
		me.v1(x.on[1], "POST /connections/East/confirm", object{"sort": c.sort}, 409)

		// It counts until such findings are back.
		again := func(hidden parser.Sorts) *fetched {
			x.hidden = hidden
			for i := range 4 {
				x.now = time.Now().Add(-time.Minute)
				x.scan(i)
				time.Sleep(2 * time.Millisecond)
			}
			return x.fetch()
		}
		x.asks("still none", again(c.hidden))
		x.asks("they are back", again(0))
		x.is("they are back", 0, oneImage, 0)
		x.asks("a filter that came later", again(c.hidden), c.sort)
		for i := range 4 {
			x.is("a filter that came later", i, oneImage, 25)
			x.fixed("a filter that came later", c.level, i, 0)
		}
	}
}

// A filter is on for a while only. Images that were scanned meanwhile have not lost anything.
func TestFilterForAWhile(t *testing.T) {
	x := newFiltering(t, 6)
	x.hidden = low
	x.scan(0)
	x.scan(1)
	x.fetch()
	x.hidden = 0
	x.scan(2)
	x.scan(3)
	x.fetch()
	for i := range 2 {
		x.is("the ones with low findings are from before and after", i, oneImage, 25)
		x.fixed("a filter for a while", 1, i, 0)
	}
	x.scan(0)
	x.scan(1)
	x.asks("all is back", x.fetch())
	for i := range 2 {
		x.is("all is back", i, oneImage, 0)
		x.fixed("all is back", 1, i, 0)
	}
}
