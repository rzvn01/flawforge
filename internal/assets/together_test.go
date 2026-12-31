package assets

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// slowly compares a finding with every version by itself, as it was done before.
func (c *Change) slowly(t *testing.T, cve string, had *Asset, place *version, now []*version, places map[string]*version, earlier bool) (best *triage.Outcome) {
	t.Helper()
	for _, v := range now {
		of := v
		if places != nil {
			of = places[v.id]
		}
		if !v.counts() || !of.after(place, map[*version]bool{}, earlier) {
			continue
		}
		o := &triage.Outcome{Word: triage.FateOpen, Why: triage.WhyNotLooked}
		if a := v.report(had.Scanner); a != nil {
			o = c.slowlyBetween(t, cve, had, a)
		}
		if best == nil || rank(o) > rank(best) {
			best = o
		}
	}
	return best
}

func (c *Change) slowlyBetween(t *testing.T, cve string, had, now *Asset) *triage.Outcome {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if now.View == nil {
		return &triage.Outcome{Word: triage.FateOpen, Why: triage.WhyUnproven}
	}
	list, err := c.listOf(now)
	must(err)
	seen, m := had.View, c.missing(had, c.hitsOf(had), cve)
	must(c.beside(m, had, c.asThen(had)))
	l := had.Lost[cve]
	if l != nil {
		m.Kinds = l.Places
		if seen = nil; l.Last >= 0 && l.Last < len(had.Before) {
			seen = had.Before[l.Last]
		}
	} else {
		m.Kinds, err = c.placesIn(had, m)
		must(err)
	}
	e := evidence(now.View, seen, list)
	e.Newer = triage.Yes
	flaws := c.set.book.all()
	before, has := marks(flaws, had), marks(flaws, now)
	lacks := !c.lookedFor(had, before, has, &Handed{From: now.From, Sure: now.View.Sure}) && (shrunk(before, has) || l != nil && l.Much && stillMuch(had, has))
	if e.Looked && !now.View.Whole && (now.Asks != 0 || now.Doubt != "" || lacks) {
		e.Looked, e.NotLooked = false, triage.WhyShrunk
	}
	e.All = m.Grave && e.Build == triage.No && c.lookedForAll(had, now, c.hitsOf(had), m, list)
	o := c.handed.last(c.givenOf(now).judge(m, e, nil), m.Grave, now.View, list)
	return &o
}

func (c *Change) slowlyElsewhere(t *testing.T, cve string, u use, now []*version) map[*Asset]string {
	t.Helper()
	there, had := map[*Asset]string{}, u.in.report(u.scanner)
	m := c.missing(had, c.hitsOf(had), cve)
	if l := had.Lost[cve]; l != nil {
		m.Kinds = l.Places
	} else if list, err := c.storedOnce(had); err != nil {
		t.Fatal(err)
	} else {
		m.Kinds = placesOf(list, m)
	}
	if err := c.beside(m, had, c.asThen(had)); err != nil {
		t.Fatal(err)
	}
	for _, v := range now {
		if a := v.report(u.scanner); v.counts() && a != nil && a.View != nil {
			list, err := c.listOf(a)
			if err != nil {
				t.Fatal(err)
			}
			o := triage.Judge(m, &triage.Evidence{By: a.Scanner, At: a.View.At, Packages: list, Release: triage.SameRelease(had.OS, a.View.OS), Order: triage.OrderOf(a.View.OS)})
			if o.Failed || o.Why == triage.WhyStill || o.Why == triage.WhyFlawed {
				there[a] = o.Why
			}
		}
	}
	return there
}

// aTag is a random report about a tag of an image.
func aTag(r *rand.Rand, day int, now time.Time) report.Report {
	x := report.Report{Scanner: []string{"trivy", "trivy", "grype"}[r.IntN(3)], Scanned: now, Asset: report.Asset{Kind: Image, Name: fmt.Sprintf("shop:%d.%d", 1+r.IntN(2), r.IntN(9)),
		ID: fmt.Sprint("sha256:", r.IntN(30)), OS: []string{"Debian 12", "Debian 12", "Debian 12", "Debian 13", "Alpine 3.20"}[r.IntN(5)]}}
	if r.IntN(4) > 0 {
		x.Asset.Built = now.AddDate(0, 0, -r.IntN(day+3))
	}
	if r.IntN(2) == 0 {
		x.Asset.Used = []string{"shop/Deployment/web"}
	}
	if r.IntN(12) == 0 {
		x.Partial = "it stopped"
	}
	if r.IntN(6) > 0 {
		x.Packages = &report.Packages{Worth: []report.Worth{report.Complete, report.Complete, report.Unknown}[r.IntN(3)], Kinds: [][]string{{"deb"}, {"deb"}, {"deb", "npm app"}}[r.IntN(3)]}
	}
	few := r.IntN(5) == 0 // most of it is missing
	for k := range 14 {
		name, version := fmt.Sprint("p", k%6), fmt.Sprintf("1.%d-1", r.IntN(3)*r.IntN(2))
		kind := "deb"
		if x.Packages != nil && k%6 == 5 && len(x.Packages.Kinds) > 1 {
			kind = "npm app"
		}
		if x.Packages != nil && r.IntN(5) > 0 {
			x.Packages.Put(kind, name, version)
		}
		if few && k > 1 || r.IntN(3) == 0 {
			continue
		}
		cve := fmt.Sprint("CVE-2026-", k)
		switch r.IntN(20) {
		case 0:
			x.Ignored = append(x.Ignored, cve)
			continue
		case 1:
			x.Ignored = append(x.Ignored, cve+" "+name)
			continue
		}
		x.Findings = append(x.Findings, report.Finding{CVE: cve, Package: name, Installed: version, Fixed: []string{"", "1.1-1", "1.2-1", "1.2-1, 2.0-1"}[k%4], Severity: []string{"Critical", "High", "Low"}[k%3]})
		if x.Packages != nil {
			x.Packages.Put(kind, name, version)
		}
	}
	return x
}

// What is worked out once for all that are alike is the same as for each finding and version by itself: the verdict, its
// reason and its proof.
func TestVersionsThatAreAlike(t *testing.T) {
	words, asked, shared := map[triage.Fate]int{}, 0, 0
	for seed := range uint64(12) {
		r, b := rand.New(rand.NewPCG(seed, 5)), newBench(t)
		for day := range 25 {
			b.now = b.now.Add(24 * time.Hour)
			c, h := b.set.Change(), b.handed()
			h.Calm = &triage.Quiet{Days: 7}
			var last *report.Report
			for range 1 + r.IntN(4) {
				x := aTag(r, day, b.now)
				if last != nil && r.IntN(2) == 0 { // another tag with the same packages, but not all findings
					name, id := x.Asset.Name, x.Asset.ID
					x = *last
					x.Asset.Name, x.Asset.ID = name, id
					x.Findings = slices.DeleteFunc(slices.Clone(x.Findings), func(report.Finding) bool { return r.IntN(3) > 0 })
				}
				one := x
				last = &one
				from := *h
				if r.IntN(2) == 0 {
					from.From, from.Sure = []string{"cluster"}, []report.Sorts{0, report.Severities, report.Severities | report.WithoutFix}[r.IntN(3)]
				}
				from.Complete = r.IntN(4) == 0
				c.Take(&x, &from) // it can be refused
			}
			was := families(c.set.all)["shop"]
			if err := c.Settle(); err != nil {
				t.Fatal(err)
			}
			now := families(c.now)["shop"]
			c.pairs, c.then = newPairs(), nil
			next, places := lineUp(now), map[string]*version{}
			for _, v := range next {
				places[v.id] = v
			}
			for _, list := range [][]*version{lineUp(was), next} {
				for _, place := range list {
					for _, had := range place.assets {
						for cve := range marks(c.set.book.all(), had) {
							for _, earlier := range []bool{false, true} {
								got, err := c.newer(cve, had, place, next, nil, earlier)
								if err != nil {
									t.Fatal(err)
								}
								if want := c.slowly(t, cve, had, place, next, nil, earlier); !reflect.DeepEqual(got, want) {
									t.Fatalf("seed %d, day %d, %s of %s: %+v\nexpected %+v", seed, day, cve, had.Name, got, want)
								} else if want != nil {
									words[want.Word]++
									asked++
								}
							}
							u := use{in: place, scanner: had.Scanner}
							got, err := c.elsewhere(cve, u, next)
							if err != nil {
								t.Fatal(err)
							}
							if want := c.slowlyElsewhere(t, cve, u, next); !maps.Equal(got, want) {
								t.Fatalf("seed %d, day %d, %s of %s elsewhere: %v\nexpected %v", seed, day, cve, had.Name, got, want)
							}
						}
					}
				}
			}
			shared += len(c.pairs.verdicts)
			c.pairs, c.then = nil, nil
			b.save(c)
		}
	}
	if len(words) < 4 || shared*20 > asked*19 {
		t.Error("the images are too much alike or not enough:", words, asked, shared)
	}
}

// many hands in one version of an image with many CVEs and then many newer ones that are in use.
func many(t *testing.T, cves, tags int, installed func(tag int) string, fixed func(cve int) string) (first, again int) {
	t.Helper()
	b := newBench(t)
	b.now = b.now.AddDate(0, 6, 0)
	one := func(tag, built int, version string, cves int) *report.Report {
		x := &report.Report{Scanner: "trivy", Scanned: b.now, Asset: report.Asset{Kind: Image, Name: fmt.Sprint("shop:1.", tag), ID: fmt.Sprint("sha256:", tag), OS: "Debian 12", Built: b.now.AddDate(0, 0, -100).Add(time.Duration(built) * time.Minute)}}
		x.Packages = &report.Packages{Worth: report.Complete, Kinds: []string{"deb"}}
		x.Packages.Put("deb", "p", version)
		if tag > 0 {
			x.Asset.Used = []string{fmt.Sprint("shop/Deployment/web", tag)}
		}
		for k := range cves {
			x.Findings = append(x.Findings, report.Finding{CVE: fmt.Sprintf("CVE-2026-%05d", k), Package: "p", Installed: version, Fixed: fixed(k), Severity: "High"})
		}
		return x
	}
	hand := func(list ...*report.Report) int {
		b.now = b.now.Add(24 * time.Hour)
		c, h := b.set.Change(), b.handed()
		for _, x := range list {
			x.Scanned = b.now
			if _, err := c.Take(x, h); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Settle(); err != nil {
			t.Fatal(err)
		}
		b.save(c)
		return c.verdicts
	}
	hand(one(0, 0, "1", cves))
	var list []*report.Report
	for i := range tags {
		list = append(list, one(i+1, i+1, installed(i), 0))
	}
	first = hand(list...)
	return first, hand(one(tags+1, tags+1, installed(tags), 0))
}

// The work grows with the findings plus the versions. When nothing is alike it has an end, and so it has with every later
// report about the image.
func TestWorkOfManyVersions(t *testing.T) {
	defer func(n, few int) { mostVerdicts, fewVersions = n, few }(mostVerdicts, fewVersions)
	mostVerdicts, fewVersions = 20_000, 5
	const cves, tags = 1000, 300
	same := func(int) string { return "2" }
	for _, x := range []struct {
		what      string
		installed func(int) string
		fixed     func(int) string
		most      int
	}{
		{"all alike", same, func(int) string { return "" }, cves + tags},
		{"every version differs", func(i int) string { return fmt.Sprint("2.", i) }, func(int) string { return "" }, cves + 4*tags},
		{"every finding differs", same, func(k int) string { return fmt.Sprint("9.", k) }, 4*cves + tags},
		{"everything differs", func(i int) string { return fmt.Sprint("2.", i) }, func(k int) string { return fmt.Sprint("9.", k) }, 3 * mostVerdicts},
	} {
		if first, again := many(t, cves, tags, x.installed, x.fixed); first > x.most || again > x.most || first == 0 {
			t.Errorf("%s: %d verdicts, and %d for one more version; expected at most %d", x.what, first, again, x.most)
		}
	}
}

// Above the limit, a finding can only stay open longer than it would, and never count as repaired although it is not.
func TestTheNewestVersionsAreAsked(t *testing.T) {
	defer func(n, few int) { mostVerdicts, fewVersions = n, few }(mostVerdicts, fewVersions)
	less := 0
	for seed := range uint64(40) {
		r, b := rand.New(rand.NewPCG(seed, 6)), newBench(t)
		for day := range 20 {
			b.now = b.now.Add(24 * time.Hour)
			c, h := b.set.Change(), b.handed()
			for range 2 {
				x := aTag(r, day, b.now)
				x.Asset.Used = []string{"shop/Deployment/web"}
				c.Take(&x, h)
			}
			if err := c.Settle(); err != nil {
				t.Fatal(err)
			}
			next := lineUp(families(c.now)["shop"])
			for _, place := range next {
				for _, had := range place.assets {
					for _, cve := range slices.Sorted(maps.Keys(marks(c.set.book.all(), had))) {
						mostVerdicts, fewVersions = 0, 2
						c.pairs = newPairs()
						got, err := c.newer(cve, had, place, next, nil, true)
						if err != nil {
							t.Fatal(err)
						}
						want := c.slowly(t, cve, had, place, next, nil, true)
						if (got == nil) != (want == nil) || got != nil && rank(got) > rank(want) {
							t.Fatalf("seed %d: %+v, but all versions say %+v", seed, got, want)
						} else if got != nil && rank(got) < rank(want) {
							less++
						}
					}
				}
			}
			c.pairs = nil
			mostVerdicts, fewVersions = 1_000_000, 50
			b.save(c)
		}
	}
	if less == 0 {
		t.Error("the limit was never reached")
	}
}

// openIn returns the CVEs that are open in some version of an image after a change.
func openIn(c *Change, image string) map[string][]use {
	return inUse(c.set.book.all(), lineUp(families(c.now)[image]))
}

// What is open when all versions are asked is open above the limit, too, whatever the newest ones say.
func TestNothingClosesAboveTheLimit(t *testing.T) {
	defer func(n, few int) { mostVerdicts, fewVersions = n, few }(mostVerdicts, fewVersions)
	longer := 0
	for seed := range uint64(80) {
		r, b := rand.New(rand.NewPCG(seed, 8)), newBench(t)
		for day := range 20 {
			b.now = b.now.Add(24 * time.Hour)
			var open [2]map[string][]use
			var last *Change
			again := [2]uint64{r.Uint64(), r.Uint64()}
			for i, few := range []int{1 + r.IntN(2), 1000} {
				mostVerdicts, fewVersions = 0, few
				same := rand.New(rand.NewPCG(again[0], again[1])) // the same reports for both
				c, h := b.set.Change(), b.handed()
				for range 2 + same.IntN(4) {
					x := aTag(same, day, b.now)
					x.Scanner = "trivy"
					if same.IntN(4) > 0 { // most tags run
						x.Asset.Used = []string{"shop/Deployment/" + x.Asset.Name}
					}
					if same.IntN(3) == 0 { // its scanner was told to leave out nearly everything
						x.Findings = slices.DeleteFunc(x.Findings, func(f report.Finding) bool {
							leave := same.IntN(5) > 0
							if leave {
								x.Ignored = append(x.Ignored, f.CVE)
							}
							return leave
						})
					}
					c.Take(&x, h)
				}
				if err := c.Settle(); err != nil {
					t.Fatal(err)
				}
				open[i], last = openIn(c, "shop"), c
			}
			for cve := range open[1] {
				if open[0][cve] == nil {
					t.Fatalf("seed %d, day %d: %s is not open any more, but asking all versions says that it is", seed, day, cve)
				}
			}
			longer += len(open[0]) - len(open[1])
			b.save(last)
		}
	}
	if longer == 0 {
		t.Error("the limit was never reached")
	}
}

// The newest version was told to leave the finding out, and one before it still has the package with the flaw.
func TestLeftOutInTheNewestVersion(t *testing.T) {
	defer func(n, few int) { mostVerdicts, fewVersions = n, few }(mostVerdicts, fewVersions)
	for _, few := range []int{1, 2, 50} {
		mostVerdicts, fewVersions = 0, few
		b := newBench(t)
		hand := func(list ...report.Report) *Change {
			b.now = b.now.Add(24 * time.Hour)
			c, h := b.set.Change(), b.handed()
			for _, x := range list {
				x.Scanned = b.now
				if _, err := c.Take(&x, h); err != nil {
					t.Fatal(err)
				}
			}
			if err := c.Settle(); err != nil {
				t.Fatal(err)
			}
			b.save(c)
			return c
		}
		tag := func(n int, version string) report.Report {
			x := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: Image, Name: fmt.Sprint("shop:1.", n), ID: fmt.Sprint("sha256:", n), OS: "Debian 12", Built: b.now.AddDate(0, 0, n-30)}, Packages: &report.Packages{Worth: report.Complete, Kinds: []string{"deb"}}}
			x.Packages.Put("deb", "p", version)
			if n > 0 {
				x.Asset.Used = []string{fmt.Sprint("shop/Deployment/web", n)}
			}
			return x
		}
		first := tag(0, "1")
		first.Findings = []report.Finding{{CVE: "CVE-2026-1", Package: "p", Installed: "1", Fixed: "2", Severity: "High"}}
		hand(first)
		newest := tag(3, "3")
		newest.Ignored = []string{"CVE-2026-1"}
		if c := hand(tag(1, "2"), tag(2, "1"), newest); len(openIn(c, "shop")) != 1 || len(c.Left)+len(c.Fixed) != 0 {
			t.Errorf("%d versions asked: open %v, left %+v, fixed %+v", few, openIn(c, "shop"), c.Left, c.Fixed)
		}
	}
}
