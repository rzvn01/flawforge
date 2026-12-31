package assets

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// When an image is replaced, each of its findings is compared with every newer version in use, and both can be thousands.
// Most versions show the same, and most findings ask the same: what is worked out once stands for all that are alike.

// alike are versions whose reports show exactly the same, apart from their time. The first one speaks for all of them.
type alike struct {
	at     []int // positions of the versions, in their order
	of     []*Asset
	e      *triage.Evidence // without what depends on the finding; nil when the report says nothing about any
	why    string           // then
	listed *report.Packages // of the report
}

// aboutVersions says which findings are compared with the same evidence.
type aboutVersions struct {
	had  *Asset
	came cameAfter
	seen *View // the report that had the finding last
	held bool  // much else had gone with it
	lost *Lost // of one that is open because its connection reads less or because of its age: heldLost or lessLost
}

var heldLost, lessLost = &Lost{Why: triage.WhySettings}, &Lost{Why: triage.WhySettings, Less: true}

// question is a finding in all that matters for a verdict. Another CVE in the same packages gets the same answer.
type question struct {
	about aboutVersions
	text  string
}

var (
	// mostVerdicts is how many verdicts about one report are worked out when nothing is alike. Above that only the newest
	// versions are asked: when they show no repair, the finding stays open.
	mostVerdicts = 1_000_000
	fewVersions  = 50 // that are always asked
)

// asked describes a finding, and which look had it last.
func (c *Change) asked(cve string, had *Asset) (m *triage.Missing, seen *View, held bool, err error) {
	seen, m = had.View, c.missing(had, c.hitsOf(had), cve)
	if err = c.beside(m, had, c.asThen(had)); err != nil {
		return
	}
	if l := had.Lost[cve]; l != nil { // one that was kept is of an earlier report
		m.Kinds, held = l.Places, l.Much
		if seen = nil; l.Last >= 0 && l.Last < len(had.Before) {
			seen = had.Before[l.Last]
		}
	} else {
		m.Kinds, err = c.placesIn(had, m)
	}
	return
}

// textOf is everything of a finding that a verdict looks at, apart from the CVE itself.
func (c *Change) textOf(m *triage.Missing, had *Asset) string {
	var b strings.Builder
	add := func(texts ...string) {
		for _, s := range texts {
			b.Write(binary.AppendUvarint(nil, uint64(len(s))))
			b.WriteString(s)
		}
	}
	flag := func(yes bool) { add(map[bool]string{true: "1"}[yes]) }
	flag(m.Grave)
	flag(m.More)
	flag(m.Guess)
	level := 0
	for h := range c.hitsOf(had).of(m.CVE) {
		level = max(level, int(h.Rating()>>7)) // see lookedForAll
	}
	add(strconv.Itoa(level), strconv.Itoa(len(m.Packages)))
	for i := range m.Packages {
		p := &m.Packages[i]
		add(p.Name, p.Version, p.Fixed, strconv.Itoa(len(p.Beside)))
		add(p.Beside...)
		flag(p.Branch)
	}
	flag(m.Kinds == nil)
	add(m.Kinds...)
	return b.String()
}

// sumOf stands for a list of packages.
func (c *Change) sumOf(p *report.Packages) (string, error) {
	if p == nil {
		return "", nil
	}
	sum, known := c.pairs.sums[p]
	if !known {
		h := sha256.New()
		if err := json.NewEncoder(h).Encode(p); err != nil {
			return "", err
		}
		sum = string(h.Sum(nil))
		c.pairs.sums[p] = sum
	}
	return sum, nil
}

// alikeFor puts the versions together that show the same about the findings of a report.
func (c *Change) alikeFor(about aboutVersions, came []*version) ([]*alike, error) {
	if all, known := c.pairs.alike[about]; known {
		return all, nil
	}
	var all []*alike
	by := map[string]*alike{}
	for i, v := range came {
		one := &alike{why: triage.WhyNotLooked}
		a, key := v.report(about.had.Scanner), "none"
		switch {
		case a == nil:
		case a.View == nil: // stored by an earlier version
			one.why, key = triage.WhyUnproven, "old"
		case (a.View.Fetched || a.View.Bound) && (about.lost.lessIsRead(about.seen, a.View) || less(about.seen, a.View)):
			one.why, key = triage.WhySettings, "less"
		default:
			list, err := c.listOf(a)
			if err != nil {
				return nil, err
			}
			e := evidence(a.View, about.seen, list)
			e.Newer = triage.Yes
			if e.Looked && !a.View.Whole && (a.Asks != 0 || a.Doubt != "" || c.lacksMuch(about.had, a, about.held)) {
				e.Looked, e.NotLooked = false, triage.WhyShrunk
			}
			one.e, one.listed = e, list
			sum, err := c.sumOf(list)
			if err != nil {
				return nil, err
			}
			var worth report.Worth
			if e.Packages != nil {
				worth = e.Packages.Worth
			}
			text, err := json.Marshal([]any{e.By, e.Release, e.Order, e.Thing, e.Build, e.Newer, e.ThingWhy, e.Looked, e.NotLooked, e.Network, e.Packages != nil, worth,
				a.View.Whole, a.View.Bound, a.View.Fetched, c.shows(a), slices.ContainsFunc(a.From, func(id string) bool { return slices.Contains(about.had.From, id) })})
			if err != nil {
				return nil, err
			}
			key = string(text) + sum
		}
		g := by[key]
		if g == nil {
			g = one
			by[key], all = g, append(all, g)
		}
		g.at, g.of = append(g.at, i), append(g.of, a)
	}
	if most := max(fewVersions, mostVerdicts/max(1, len(about.had.hits))); len(all) > most {
		slices.SortFunc(all, func(a, b *alike) int { return b.at[len(b.at)-1] - a.at[len(a.at)-1] })
		all, c.pairs.cut[about] = all[:most], true
		slices.SortFunc(all, func(a, b *alike) int { return a.at[0] - b.at[0] })
	}
	c.pairs.alike[about] = all
	return all, nil
}

// says is the verdict of one of these versions.
func (c *Change) says(g *alike, k int, m *triage.Missing, had *Asset) *triage.Outcome {
	if g.e == nil {
		if g.why == triage.WhySettings && !m.Grave {
			return &triage.Outcome{Word: triage.FateUnreported, Why: g.why}
		}
		return &triage.Outcome{Word: triage.FateOpen, Why: g.why}
	}
	c.verdicts++
	a, e := g.of[k], *g.e
	if k > 0 {
		own := evidence(a.View, nil, nil)
		e.Scan, e.At = own.Scan, own.At
	}
	e.All = m.Grave && e.Build == triage.No && c.lookedForAll(had, a, c.hitsOf(had), m, g.listed)
	o := c.handed.last(c.givenOf(a).judge(m, &e, nil), m.Grave, a.View, g.listed)
	return &o
}

// toldToLeaveOut returns the assets whose last report says that its scanner was told to leave out something of a CVE.
func (c *Change) toldToLeaveOut(cve string) map[string]bool {
	if c.pairs.told == nil {
		c.pairs.told = map[string]map[string]bool{}
		for _, a := range c.now {
			id, g := a.ID, c.givenOf(a)
			if g == nil {
				continue
			}
			for text := range g.ignored {
				cve, _, _ := strings.Cut(text, " ")
				if c.pairs.told[cve] == nil {
					c.pairs.told[cve] = map[string]bool{}
				}
				c.pairs.told[cve][id] = true
			}
		}
	}
	return c.pairs.told[cve]
}

// bestOf returns the best that some versions show about a finding: of equal ones, the one of the oldest version.
func (c *Change) bestOf(cve string, had *Asset, key cameAfter, came []*version) (*triage.Outcome, error) {
	if len(came) == 0 {
		return nil, nil
	}
	m, seen, held, err := c.asked(cve, had)
	if err != nil {
		return nil, err
	}
	about := aboutVersions{had, key, seen, held, had.Lost[cve]}
	if l := about.lost; l != nil && l.Why != triage.WhySettings {
		about.lost = nil // nothing else of it is asked
	} else if l != nil {
		about.lost = map[bool]*Lost{false: heldLost, true: lessLost}[l.Less]
	}
	all, err := c.alikeFor(about, came)
	if err != nil {
		return nil, err
	}
	told, ask := c.toldToLeaveOut(cve), question{about, ""}
	if len(told) == 0 {
		ask.text = c.textOf(m, had)
		if o, known := c.pairs.verdicts[ask]; known {
			one := *o
			return &one, nil
		}
	}
	var best *triage.Outcome
	where := 0
	for _, g := range all {
		if len(told) == 0 && best != nil && best.Word == triage.FateFixed {
			break // nothing is better, and the others are newer
		}
		spoken := false
		for k, a := range g.of {
			own := a != nil && told[a.ID]
			if own || !spoken {
				if o := c.says(g, k, m, had); best == nil || rank(o) > rank(best) || rank(o) == rank(best) && g.at[k] < where {
					best, where = o, g.at[k]
				}
				spoken = spoken || !own
			}
			if spoken && len(told) == 0 {
				break
			}
		}
	}
	if best.Word == triage.FateUnreported && c.pairs.cut[about] {
		best = &triage.Outcome{Word: triage.FateOpen, Why: best.Why} // one that was not asked can have the package with the flaw
	}
	if len(told) == 0 {
		c.pairs.verdicts[ask] = best
		one := *best
		return &one, nil
	}
	return best, nil
}

// having returns the reports of one scanner about versions in use, for elsewhere. Those that show the same are together.
func (c *Change) having(had *Asset, scanner string, now []*version) ([]*alike, error) {
	key := [2]string{had.OS, scanner}
	if all, known := c.pairs.having[key]; known {
		return all, nil
	}
	all, by := []*alike{}, map[string]*alike{}
	for i, v := range now {
		a := v.report(scanner)
		if !v.counts() || a == nil || a.View == nil {
			continue
		}
		list, err := c.listOf(a)
		if err != nil {
			return nil, err
		}
		e := &triage.Evidence{By: a.Scanner, At: a.View.At, Packages: list, Release: triage.SameRelease(had.OS, a.View.OS), Order: triage.OrderOf(a.View.OS)}
		sum, err := c.sumOf(list)
		if err != nil {
			return nil, err
		}
		text := fmt.Sprint(e.Release, " ", e.Order, " ", list == nil, " ", sum)
		g := by[text]
		if g == nil {
			g = &alike{e: e, listed: list}
			by[text], all = g, append(all, g)
		}
		g.at, g.of = append(g.at, i), append(g.of, a)
	}
	c.pairs.having[key] = all
	return all, nil
}

// contents are the CVEs of a report by what a source has to look for to find them. It is compared with thousands of others.
type contents struct {
	sorts map[string]report.Sorts
	count map[report.Sorts]int
	held  int // see stillMuch
}

func (c *Change) contentsOf(a *Asset) *contents {
	x := c.pairs.had[a]
	if x != nil {
		return x
	}
	x = &contents{map[string]report.Sorts{}, map[report.Sorts]int{}, 0}
	flaws, fixable := c.set.book.all(), map[string]bool{}
	for _, h := range a.hits {
		f := &flaws[h.Flaw]
		fixable[f.CVE] = fixable[f.CVE] || f.Fixed != ""
	}
	for cve, m := range marks(flaws, a) {
		sort := report.Severity(int(m.code >> 7))
		if !fixable[cve] {
			sort |= report.WithoutFix
		}
		x.sorts[cve] = sort
		x.count[sort]++
	}
	for _, l := range a.Lost {
		if l.Much {
			x.held++
		}
	}
	c.pairs.had[a] = x
	return x
}

// goneFrom is shrunk, stillMuch and lookedFor for one of many reports: it goes through what that one has, and not each
// time through all that was there before.
func (c *Change) goneFrom(had, now *Asset) (g goneOf, looked bool) {
	x, flaws := c.contentsOf(had), c.set.book.all()
	g = goneOf{gone: len(x.sorts), before: len(x.sorts), held: x.held, missing: x.held}
	left, seen := maps.Clone(x.count), make(map[string]bool, len(now.hits))
	for _, h := range now.hits {
		cve := flaws[h.Flaw].CVE
		if seen[cve] {
			continue
		}
		seen[cve] = true
		if sort, ok := x.sorts[cve]; ok {
			g.gone--
			left[sort]--
		}
		if l := had.Lost[cve]; l != nil && l.Much {
			g.missing--
		}
	}
	g.has = len(seen)
	looked = len(now.From) > 0 && now.View.Sure != 0
	for sort, n := range left {
		looked = looked && (n == 0 || sort&^now.View.Sure == 0)
	}
	return g, looked
}
