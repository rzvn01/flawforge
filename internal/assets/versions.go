package assets

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// This is about images across their versions: which one is newer, which ones count as in use, since when a finding is
// known, and when it is fixed. docs/technical.md explains it under "An image across its versions".

// version is one image of the inventory with everything that is known about it.
type version struct {
	id, tag string
	assets  []*Asset // of all scanners
	build   string
	at      time.Time // when it was built or pushed, or without that when it was first seen
	sure    bool      // built or pushed
	known   time.Time // since when FlawForge has it
	runs    bool
	line    string
	number  []int // of the version in the tag, nil without one

	follows  []link   // the versions that this one has replaced for sure
	before   *version // the version before, which passes on the first days
	followed bool
}

type link struct {
	*version
	placed bool // a cluster has seen it
}

// counts tells whether anybody may still use it.
func (v *version) counts() bool { return !v.followed || v.runs }

var leading = regexp.MustCompile(`^v?([0-9]+(\.[0-9]+)*)($|[-_+.])`)

// numberOf reads the version in a tag: 1.4.2 in "v1.4.2-alpine".
func numberOf(tag string) (out []int) {
	m := leading.FindStringSubmatch(tag)
	if m == nil {
		return nil
	}
	for part := range strings.SplitSeq(m[1], ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil // longer than any number of a version
		}
		out = append(out, n)
	}
	return out
}

var (
	digits = regexp.MustCompile(`[0-9]+`)
	plain  = regexp.MustCompile(`^(v?[0-9]+|g?[0-9a-f]{7,64})$`) // a number, or the ID of a commit
)

// lineOf is what the tags of versions that follow each other have in common: "#" for "1.4.2" and "1.4.3-3f9c2ab",
// "#-alpine" for "1.4.2-alpine", "main-#" for "main-12".
func lineOf(tag string) string {
	if strings.HasPrefix(tag, "@") {
		return "@" // without a tag
	}
	var out []string
	for _, part := range strings.FieldsFunc(strings.ToLower(tag), func(r rune) bool { return strings.ContainsRune("-_.+", r) }) {
		if plain.MatchString(part) {
			part = "#"
		} else {
			part = digits.ReplaceAllString(part, "#")
		}
		if part != "#" || len(out) == 0 || out[len(out)-1] != "#" {
			out = append(out, part)
		}
	}
	return strings.Join(out, "-")
}

// real leaves out the times of reproducible builds, which are made up, and those of a wrong clock.
func real(at, now time.Time) time.Time {
	if at.Year() < 2000 || at.After(now.Add(24*time.Hour)) {
		return time.Time{}
	}
	return at
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// first is when the build in the last report was seen for the first time.
func (a *Asset) first() time.Time {
	if a.First.IsZero() { // stored by an earlier version
		return a.Scanned
	}
	return a.First
}

func (a *Asset) shownName() string { return cmp.Or(a.HostName, a.Name) }

// families puts the images of a list together, by the name that all versions of an image share.
func families(list []*Asset) map[string][]*Asset {
	names, out := map[string]string{}, map[string][]*Asset{}
	for _, a := range list {
		if a.Kind != Image {
			continue
		}
		name, ok := names[a.Host] // of the first one, which is what is shown
		if !ok {
			name, _ = report.Repository(a.shownName())
			names[a.Host] = name
		}
		out[name] = append(out[name], a)
	}
	return out
}

// lineUp finds out which version of an image follows which. The oldest one comes first.
func lineUp(list []*Asset) []*version {
	by, all := map[string]*version{}, []*version(nil)
	for _, a := range list {
		v := by[a.Host]
		if v == nil {
			_, tag := report.Repository(a.shownName())
			v = &version{id: a.Host, tag: tag, line: lineOf(tag), number: numberOf(tag), known: a.Created}
			by[a.Host] = v
			all = append(all, v)
		}
		v.assets = append(v.assets, a)
		v.runs = v.runs || len(a.Used) > 0
		if a.Created.Before(v.known) {
			v.known = a.Created
		}
	}
	builds := dates(all)
	slices.SortStableFunc(all, func(a, b *version) int { return cmp.Or(a.at.Compare(b.at), strings.Compare(a.id, b.id)) })
	lines, names := map[string][]*version{}, map[string]*version{}
	for _, v := range all {
		lines[v.line] = append(lines[v.line], v)
		for _, a := range v.assets {
			names[a.Name] = v
		}
	}
	for _, v := range all {
		v.before = v.under(lines[v.line])
		if v.sure && v.before != nil {
			v.follows = append(v.follows, link{v.before, false})
		}
		for _, a := range v.assets {
			for _, name := range a.After {
				// Otherwise the times decide. What somebody handed in can be about a build that no cluster ran there.
				if y := names[name]; y != nil && y != v && !(v.sure && y.sure) && slices.ContainsFunc(y.assets, func(a *Asset) bool { return a.From != nil }) {
					v.follows = append(v.follows, link{y, true})
					if !v.sure {
						v.before = y // the last one
					}
				}
			}
		}
	}
	first := map[*version]bool{}
	for i, v := range all {
		if v.before != nil {
			continue
		}
		// The first of a line goes on from where another tag of its build does, or from the latest one that was there.
		for _, y := range builds[v.build] {
			if y.before != nil && !first[y] {
				v.before = y.before
			}
		}
		if v.before == nil {
			for _, y := range all[:i] {
				if y.at.Before(v.at) && !v.same(y) {
					v.before = y
				}
			}
			first[v] = true
		}
	}
	for _, v := range all {
		for _, y := range v.follows {
			y.followed = true
			for _, z := range builds[y.build] {
				z.followed = z.followed || z.line == y.line
			}
		}
	}
	if !slices.ContainsFunc(all, func(v *version) bool { return !v.followed }) { // in a circle
		for _, v := range all {
			v.followed = false
		}
	}
	return all
}

// dates finds out when each version was made. It returns the versions of each build.
func dates(all []*version) map[string][]*version {
	built, pushed, builds := map[*version]time.Time{}, map[*version]time.Time{}, map[string][]*version{}
	for _, v := range all {
		latest := slices.MaxFunc(v.assets, func(a, b *Asset) int { return a.Scanned.Compare(b.Scanned) })
		v.build, v.at = latest.Build, latest.first()
		for _, a := range v.assets {
			if a.Build != v.build {
				continue // this scanner has not seen the new one yet
			}
			if a.first().Before(v.at) {
				v.at = a.first()
			}
			built[v], pushed[v] = later(built[v], real(a.Built, a.Received)), later(pushed[v], real(a.Pushed, a.Received))
		}
		if v.build != "" {
			builds[v.build] = append(builds[v.build], v)
		}
	}
	for _, same := range builds { // what is known of one tag holds for the others
		for _, times := range []map[*version]time.Time{built, pushed} {
			var known time.Time
			for _, v := range same {
				known = later(known, times[v])
			}
			for _, v := range same {
				times[v] = known
			}
		}
	}
	allBuilt, allPushed := true, true
	for _, v := range all {
		if v.sure = !built[v].IsZero() || !pushed[v].IsZero(); v.sure {
			allBuilt, allPushed = allBuilt && !built[v].IsZero(), allPushed && !pushed[v].IsZero()
		}
	}
	for _, v := range all {
		if v.sure {
			if v.at = built[v]; v.at.IsZero() || !allBuilt && allPushed {
				v.at = pushed[v]
			}
		}
	}
	return builds
}

// same tells whether both are the same build under two tags.
func (v *version) same(o *version) bool { return v.build != "" && v.build == o.build }

// under finds the version that this one follows in its line: of the older ones that with the highest number that is not
// above its own. So 1.3.9 follows 1.3.8 and not 1.4.2. Without numbers it is the latest one.
func (v *version) under(line []*version) (best *version) {
	numbered := false
	for _, y := range line {
		switch {
		case y == v || !y.at.Before(v.at) || v.same(y):
		case v.number == nil:
			best = y
		case y.number == nil:
			if !numbered {
				best = y
			}
		default:
			if !numbered {
				best, numbered = nil, true
			}
			if slices.Compare(y.number, v.number) <= 0 && (best == nil || slices.Compare(y.number, best.number) >= 0) {
				best = y
			}
		}
	}
	return best
}

// report returns what a scanner says about it, or nil.
func (v *version) report(scanner string) *Asset {
	if i := slices.IndexFunc(v.assets, func(a *Asset) bool { return a.Scanner == scanner }); i >= 0 {
		return v.assets[i]
	}
	return nil
}

// part is a package with a CVE.
type part struct{ cve, pkg string }

// days returns since when the findings of a version are known. Where a scanner cannot tell what it has, those of the
// version before are among them.
//
// It also returns the versions that it has looked at for that.
func (v *version) days(flaws []triage.Flaw) (out map[part]uint16, seen map[*version]bool) {
	out, seen = map[part]uint16{}, map[*version]bool{}
	told := map[string]bool{}
	for y := v; y != nil && !seen[y]; y = y.before {
		seen[y] = true
		open := y == v
		for _, a := range y.assets {
			if told[a.Scanner] {
				continue
			}
			open = true
			for _, h := range a.hits {
				p := part{flaws[h.Flaw].CVE, flaws[h.Flaw].Pkg}
				if day, ok := out[p]; !ok || y == v && h.Seen < day {
					out[p] = h.Seen
				}
			}
			told[a.Scanner] = a.Partial == ""
		}
		if !open {
			break
		}
	}
	return out, seen
}

// earliest has the first day of every finding of some versions. The two earliest are kept, each of another version, so
// that one of them can be left out: a version is not older because of what it says itself. Days only become earlier.
type earliest struct {
	first map[part]twoDays
	from  map[*version]bool // versions that one of them has something from, because it cannot tell itself
}

type twoDays struct {
	day, next uint16
	of, also  *version
}

func (e *earliest) add(v *version, flaws []triage.Flaw) {
	days, seen := v.days(flaws)
	for y := range seen {
		if y != v {
			e.from[y] = true
		}
	}
	for p, day := range days {
		d := e.first[p]
		switch {
		case d.of == nil || d.of == v:
			if d.of == nil || day < d.day {
				d.day, d.of = day, v
			}
		case day < d.day:
			d = twoDays{day, d.day, v, d.of}
		case d.also == nil || d.also == v || day < d.next:
			if d.also != v || day < d.next {
				d.next, d.also = day, v
			}
		}
		e.first[p] = d
	}
}

// without returns the first day of a finding in all of them but one, which may be nil.
func (e *earliest) without(v *version, p part) (day uint16, ok bool) {
	d, ok := e.first[p]
	if ok && d.of == v {
		return d.next, d.also != nil
	}
	return d.day, ok
}

// follow notes since when the findings of the images that changed are known, what was fixed in them, and what came back.
func (c *Change) follow() error {
	if c.handed == nil {
		return nil
	}
	touched := map[string]bool{}
	was, now := families(c.set.all), families(c.now)
	for _, all := range []map[string][]*Asset{was, now} {
		for name, list := range all {
			if slices.ContainsFunc(list, func(a *Asset) bool { _, edited := c.edited[a.ID]; return edited || slices.Contains(c.removed, a.ID) }) {
				touched[name] = true
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(touched)) {
		if err := c.inherit(was[name], now[name]); err != nil {
			return err
		}
		if err := c.compare(name, was[name], now[name]); err != nil {
			return err
		}
	}
	return nil
}

// stayed returns the first days of what is still open in versions that were replaced long ago, because nobody has shown a
// repair. The one in between does not have it, and its deadline must not start again. Before are the reports as they were:
// a new one about the same version gets these marks only later, see hold.
func (v *version) stayed(flaws []triage.Flaw, before map[string]*Asset) map[part]uint16 {
	out, seen := map[part]uint16{}, map[*version]bool{v: true}
	for y := v.before; y != nil && !seen[y]; y = y.before {
		seen[y] = true
		y.open(flaws, before, func(p part, day uint16) {
			if first, ok := out[p]; !ok || day < first {
				out[p] = day
			}
		})
	}
	return out
}

// open calls do for every finding of a version that is still open although the version was replaced.
func (v *version) open(flaws []triage.Flaw, before map[string]*Asset, do func(p part, day uint16)) {
	for _, a := range v.assets {
		stays := a.Stays
		if old := before[a.ID]; old != nil {
			stays = old.Stays
		}
		if len(stays) == 0 {
			continue
		}
		for _, h := range a.hits {
			if f := &flaws[h.Flaw]; stays[f.CVE] != "" {
				do(part{f.CVE, f.Pkg}, h.Seen)
			}
		}
	}
}

// chains hands what stayed on from one version to the next, so that nobody goes back through thousands of them for each.
// It knows the versions whose earlier ones have all had their turn: then nothing changes there any more.
type chains struct {
	past  map[*version]past
	after map[*version]int // how many follow it
}

// past is what is open in a version and those before it.
type past struct {
	days  map[part]uint16 // nil for nothing
	alone bool            // no other version has the same map
}

func (c *chains) stayed(v *version, flaws []triage.Flaw, before map[string]*Asset) map[part]uint16 {
	if v.before == nil {
		return nil
	}
	if out, known := c.past[v.before]; known {
		return out.days
	}
	return v.stayed(flaws, before)
}

// done is called when a version has had its turn.
func (c *chains) done(v *version, flaws []triage.Flaw, before map[string]*Asset) {
	all, known := c.past[v.before]
	if v.before != nil && !known {
		return
	}
	all.alone = all.alone && c.after[v.before] == 1
	v.open(flaws, before, func(p part, day uint16) {
		if first, ok := all.days[p]; ok && first <= day {
			return
		}
		if !all.alone {
			if all = (past{maps.Clone(all.days), true}); all.days == nil {
				all.days = map[part]uint16{}
			}
		}
		all.days[p] = day
	})
	c.past[v] = all
}

// inherit gives new findings the first day that they have in the version before. One that was there already keeps its
// own: the version before can be another one than it was then. It changes the list now.
func (c *Change) inherit(was, now []*Asset) error {
	before := map[string]*Asset{}
	for _, a := range was {
		before[a.ID] = a
	}
	flaws, all := c.set.book.all(), lineUp(now)
	fresh := map[*version]bool{} // it is new, or it is news when it was made
	for _, v := range all {
		fresh[v] = slices.ContainsFunc(v.assets, func(a *Asset) bool {
			old := before[a.ID]
			return old == nil || !old.Built.Equal(a.Built) || !old.Pushed.Equal(a.Pushed) || !slices.Equal(old.After, a.After)
		})
	}
	builds, news := map[string][]*version{}, map[string]bool{}
	for _, v := range all {
		builds[v.build] = append(builds[v.build], v)
		news[v.build] = news[v.build] || fresh[v]
	}
	// All tags of a build are asked together: there can be thousands. Without a build, a version stands for itself.
	type group struct {
		build string
		alone *version
	}
	of := func(v *version) group {
		if v.build == "" {
			return group{"", v}
		}
		return group{v.build, nil}
	}
	known, chain := map[group]*earliest{}, chains{map[*version]past{}, map[*version]int{}}
	for _, v := range all {
		chain.after[v.before]++
	}
	sum := func(g group) *earliest {
		e := known[g]
		if e == nil {
			e = &earliest{map[part]twoDays{}, map[*version]bool{}}
			known[g] = e
			if g.alone != nil {
				e.add(g.alone, flaws)
			} else {
				for _, y := range builds[g.build] {
					e.add(y, flaws)
				}
			}
		}
		return e
	}
	for _, v := range all {
		if err := c.handed.ended(); err != nil {
			return err
		}
		whole := fresh[v] || v.build != "" && news[v.build] || v.before != nil && (fresh[v.before] || v.before.build != "" && news[v.before.build])
		// The version before, and other tags of the two builds, which can have kept more.
		var tags, older *earliest
		var not *version
		var stayed map[part]uint16 // and what was replaced long ago and is still open
		changed := false
		for k, a := range v.assets {
			if _, edited := c.edited[a.ID]; !edited && !whole {
				continue
			}
			if tags == nil {
				if tags = sum(of(v)); v.before != nil {
					if older = sum(of(v.before)); !v.before.same(v) {
						not = v
					}
				}
				stayed = chain.stayed(v, flaws, before)
			}
			had := map[string]mark{}
			if old := before[a.ID]; old != nil && !whole {
				had = marks(flaws, old)
			}
			hits := slices.Clone(a.hits)
			for i := range hits {
				f := &flaws[hits[i].Flaw]
				if _, ok := had[f.CVE]; ok {
					continue
				}
				// The day tells which of its two builds has it, see Earlier.
				p, from := part{f.CVE, f.Pkg}, uint16(0)
				if e := a.Earlier; e != nil && !e.knew(mark{seen: hits[i].Seen}) {
					from = uint16(e.Scanned.Unix()/86400) + 1
				}
				if day, ok := tags.without(v, p); ok {
					hits[i].Seen = min(hits[i].Seen, max(day, from))
				}
				if older != nil {
					if day, ok := older.without(not, p); ok {
						hits[i].Seen = min(hits[i].Seen, max(day, from))
					}
				}
				if day, ok := stayed[p]; ok {
					hits[i].Seen = min(hits[i].Seen, max(day, from))
				}
			}
			if !slices.Equal(hits, a.hits) {
				b := c.edit(a)
				b.hits, c.edited[b.ID] = hits, true
				now[slices.Index(now, a)], v.assets[k] = b, b // the versions after it go on from there
				changed = true
			}
		}
		if changed {
			for g, e := range known {
				if e.from[v] {
					delete(known, g)
				} else if g == of(v) {
					e.add(v, flaws)
				}
			}
		}
		chain.done(v, flaws, before)
	}
	return nil
}

// use is a finding of a version that counts.
type use struct {
	mark
	in      *version
	scanner string
}

// inUse sums up what the versions that count have, by CVE. Of one that was replaced, it is only what nobody has shown to
// be repaired.
func inUse(flaws []triage.Flaw, all []*version) map[string][]use {
	out := map[string][]use{}
	for _, v := range all {
		if !v.counts() && !v.stays() {
			continue
		}
		for _, a := range v.assets {
			for cve, m := range marks(flaws, a) {
				if v.counts() || a.Stays[cve] != "" {
					out[cve] = append(out[cve], use{m, v, a.Scanner})
				}
			}
		}
	}
	return out
}

// stays tells whether it has findings that nobody has shown to be repaired in the version that replaced it.
func (v *version) stays() bool {
	return slices.ContainsFunc(v.assets, func(a *Asset) bool { return len(a.Stays) > 0 })
}

// ImageID is the ID under which the history has what was fixed in an image, whatever its version is.
func ImageID(name string) string { return Image + ":" + name }

// pairs is what the comparison of the versions of one image works out once, although it is asked for each CVE.
type pairs struct {
	hits  map[*Asset]*index
	lacks map[[2]*Asset]uint8 // see lacksMuch
	came  map[cameAfter][]*version
	lists map[*View]*report.Packages // that are stored, or nil

	// See together.go.
	alike    map[aboutVersions][]*alike
	cut      map[aboutVersions]bool // only the newest versions are asked
	verdicts map[question]*triage.Outcome
	sums     map[*report.Packages]string
	told     map[string]map[string]bool
	having   map[[2]string][]*alike
	there    map[question]map[*Asset]string
	had      map[*Asset]*contents
}

func newPairs() *pairs {
	return &pairs{hits: map[*Asset]*index{}, lacks: map[[2]*Asset]uint8{}, came: map[cameAfter][]*version{}, lists: map[*View]*report.Packages{},
		alike: map[aboutVersions][]*alike{}, cut: map[aboutVersions]bool{}, verdicts: map[question]*triage.Outcome{}, sums: map[*report.Packages]string{}, having: map[[2]string][]*alike{}, there: map[question]map[*Asset]string{}, had: map[*Asset]*contents{}}
}

type cameAfter struct {
	place *version
	left  bool // with those that left
	any   bool // also after a version that nobody had looked at then
}

// storedOnce is stored without asking the database for every finding.
func (c *Change) storedOnce(a *Asset) (*report.Packages, error) {
	list, known := c.pairs.lists[a.View]
	if known {
		return list, nil
	}
	list, err := c.stored(a, c.handed)
	if err == nil {
		c.pairs.lists[a.View] = list
	}
	return list, err
}

func (c *Change) hitsOf(a *Asset) *index {
	x := c.pairs.hits[a]
	if x == nil {
		x = c.index(a)
		c.pairs.hits[a] = x
	}
	return x
}

// compare notes what became of the findings that no version in use has any more, and what came back. It changes the list
// now.
func (c *Change) compare(name string, was, now []*Asset) error {
	if len(now) == 0 {
		return nil
	}
	var left []*Asset
	quiet := false // somebody has removed one: that is no fix, and nothing is back because of it
	for _, a := range was {
		if slices.Contains(c.removed, a.ID) {
			left, quiet = append(left, a), quiet || !c.left[a.ID]
		}
	}
	c.pairs = newPairs()
	c.then = nil
	defer func() { c.pairs, c.then = nil, nil }()
	flaws := c.set.book.all()
	before := inUse(flaws, lineUp(was))
	// With those that left, to see what has followed them.
	places := map[string]*version{}
	for _, v := range lineUp(slices.Concat(now, left)) {
		places[v.id] = v
	}
	next := lineUp(now)
	if err := c.hold(before, next, now); err != nil {
		return err
	}
	after := inUse(flaws, next)
	if quiet {
		return nil
	}
	var newest *version // gives the history its name
	for _, v := range next {
		if !v.followed && (newest == nil || !v.same(newest) || v.saysMore(newest)) {
			newest = v
		}
	}
	host := describe(nil, newest.assets, scanners(c.now), c.handed.GroupOf)
	id, day := ImageID(name), c.handed.Now.UTC().Format(time.DateOnly)
	note := func(cve string, uses []use) (x triage.Change, seen int) {
		m := uses[0].mark
		for _, u := range uses {
			m.code, m.seen = max(m.code, u.code), min(m.seen, u.seen)
			m.pkg = firstName(m.pkg, u.pkg)
		}
		return triage.Change{Day: day, CVE: cve, Host: id, Name: host.Name, Group: host.Group, Severity: int(m.code >> 7), Pkg: m.pkg}, int(m.seen)
	}
	stays := map[*Asset][]staying{}
	for _, cve := range slices.Sorted(maps.Keys(before)) {
		uses := before[cve]
		if len(after[cve]) > 0 {
			continue
		}
		if err := c.handed.ended(); err != nil {
			return err
		}
		var worst *triage.Outcome
		for _, u := range uses {
			fate, err := c.fate(cve, u, places, next)
			if err != nil {
				return err
			}
			if fate == nil { // it left, and nothing came after it
				worst = nil
				break
			}
			if worst == nil || rank(fate) < rank(worst) {
				worst = fate
			}
		}
		if worst == nil {
			continue
		}
		if worst.Word != triage.FateUnreported {
			// A version in use can have the package as before, although no scanner has named the flaw there. Then it is open there.
			there, err := c.elsewhere(cve, uses[0], next)
			if err != nil {
				return err
			}
			if len(there) > 0 {
				_, seen := note(cve, uses)
				for a, why := range there {
					stays[a] = append(stays[a], staying{cve, why, uses[0].in.report(uses[0].scanner), uint16(seen)})
				}
				continue
			}
		}
		x, seen := note(cve, uses)
		c.handed.Judge(&x, &host, seen)
		x.Proof = &worst.Proof
		if x.Why = worst.Why; worst.Word == triage.FateFixed {
			c.Fixed = append(c.Fixed, x)
		} else {
			c.Left = append(c.Left, x)
		}
	}
	for there, list := range stays {
		fit, full := c.room(there, list)
		if err := c.stay(there, fit, now); err != nil {
			return err
		}
		for _, x := range full { // no repair, and the history says so
			change, seen := note(x.cve, before[x.cve])
			c.handed.Judge(&change, &host, seen)
			change.Why = x.why
			c.Left = append(c.Left, change)
		}
	}
	var new arrivals
	for _, cve := range slices.Sorted(maps.Keys(after)) {
		if uses := after[cve]; len(before[cve]) == 0 {
			x, _ := note(cve, uses)
			new.image, new.list = x, append(new.list, arrival{x.CVE, x.Pkg, uint8(x.Severity)})
		}
	}
	if len(new.list) > 0 {
		new.list = slices.Clip(new.list)
		c.arrivals = append(c.arrivals, new)
	}
	return nil
}

// rank orders outcomes: the one that says the least about a repair comes first.
func rank(o *triage.Outcome) int {
	return slices.Index([]triage.Fate{triage.FateOpen, triage.FateUnreported, triage.FateNewVersion, triage.FateFixed}, o.Word)
}

// hold keeps the findings of a version that was in use until now and is replaced, when the newer one does not have them
// and nothing shows a repair. They stay open there.
func (c *Change) hold(before map[string][]use, all []*version, now []*Asset) error {
	flaws := c.set.book.all()
	there := map[string]bool{} // in a version that counts
	for _, v := range all {
		if v.counts() {
			for cve := range marks(flaws, v.assets...) {
				there[cve] = true
			}
		}
	}
	had := map[string]bool{} // by asset and CVE
	for cve, uses := range before {
		for _, u := range uses {
			if a := u.in.report(u.scanner); a != nil {
				had[a.ID+cve] = true
			}
		}
	}
	for _, v := range all {
		for k, a := range v.assets {
			stays := map[string]string{}
			if !v.counts() {
				for cve := range marks(flaws, a) {
					if there[cve] || !had[a.ID+cve] {
						continue
					}
					if err := c.handed.ended(); err != nil {
						return err
					}
					fate, err := c.newer(cve, a, v, all, nil, false)
					if fate == nil && err == nil {
						fate, err = c.madeBefore(cve, a, v, all, nil)
					}
					if err != nil {
						return err
					}
					switch {
					case fate == nil: // no version that came after it says anything about it
						stays[cve] = triage.WhyUnproven
					case fate.Word == triage.FateOpen:
						stays[cve] = fate.Why
					default:
						c.judged(a, cve, *fate) // the last report about it knows more than the one before, and the history says what this one shows
					}
				}
			}
			if maps.Equal(stays, a.Stays) {
				continue
			}
			b := c.edit(a)
			b.Stays = stays
			now[slices.Index(now, a)], v.assets[k] = b, b
		}
	}
	return nil
}

// fate is what became of a finding where it was, or nil when nobody can say anything. Triage.Judge decides it.
func (c *Change) fate(cve string, u use, places map[string]*version, now []*version) (*triage.Outcome, error) {
	place := places[u.in.id]
	if place == nil {
		return nil, nil
	}
	had := u.in.report(u.scanner)
	if o, ok := c.fates[had.ID][cve]; ok && !slices.Contains(c.removed, had.ID) {
		return &o, nil
	}
	if o, err := c.newer(cve, had, place, now, places, false); o != nil || err != nil || slices.Contains(c.removed, had.ID) {
		return o, err
	}
	return c.madeBefore(cve, had, place, now, places)
}

// elsewhere looks at the packages of all versions in use for a finding that is gone where it was. It returns the reports
// about those that have the flaw, and why that is certain. Others ask for the same answer, so nobody may change it.
func (c *Change) elsewhere(cve string, u use, now []*version) (map[*Asset]string, error) {
	there, had := map[*Asset]string{}, u.in.report(u.scanner)
	m := c.missing(had, c.hitsOf(had), cve)
	if l := had.Lost[cve]; l != nil {
		m.Kinds = l.Places
	} else if list, err := c.storedOnce(had); err != nil { // as it was before this change
		return nil, err
	} else {
		m.Kinds = placesOf(list, m)
	}
	if err := c.beside(m, had, c.asThen(had)); err != nil {
		return nil, err
	}
	all, err := c.having(had, u.scanner, now)
	if err != nil {
		return nil, err
	}
	ask := question{aboutVersions{had: had}, c.textOf(m, had)}
	if known, ok := c.pairs.there[ask]; ok {
		return known, nil
	}
	for _, g := range all {
		c.verdicts++
		if o := triage.Judge(m, g.e); o.Failed || o.Why == triage.WhyStill || o.Why == triage.WhyFlawed { // nobody knows is no reason to let it go
			for _, a := range g.of {
				there[a] = o.Why
			}
		}
	}
	c.pairs.there[ask] = there
	return there, nil
}

// staying is a finding that is gone where it was, although a version in use has its package with the flaw.
type staying struct {
	cve, why string
	had      *Asset
	seen     uint16 // the first day of the finding
}

// room takes as many as fit into the report, which is nearly always all of them.
func (c *Change) room(there *Asset, list []staying) (fit, full []staying) {
	flaws, free := c.set.book.all(), min(mostFindings-len(there.hits), MostHits-c.hits)
	count := map[*Asset]map[string]int{}
	for _, x := range list {
		if count[x.had] == nil {
			count[x.had] = map[string]int{}
			for _, h := range x.had.hits {
				count[x.had][flaws[h.Flaw].CVE]++
			}
		}
		if n := count[x.had][x.cve]; n <= free {
			free -= n
			fit = append(fit, x)
		} else {
			full = append(full, x)
		}
	}
	return fit, full
}

// stay keeps findings in the report about the version that has their packages with the flaw.
func (c *Change) stay(there *Asset, list []staying, now []*Asset) error {
	flaws, texts := c.set.book.all(), map[string]*Text{}
	read := func(data []byte) (all map[string]*Text, err error) {
		if data != nil {
			err = unpack(data, &all)
		}
		return all, err
	}
	data, ok := c.texts[there.ID]
	if !ok {
		var err error
		if data, err = c.handed.Texts(there.ID); err != nil {
			return err
		}
	}
	all, err := read(data)
	if err != nil {
		return err
	}
	maps.Copy(texts, all)
	b := c.edit(there)
	now[slices.Index(now, there)] = b
	last := slices.Index(b.Before, b.View)
	if last < 0 && len(b.Before) < mostViews {
		last, b.Before = len(b.Before), append(slices.Clip(b.Before), b.View)
	}
	if b.Lost = maps.Clone(b.Lost); b.Lost == nil {
		b.Lost = map[string]*Lost{}
	}
	b.hits = slices.Clip(b.hits)
	from := map[*Asset]map[string]staying{}
	for _, x := range list {
		if from[x.had] == nil {
			from[x.had] = map[string]staying{}
		}
		from[x.had][x.cve] = x
	}
	for had, mine := range from {
		if data, err = c.handed.Texts(had.ID); err != nil { // as they were before this change
			return err
		}
		if all, err = read(data); err != nil {
			return err
		}
		for _, h := range had.hits {
			x, ok := mine[flaws[h.Flaw].CVE]
			if !ok {
				continue
			}
			h.Code |= triage.Kept
			h.Seen = min(h.Seen, x.seen)
			b.hits = append(b.hits, h)
			c.hits++
			if t := all[x.cve]; t != nil && texts[x.cve] == nil {
				texts[x.cve] = t
			}
			if b.Lost[x.cve] == nil {
				// Where it is, and what is beside it, is that of the version in which it stays.
				m := c.missing(x.had, c.hitsOf(x.had), x.cve)
				places, err := c.placesIn(there, m)
				if err != nil {
					return err
				}
				if err := c.beside(m, there, func() (*report.Packages, error) { return c.listOf(there) }); err != nil {
					return err
				}
				b.Lost[x.cve] = &Lost{Since: b.Scanned, Noted: c.handed.Now, Last: last, Why: x.why, Places: places, Beside: besides(m)}
				b.Kept++
				b.Findings++
			}
		}
	}
	packed, err := pack(texts)
	if err != nil {
		return err
	}
	c.edited[b.ID] = true
	c.saved -= len(c.texts[b.ID])
	c.texts[b.ID] = packed
	c.saved += len(c.texts[b.ID])
	return nil
}

// madeBefore asks the versions that replaced another one before anybody had looked at that one. What they show was not
// repaired since, so it is never a fix.
func (c *Change) madeBefore(cve string, had *Asset, place *version, now []*version, places map[string]*version) (*triage.Outcome, error) {
	o, err := c.newer(cve, had, place, now, places, true)
	if o == nil || err != nil || o.Word != triage.FateFixed {
		return o, err
	}
	one := *o
	one.Word, one.Why = triage.FateNewVersion, triage.WhyNewVersion
	return &one, nil
}

// newer returns the best that a version in use that came after another one shows about a finding of that one.
func (c *Change) newer(cve string, had *Asset, place *version, now []*version, places map[string]*version, earlier bool) (*triage.Outcome, error) {
	key := cameAfter{place, places != nil, earlier}
	came, known := c.pairs.came[key]
	if !known {
		for _, v := range now {
			of := v
			if places != nil {
				of = places[v.id]
			}
			if v.counts() && of.after(place, map[*version]bool{}, earlier) {
				came = append(came, v)
			}
		}
		c.pairs.came[key] = came
	}
	return c.bestOf(cve, had, key, came)
}

// placesIn returns where the packages of a finding are in the last list of an asset.
func (c *Change) placesIn(a *Asset, m *triage.Missing) ([]string, error) {
	list, err := c.listOf(a)
	return placesOf(list, m), err
}

// lacksMuch tells whether so much of what one report has is not in another one that its scanner can have left it out.
// Held says that the finding went with so much else before.
func (c *Change) lacksMuch(had, now *Asset, held bool) bool {
	pair := [2]*Asset{had, now}
	const much, still = 1, 2
	n, known := c.pairs.lacks[pair]
	if !known {
		if gone, looked := c.goneFrom(had, now); !looked {
			if gone.shrunk() {
				n |= much
			}
			if 2*gone.missing > gone.held {
				n |= still
			}
		}
		c.pairs.lacks[pair] = n
	}
	return n&much != 0 || held && n&still != 0
}

// listOf is packagesOf for many questions about the same report.
func (c *Change) listOf(a *Asset) (*report.Packages, error) {
	if p, ok := c.read[a.ID]; ok {
		return p, nil
	}
	listed, err := c.packagesOf(a, c.handed)
	if err != nil {
		return nil, err
	}
	p := c.withShown(a, listed)
	if listed == nil && p.Versions == nil {
		p = nil
	}
	c.read[a.ID] = p
	return p, nil
}

// after tells whether a version came after another one, and after that one was known here. Otherwise it was never open.
// Earlier takes the ones too that were made before that.
func (v *version) after(old *version, seen map[*version]bool, earlier bool) bool {
	newer := v.sure && (earlier || v.at.After(old.known))
	var from func(y *version) bool
	from = func(y *version) bool {
		if seen[y] {
			return false
		}
		seen[y] = true
		return slices.ContainsFunc(y.follows, func(z link) bool {
			return (z.version == old || z.same(old) && z.line == old.line) && (z.placed || newer) || from(z.version)
		})
	}
	return from(v)
}

// judged notes what became of a finding that the last report about an image does not have any more.
func (c *Change) judged(a *Asset, cve string, o triage.Outcome) {
	if c.fates[a.ID] == nil {
		c.fates[a.ID] = map[string]triage.Outcome{}
	}
	c.fates[a.ID][cve] = o
}

// Leave removes an image that its source does not list any more. Unlike with Remove, what it had can be fixed: when a
// newer version does not have it.
func (c *Change) Leave(a *Asset, h *Handed) {
	c.Remove(a, h)
	c.left[a.ID] = true
}

// Date notes when the build of an image was made and whose place it has taken, without a new report.
func (c *Change) Date(a *Asset, built, pushed time.Time, after []string, h *Handed) {
	c.handed = h
	a = c.edit(a)
	if !built.IsZero() {
		a.Built = built
	}
	if !pushed.IsZero() {
		a.Pushed = pushed
	}
	c.takesPlace(a, after)
}

const mostAfter = 20

// takesPlace notes that an image runs now where others ran. One of them that comes back is not before it any more.
func (c *Change) takesPlace(a *Asset, after []string) {
	if len(after) == 0 {
		return
	}
	list := slices.Clone(a.After)
	for _, b := range slices.Clone(c.now) {
		if b.Kind != Image || b.ID == a.ID {
			continue
		}
		if slices.Contains(b.After, a.Name) {
			b = c.edit(b)
			b.After = slices.DeleteFunc(slices.Clone(b.After), func(name string) bool { return name == a.Name })
		}
		if slices.Contains(after, b.Name) {
			list = append(list, b.After...)
		}
	}
	list = append(list, after...)
	var out []string
	for _, name := range slices.Backward(list) { // the last ones count
		if name != a.Name && !slices.Contains(out, name) && len(out) < mostAfter {
			out = append(out, name)
		}
	}
	slices.Reverse(out)
	a.After = out
}

// versionsOf says for each image which version it is, by its ID in the inventory.
func versionsOf(list []*Asset) map[string]*triage.Image {
	out := map[string]*triage.Image{}
	for name, list := range families(list) {
		all, shown := lineUp(list), map[string]*version{} // by build, the one that lists show
		for _, v := range all {
			if best := shown[v.build]; v.build != "" && v.counts() && (best == nil || v.saysMore(best)) {
				shown[v.build] = v
			}
		}
		for _, v := range all {
			i := &triage.Image{Name: name, At: v.at, Dated: v.sure, Runs: v.runs, Newest: !v.followed, Older: !v.counts() && !v.stays(), Build: v.build}
			for _, a := range v.assets {
				i.Unproven = max(i.Unproven, len(a.Stays))
			}
			if best := shown[v.build]; best != nil && best != v && v.counts() {
				i.As = best.id
			}
			if v.before != nil {
				i.Before = v.before.id
			}
			out[v.id] = i
		}
	}
	return out
}

// saysMore tells whether its tag says more than that of another one with the same build: 1.4.2 more than 1.4 or latest.
func (v *version) saysMore(o *version) bool {
	if v.runs != o.runs {
		return v.runs
	}
	return cmp.Or(len(v.number)-len(o.number), len(digits.FindString(v.tag))-len(digits.FindString(o.tag)), strings.Compare(o.tag, v.tag)) > 0
}
