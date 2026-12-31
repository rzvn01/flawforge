package assets

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Lost is a finding that the last report does not have, but that nothing shows a repair of. It stays open.
type Lost struct {
	Since  time.Time `json:"since"`            // the first report without it
	Noted  time.Time `json:"noted,omitzero"`   // when that came in, by our own clock
	Last   int       `json:"last"`             // which of Asset.Before had it last, or -1 when nobody knows
	Why    string    `json:"why"`              // it is still open, see triage.Why…
	Seen   string    `json:"seen,omitempty"`   // of WhyUpdated: which version is there now, in words
	Scans  []int     `json:"scans,omitempty"`  // the days on which a scan looked as well as before and did not find it
	Places []string  `json:"places,omitempty"` // where its packages were, see report.Packages
	// The other versions of its packages that were there when it was seen last, by package.
	Beside map[string][]string `json:"beside,omitempty"`
	Less   bool                `json:"less,omitempty"` // its connection does not look for it any more, see lessIsRead
	Much   bool                `json:"much,omitempty"` // it went with so much else that the scanner may have left it out, and nothing has cleared that up yet
}

// verdicts are what became of the findings that a report does not have.
type verdicts struct {
	out  map[string]triage.Outcome // of those that leave
	lost map[string]*Lost          // of those that stay
	uses map[int]*View
}

// settings of one comparison that only Take knows.
type terms struct {
	fresh, back, settled bool                             // see Take: about Earlier
	unnamed              bool                             // only the file itself says which asset it is about
	complete             bool                             // somebody says that nothing was left out
	doubt                bool                             // so much is gone, or all of one sort, that the scanner may have left it out
	list                 func() (*report.Packages, error) // of the report before
	much                 bool                             // that was so earlier, and most of what went then is still missing
}

// judge asks about every finding of the report before that the new one does not have. It is the only way in which a
// finding of a report can leave, but for an asset that is removed.
func (c *Change) judge(old, now *Asset, before, has map[string]mark, h *Handed, t terms) (verdicts, error) {
	j := verdicts{out: map[string]triage.Outcome{}, lost: map[string]*Lost{}, uses: map[int]*View{}}
	g := c.given[now.ID]
	views, own, hits := slices.Clone(old.Before), -1, c.index(old)
	known := map[*View]map[string][]string{} // the checks by CVE
	ports := map[*View]map[string][]string{} // the same for the ports
	answered := map[string]bool{}
	for _, port := range now.View.Look.Ports {
		answered[port] = true
	}
	var texts map[string]*Text // of the report before
	for _, cve := range slices.Sorted(maps.Keys(before)) {
		if _, ok := has[cve]; ok {
			continue
		}
		if err := h.ended(); err != nil {
			return j, err
		}
		l := &Lost{Since: now.Scanned, Noted: h.Now, Last: -1}
		var seen *View
		if was := old.Lost[cve]; was != nil {
			one := *was
			l = &one
			l.Scans = slices.Clone(was.Scans)
			if l.Last >= 0 && l.Last < len(views) {
				seen = views[l.Last]
			}
		} else if old.View != nil && !old.keeps(cve, hits) {
			if own < 0 {
				own = len(views)
				views = append(views, old.View)
			}
			l.Last, seen = own, old.View
		}
		m := c.missing(old, hits, cve)
		if err := c.beside(m, old, t.list); err != nil {
			return j, err
		}
		if old.Lost[cve] == nil {
			l.Beside = besides(m)
		}
		if old.Lost[cve] == nil && !FromNetwork(now.Scanner) {
			list, err := t.list()
			if err != nil {
				return j, err
			}
			if l.Places = placesOf(list, m); l.Places == nil && len(m.Packages) > 0 && now.Scanner == "Trivy" { // stored by an earlier version
				if texts == nil {
					texts = map[string]*Text{}
					if data, err := h.Texts(old.ID); err != nil {
						return j, err
					} else if data != nil {
						if err := unpack(data, &texts); err != nil {
							return j, err
						}
					}
				}
				l.Places = placesLike(g.packages, m, texts[cve])
			}
		}
		m.Kinds, m.Gone = l.Places, l.Since
		e := evidence(now.View, seen, g.packages)
		if now.Kind == Host {
			for i := range m.Packages {
				if name := m.Packages[i].Name; triage.IsKernel(name) {
					if e.Running == nil {
						e.Running = map[string]string{}
					}
					e.Running[name] = triage.WhyKernelSeen // the report lists what is installed, and not which kernel runs
				}
			}
		}
		if e.Network && seen != nil {
			if known[seen] == nil {
				known[seen], ports[seen] = seen.Checks.byCVE(), seen.Ports.byCVE()
			}
			for _, port := range ports[seen][cve] {
				c.looks++
				e.Silent = e.Silent || !answered[port]
			}
			e.Check = c.checkExists(cve, known[seen][cve], now, seen)
			if g.lookedAgain(cve, known[seen][cve], ports[seen][cve], seen) {
				e.Looked, e.NotLooked, e.Check, e.Silent = true, "", triage.Yes, false // whatever the rest of the scan was like
			}
		}
		one := t
		one.doubt = t.doubt || t.much && l.Much
		switch {
		case t.complete:
			l.Much = false
		case e.Looked && !e.Network:
			l.Much = one.doubt // a report that could not look clears nothing up
		}
		c.bend(e, old, now, before[cve], one)
		e.All = m.Grave && e.Build == triage.No && c.lookedForAll(old, now, hits, m, g.packages)
		o := g.judge(m, e, known[seen][cve])
		switch {
		case !h.Forget && (now.View.Fetched || now.View.Bound) && l.lessIsRead(seen, now.View):
			o = triage.Outcome{Word: triage.FateOpen, Why: triage.WhySettings}
		case (h.Quiet || old.Quiet) && now.View.Not != "":
			// Nobody has looked yet with the new settings. The first complete report decides, and does not count a fix.
			o = triage.Outcome{Word: triage.FateOpen, Why: now.View.Not}
		case h.Quiet || old.Quiet:
			// Less is read than before, so even a list of packages is one of something else.
			o = triage.Outcome{Word: triage.FateUnreported, Why: triage.WhySettings}
		case t.settled && now.Kind == Host && e.Thing == triage.No && e.ThingWhy == triage.WhyMachine:
			// Nobody answered at the earlier address for long, or another one does. Nobody has seen a repair there.
			o = triage.Outcome{Word: triage.FateUnreported, Why: triage.WhyMachine}
		case o.Word == triage.FateFixed:
		case o.Word == triage.FateNewVersion && now.Scanner == scannerNames["defender"] && slices.Contains(l.Places, report.InFiles):
			// The higher version can be that of another user, while the entry about the first one has only expired.
			o = triage.Outcome{Word: triage.FateOpen, Why: triage.WhyNotListed}
		case o.Word == triage.FateNewVersion && (now.Scanner == scannerNames["fleet"] || now.Scanner == scannerNames["crowdstrike"]):
			// Neither says when it has worked out the vulnerabilities of the new version.
			o = triage.Outcome{Word: triage.FateOpen, Why: triage.WhyNotListed}
		case t.back && !old.Earlier.knew(before[cve]):
			o = triage.Outcome{Word: triage.FateUnreported, Why: triage.WhyMachine} // only the other one had it
		case o.Word == triage.FateOpen:
			if e.Looked && e.Thing == triage.Yes && now.Scanned.After(old.Scanned) { // the same scan twice is one, and a file can say any time
				l.Scans = triage.Looked(l.Scans, now.Received)
			}
			if !o.Failed && !old.Once[cve] && h.Calm.Over(cve, int(before[cve].code>>7), l.Scans) && e.Looked && !stillThere(o.Why) {
				o = triage.Outcome{Word: triage.FateUnreported, Why: triage.WhyQuiet, Proof: triage.Proof{By: now.Scanner, At: now.Scanned, Scans: len(l.Scans), Since: l.Since}}
			}
		}
		o = h.last(o, old.Once[cve] || h.Calm.Never(cve, int(before[cve].code>>7)), now.View, g.packages)
		if o.Word != triage.FateOpen {
			j.out[cve] = o
			continue
		}
		l.Less = o.Why == triage.WhySettings && (l.Less || h.Less)
		if l.Why = o.Why; l.Why == triage.WhyStill || l.Why == triage.WhyFlawed {
			l.Places = moved(l.Places, g.packages, m)
		}
		if l.Seen = ""; o.Why == triage.WhyUpdated || o.Why == triage.WhyKernelSeen {
			l.Seen = clean(o.Proof.String(), 500)
		}
		j.lost[cve] = l
	}
	// Only the views that somebody still needs are kept.
	for _, l := range j.lost {
		if l.Last >= 0 && l.Last < len(views) {
			j.uses[l.Last] = views[l.Last]
		}
	}
	at, same := map[int]int{}, map[string]int{}
	now.Before = nil
	for n, i := range slices.Sorted(maps.Keys(j.uses)) {
		mine := map[string]bool{}
		for cve, l := range j.lost {
			if l.Last == i {
				mine[cve] = true
			}
		}
		one := j.uses[i].only(mine)
		if len(j.uses) > mostViews && now.Kind == Host {
			key, err := one.settings()
			if err != nil {
				return j, err
			}
			if to, ok := same[key]; !ok {
				same[key] = len(now.Before)
			} else if len(now.Before)+len(j.uses)-n > mostViews { // the oldest ones first, and no more than needed
				at[i], now.Before[to] = to, now.Before[to].with(one)
				continue
			}
		}
		if len(now.Before) == mostViews {
			continue // the older ones prove more than nothing, but a report every day has another build each time
		}
		at[i] = len(now.Before)
		now.Before = append(now.Before, one)
	}
	for _, l := range j.lost {
		if n, ok := at[l.Last]; ok {
			l.Last = n
		} else {
			l.Last = -1
		}
	}
	return j, nil
}

// besides are the other versions of the packages of a finding, by package, as they are kept.
func besides(m *triage.Missing) (out map[string][]string) {
	for _, p := range m.Packages {
		if len(p.Beside) > 0 {
			if out == nil {
				out = map[string][]string{}
			}
			out[p.Name] = p.Beside
		}
	}
	return out
}

// checkExists tells whether a scanner from the network surely still has the check for a CVE: its checks are the same ones
// as when it found it, or each check that had found the CVE finds it on another host, at least as new. That another check
// finds the CVE there, for another system, says nothing: this one can have been withdrawn.
func (c *Change) checkExists(cve string, by []string, now *Asset, seen *View) triage.Sameness {
	feed := now.View.Look.Feed
	if feed == "" {
		return triage.Unknown
	}
	if feed == seen.Look.Feed {
		return triage.Yes
	}
	if c.found == nil {
		c.found = map[string]map[string]string{}
	}
	newest := c.found[now.Scanner]
	if newest == nil {
		newest = map[string]string{}
		for _, a := range c.now {
			if a.Scanner != now.Scanner || a.View == nil || a.View.Look.Feed == "" {
				continue
			}
			for check, cves := range a.View.Checks {
				for _, cve := range cves {
					newest[check+" "+cve] = max(newest[check+" "+cve], a.View.Look.Feed)
				}
			}
		}
		c.found[now.Scanner] = newest
	}
	if len(by) == 0 || slices.ContainsFunc(by, func(check string) bool { return check == "" || newest[check+" "+cve] < feed }) {
		return triage.Unknown
	}
	return triage.Yes
}

const mostViews = 50

// settings are everything in a look but its time, its list, and what it knew and found. Two looks with the same ones can be
// put together.
func (v *View) settings() (string, error) {
	one := *v
	one.At, one.List, one.Look.Feed, one.Look.Ports, one.Checks, one.Ports = time.Time{}, "", "", nil, nil, nil
	text, err := json.Marshal(one)
	return string(text), err
}

// severalFeeds ends the version of the checks of looks that were put together. No scan has such a one.
const severalFeeds = "+"

// with puts two looks with the same settings together, which are about different CVEs. The later version of the checks
// counts, because an older scan can miss what the later look has found. That a scan has the same checks as the one that
// found something cannot be told any more, so the version that is kept is above that one and equal to none.
func (v *View) with(o *View) *View {
	one := *v
	if o.At.After(one.At) {
		one.At = o.At
	}
	one.List, one.Look.Ports = "", nil
	if v.Look.Feed != o.Look.Feed {
		one.Look.Feed = strings.TrimSuffix(max(v.Look.Feed, o.Look.Feed), severalFeeds) + severalFeeds
	}
	one.Checks, one.Ports = v.Checks.and(o.Checks), v.Ports.and(o.Ports)
	return &one
}

func (c checks) and(o checks) (out checks) {
	for _, from := range []checks{c, o} {
		for check, cves := range from {
			for _, cve := range cves {
				out.add(check, cve)
			}
		}
	}
	return out
}

// keeps tells whether a finding was kept already without anything known about it, as earlier versions did.
func (a *Asset) keeps(cve string, hits *index) bool {
	if a.Kept == 0 {
		return false
	}
	for h := range hits.of(cve) {
		if h.Code&triage.Kept == 0 {
			return false
		}
	}
	return true
}

// bend adds to the evidence what the two views alone cannot say.
func (c *Change) bend(e *triage.Evidence, old, now *Asset, m mark, t terms) {
	switch {
	case t.unnamed:
		e.Thing, e.ThingWhy = triage.No, triage.WhyNamed
	case now.Earlier != nil && (t.fresh || now.Earlier.knew(m)):
		e.Thing, e.ThingWhy = triage.No, triage.WhyMachine
		if now.Kind != Host {
			e.ThingWhy = triage.WhyOtherBuild
		}
	}
	if e.Build == triage.No && !old.Built.IsZero() && now.Built.Before(old.Built) && !now.Built.IsZero() {
		e.Newer = triage.No // the tag went back to an earlier build
	}
	// A scanner from the network says itself whether it has looked, also when it finds nothing.
	if t.doubt && !t.complete && e.Looked && !e.Network {
		e.Looked, e.NotLooked = false, triage.WhyShrunk
	}
	if t.complete && !e.Looked && now.View.Not == "" && !e.Network {
		e.Looked = true
	}
}

// shrunk tells whether so much is gone at once that the scanner can have left it out: a filter, or a part of it that did
// not work. A small list needs a larger share.
func shrunk(before, has map[string]mark) bool {
	gone := 0
	for cve := range before {
		if _, ok := has[cve]; !ok {
			gone++
		}
	}
	return (&goneOf{gone: gone, before: len(before), has: len(has)}).shrunk()
}

// goneOf counts what one report has and another one does not.
type goneOf struct {
	gone, before, has int // CVEs
	held, missing     int // of what went with much else before
}

func (g *goneOf) shrunk() bool {
	return g.gone > 0 && (g.has == 0 || g.gone >= suspicious && 2*g.gone > g.before || g.gone >= 5 && 5*g.gone >= 4*g.before)
}

// stillMuch tells whether most of what once went at once is still missing. When a little of it comes back, the rest is a
// smaller share, but the scanner can leave it out as before.
func stillMuch(old *Asset, has map[string]mark) bool {
	held, missing := 0, 0
	for cve, l := range old.Lost {
		if l.Much {
			held++
			if _, ok := has[cve]; !ok {
				missing++
			}
		}
	}
	return 2*missing > held
}

// lookedFor tells whether other reports of the same source show that it looked for all that is missing here.
func (c *Change) lookedFor(old *Asset, before, has map[string]mark, h *Handed) bool {
	if len(h.From) == 0 || h.Sure == 0 {
		return false
	}
	flaws, fixable := c.set.book.all(), map[string]bool{}
	for _, hit := range old.hits {
		f := &flaws[hit.Flaw]
		fixable[f.CVE] = fixable[f.CVE] || f.Fixed != ""
	}
	for cve, m := range before {
		if _, ok := has[cve]; ok {
			continue
		}
		sort := report.Severity(int(m.code >> 7))
		if !fixable[cve] {
			sort |= report.WithoutFix
		}
		if sort&^h.Sure != 0 {
			return false
		}
	}
	return true
}

// FindLost notes in the inventory which findings nobody reports any more, and what is known about each.
func (s *Set) FindLost(inv *triage.Inventory) {
	waiting := inv.Waiting()
	hosts := map[string]bool{}
	for _, a := range s.all {
		if len(a.Lost) > 0 {
			hosts[a.Host] = true
		}
	}
	for key := range waiting {
		hosts[key[1]] = true
	}
	if len(hosts) == 0 {
		return
	}
	type key = [2]string // CVE and host
	reported, lost := map[key]bool{}, map[key]*triage.Loss{}
	for _, a := range s.all {
		if !hosts[a.Host] {
			continue
		}
		for _, h := range a.hits {
			if h.Code&triage.Kept == 0 {
				reported[key{s.flaws[h.Flaw].CVE, a.Host}] = true
			}
		}
		for cve, l := range a.Lost {
			at := key{cve, a.Host}
			if have := lost[at]; have == nil || l.Since.After(have.Since) { // the one that saw it last says most
				lost[at] = &triage.Loss{Since: l.Since, Noted: l.Noted, By: a.Scanner, Why: l.Why, Scans: len(l.Scans), Seen: l.Seen}
			}
		}
	}
	for at, p := range waiting {
		lost[at] = &triage.Loss{Since: p.Since, Noted: p.Noted, By: triage.Wazuh, Waiting: p}
	}
	byCVE := map[string]map[int]*triage.Loss{}
	for at, l := range lost {
		if reported[at] {
			continue
		}
		if _, yes := inv.WazuhHas(at[0], at[1]); yes && l.Waiting == nil {
			continue
		}
		if n := inv.Host(at[1]); n >= 0 {
			if byCVE[at[0]] == nil {
				byCVE[at[0]] = map[int]*triage.Loss{}
			}
			byCVE[at[0]][n] = l
		}
	}
	found := map[int]*triage.Loss{}
	for cve, on := range byCVE {
		i := inv.CVE(cve)
		if i < 0 {
			continue
		}
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			if l := on[int(inv.On[p])]; l != nil {
				found[int(p)] = l
			}
		}
	}
	if len(found) > 0 {
		inv.SetLost(found)
	}
}

// stillThere tells whether what had the flaw was seen again with it. Then no time makes the finding leave, only a repair or a person.
func stillThere(why string) bool {
	return why == triage.WhyStill || why == triage.WhyFlawed || why == triage.WhySameBuild
}
