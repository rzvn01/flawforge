package assets

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// last is the last question about every finding that a report does not have any more, wherever the verdict comes from. What
// was ever critical or known to be exploited leaves the open ones with a proof of its repair, or because somebody who may
// close it says so:
//
//   - A person with the right hands a report in and says that it is complete.
//   - A new build does not have it any more, in a report that a connection fetched or a person with the right handed in, and
//     the scan looked for all that the one before did. A token, and an analyst while decisions need approval, cannot say that.
//   - An administrator removed the connection that had found it and let its findings go.
//   - Its scanner was told to leave it out, and decisions need no approval. Where they do, whoever changes that list has
//     perhaps no right here, so it stays and says why. One decision accepts all of them.
//
// An asset that leaves as a whole is not asked about here: its source does not list it any more, or somebody has removed it.
func (h *Handed) last(o triage.Outcome, grave bool, now *View, list *report.Packages) triage.Outcome {
	if !grave || o.Word == triage.FateFixed || o.Word == triage.FateOpen {
		return o
	}
	switch {
	case o.Why == triage.WhyIgnored && !h.Approval:
		return o
	case now.Whole && !now.Bound && !now.Fetched && o.Why != triage.WhySettings: // the word of a person with the right
		return o
	case o.Why == triage.WhySettings && h.Forget:
		return o
	case o.Why == triage.WhyNewVersion && !now.Bound:
		return o
	}
	o.Word = triage.FateOpen
	if o.Why == triage.WhyNewVersion {
		if o.Why = triage.WhyNotAll; list == nil || list.Worth != report.Complete {
			o.Why = triage.WhyNoPackages
		}
	}
	return o
}

// once notes which findings of a report were critical or known to be exploited before and are called less now. Two reports
// would do otherwise: one that calls a finding low, and one without it. Before are those of the report before.
func (c *Change) once(a, old *Asset, before map[string]mark, h *Handed) {
	now := marks(c.set.book.all(), a)
	was := func(cve string) bool {
		m, ok := before[cve]
		return ok && (int(m.code>>7) >= len(triage.Levels)-1 || old.Once[cve])
	}
	image := ""
	if a.Kind == Image {
		image, _ = report.Repository(a.shownName())
		if c.grave == nil {
			c.grave = map[string]map[string]bool{}
		}
		if c.grave[image] == nil {
			all := map[string]bool{}
			for _, b := range c.now {
				if b.Kind != Image {
					continue
				}
				if name, _ := report.Repository(b.shownName()); name != image {
					continue
				}
				for cve, m := range marks(c.set.book.all(), b) {
					if int(m.code>>7) >= len(triage.Levels)-1 || b.Once[cve] {
						all[cve] = true
					}
				}
			}
			c.grave[image] = all
		}
	}
	exploited := func(string) bool { return false }
	if h.Calm != nil && h.Calm.Exploited != nil {
		exploited = h.Calm.Exploited // it can be taken off the list
	}
	if len(a.View.Out) > mostOut { // what is about something important first
		weight := func(text string) int {
			cve, _, _ := strings.Cut(text, " ")
			if was(cve) || exploited(cve) || image != "" && c.grave[image][cve] {
				return 0
			}
			if _, had := before[cve]; had {
				return 1
			}
			return 2
		}
		slices.SortStableFunc(a.View.Out, func(x, y string) int { return weight(x) - weight(y) })
		a.View.Out = slices.Clone(a.View.Out[:mostOut])
	}
	a.Once = nil
	for cve, m := range now {
		critical := int(m.code>>7) >= len(triage.Levels)-1
		if critical && image != "" {
			c.grave[image][cve] = true
		}
		if !critical && (was(cve) || exploited(cve) || image != "" && c.grave[image][cve]) {
			if a.Once == nil {
				a.Once = map[string]bool{}
			}
			a.Once[cve] = true
		}
	}
}

// Word is what has left a host, an app or the versions of an image because a person said that a report is complete.
type Word struct {
	Host, Name string
	Findings   int // that were critical or known to be exploited once
}

// ByWord returns that for this change. It is known after Settle, which decides about the earlier versions of images.
func (c *Change) ByWord() (out []Word) {
	h := c.handed
	if h == nil || !h.Complete || h.Bound || len(h.From) > 0 {
		return nil
	}
	once := map[[2]string]bool{}
	for _, a := range c.set.all {
		host := a.Host
		if a.Kind == Image {
			name, _ := report.Repository(a.shownName())
			host = ImageID(name)
		}
		for cve := range a.Once {
			once[[2]string{host, cve}] = true
		}
	}
	for _, x := range c.Left {
		if !once[[2]string{x.Host, x.CVE}] && !h.Calm.Never(x.CVE, x.Severity) {
			continue
		}
		at := slices.IndexFunc(out, func(w Word) bool { return w.Host == x.Host })
		if at < 0 {
			at, out = len(out), append(out, Word{Host: x.Host, Name: x.Name})
		}
		out[at].Findings++
	}
	return out
}

// holdsBack tells whether an image with a wrong name has to stay beside the one with the right name, because that one lacks
// something of it that was critical or exploited once: a name is no repair. See last for who may say otherwise.
func (c *Change) holdsBack(b, to *Asset, h *Handed) bool {
	v := to.View
	if v == nil || !v.Bound && (!h.Approval || v.Whole && !v.Fetched) {
		return false
	}
	has := marks(c.set.book.all(), to)
	for cve, m := range marks(c.set.book.all(), b) {
		if _, ok := has[cve]; !ok && (b.Once[cve] || h.Calm.Never(cve, int(m.code>>7))) {
			return true
		}
	}
	return false
}

// leftBehind notes in the history what goes with a wrong name and is not in the report with the right one.
func (c *Change) leftBehind(b, to *Asset, h *Handed) {
	flaws := c.set.book.all()
	has, had := marks(flaws, to), marks(flaws, b)
	host := describe(h.Wazuh.Bare(), c.at(to.Host), scanners(c.now), h.GroupOf)
	name, _ := report.Repository(to.shownName())
	for _, cve := range slices.Sorted(maps.Keys(had)) {
		if _, ok := has[cve]; ok {
			continue
		}
		m := had[cve]
		x := triage.Change{Day: h.Now.UTC().Format(time.DateOnly), CVE: cve, Host: ImageID(name), Name: host.Name, Group: host.Group, Severity: int(m.code >> 7), Pkg: m.pkg}
		h.Judge(&x, &host, int(m.seen))
		x.Why = triage.WhyNewVersion
		c.Left = append(c.Left, x)
	}
}

// CanLeave counts what was critical or exploited once and is open only until a person with the right says that a report is
// complete, also in the versions of an image that this one has replaced. It is known after Settle.
func (c *Change) CanLeave(id string) int {
	a, h := c.Get(id), c.handed
	if a == nil || h == nil || h.Bound || len(h.From) > 0 {
		return 0
	}
	flaws, can := c.set.book.all(), map[string]bool{}
	look := func(b *Asset, why func(cve string) string) {
		for cve, m := range marks(flaws, b) {
			switch why(cve) {
			case "", triage.WhyStill, triage.WhyFlawed, triage.WhySameBuild: // it is there, whatever anybody says
				continue
			}
			if b.Once[cve] || h.Calm.Never(cve, int(m.code>>7)) {
				can[cve] = true
			}
		}
	}
	look(a, func(cve string) string {
		if l := a.Lost[cve]; l != nil {
			return l.Why
		}
		return ""
	})
	if a.Kind == Image {
		name, _ := report.Repository(a.shownName())
		for _, b := range c.now {
			if b.Kind != Image || b.ID == a.ID || b.Scanner != a.Scanner || len(b.Stays) == 0 {
				continue
			}
			if other, _ := report.Repository(b.shownName()); other == name {
				look(b, func(cve string) string { return b.Stays[cve] })
			}
		}
	}
	return len(can)
}

// mostOut is how much of what a scanner was told to leave out is kept with its report, the important ones first.
const mostOut = 5000

// givenOf is what the last report of an asset says beside its findings, also when it came in an earlier change: the versions
// of an image are compared again with each report, and what one of them was told to leave out must not be forgotten then.
func (c *Change) givenOf(a *Asset) *given {
	if g := c.given[a.ID]; g != nil || a.View == nil || len(a.View.Out) == 0 {
		return g
	}
	if g := c.out[a.View]; g != nil {
		return g
	}
	g := &given{ignored: make(map[string]bool, len(a.View.Out))}
	for _, text := range a.View.Out {
		g.ignored[text] = true
	}
	if c.out == nil {
		c.out = map[*View]*given{}
	}
	c.out[a.View] = g
	return g
}

// lessIsRead tells whether a finding is only open because its connection reads less than when it was seen. No later report
// says anything about it then, not even one with a list of packages: it is one of something else. That ends when everything
// that had it is read again with the same settings.
func (l *Lost) lessIsRead(seen, now *View) bool {
	if l == nil || l.Why != triage.WhySettings {
		return false
	}
	return !l.Less || seen == nil || len(seen.Looks) == 0 || now == nil || slices.ContainsFunc(seen.Looks, func(look string) bool { return !slices.Contains(now.Looks, look) })
}

// less tells whether a connection that had a finding reads with other settings now, which can hide it. Of a version of an
// image that nobody reads any more, no report is made again, so only this shows it.
func less(seen, now *View) bool {
	if seen == nil || now == nil {
		return false
	}
	with := func(looks []string) map[string][]string {
		out := map[string][]string{}
		for _, look := range looks {
			if part := strings.Fields(look); len(part) == 3 {
				out[part[0]] = append(out[part[0]], part[1])
			}
		}
		return out
	}
	is := with(now.Looks)
	for line, had := range with(seen.Looks) {
		if has := is[line]; has != nil && slices.ContainsFunc(had, func(settings string) bool { return !slices.Contains(has, settings) }) {
			return true
		}
	}
	return false
}

// LeftOut lets go of an asset that the settings of its connection leave out now. Nobody knows whether it is still there, so
// what was ever critical or known to be exploited stays, as if a report without anything had come, and the rest leaves
// without a fix. The history says why. When nothing is left, the next round takes the asset away.
func (c *Change) LeftOut(a *Asset, h *Handed) error {
	if a.Findings == 0 {
		c.Remove(a, h)
		return nil
	}
	one := *h
	one.From, one.Quiet, one.Less, one.Forget, one.Looks, one.Name, one.Group = a.From, true, true, false, nil, "", ""
	r := report.Report{Scanner: a.Scanner, Version: a.Version, Scanned: a.Scanned, Method: a.Method, NoSignIn: a.NoSignIn, Asset: report.Asset{Kind: a.Kind, Name: a.Name, Address: a.Address, OS: a.OS, ID: cmp.Or(a.Own, a.Build), Used: a.Used, Built: a.Built, Pushed: a.Pushed, Builds: a.Builds, Platform: a.Platform}}
	if a.View != nil {
		r.Look = a.View.Look
	}
	_, err := c.Take(&r, &one)
	return err
}
