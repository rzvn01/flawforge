package app

import (
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Reach says how much of its scope a decision for a group, an operating system or all hosts holds for. It does not hold
// for hosts that appeared later, unless it is a rule, for those that a scanner rates higher than it allows, and for those
// with a decision of their own. Nobody should read "All hosts" when some still wait.
type Reach struct {
	InScope    *int `json:"inScope,omitempty" about:"For a scope of many hosts, while the decision is in force or waits for approval: the hosts in it that have the vulnerability now."`
	Holds      *int `json:"holds,omitempty" about:"Those of them that it covers."`
	Unreviewed *int `json:"unreviewed,omitempty" about:"Those of them that it does not cover and that await review."`
}

func (r *Reach) partly() bool { return r.InScope != nil && *r.Holds < *r.InScope }

// reach counts for a decision in force, or for one that waits for approval as if it were in force.
func (w *World) reach(e *triage.Event, active bool) (r Reach) {
	i := w.Inv.CVE(e.CVE)
	if e.Scope == "host" || e.Scope == "selection" || e.Scope == "" || i < 0 || e.Revokes != "" || e.Approves != "" {
		return
	}
	named := map[string]bool{}
	if !active {
		for _, id := range e.Hosts {
			named[id] = true
		}
	}
	first, applied := int(w.Inv.First[i]), w.Sum.Applied[i]
	in, holds, left, ceiling := 0, 0, 0, slices.Index(triage.Levels, e.MaxSeverity)
	for p := first; p < int(w.Inv.First[i+1]); p++ {
		h := &w.Inv.Hosts[w.Inv.On[p]]
		var by *triage.Event
		if applied != nil {
			by = applied[p-first]
		}
		mine := by == e
		if !active {
			mine = named[h.ID] || e.Future && triage.Matches(h, e.Scope, e.Value) && int(w.Inv.Code[p]>>7) <= ceiling && (e.Halves() || !w.Inv.Half(p))
		}
		if !mine && !triage.Matches(h, e.Scope, e.Value) {
			continue
		}
		in++
		if mine {
			holds++
		} else if by == nil {
			left++
		}
	}
	return Reach{&in, &holds, &left}
}

// countOf counts hosts, images and apps when only their sum is known: "43 hosts", or "43 hosts and images" where both are.
func (w *World) countOf(n int) string {
	var words []string
	all := w.kinds()
	for _, kind := range assetKinds {
		if all[kind] > 0 {
			words = append(words, kind)
		}
	}
	if len(words) == 0 {
		words = []string{assetKinds[0]}
	}
	if n == 1 {
		return "1 " + strings.Join(words, " or ")
	}
	for i := range words {
		words[i] += "s"
	}
	return thousands(n) + " " + listed(words)
}

// appliesTo says in words what a decision holds for: "All hosts", or "24 of 43 hosts, 19 await review". One that is over
// says for how many it was saved.
func (w *World) appliesTo(e *triage.Event, current bool, r *Reach) string {
	label, _ := w.public(e)
	name := scopeName(label, e.Value)
	switch {
	case current && r.partly():
		text := thousands(*r.Holds) + " of " + w.countOf(*r.InScope)
		if n := *r.Unreviewed; n == 1 {
			text += ", 1 awaits review"
		} else if n > 1 {
			text += ", " + thousands(n) + " await review"
		}
		if e.Value == "*" {
			return text
		}
		return name + ", " + text
	case !current && e.Value == "*" && !e.Future && e.Count != nil:
		return w.countOf(*e.Count)
	}
	return name
}
