package app

import (
	"context"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A decision can cover nothing any more: its hosts are gone, or the vulnerability is. It stays until somebody revokes it or it
// ends, because nobody but a person can tell whether it is still wanted: when the finding comes back, it can count again.

// Empty says why a decision in force covers nothing now, by the hosts that it was saved for.
type Empty struct {
	Gone     int  `json:"gone,omitempty" about:"Hosts that are no longer in the inventory."`
	Replaced int  `json:"replaced,omitempty" about:"Versions of an image that are no longer in the inventory, while another version is."`
	Fixed    int  `json:"fixed,omitempty" about:"Hosts on which it was fixed, with a proof."`
	Missing  int  `json:"missing,omitempty" about:"Hosts that are there and do not have it any more, without a recorded fix."`
	Other    int  `json:"other,omitempty" about:"Hosts that have it, but where this decision does not count: another one does, or the finding is rated higher or known to be exploited since."`
	Rule     bool `json:"rule,omitempty" about:"It is a rule, and nothing in its scope has the vulnerability now. It would cover what comes later."`
	Unsure   bool `json:"unsure,omitempty" about:"Not all scanners or reports can be read now, so something can look gone that is not."`

	cve string
	on  []string // the hosts behind Missing
}

// coversNothing tells whether a decision is in force without any finding. A fix that somebody marked and that is still
// reported is not meant: that one waits for the scanner.
func (w *World) coversNothing(e *triage.Event) bool {
	s := value(w.Sum.ByEvent[e.ID])
	return s.Covered == 0 && s.Unconfirmed == 0 && w.inForce()[e.ID]
}

// empty returns nil for a decision that covers something.
func (w *World) empty(e *triage.Event) *Empty {
	if !w.coversNothing(e) {
		return nil
	}
	x := &Empty{cve: e.CVE, Unsure: w.Unreadable > 0 || w.WithoutWazuh}
	has := map[int]bool{}
	if i := w.Inv.CVE(e.CVE); i >= 0 {
		for p := range w.positions(i) {
			has[int(w.Inv.On[p])] = true
		}
	}
	if e.Future {
		for n := range has {
			if triage.Matches(&w.Inv.Hosts[n], e.Scope, e.Value) {
				x.Other++
			}
		}
		x.Rule = x.Other == 0
		return x
	}
	for _, id := range e.Hosts {
		switch n := w.Inv.Host(id); {
		case n >= 0 && has[n]:
			x.Other++
		case n >= 0:
			x.Missing++
			x.on = append(x.on, id)
		case w.replaced(id):
			x.Replaced++
		default:
			x.Gone++
		}
	}
	return x
}

// replaced tells whether another version of an image is there that is not there itself.
func (w *World) replaced(id string) bool {
	name, image := strings.CutPrefix(id, "image:")
	if !image {
		return false
	}
	name, _, _ = strings.Cut(name, "@")
	if i := strings.LastIndexByte(name, ':'); i > strings.LastIndexByte(name, '/') {
		name = name[:i]
	}
	return w.imageNames()[name]
}

// Prove finds out for which hosts the history has a repair as the last thing that happened to the finding.
func (w *World) Prove(ctx context.Context, db *store.Store, list []*Empty) error {
	var ask []triage.Change
	for _, x := range list {
		if x == nil {
			continue
		}
		for _, id := range x.on {
			for _, name := range append([]string{id}, w.HistoryID(id)...) {
				ask = append(ask, triage.Change{CVE: x.cve, Host: name})
			}
		}
	}
	if len(ask) == 0 {
		return nil
	}
	found, err := db.FixedBefore(ctx, ask)
	if err != nil {
		return err
	}
	fixed := map[[2]string]bool{}
	for _, c := range found {
		fixed[[2]string{c.CVE, c.Host}] = true
	}
	for _, x := range list {
		if x == nil {
			continue
		}
		for _, id := range x.on {
			if slices.ContainsFunc(append([]string{id}, w.HistoryID(id)...), func(name string) bool { return fixed[[2]string{x.cve, name}] }) {
				x.Fixed++
				x.Missing--
			}
		}
		x.on = nil
	}
	return nil
}

// String says it in a file.
func (x *Empty) String() string {
	if x == nil {
		return ""
	}
	if x.Rule {
		return "Nothing in its scope has it now"
	}
	var parts []string
	say := func(n int, text string) {
		if n > 0 {
			parts = append(parts, text+": "+number(n))
		}
	}
	say(x.Fixed, "fixed")
	say(x.Missing, "no longer found")
	say(x.Replaced, "another version of the image is there")
	say(x.Gone, "no longer in the inventory")
	say(x.Other, "another decision counts, or it is worse than this one allows")
	text := strings.Join(parts, "; ")
	if x.Unsure {
		text = strings.TrimPrefix(text+"; not all scanners or reports can be read now", "; ")
	}
	return text
}
