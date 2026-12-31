package app

import (
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Whether an update removes a finding depends on its host: the same CVE can have a fixing version on one operating system
// and none on another. The patch plan works that out, and lists, figures and reports ask here, so that all say the same.

// remedy says for one finding whether an update removes it: 0, or the reason why not, counted from 1 (triage.NoFix).
type remedy uint8

func (r remedy) fixable() bool { return r == 0 }

func remediesOf(inv *triage.Inventory) []remedy {
	u, out := newUpdates(inv), make([]remedy, inv.Count())
	desk := u.desk(inv)
	for i := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			set, none := inv.SetAt(int(p))
			if none { // the updates of other hosts say nothing about one whose record has no package
				out[p] = remedy(triage.Unexplained) + 1
			} else if n, why := u.need(desk.at(i, p), int(inv.On[p]), desk.exactly(i, p), set); n < 0 {
				out[p] = remedy(why) + 1
			}
		}
	}
	return out
}

// byReason names the figures of what has no fix, without those that are 0.
func byReason(counts []int) map[string]int {
	out := map[string]int{}
	for n, word := range triage.NoFixes {
		if counts[n] > 0 {
			out[word] = counts[n]
		}
	}
	return out
}

// fixFilter has a bit for each remedy that a list shows, or 0 for all of them.
type fixFilter uint16

// fixFilterOf reads the filter: yes, no, or one of the reasons.
func fixFilterOf(word string) fixFilter {
	switch word {
	case "":
		return 0
	case "yes":
		return 1
	case "no":
		return 1<<(len(triage.NoFixes)+1) - 2
	}
	return 2 << triage.NoFixOf(word)
}

func (f fixFilter) has(r remedy) bool { return f == 0 || f&(1<<r) != 0 }

// remedied tells whether the filter on updates lets a finding through.
func (f *filter) remedied(p int) bool { return f.fixes == 0 || f.fixes.has(f.w.left()[p]) }

// fixed limits the figures of a row to what an update removes.
func (w *World) fixed(r triage.Row, f *filter) triage.Row {
	only := filter{w: w, host: -1, today: w.today()}
	if f != nil {
		only = *f
	}
	only.fixes = fixFilterOf("yes")
	return only.recount(r)
}

// Work says how much of the open work can be done at all.
type Work struct {
	Open    int            `json:"open" about:"Findings that are not closed by a decision."`
	Fixable int            `json:"fixable" about:"Those that an update removes."`
	NoFix   map[string]int `json:"noFix" about:"The others, by the reason a scanner gives."`
}

// work counts the open findings on some hosts.
func (w *World) work(on func(host int) bool) Work {
	left, by := w.left(), make([]int, len(triage.NoFixes)+1)
	for i := range w.Inv.CVEs {
		first, applied := w.Inv.First[i], w.Sum.Applied[i]
		for p := first; p < w.Inv.First[i+1]; p++ {
			if !on(int(w.Inv.On[p])) || applied != nil && applied[p-first] != nil && slices.Index(triage.States, applied[p-first].State) > triage.LastOpen {
				continue
			}
			by[left[p]]++
		}
	}
	x := Work{Fixable: by[0], NoFix: byReason(by[1:])}
	for _, n := range by {
		x.Open += n
	}
	return x
}

// noFixText are the reasons in words for people.
var noFixText = map[string]string{
	"unexplained":         "No fixed version named",
	"not-yet":             "No fix yet",
	"under-investigation": "Under investigation",
	"deferred":            "Fix deferred",
	"end-of-support":      "Out of support",
	"will-not-fix":        "Will not be fixed",
}
