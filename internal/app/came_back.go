package app

import (
	"cmp"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// CameBack finds the fixes that were none: a program was missing for a day, and now the list of its host has it again in a
// version with which the finding was reported. Only what is seen counts. When nobody can tell, the fix stays. Asked is
// false when there was no answer at all.
func (w *World) CameBack(next *triage.Inventory, removed []triage.Pending, installed triage.Installed) (back []store.Back, asked bool) {
	now, asked := w.Now(), true
	rows := slices.DeleteFunc(slices.Clone(removed), func(p triage.Pending) bool {
		n := next.Host(p.Host)
		if n < 0 {
			return true
		}
		i := next.CVE(p.CVE)
		return i >= 0 && next.Finding(i, n) >= 0 // it is open anyway, and the history says that it was reopened
	})
	triage.StillThere(slices.Values(pointers(rows)), next, func(agents, names []string) map[string]map[string][]string {
		lists := installed(agents, names)
		asked = len(lists) > 0
		return lists
	}, func(p *triage.Pending, v triage.Verdict, left triage.Left) {
		if v != triage.There || left.Runs || !p.Had(left.Name, left.Version) {
			return
		}
		fix := p.Change
		fix.Host = cmp.Or(p.FixedOn, p.Host)
		fix.Proof = &triage.Proof{By: triage.Wazuh, At: next.Updated, Back: nameAndVersion(left.Name, left.Version), Closed: p.Day}
		// It waits as before the fix: with its first day, and since the day on which Wazuh lost it.
		open, first := *p, p.First()
		if open.Noted.IsZero() {
			open.Noted = open.Since
		}
		if open.Noted.IsZero() {
			open.Noted, _ = time.Parse(time.DateOnly, p.Day)
		}
		open.Day = open.Noted.UTC().Format(time.DateOnly)
		open.Days = max(0, int(open.Noted.Unix()/86400)-first)
		if open.Since.IsZero() {
			open.Since = open.Noted
		}
		open.Kept, open.OnTime, open.Why, open.Proof, open.Looked = now, 0, "", nil, nil
		open.Away, open.AwaySeen, open.AwayOf, open.Shown, open.SideBySide = 0, 0, "", true, ""
		open.Program, open.Version, open.Present, open.Sure, open.Limit = left.Name, left.Version, "", true, left.Limit
		open.Flawed, open.FlawedAt, open.Back, open.FixedOn = nameAndVersion(left.Name, left.Version), now, now, ""
		back = append(back, store.Back{Fix: fix, Open: open})
	})
	return back, asked
}
