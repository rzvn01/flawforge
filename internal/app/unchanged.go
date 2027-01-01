package app

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Unchanged takes out the decisions that change nothing, because the same one is in force already or waits for approval.
// Every entry of the history stays for good, so a script that repeats itself must not add any. Same names those that are
// there already.
func (w *World) Unchanged(made []triage.Event) (rest, same []triage.Event) {
	for i := range made {
		if old := w.same(&made[i]); old != nil {
			same = append(same, *old)
		} else {
			rest = append(rest, made[i])
		}
	}
	return rest, same
}

func (w *World) same(e *triage.Event) *triage.Event {
	i := w.Inv.CVE(e.CVE)
	if i < 0 || e.Replaces != "" {
		return nil
	}
	for _, old := range w.Sum.Waiting {
		if old.Actor == e.Actor && old.Replaces == "" && saysTheSame(old, e) {
			return old
		}
	}
	applied := w.Sum.Applied[i]
	if applied == nil {
		return nil
	}
	chosen := make(map[string]bool, len(e.Hosts))
	for _, id := range e.Hosts {
		chosen[id] = true
	}
	// It has to be the one that counts on everything that the new one is about. A smaller scope keeps its own decision.
	var found *triage.Event
	ceiling := slices.Index(triage.Levels, e.MaxSeverity)
	for k, old := range applied {
		at := int(w.Inv.First[i]) + k
		h := &w.Inv.Hosts[w.Inv.On[at]]
		if !triage.Covers(int(w.Inv.Code[at]>>7), ceiling, e.Unrated) || w.Inv.Half(at) && !e.Halves() || e.Future && !triage.Matches(h, e.Scope, e.Value) || !e.Future && !chosen[h.ID] {
			continue
		}
		if old == nil {
			return nil
		}
		if rank := triage.ScopeRank(old.Scope) - triage.ScopeRank(e.Scope); rank > 0 || rank == 0 && !old.Future && e.Future {
			continue
		}
		if found != nil && found != old {
			return nil
		}
		found = old
	}
	if found == nil || !saysTheSame(found, e) {
		return nil
	}
	return found
}

// saysTheSame compares what people decide. The old one can name more hosts: some have lost the finding since.
func saysTheSame(old, e *triage.Event) bool {
	known := func(e *triage.Event) bool { return e.Listed != nil && *e.Listed }
	if old.CVE != e.CVE || old.Scope != e.Scope || old.Value != e.Value || old.Future != e.Future || old.State != e.State || old.Reason != e.Reason || old.Justification != e.Justification ||
		old.Expires != e.Expires || old.Owner != e.Owner || old.OwnerGroup != e.OwnerGroup || old.Severity != e.Severity || old.MaxSeverity != e.MaxSeverity || old.Unrated != e.Unrated || old.Half != e.Half || known(old) != known(e) || !slices.Equal(old.WithoutFix, e.WithoutFix) {
		return false
	}
	has := make(map[string]bool, len(old.Hosts))
	for _, id := range old.Hosts {
		has[id] = true
	}
	return !slices.ContainsFunc(e.Hosts, func(id string) bool { return !has[id] })
}

// DecisionsADay is how many decisions one person can save in 24 hours. The history is never shortened, and every replica
// has it in memory. The largest honest case that is known is a site on which 20,000 findings had to be looked at in one
// day, and most decisions there are about many hosts at once.
const DecisionsADay = 25_000

// Room refuses more decisions of a person than most in 24 hours. It counts in the history, which is the same for all
// replicas. Approving, revoking and undoing always goes on: each is possible once for a decision.
func (w *World) Room(actor string, made []triage.Event, most int) error {
	counts := func(e *triage.Event) bool { return e.Actor == actor && e.Revokes == "" && e.Approves == "" }
	more := 0
	for i := range made {
		if counts(&made[i]) {
			more++
		}
	}
	if more == 0 {
		return nil
	}
	const day = 24 * time.Hour
	now := w.Now()
	since, old := store.Stamp(now.Add(-day)), store.Stamp(now.Add(-day-time.Hour)) // the clocks of two replicas can differ
	var times []string
	for i := w.Events.Len() - 1; i >= 0 && w.Events.At(i).At > old; i-- {
		if e := w.Events.At(i); counts(e) && e.At > since {
			times = append(times, e.At)
		}
	}
	over := len(times) + more - most
	if over <= 0 {
		return nil
	}
	slices.SortFunc(times, func(a, b string) int { return cmp.Compare(a, b) })
	free := now.Add(day)
	if at, err := time.Parse(time.RFC3339, times[min(over, len(times))-1]); err == nil {
		free = at.Add(day)
	}
	return &Error{Status: 429, After: max(time.Second, free.Sub(now)),
		Text: fmt.Sprintf("One person can save %s decisions in 24 hours. You have saved %s, and these are %s more. It goes on at %s UTC. A decision for a group, an operating system or all hosts counts as one.", number(most), number(len(times)), number(more), free.UTC().Truncate(time.Minute).Add(time.Minute).Format("15:04 on 2 January"))}
}

// TokenRowsAnHour is the most entries of the history that one API token can add in an hour, so that a broken script stops.
const TokenRowsAnHour = 300

// RoomThisHour tells whether an API token may add so many entries. Revocations count, too.
func (w *World) RoomThisHour(actor string, more int) error {
	now := w.Now()
	since, old := store.Stamp(now.Add(-time.Hour)), store.Stamp(now.Add(-2*time.Hour)) // the clocks of two replicas can differ
	n, first := 0, ""
	for i := w.Events.Len() - 1; i >= 0 && w.Events.At(i).At > old; i-- {
		if e := w.Events.At(i); e.Actor == actor && e.At > since {
			n++
			if first == "" || e.At < first {
				first = e.At
			}
		}
	}
	if n+more <= TokenRowsAnHour {
		return nil
	}
	free := time.Hour
	if at, err := time.Parse(time.RFC3339, first); err == nil {
		free = at.Add(time.Hour).Sub(now)
	}
	return &Error{Status: 429, After: max(time.Second, free), Text: fmt.Sprintf("One API token can save %d entries in an hour, and this one has. Wait and try again.", TokenRowsAnHour)}
}
