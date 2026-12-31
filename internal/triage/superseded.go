package triage

import (
	"slices"
	"strings"
)

// UndoMinutes is how long people can undo what they saved.
const UndoMinutes = 10

// supersede finds what decisions without an end of their own must not close again: while decisions need approval, one that
// closed a finding does not come back when a newer one, which counted instead, is revoked or runs out. Otherwise one
// person could close what a colleague had opened again. It has to be approved again, by a new decision or an edit. An undo
// is no end: then the newer one was never there. Nor does somebody who checked that a finding is gone open it again.
func (o *Options) supersede(events History, active []*Event, by map[string]*rulings) {
	if !o.Approval {
		return
	}
	in := make(map[string]bool, len(active))
	for _, e := range active {
		in[e.ID] = true
	}
	agreed, approver, edited, revoked := map[string]int{}, map[string]bool{}, map[string]bool{}, map[string]int{}
	about := map[string][]int{}
	for i, e := range events.All() {
		if by[e.CVE] == nil {
			continue
		}
		about[e.CVE] = append(about[e.CVE], i)
		switch {
		case e.Approves != "":
			agreed[e.Approves], approver[e.Approves] = i, true
		case e.Revokes != "":
			revoked[e.Revokes] = i
		default:
			agreed[e.ID] = i
		}
	}
	for _, e := range events.All() {
		if e.Replaces != "" && (!e.Waiting || approver[e.ID]) {
			edited[e.Replaces] = true
		}
	}
	for cve, rs := range by {
		var ended []*ruling
		for _, i := range about[cve] {
			e := events.At(i)
			// What an edit replaced goes on in that edit.
			if e.Approves != "" || e.Revokes != "" || e.State == Checked || in[e.ID] || edited[e.ID] || e.Waiting && !approver[e.ID] {
				continue
			}
			if at, ok := revoked[e.ID]; ok && undone(events, about[cve], i, at) {
				continue
			}
			r := &ruling{Event: e, exact: -1, ceiling: slices.Index(Levels, e.MaxSeverity)}
			if e.MaxSeverity == "" {
				r.exact = slices.Index(Levels, e.Severity)
			}
			ended = append(ended, r)
		}
		if ended == nil {
			continue
		}
		for _, r := range rs.order {
			if r.state <= LastOpen {
				continue
			}
			for _, e := range ended {
				if rank := scopeRank[e.Scope] - scopeRank[r.Scope]; agreed[e.ID] > agreed[r.ID] && (rank > 0 || rank == 0 && (r.Future || !e.Future)) {
					r.after = append(r.after, e)
				}
			}
		}
	}
}

// undone tells whether a decision was taken back by the person who had made it, within the time for that, and nothing else
// happened to the CVE in between.
func undone(events History, about []int, made, ended int) bool {
	e, end := events.At(made), events.At(ended)
	at, ok := instant(e.At)
	until, right := instant(end.At)
	if !ok || !right || e.Waiting || e.Replaces != "" || e.Actor == "" || !strings.EqualFold(e.Actor, end.Actor) || until.Before(at) || until.Sub(at).Minutes() >= UndoMinutes {
		return false
	}
	return !slices.ContainsFunc(about, func(i int) bool { return i > made && i < ended })
}

// superseded tells whether a newer decision counted for a finding instead of this one, and has ended.
func (r *ruling) superseded(h *Host, level int, half bool) bool {
	return slices.ContainsFunc(r.after, func(e *ruling) bool {
		return e.covers(level, half) && e.matches(h) && (e.Future || slices.Contains(e.Hosts, h.ID) || slices.Contains(e.Also, h.ID))
	})
}
