package app

import "github.com/rzvn01/flawforge/internal/triage"

// Decision returns one entry of the history, or nil.
func (w *World) Decision(id string, u *User) *Decision {
	e := w.Events.Find(func(e *triage.Event) bool { return e.ID == id })
	if e == nil {
		return nil
	}
	one := []Decision{w.decision(e, byID(w.Sum.Active, id) != nil)}
	one[0].Empty = w.empty(e)
	w.asking(&one[0], e, u)
	w.approvals(one)
	return &one[0]
}

// asking adds what an approver has to know to a decision that waits.
func (w *World) asking(d *Decision, e *triage.Event, u *User) {
	if !d.Waiting {
		return
	}
	d.Own, d.MayApprove = e.Actor == u.Actor, w.mayApprove(u, e)
	d.SamePerson = d.MayApprove && sameName(&triage.Event{Actor: u.Actor, Name: u.Name}, e)
	if e.Replaces == "" {
		return
	}
	// An edit names the terms it would change.
	d.Outdated = true
	if a := byID(w.Sum.Active, e.Replaces); a != nil {
		d.Before, d.Outdated = &terms{a.State, a.Expires}, false
	}
}
