package app

import (
	"cmp"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// DecidedBy says who made the decision that counts on a host, and when. Of an edited one it is whoever saved it last.
type DecidedBy struct {
	Actor    string    `json:"actor"`
	Name     string    `json:"name"`
	At       string    `json:"at"`
	Approval *Approval `json:"approval,omitempty"`
}

func (w *World) decidedBy(e *triage.Event) *DecidedBy {
	out := &DecidedBy{Actor: e.Actor, Name: e.Name, At: e.At}
	if a := w.approvedBy()[e.ID]; a != nil {
		out.Approval = approvalOf(a, e)
	} else if e.Scope == triage.ManyScope { // it stands for one decision about many findings
		if s := w.set(e.ID); s != nil && s.Approval != nil {
			out.Approval = approvalOf(&triage.Event{Actor: s.Approval.Actor, Name: s.Approval.Name, At: s.Approval.At}, e)
		}
	}
	return out
}

// firstApprovals finds the approval of each decision. When there are several, the first one counts.
func (w *World) firstApprovals() map[string]*triage.Event {
	out := map[string]*triage.Event{}
	for _, e := range w.Events.All() {
		if e.Approves != "" && out[e.Approves] == nil {
			out[e.Approves] = e
		}
	}
	return out
}

// ShortUsername is a username without the domain of a mail address. With single sign-on a username can be the mail address
// of a person: everybody may know who a colleague is, and only administrators get the address.
func ShortUsername(name string) string {
	short, _, _ := strings.Cut(name, "@")
	return short
}

// username is the name with which an account signs in, or empty when nobody knows it. Whole is for administrators, see
// ShortUsername.
func (w *World) username(actor string, whole bool) string {
	if w.Username == nil {
		return ""
	}
	if whole {
		return w.Username(actor)
	}
	return ShortUsername(w.Username(actor))
}

// person is somebody for a text: "Ann Analyst (ann@example.org)" for administrators, "Ann Analyst (ann)" for everybody else.
func (w *World) person(name, actor string, whole bool) string {
	user := w.username(actor, whole)
	if user == "" || strings.EqualFold(user, name) {
		return cmp.Or(name, user, actor)
	}
	if name == "" {
		return user
	}
	return name + " (" + user + ")"
}
