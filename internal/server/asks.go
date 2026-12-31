package server

import (
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// People who can only read can ask for an exception, when an administrator has turned that on: a CVE, some of the hosts
// that they see, a reason and the day until which they wish it. It is a message to the people who decide and nothing else.
// No state, deadline or count of a finding knows about it, and an analyst who agrees decides in the normal form, with the
// own rights, the preview and the approval that every decision has.
//
// The hosts are checked against the state of the call, which for a team reader has only the hosts of the own teams: a
// host of others and one that does not exist get the same answer.

const (
	mostAskText  = 2000
	mostAskHosts = 200
)

type newAsk struct {
	Hosts  []string `json:"hosts" about:"IDs of up to 200 hosts that have it."`
	Reason string   `json:"reason" about:"Why, in up to 2,000 characters."`
	Until  string   `json:"until" about:"The last day that is wished, such as 2027-01-31."`
}

type askReply struct {
	Decision string `json:"decision,omitempty" about:"The ID of what was decided about the CVE after the request. Without it the request is declined."`
	Reason   string `json:"reason,omitempty" about:"Why it is declined, in up to 2,000 characters. The person who asked reads it."`
}

// ask is a request as somebody sees it.
type ask struct {
	ID     string          `json:"id"`
	At     string          `json:"at"`
	CVE    string          `json:"cve"`
	Hosts  []store.AskHost `json:"hosts" about:"For the person who asked: only the hosts that this person sees now."`
	Reason string          `json:"reason"`
	Until  string          `json:"until" about:"The last day that is wished."`
	Actor  string          `json:"actor,omitempty" about:"Who asked. Only people who decide get it."`
	Name   string          `json:"name,omitempty"`
	Answer *askAnswer      `json:"answer" about:"null while nobody has answered."`
}

type askAnswer struct {
	At       string       `json:"at"`
	Refused  bool         `json:"refused"`
	Reason   string       `json:"reason,omitempty" about:"Why it was declined."`
	Decision string       `json:"decision,omitempty" about:"The ID of what was decided. Only people who decide get it."`
	State    triage.State `json:"state,omitempty" about:"What was decided, as it was when the answer was given. The page of the CVE has what holds now. The person who asked gets it, the end and waiting only for a decision that this person sees."`
	Expires  string       `json:"expires,omitempty"`
	Waiting  bool         `json:"waiting,omitempty" about:"It waited for the approval of a second person then."`
	Now      string       `json:"now,omitempty" about:"What became of the decision since: waiting, approved, rejected, or ended when it is not in force any more. Empty while it is as it was."`
	Actor    string       `json:"actor,omitempty" about:"Who answered. Only people who decide get it."`
	Name     string       `json:"name,omitempty"`
}

// askFor is a request for somebody who decides, or for the person who asked. That person gets no name of anybody, and of
// the hosts only those that the own state has now: a host can have moved to another team since.
func askFor(c *call, a *store.Ask) ask {
	out := ask{ID: a.ID, At: a.At, CVE: a.CVE, Hosts: []store.AskHost{}, Reason: a.Reason, Until: a.Until}
	if a.Answered != "" {
		out.Answer = &askAnswer{At: a.Answered, Refused: a.Decision == "", Reason: a.Refused, State: triage.State(a.State), Expires: a.Expires, Waiting: a.Waiting}
	}
	if out.Answer != nil && a.Decision != "" {
		if d := c.Decision(a.Decision, c.who); d != nil {
			out.Answer.Now = sinceThen(c, d, a.Waiting)
		}
	}
	if c.user.Edit {
		out.Hosts, out.Actor, out.Name = append(out.Hosts, a.Hosts...), a.Actor, a.Name
		if out.Answer != nil {
			out.Answer.Decision, out.Answer.Actor, out.Answer.Name = a.Decision, a.By, a.ByName
		}
		return out
	}
	// The analyst can name any decision about the CVE, also one for hosts of others. What it says is only for somebody who sees
	// that decision: everybody else gets that there is an answer, and nothing about the decision.
	if a.Decision != "" && c.Decision(a.Decision, c.who) == nil {
		out.Answer.State, out.Answer.Expires, out.Answer.Waiting = "", "", false
	}
	for _, h := range a.Hosts {
		if n := c.Inv.Host(h.ID); n >= 0 {
			out.Hosts = append(out.Hosts, store.AskHost{ID: c.Inv.Hosts[n].ID, Name: c.Inv.Hosts[n].Name})
		}
	}
	return out
}

// sinceThen says what became of a decision. Otherwise somebody would read "accepted" after a second person has said no.
func sinceThen(c *call, d *app.Decision, waited bool) string {
	for _, e := range c.Events.All() {
		if e.Revokes == d.ID && e.Rejected {
			return "rejected"
		}
	}
	switch {
	case d.Waiting:
		return "waiting"
	case !d.Active:
		return "ended"
	case waited:
		return "approved"
	}
	return ""
}

// asks are all requests for people who decide, and the own ones for everybody else.
func (s *Server) asks(c *call) (any, error) {
	var all []store.Ask
	var err error
	if c.user.Edit {
		all, err = s.db.Asks(c.ctx())
	} else {
		all, err = s.db.AsksOf(c.ctx(), c.user.Actor)
	}
	if err != nil {
		return nil, err
	}
	rows := make([]ask, 0, len(all))
	for i := range all {
		rows = append(rows, askFor(c, &all[i]))
	}
	return listed(c, rows), nil
}

func askText(text, what string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" || length(text) > mostAskText {
		return "", errorf(bad, "%s in up to 2,000 characters", what)
	}
	return text, nil
}

// askException saves a request. What it says about hosts is the same for one that is not there and one that the person
// does not see, and it has no number.
func (s *Server) askException(c *call) (any, error) {
	in := c.in.(*newAsk)
	switch {
	case c.Settings.AskExceptions != "readers":
		return nil, errorf(conflict, "Requesting an exception is turned off. An administrator can turn it on in the settings.")
	case c.user.Edit:
		return nil, errorf(conflict, "You can decide yourself: open the vulnerability and review it.")
	}
	reason, err := askText(in.Reason, "Say why")
	if err != nil {
		return nil, err
	}
	if day, err := time.Parse(time.DateOnly, in.Until); err != nil || day.Format(time.DateOnly) < today() {
		return nil, errorf(bad, "until is a day from today on, such as 2027-01-31")
	}
	if len(in.Hosts) == 0 || len(in.Hosts) > mostAskHosts {
		return nil, errorf(bad, "Choose 1 to 200 hosts")
	}
	cve := c.Inv.CVE(c.at("cve"))
	if cve < 0 {
		return nil, errorf(missing, "Nothing in the inventory has this CVE")
	}
	a := store.Ask{ID: uuid.New().String(), At: stamp(), Actor: c.user.Actor, Name: c.user.Name, CVE: c.Inv.CVEs[cve].ID, Reason: reason, Until: in.Until}
	var names []string
	for _, id := range in.Hosts {
		n := c.Inv.Host(id)
		if n < 0 || c.Inv.Finding(cve, n) < 0 {
			return nil, errorf(conflict, "Not every one of these hosts has this vulnerability now. Reload the page.")
		}
		h := &c.Inv.Hosts[n]
		if !slices.ContainsFunc(a.Hosts, func(x store.AskHost) bool { return x.ID == h.ID }) {
			a.Hosts, names = append(a.Hosts, store.AskHost{ID: h.ID, Name: h.Name}), append(names, h.Name)
		}
	}
	mine, err := s.db.AsksOf(c.ctx(), a.Actor)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(mine, func(x store.Ask) bool { return x.Answered == "" && x.CVE == a.CVE }) {
		return nil, errorf(conflict, "You have asked about this vulnerability already, and it is not answered yet.")
	}
	added, err := s.db.AddAsk(c.ctx(), a, &store.Record{ID: uuid.New().String(), Kind: store.ExceptionAsked, At: a.At, Actor: a.Actor, Name: a.Name, CVE: a.CVE, Subject: askSubject(names), Note: "Until " + a.Until + ": " + reason})
	switch {
	case err != nil:
		return nil, err
	case !added:
		return nil, errorf(conflict, "You have 20 requests without an answer. Wait for an answer before you ask again.")
	}
	s.note(c, "Exception requested", "cve", a.CVE, "hosts", len(a.Hosts))
	return made{value: askFor(c, &a)}, nil
}

// askSubject names the first hosts of a request in the audit trail.
func askSubject(names []string) string {
	const most = 20
	if len(names) > most {
		return strings.Join(names[:most], ", ") + " and others"
	}
	return strings.Join(names, ", ")
}

// answerAsk refuses a request, or notes which decision came after it. The decision itself was saved as every other one.
func (s *Server) answerAsk(c *call) (any, error) {
	in := c.in.(*askReply)
	a, err := s.db.Ask(c.ctx(), c.at("id"))
	switch {
	case err != nil:
		return nil, err
	case a == nil:
		return nil, errorf(missing, "There is no request with this ID")
	case a.Answered != "":
		return nil, errorf(conflict, "This request has an answer already. Reload the page.")
	}
	a.Answered, a.By, a.ByName = stamp(), c.user.Actor, c.user.Name
	r := &store.Record{ID: uuid.New().String(), Kind: store.ExceptionRefused, At: a.Answered, Actor: a.By, Name: a.ByName, CVE: a.CVE, Subject: "Request of " + a.Name}
	if in.Decision == "" {
		if a.Refused, err = askText(in.Reason, "Say why it is declined,"); err != nil {
			return nil, err
		}
		r.Note = a.Refused
	} else {
		d := c.Decision(in.Decision, c.who)
		if d == nil || d.CVE != a.CVE || d.At < a.At {
			return nil, errorf(conflict, "This is no decision about the vulnerability that was made after the request")
		}
		a.Decision, a.State, a.Expires, a.Waiting = d.ID, string(d.State), d.Expires, d.Waiting
		r.Kind, r.Note = store.ExceptionDecided, "Decision "+d.ID
	}
	done, err := s.db.AnswerAsk(c.ctx(), *a, r)
	switch {
	case err != nil:
		return nil, err
	case !done:
		return nil, errorf(conflict, "This request has an answer already. Reload the page.")
	}
	s.note(c, "Request for an exception answered", "cve", a.CVE, "refused", a.Decision == "")
	return askFor(c, a), nil
}
