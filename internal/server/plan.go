package server

import (
	"net/url"
	"slices"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// planOf reads the parameters of a plan that a request names in one text.
func planOf(text string) (url.Values, error) {
	q, err := url.ParseQuery(text)
	if err != nil {
		return nil, errorf(bad, "plan has to be the parameters of the plan, such as take=5")
	}
	return (&entry{params: pPlan}).check(q)
}

// mark works out the decision "Remediation required" on what a step of the patch plan removes.
func (s *Server) mark(c *call, saves bool) (made []triage.Event, what app.Marked, in *stepDecisions, err error) {
	in = c.in.(*stepDecisions)
	at, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err != nil {
		return nil, what, in, err
	}
	plan, err := planOf(in.Plan)
	if err != nil {
		return nil, what, in, err
	}
	if in.State != "" && in.State != "remediation-required" && in.State != "fixed" {
		return nil, what, in, errorf(bad, "state is remediation-required or fixed")
	}
	made, what, err = c.MarkStep(&app.Mark{Plan: plan, Update: in.Update, Fixed: in.State == "fixed", Owner: in.Owner, Reason: in.Reason, Revision: at, Compared: !saves || in.Fingerprint != ""}, c.who)
	if err != nil {
		return nil, what, in, err
	}
	return made, what, in, s.paused(c, cvesOf(made)...)
}

func cvesOf(made []triage.Event) []string {
	about := make([]string, len(made))
	for i := range made {
		about[i] = made[i].CVE
	}
	return about
}

// check works out the decision "No longer reported" on what a list shows.
func (s *Server) check(c *call) (made []triage.Event, what app.Marked, in *lostDecisions, err error) {
	in = c.in.(*lostDecisions)
	at, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err != nil {
		return nil, what, in, err
	}
	list, err := url.ParseQuery(in.List)
	if err == nil {
		list, err = (&entry{params: slices.Concat([]param{pSearch}, pNarrow)}).check(list)
	}
	if err != nil {
		return nil, what, in, err
	}
	if made, what, err = c.CheckLost(&app.Check{List: list, Owner: in.Owner, Reason: in.Reason, Revision: at}, c.who); err != nil {
		return nil, what, in, err
	}
	return made, what, in, s.paused(c, cvesOf(made)...)
}

func (s *Server) previewCheck(c *call) (any, error) {
	_, what, _, err := s.check(c)
	return what, err
}

func (s *Server) checkLost(c *call) (any, error) {
	made, what, in, err := s.check(c)
	if err != nil {
		return nil, err
	}
	if in.Fingerprint != "" && in.Fingerprint != what.Fingerprint {
		return nil, errorf(conflict, "The findings of this list changed meanwhile. Preview again to see what saving does now.")
	}
	return s.saveSeveral(c, made, "Findings that no scanner reports any more were checked", "cves", what.CVEs, "findings", what.Findings)
}

func (s *Server) previewMark(c *call) (any, error) {
	_, what, _, err := s.mark(c, false)
	return what, err
}

// markStep saves it.
func (s *Server) markStep(c *call) (any, error) {
	made, what, in, err := s.mark(c, true)
	if err != nil {
		return nil, err
	}
	if in.Fingerprint != "" && in.Fingerprint != what.Fingerprint {
		return nil, errorf(conflict, "The findings of this update changed meanwhile. Preview again to see what saving does now.")
	}
	return s.saveSeveral(c, made, "Update decided", "update", in.Update, "cves", what.CVEs, "findings", what.Findings)
}
