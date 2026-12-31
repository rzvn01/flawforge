package server

import (
	"cmp"
	"net/http"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
)

// acceptedCheck is an insecure setting that stays, for the page.
type acceptedCheck struct {
	store.AcceptedCheck
	Over bool `json:"over" about:"Its end has come: the setting is to be corrected again."`
}

type checkAcceptance struct {
	Reason string `json:"reason" about:"Why it stays. Needed, at most 1,000 characters."`
	Until  string `json:"until,omitempty" about:"The day on which it ends, such as 2027-01-31, within the longest time that a decision can have. Nothing for no end."`
}

func (s *Server) acceptedChecks(c *call) (any, error) {
	all, err := s.db.AcceptedChecks(c.ctx())
	out := make([]acceptedCheck, len(all))
	for i, a := range all {
		out[i] = acceptedCheck{a, a.Until != "" && a.Until <= c.Day()}
	}
	return listed(c, out), err
}

// checkIn is the check of the address. One that nobody fails any more can still be taken back.
func (s *Server) checkIn(c *call) (*app.CheckPage, error) {
	return c.checks.Page(c.at("key"), func(string) string { return "" })
}

func (s *Server) acceptCheck(c *call) (any, error) {
	in := c.in.(*checkAcceptance)
	check, err := s.checkIn(c)
	if err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" {
		return nil, errorf(bad, "Say why this setting stays. An auditor reads it")
	}
	if len([]rune(reason)) > 1000 {
		return nil, errorf(bad, "The reason can have up to 1,000 characters")
	}
	if in.Until != "" {
		day, err := time.Parse(time.DateOnly, in.Until)
		if err != nil || in.Until <= c.Day() {
			return nil, errorf(bad, "Choose a day after today")
		}
		if today, _ := time.Parse(time.DateOnly, c.Day()); int(day.Sub(today).Hours()/24) > c.Settings.MaxExpiryDays {
			return nil, errorf(bad, "It can last at most %d days, like a decision", c.Settings.MaxExpiryDays)
		}
	}
	r := c.record(store.CheckAccepted, check.PolicyName+": "+check.Title)
	r.Note = reason + " (until " + cmp.Or(in.Until, "someone ends it") + ")"
	a := store.AcceptedCheck{Key: check.Key, Title: check.Title, Policy: check.PolicyName, Reason: reason, Until: in.Until, Actor: c.user.Actor, Name: c.user.Name, At: r.At}
	if err := s.db.AcceptCheck(c.ctx(), a, r); err != nil {
		return nil, err
	}
	s.note(c, "Insecure setting accepted", "check", check.Key)
	return acceptedCheck{a, false}, nil
}

func (s *Server) returnCheck(c *call) (any, error) {
	key := c.at("key")
	subject := key
	if check, err := s.checkIn(c); err == nil {
		subject = check.PolicyName + ": " + check.Title
	}
	found, err := s.db.ReturnCheck(c.ctx(), key, c.record(store.CheckReturned, subject))
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, errorf(http.StatusNotFound, "This setting is not accepted")
	}
	s.note(c, "Insecure setting to be corrected again", "check", key)
	return nil, nil
}
