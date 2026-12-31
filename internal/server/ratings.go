package server

import "github.com/rzvn01/flawforge/internal/app"

// ratings are the ratings of one's own that are in force for a CVE after a change.
type ratings struct {
	Ratings []app.OwnRating `json:"ratings" about:"The ratings in force for this CVE, the newest first."`
}

// rate saves a rating that is higher than the one of the scanner. It is no decision: nothing closes by it, and the
// deadline can only come sooner.
func (s *Server) rate(c *call) (any, error) {
	in := *c.in.(*app.Rate)
	in.CVE = c.at("cve")
	seen, _ := c.RatingsSeen()
	entry, record, err := c.Rate(&in, c.who, stamp())
	if err != nil {
		return nil, err
	}
	if err := s.db.AppendRating(c.ctx(), entry, seen, record); err != nil {
		return nil, err
	}
	s.note(c, "Severity rated", "cve", in.CVE, "severity", string(in.Severity), "scope", in.Scope)
	return &ratings{s.fresh().OwnRatings(in.CVE)}, nil
}

// unrate takes one back. The audit trail keeps both steps.
func (s *Server) unrate(c *call) (any, error) {
	cve := c.at("cve")
	seen, _ := c.RatingsSeen()
	entry, record, err := c.Unrate(cve, c.at("id"), c.who, stamp())
	if err != nil {
		return nil, err
	}
	if err := s.db.AppendRating(c.ctx(), entry, seen, record); err != nil {
		return nil, err
	}
	s.note(c, "Rating taken back", "cve", cve)
	return &ratings{s.fresh().OwnRatings(cve)}, nil
}
