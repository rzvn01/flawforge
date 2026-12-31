package server

import (
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
)

// syncHolders gives a call what people have taken, on this replica or on another one.
func (s *Server) syncHolders(c *call) error {
	if c.user.TeamReader {
		return nil // who works on what is said with names of people, which this role does not read
	}
	mark, err := s.db.HoldersMark(c.ctx())
	if err != nil {
		return err
	}
	have := s.holders.Load()
	if have == nil || have.Mark != mark {
		rows, err := s.db.Holders(c.ctx())
		if err != nil {
			return err
		}
		have = &app.Holders{Mark: mark, Rows: rows}
		s.holders.Store(have)
	}
	c.SetHolders(have)
	return nil
}

func (s *Server) takeIt(c *call) (any, error) {
	in := c.in.(*taking)
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	what := &app.Hold{CVE: c.at("cve"), Hosts: in.Hosts, Over: in.Over}
	change, out, err := c.Take(what, c.who, stamp())
	if err != nil {
		return nil, err
	}
	return out, s.hold(c, what.CVE, change, out, "Findings taken")
}

func (s *Server) giveItBack(c *call) (any, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	what := &app.Hold{CVE: c.at("cve"), Hosts: c.in.(*givingBack).Hosts}
	change, out, err := c.GiveBack(what, c.who)
	if err != nil {
		return nil, err
	}
	return out, s.hold(c, what.CVE, change, out, "Findings given back")
}

// hold saves who takes care of a CVE. It asks for nothing but the right to work on findings: no decision changes by it.
func (s *Server) hold(c *call, cve string, change store.Holding, out *app.Held, msg string) error {
	if len(change.Add)+len(change.Drop) == 0 {
		return nil
	}
	record := change.Record
	change.Record = func(added, dropped int) *store.Record {
		r := record(added, dropped)
		r.ID, r.At, r.Actor, r.Name = uuid.New().String(), stamp(), c.user.Actor, c.user.Name
		return r
	}
	added, dropped, err := s.db.ChangeHolders(c.ctx(), cve, c.user.Actor, time.Now().UTC().Format(time.DateOnly), change)
	if err != nil {
		return err
	}
	if out.Hosts = added; len(change.Add) == 0 {
		out.Hosts = dropped
	}
	out.Others += len(change.Add) - added // somebody was faster
	s.note(c, msg, "cve", cve, "hosts", out.Hosts)
	if err := s.syncHolders(c); err != nil {
		return err
	}
	out.Taken = c.Mine(cve, change.Add, c.user.Actor)
	return nil
}
