package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const adminRole = "admin"

// SignedInAs hears of every single sign-on before it counts, also of one that is refused because the person has no role any
// more. Tokens are made by administrators, so those of somebody who is none now stop, until the person is one again.
func (s accounts) SignedInAs(ctx context.Context, u *auth.User, role string) error {
	s.savePerson(ctx, u)
	all, err := s.Tokens(ctx)
	if err != nil {
		return err
	}
	all = slices.DeleteFunc(all, func(t store.Token) bool { return t.Actor != u.Actor })
	before, err := s.RoleOf(ctx, u.Actor)
	if err != nil {
		return err
	}
	if len(all) == 0 && role == adminRole {
		if before == "" {
			return nil
		}
		return s.ForgetRole(ctx, u.Actor)
	}
	// Somebody without a token can have been an administrator a moment ago, and an earlier session of theirs could still make
	// one. So the role is kept, without a record: nobody knows that it was another one.
	if before == "" && len(all) == 0 {
		return s.SetRole(ctx, u.Actor, role)
	}
	was := cmp.Or(before, adminRole) // nobody else could make a token
	if was == role {
		return nil
	}
	at := stamp()
	about := func(kind, subject, note string) *store.Record {
		return &store.Record{ID: uuid.New().String(), Kind: kind, At: at, Actor: u.Actor, Name: u.Name, Subject: subject, Note: note}
	}
	records := []*store.Record{about(store.RoleChanged, u.Mail, "Role: "+was+" to "+role+", at a single sign-on")}
	for _, t := range all {
		switch adminRole {
		case role:
			records = append(records, about(store.TokenWorks, t.Name, "The person who made it is an administrator again"))
		case was:
			records = append(records, about(store.TokenStopped, t.Name, "The person who made it is no administrator any more"))
		}
	}
	return s.SetRole(ctx, u.Actor, role, records...)
}

// movedHosts are the hosts that have another team than in the state before, although nobody changed the rules: Wazuh or a
// report calls them otherwise. Whoever can do that decides who sees them.
func (s *Server) movedHosts(old, next *state) (out []store.Record) {
	if old == nil || old.Inv == next.Inv || old.saved != next.saved {
		return nil
	}
	const most = 200 // of one change
	for n := range next.Inv.Hosts {
		h := &next.Inv.Hosts[n]
		m := old.Inv.Host(h.ID)
		if m < 0 || old.TeamOf(m) == next.TeamOf(n) || len(out) == most {
			continue
		}
		r := store.Record{At: stamp(), Actor: "wazuh", Name: triage.Wazuh, Subject: h.Name, Note: "From " + next.TeamName(old.TeamOf(m)) + " to " + next.TeamName(next.TeamOf(n)) + ". Its group is " + cmp.Or(h.Group, "not known")}
		if h.SeenBy()&triage.ByWazuh == 0 && h.Also != nil && len(h.Also.Reports) > 0 {
			last := slices.MaxFunc(h.Also.Reports, func(a, b triage.Sighting) int { return a.Scanned.Compare(b.Scanned) })
			r.Actor, r.Name = "report", last.Scanner
			for _, a := range s.reports.Load().All() {
				if a.ID == last.ID && a.By != "" {
					r.Name = a.By
				}
			}
			r.Note = strings.Replace(r.Note, ". Its", ", because of a report of "+last.Scanner+". Its", 1)
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{h.ID, old.TeamOf(m), next.TeamOf(n), next.reports, next.version, today()}, "\x00")))
		r.ID = hex.EncodeToString(sum[:12])
		out = append(out, r)
	}
	return out
}

func (s *Server) noteMoved(old, next *state) {
	list := s.movedHosts(old, next)
	if len(list) == 0 || s.guest != nil {
		return
	}
	s.background(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(s.quit), 30*time.Second)
		defer cancel()
		report("Hosts that changed their team could not be recorded", s.db.AddMoved(ctx, list))
	})
}

// teamCheck is what administrators see about the owner teams.
type teamCheck struct {
	*app.TeamCheck
	Moved []movedHost `json:"moved" about:"The latest hosts that changed their team although no rule was changed."`
}

type movedHost struct {
	At   string `json:"at"`
	Host string `json:"host"`
	By   string `json:"by" about:"Wazuh, or who uploaded the report."`
	Note string `json:"note"`
}

// draftRules are teams and rules that somebody is still writing.
type draftRules struct {
	Owners     map[string]string `json:"owners" about:"The name of each team by its ID."`
	HostOwners []triage.TeamRule `json:"hostOwners"`
}

const mostDraftRules = 2000

// checkDraft says which hosts each team would get from rules that are not saved. It changes nothing.
func (s *Server) checkDraft(c *call) (any, error) {
	in := c.in.(*draftRules)
	if len(in.HostOwners) > mostDraftRules || len(in.Owners) > mostDraftRules {
		return nil, errorf(bad, "No more than %d rules and teams", mostDraftRules)
	}
	for _, r := range in.HostOwners {
		if len(r.Match) > 200 || len(r.Team) > 256 {
			return nil, errorf(bad, "A rule is too long")
		}
	}
	return teamCheck{c.CheckRules(in.HostOwners, in.Owners), []movedHost{}}, nil
}

// checkTeams shows administrators which hosts each team has, and by which rule.
func (s *Server) checkTeams(c *call) (any, error) {
	list, err := s.db.Moved(c.ctx(), 20)
	out := teamCheck{c.CheckTeams(), []movedHost{}}
	for _, r := range list {
		out.Moved = append(out.Moved, movedHost{r.At, r.Subject, r.Name, r.Note})
	}
	return out, err
}
