package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/tickets"
)

// The ticket systems. They are set up like the connections to scanners, with the same rules for passwords and addresses,
// but nothing is fetched: they are asked when somebody makes a ticket, and now and then for the state of open ones.

const mostDesks = 50

type desks struct {
	mu      sync.Mutex
	loaded  bool
	mark    string
	entries []*connect.Entry // of the configuration
	all     []*link
	proofs  map[string]time.Time // when it was asked last whether a ticket is fixed, for readTickets only
}

// deskState is how it went lately, for the pages of all replicas.
type deskState struct {
	Good    time.Time `json:"good,omitzero"`
	Since   time.Time `json:"since,omitzero"` // of the problem
	Until   time.Time `json:"until,omitzero"` // nothing is asked before
	Problem string    `json:"problem,omitempty"`
	Do      string    `json:"do,omitempty"`
}

func deskBlob(id string) string { return "tickets:" + id }

func (s *Server) allDesks() []*link {
	s.desks.mu.Lock()
	defer s.desks.mu.Unlock()
	return s.desks.all
}

func (l *link) takesTickets() bool { return l.desk != nil && !l.paused() }

func (l *link) teams() []string { return tickets.Teams(l.config) }

func (s *Server) desk(id string) *link {
	all := s.allDesks()
	if i := slices.IndexFunc(all, func(l *link) bool { return l.ID == id }); i >= 0 {
		return all[i]
	}
	return nil
}

// loadDesks takes over what somebody changed on the page, on this replica or another one.
func (s *Server) loadDesks(ctx context.Context) error {
	x := &s.desks
	x.mu.Lock()
	defer x.mu.Unlock()
	mark, err := s.db.DesksMark(ctx)
	if err != nil || x.loaded && mark == x.mark {
		return err
	}
	rows, err := s.db.Desks(ctx)
	if err != nil {
		return err
	}
	all, _, _, damaged := gather(x.entries, rows, x.all, s.cfg.Connections.Edit, s.openDesk, nil)
	for _, id := range damaged {
		slog.Error("The stored settings of a ticket system cannot be read, so it takes no tickets.", "system", id)
	}
	x.all, x.mark, x.loaded = all, mark, true
	return nil
}

func (s *Server) openDesk(l *link) {
	c, old := s.prepareLink(l)
	if c == nil {
		return
	}
	if l.desk, l.reason = s.system(c); l.reason == nil && old {
		s.background(func() {
			next, err := l.saved.LockAgain(s.cfg.Connections.Keys)
			if err == nil {
				err = s.saveDesk(s.quit, next, l.mark, nil)
			}
			if err != nil && !errors.Is(err, store.ErrChanged) { // another replica did it
				report("Locking a password with the new key failed", err)
			}
		})
	}
}

func (s *Server) system(c *connect.Config) (tickets.System, *connect.Problem) {
	tools, err := connect.NewTools(c, s.roots, s.cfg.Connections.Allow)
	if err == nil {
		var made tickets.System
		if made, err = tickets.Open(c, tools); err == nil {
			return made, nil
		}
	}
	if p, ok := errors.AsType[*connect.Problem](err); ok {
		return nil, p
	}
	return nil, &connect.Problem{Text: "The ticket system cannot be made ready.", Err: err}
}

func (s *Server) saveDesk(ctx context.Context, c *connect.Saved, before string, entry *store.ConnectionChange) error {
	var payload json.RawMessage
	if c.Leaves == "" && (c.Config == "" || len(c.Values) > 0 || c.Secret != "") {
		var err error
		if payload, err = json.Marshal(c); err != nil {
			return err
		}
	} else if before == "" {
		return nil // nothing differs from the configuration
	}
	return s.db.ChangeDesk(ctx, c.ID, before, payload, entry)
}

// deskChoice is a ticket system for the form of a ticket.
type deskChoice struct {
	ID    string   `json:"id"`
	Name  string   `json:"name"`
	Teams []string `json:"teams"`
}

// choices are the systems that take tickets now.
func (s *Server) choices(ctx context.Context) []deskChoice {
	list := []deskChoice{}
	if s.guest != nil {
		return append(list, deskChoice{"demo", "Demo", []string{}})
	}
	if err := s.loadDesks(ctx); err != nil {
		report("The ticket systems cannot be read", err)
	}
	for _, l := range s.allDesks() {
		if l.takesTickets() {
			list = append(list, deskChoice{l.ID, l.Name, append([]string{}, l.teams()...)})
		}
	}
	return list
}

// ticketSystem is off, the kind of the ticket system, or several. The public demo has one that only looks like it.
func (s *Server) ticketSystem(of []deskChoice) string {
	switch {
	case s.guest != nil:
		return "demo"
	case len(of) == 0:
		return "off"
	case len(of) > 1:
		return "several"
	}
	if l := s.desk(of[0].ID); l != nil {
		return l.Kind.ID
	}
	return "off"
}

// deskFor is the system that a ticket for a team goes to: the one that somebody chose, that of the team, or the one that
// is for all teams.
func (s *Server) deskFor(ctx context.Context, id, team string) (*link, error) {
	if err := s.loadDesks(ctx); err != nil {
		return nil, err
	}
	var all, open []*link
	for _, l := range s.allDesks() {
		if !l.takesTickets() {
			continue
		}
		if all = append(all, l); id == l.ID || id == "" && slices.Contains(l.teams(), team) {
			return l, nil
		}
		if len(l.teams()) == 0 {
			open = append(open, l)
		}
	}
	switch {
	case id != "":
		return nil, errorf(conflict, "This ticket system is not in use now. Reload the page.")
	case len(all) == 0:
		return nil, errorf(conflict, "No ticket system is set up")
	case len(open) > 0:
		return open[0], nil
	case len(all) == 1:
		return all[0], nil
	}
	return nil, errorf(bad, "Choose a ticket system: none of them is for this team.")
}

type ticketSystem struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title" about:"Of the kind."`
	Host       string   `json:"host,omitempty"`
	Configured bool     `json:"configured" about:"By the configuration of the server."`
	Changed    int      `json:"changed" about:"How many settings differ from it."`
	Teams      []string `json:"teams" about:"IDs of the teams whose tickets go there by default."`
	Reads      bool     `json:"reads" about:"Whether the state of its tickets can be read."`
	Comments   bool     `json:"comments" about:"Whether it gets a comment when everything is fixed."`
	State      string   `json:"state" about:"ok, problem, paused, waits, vanished or ignored."`
	Good       string   `json:"good,omitempty" about:"When it answered last."`
	Since      string   `json:"since,omitempty" about:"When it stopped answering."`
	Problem    string   `json:"problem,omitempty"`
	Do         string   `json:"do,omitempty"`
}

type ticketSystemPage struct {
	page[ticketSystem]
	Kinds   []kindInfo `json:"kinds" about:"What can be connected."`
	Editing editing    `json:"editing"`
}

type ticketSystemDetail struct {
	Connection ticketSystem `json:"connection"`
	settingsDetail
}

func (s *Server) listDesks(c *call) (any, error) {
	if err := s.loadDesks(c.ctx()); err != nil {
		return nil, err
	}
	list := []ticketSystem{}
	if s.guest != nil {
		list = append(list, demoDesks(c.Inv.Updated)...)
	}
	for _, l := range s.allDesks() {
		list = append(list, s.shownDesk(c.ctx(), l))
	}
	x, may := s.cfg.Connections, editing{}
	may.On, may.Key = s.cfg.Live && x.Edit, x.Keys.Ready()
	may.May = may.On
	for _, l := range s.allDesks() {
		if !x.Edit && l.saved != nil {
			may.Ignored++
		}
	}
	return ticketSystemPage{listed(c, list), kindsOf(connect.Desks, true), may}, nil
}

// demoDesks are made up: one works and one does not.
func demoDesks(now time.Time) []ticketSystem {
	return []ticketSystem{
		{ID: "demo-jira", Name: "Operations", Kind: "jira-cloud", Title: "Jira Cloud", Host: "example.atlassian.net", Configured: true, Teams: []string{}, Reads: true, Comments: true, State: "ok", Good: moment(now.Add(-12 * time.Minute))},
		{ID: "demo-gitlab", Name: "Web shop", Kind: "gitlab", Title: "GitLab", Host: "gitlab.example.org", Teams: []string{"g-ot"}, Reads: true, State: "problem", Good: moment(now.Add(-9 * time.Hour)), Since: moment(now.Add(-8 * time.Hour)),
			Problem: "GitLab refused the token (401).", Do: "Check it, and whether it has expired."},
	}
}

func (s *Server) shownDesk(ctx context.Context, l *link) ticketSystem {
	x := ticketSystem{ID: l.ID, Name: l.Name, Title: "Unknown", State: "ok", Configured: l.entry != nil, Teams: []string{}}
	if l.Kind != nil {
		x.Kind, x.Title = l.Kind.ID, l.Kind.Title
	}
	x.Changed = l.changed()
	if l.saved != nil && l.saved.Config != "" {
		x.Name = l.saved.Config
	}
	if l.config != nil {
		x.Host, x.Teams, x.Comments = l.config.Host(), append(x.Teams, l.teams()...), tickets.Comments(l.config)
	}
	_, x.Reads = l.desk.(tickets.Reader)
	is := &deskState{}
	if _, err := s.db.LoadBlob(ctx, deskBlob(l.ID), is); err != nil {
		report("The state of a ticket system cannot be read", err)
		is = &deskState{Problem: "FlawForge cannot read how it went lately.", Do: "Look at the log of FlawForge."}
	}
	x.Good = moment(is.Good)
	switch {
	case l.state != "":
		if x.State = l.state; x.State == "unreadable" {
			x.Problem = "What is stored about this ticket system cannot be read, so it is not asked."
			if x.Do = "Remove it and add it again."; l.entry != nil {
				x.Do = "Choose Change, then Everything back to the configuration. What was changed on this page has to be set again."
			}
		}
	case l.paused():
		x.State = "paused"
	case l.reason != nil:
		x.State, x.Problem, x.Do = "waits", l.reason.Text, l.reason.Do
	case is.Problem != "":
		x.State, x.Problem, x.Do, x.Since = "problem", is.Problem, is.Do, moment(is.Since)
	}
	x.Do = connect.OnThePage(x.Do)
	return x
}

// changed counts the settings that differ from the configuration.
func (l *link) changed() int {
	if l.saved == nil || l.saved.Config == "" {
		return 0
	}
	n := len(l.saved.Values)
	if l.saved.Secret != "" {
		n++
	}
	return n
}

// went notes how it went, for the page.
func (s *Server) went(ctx context.Context, l *link, err error) {
	is := &deskState{}
	if _, failed := s.db.LoadBlob(ctx, deskBlob(l.ID), is); failed != nil {
		report("The state of a ticket system cannot be read", failed)
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err == nil {
		if is.Problem == "" && now.Sub(is.Good) < time.Minute {
			return
		}
		*is = deskState{Good: now}
	} else {
		if is.Problem == "" {
			is.Since = now
		}
		is.Problem, is.Do, is.Until = "The last request did not work. The log of FlawForge says more.", "", time.Time{}
		if p, ok := errors.AsType[*connect.Problem](err); ok {
			is.Problem, is.Do = p.Text, p.Do
			if p.Wait {
				is.Until = now.Add(stateAge)
			}
		}
		if later, ok := errors.AsType[*tickets.Later](err); ok {
			is.Until = now.Add(later.For)
		}
	}
	report("Saving the state of a ticket system failed", s.db.SaveBlob(ctx, deskBlob(l.ID), is))
}

func (s *Server) deskOf(c *call) (*link, error) {
	if err := s.loadDesks(c.ctx()); err != nil {
		return nil, err
	}
	l := s.desk(c.r.PathValue("id"))
	if l == nil {
		return nil, errorf(missing, "There is no such ticket system any more. Reload the page.")
	}
	return l, nil
}

func (s *Server) showDesk(c *call) (any, error) {
	l, err := s.deskOf(c)
	if err != nil {
		return nil, err
	}
	history, err := s.db.DeskChanges(c.ctx(), l.ID, 50)
	if err != nil {
		return nil, err
	}
	return ticketSystemDetail{s.shownDesk(c.ctx(), l), settingsOf(l, history)}, nil
}

// draftDesk is draft for ticket systems.
func (s *Server) draftDesk(c *call, l *link, kind string, in wanted, back bool) (*connect.Saved, []difference, error) {
	if k := connect.KindOf(kind); l == nil && (k == nil || !k.Desk) {
		return nil, nil, errNoScanner
	}
	return s.draft(c, l, kind, in, goBack{Back: back})
}

func (s *Server) checkDesk(c *call) (any, error) {
	in, err := c.in.(*connectionCheck), s.connectable()
	if err != nil {
		return nil, err
	}
	var l *link // none for a new one
	if c.r.PathValue("id") != "" {
		if l, err = s.deskOf(c); err != nil {
			return nil, err
		}
	}
	var system tickets.System
	var reason *connect.Problem
	name, host := "a new one", ""
	if l != nil {
		system, reason, name = l.desk, l.reason, l.Name
		if l.config != nil {
			host = l.config.Host()
		}
	}
	stored := l != nil && len(in.Values) == 0 && in.Password == "" && !in.Back
	if !stored {
		if !s.cfg.Connections.Edit {
			return nil, errEditing
		}
		saved, _, err := s.draftDesk(c, l, in.Kind, in.wanted, in.Back)
		if err != nil {
			return nil, err
		}
		var entry *connect.Entry
		if l != nil {
			entry = l.entry
		}
		var config *connect.Config
		if config, reason, _, _ = connect.Use(entry, saved, s.cfg.Connections.Keys); reason == nil {
			host = config.Host()
			system, reason = s.system(config)
		}
	}
	if system == nil && reason == nil {
		return nil, errorf(conflict, "This ticket system is not in use now.")
	}
	ctx, cancel := context.WithTimeout(c.ctx(), checkTime)
	defer cancel()
	var text string
	if err = nil; reason != nil {
		err = reason
	} else {
		text, err = system.Check(ctx)
	}
	s.note(c, "Ticket system checked", "system", name, "works", err == nil)
	if c.ctx().Err() != nil {
		return nil, c.ctx().Err()
	}
	if stored && reason == nil {
		s.went(c.ctx(), l, err)
	}
	if err == nil {
		return connectionWorks{Works: true, Text: text}, nil
	}
	if errors.Is(err, context.Canceled) {
		err = context.DeadlineExceeded
	}
	out := connectionWorks{Text: "It did not work. The log of FlawForge says more."}
	if p, ok := errors.AsType[*connect.Problem](connect.Explain(err, cmp.Or(host, "The system"))); ok {
		out.Text, out.Do = p.Text, connect.OnThePage(p.Do)
	}
	return out, nil
}

func (s *Server) addDesk(c *call) (any, error) {
	in, err := c.in.(*newConnection), s.connectable()
	if err != nil {
		return nil, err
	}
	if !s.cfg.Connections.Edit {
		return nil, errEditing
	}
	if err := s.loadDesks(c.ctx()); err != nil {
		return nil, err
	}
	next, changes, err := s.draftDesk(c, nil, in.Kind, in.wanted, false)
	if err != nil {
		return nil, err
	}
	if len(s.allDesks()) >= mostDesks {
		return nil, errorf(conflict, "There are %d ticket systems already, which is the limit.", mostDesks)
	}
	if err := s.saveDeskEdit(c, "add", next, "", changes); err != nil {
		return nil, err
	}
	value, err := s.savedDesk(c, next.ID)
	return made{v1 + "/ticket-systems/" + segment(next.ID), value}, err
}

func (s *Server) savedDesk(c *call, id string) (ticketSystem, error) {
	l := s.desk(id)
	if l == nil { // somebody else removed it just now
		return ticketSystem{}, errMeanwhile
	}
	return s.shownDesk(c.ctx(), l), nil
}

func (s *Server) deskToEdit(c *call, mark string) (*link, error) {
	if err := s.connectable(); err != nil {
		return nil, err
	}
	if !s.cfg.Connections.Edit {
		return nil, errEditing
	}
	l, err := s.deskOf(c)
	if err == nil && mark != l.mark {
		err = errMeanwhile
	}
	return l, err
}

func (s *Server) changeDesk(c *call) (any, error) {
	in := c.in.(*connectionEdit)
	l, err := s.deskToEdit(c, in.Mark)
	if err != nil {
		return nil, err
	}
	action, to, back := "change", in.wanted, in.Back
	if in.Reset {
		if action, to, err = l.reset(); err != nil {
			return nil, err
		}
		back = true
	}
	next, changes, err := s.draftDesk(c, l, "", to, back)
	if err == nil && len(changes) > 0 {
		err = s.saveDeskEdit(c, action, next, l.mark, changes)
	}
	if err != nil {
		return nil, err
	}
	return s.savedDesk(c, next.ID)
}

type deskRemoval struct {
	Mark string `json:"mark"`
}

func (s *Server) removeDesk(c *call) (any, error) {
	l, err := s.deskToEdit(c, c.in.(*deskRemoval).Mark)
	if err != nil {
		return nil, err
	}
	if l.entry != nil {
		return nil, errorf(conflict, "This ticket system comes from the configuration of the server and would be back after the next start. Pause it here, or remove it there.")
	}
	next := *l.saved
	next.Leaves, next.Secret, next.Target = "keep", "", ""
	return nil, s.saveDeskEdit(c, "remove", &next, l.mark, []difference{})
}

func (s *Server) saveDeskEdit(c *call, action string, next *connect.Saved, before string, changes []difference) error {
	for _, o := range s.allDesks() {
		if next.Config == "" && o.ID != next.ID && strings.EqualFold(cmp.Or(o.Name, o.ID), next.Name()) {
			return errorf(conflict, "There is a ticket system with this name already.")
		}
	}
	told, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	entry := &store.ConnectionChange{Connection: next.ID, At: stamp(), Actor: c.user.Actor, Name: c.user.Name, Action: action, Changes: told}
	if action == "remove" {
		entry.Removed = c.record(store.DeskRemoved, cmp.Or(next.Config, next.Name()))
	}
	err = s.saveDesk(c.ctx(), next, before, entry)
	if errors.Is(err, store.ErrChanged) {
		return errMeanwhile
	}
	if err != nil {
		return err
	}
	s.note(c, "Ticket system changed", "action", action, "system", cmp.Or(next.Config, next.Name()), "changes", json.RawMessage(told))
	report("Forgetting the state of a ticket system failed", s.db.DropBlob(c.ctx(), deskBlob(next.ID)))
	return s.loadDesks(c.ctx())
}
