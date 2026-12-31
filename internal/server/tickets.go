package server

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/tickets"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	claimTime  = time.Minute     // for one ticket
	ticketTime = 2 * time.Minute // how long a ticket explains why there is no second one
	deskWait   = 40 * time.Second
	askTime    = 50 * time.Second // for one ticket: less than claimTime, because Jira is asked several things

	deskEvery = 5 * time.Minute // between two looks at the tickets
	deskRound = 4 * time.Minute // for one look; the claim on it holds longer
	stateAge  = time.Hour       // after which the state of an open ticket is read again
	proofAge  = time.Hour       // the same for the question whether everything is fixed
	searchFor = 10 * time.Minute
	mostReads = 300 // tickets of one system in a round
)

// ticketRow is a ticket with its progress. When its system is not there any more, nobody knows its state.
func (s *Server) ticketRow(c *call, t store.Ticket) app.TicketRow { return c.Ticket(s.known(t)) }

func (s *Server) known(t store.Ticket) store.Ticket {
	if t.Desk != "" && (t.State == store.TicketOpen || t.State == store.TicketUnsure) && s.desk(t.Desk) == nil {
		t.State, t.Word = "", ""
	}
	return t
}

func (s *Server) ticketsOf(c *call) (any, error) {
	rows := []ticket{}
	err := s.db.TicketsOf(c.ctx(), c.at("cve"), func(t store.Ticket) { rows = append(rows, ticket{TicketRow: s.ticketRow(c, t)}) })
	return listed(c, rows), err
}

// createTicket makes a ticket for the open findings of a CVE, on all hosts or on those of one team.
func (s *Server) createTicket(c *call) (any, error) {
	in, cve := c.in.(*newTicket), c.at("cve")
	return s.newTicket(c, &ticketWork{
		choice: in.ticketChoice, team: in.Team, claim: "ticket:" + cve + ":" + cmp.Or(value(in.Team), "all"),
		others: func(each func(store.Ticket)) error { return s.db.TicketsOf(c.ctx(), cve, each) },
		draft: func(others []store.Ticket) (*app.TicketDraft, error) {
			return c.DraftTicket(cve, &app.TicketRequest{Title: in.Title, Note: in.Note, Team: in.Team, Again: in.Again, Others: others}, c.who, s.origin)
		},
		describe: func(d *app.TicketDraft) error {
			info, err := s.detail(c, cve)
			if err == nil {
				d.Describe(info, in.Note, cmp.Or(c.user.Name, c.user.Actor))
			}
			return err
		},
	})
}

// createStepTicket makes a ticket for a step of the patch plan.
func (s *Server) createStepTicket(c *call) (any, error) {
	in := c.in.(*newStepTicket)
	plan, err := planOf(in.Plan)
	if err != nil {
		return nil, err
	}
	team := cmp.Or(plan.Get("team"), "all")
	return s.newTicket(c, &ticketWork{
		choice: in.ticketChoice, team: &team, claim: "ticket:step:" + in.Update + ":" + team,
		others: func(each func(store.Ticket)) error { return s.db.Tickets(c.ctx(), each) },
		draft: func(others []store.Ticket) (*app.TicketDraft, error) {
			return c.DraftStep(plan, in.Update, &app.TicketRequest{Title: in.Title, Note: in.Note, Again: in.Again, Others: others}, c.who, s.origin)
		},
		describe: func(d *app.TicketDraft) error {
			d.Describe(nil, in.Note, cmp.Or(c.user.Name, c.user.Actor))
			return nil
		},
	})
}

func value(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// ticketWork is what differs between a ticket for a CVE and one for a step.
type ticketWork struct {
	choice   ticketChoice
	team     *string
	claim    string
	others   func(func(store.Ticket)) error
	draft    func([]store.Ticket) (*app.TicketDraft, error)
	describe func(*app.TicketDraft) error
}

func (s *Server) newTicket(c *call, w *ticketWork) (any, error) {
	var l *link
	if s.guest == nil {
		var err error
		if l, err = s.deskFor(c.ctx(), w.choice.System, cmp.Or(value(w.team), "all")); err != nil {
			return nil, err
		}
	}
	if _, err := w.draft(nil); err != nil { // before anything is claimed
		return nil, err
	}
	// One at a time: a double click must not make two tickets.
	mine, err := s.db.ClaimBlob(c.ctx(), w.claim, claimTime, time.Time{})
	if err != nil {
		return nil, err
	}
	if mine == nil {
		return nil, s.sameTicket(c.ctx(), w)
	}
	giveBack := func(claim *store.Claim) {
		report("Giving the ticket claim back failed", s.db.ReleaseBlob(context.WithoutCancel(c.ctx()), claim))
	}
	// A ticket for a step and one for a CVE can be about the same finding, so all of them wait for each other.
	all, err := s.ticketTurn(c.ctx())
	if err != nil {
		giveBack(mine)
		return nil, err
	}
	defer giveBack(all)
	var others []store.Ticket
	if err = w.others(func(t store.Ticket) { others = append(others, s.known(t)) }); err != nil {
		giveBack(mine)
		return nil, err
	}
	write := func() (draft *app.TicketDraft, err error) {
		if draft, err = w.draft(others); err == nil {
			err = w.describe(draft)
		}
		return draft, err
	}
	var reader tickets.Reader
	if l != nil {
		reader, _ = l.desk.(tickets.Reader)
	}
	draft, no := write()
	// One that never got an answer can be found right now.
	if no != nil && (reader == nil || !slices.ContainsFunc(others, func(t store.Ticket) bool { return t.Desk == l.ID && t.State == store.TicketUnsure })) {
		giveBack(mine)
		return nil, no
	}
	// Another one may have waited too long for this one. From here on, nobody does.
	if err := s.db.RenewBlob(c.ctx(), all); err != nil {
		giveBack(mine)
		return nil, errorf(conflict, "Another ticket is being created. Try again in a moment.")
	}
	asking, cancel := context.WithTimeout(c.ctx(), askTime)
	defer cancel()
	// The person may go, but a ticket that is there has to be known.
	saving := context.WithoutCancel(c.ctx())
	key := tickets.KeyOf(s.origin, w.claim)
	if reader != nil {
		known, err := s.knownTickets(asking, l, reader, key, others)
		if err != nil {
			giveBack(mine)
			return nil, cmp.Or(no, s.notLooked(c, l, err))
		}
		if known.back { // one that counted as closed or was not found yet is open
			draft, no = write()
		}
		if no != nil {
			giveBack(mine)
			return nil, no
		}
		if x := known.found; x != nil {
			t := draft.Record
			t.ID = cmp.Or(x.ID, t.ID)
			t.System, t.Desk, t.State, t.Read, t.Taken = l.Kind.ID, l.ID, store.TicketOpen, t.At, true
			t.Number, t.URL, t.Ref = x.Number, x.URL, x.Ref
			if err := s.db.AddTicket(saving, t); err != nil {
				giveBack(mine)
				return nil, err
			}
			s.note(c, "Ticket found instead of a new one", "cve", cmp.Or(t.CVE, t.Update), "number", t.Number, "system", t.Desk)
			return made{v1 + "/tickets/" + t.ID, ticket{TicketRow: s.ticketRow(c, t)}}, nil
		}
	}
	draft.Key = key
	t := draft.Record
	if t.System = "demo"; l != nil {
		t.System, t.Desk = l.Kind.ID, l.ID
	}
	if reader != nil {
		// It is noted before, so that a server that stops in between cannot lose it: the next round looks for it.
		t.State = store.TicketUnsure
		if err := s.db.AddTicket(c.ctx(), t); err != nil {
			giveBack(mine)
			return nil, err
		}
	}
	answer, err := s.askForTicket(asking, l, &draft.Ticket)
	if err != nil {
		return nil, s.noTicket(c, mine, reader != nil, t, err)
	}
	t.Number, t.URL, t.Ref = answer.Number, answer.URL, answer.Ref
	if reader != nil {
		t.State, t.Read = store.TicketOpen, t.At
	}
	s.note(c, "Ticket created", "cve", cmp.Or(t.CVE, t.Update), "number", t.Number, "hosts", len(t.Hosts), "system", t.Desk)
	if reader != nil {
		err = s.db.ChangeTicket(saving, t.ID, func(saved *store.Ticket) bool { *saved = t; return true })
	} else {
		err = s.db.AddTicket(saving, t)
	}
	if err != nil {
		slog.Error("Ticket created but not saved", append([]any{"reqId", c.id, "cve", cmp.Or(t.CVE, t.Update), "number", t.Number}, failure(err)...)...)
		return nil, errorf(badGateway, "Ticket %s was created, but FlawForge could not save it. Do not create it again.", t.Number)
	}
	return made{v1 + "/tickets/" + t.ID, ticket{TicketRow: s.ticketRow(c, t)}}, nil
}

// known is what the ticket system has already for the same work.
type known struct {
	found *tickets.Known // one that FlawForge does not know
	back  bool           // others changed: one of them is open after all
}

// knownTickets looks for tickets with a key, and brings the known ones among them up to date.
func (s *Server) knownTickets(ctx context.Context, l *link, reader tickets.Reader, key string, others []store.Ticket) (out known, err error) {
	list, err := reader.Known(ctx, key)
	if err != nil {
		return out, err
	}
	for i := range list {
		x := &list[i]
		at := slices.IndexFunc(others, func(t store.Ticket) bool {
			return t.Desk == l.ID && t.Ref != "" && t.Ref == x.Ref || x.ID != "" && t.ID == x.ID
		})
		if at < 0 {
			if x.Doubt {
				return out, &connect.Problem{Text: "Ticket " + x.Number + " there has the mark of this work, and FlawForge cannot see whether it made it.", Do: "Look at it. Close it when it is a copy, or use the token of a person, whose name FlawForge can read."}
			}
			if out.found == nil {
				out.found = x
			}
			continue
		}
		if t := &others[at]; t.State != store.TicketOpen {
			open := func(t *store.Ticket) bool {
				t.Desk, t.System = l.ID, l.Kind.ID // it can have had another name before
				t.State, t.Word, t.Read, t.Number, t.URL, t.Ref = store.TicketOpen, "", store.Stamp(time.Now()), x.Number, x.URL, x.Ref
				return true
			}
			if err := s.db.ChangeTicket(ctx, t.ID, open); err != nil {
				return out, err
			}
			out.back = open(t)
		}
	}
	return out, nil
}

// notLooked says that no ticket was made, because nobody could look whether there is one.
func (s *Server) notLooked(c *call, l *link, err error) error {
	if c.ctx().Err() == nil { // or the person has gone, which says nothing about the system
		s.went(context.WithoutCancel(c.ctx()), l, err)
	}
	slog.Error("Ticket failed: the ticket system cannot be searched", append([]any{"reqId", c.id, "system", l.ID}, failure(err)...)...)
	why := "The ticket system did not answer."
	if p, ok := errors.AsType[*connect.Problem](err); ok {
		why = strings.TrimSpace(p.Text + " " + p.Do)
	}
	return errorf(badGateway, "No ticket was created, because FlawForge could not look whether there is one already. %s", why)
}

// ticketTurn waits until no other ticket is being made.
func (s *Server) ticketTurn(ctx context.Context) (*store.Claim, error) {
	for end := time.Now().Add(deskWait); ; {
		claim, err := s.db.ClaimBlob(ctx, "ticket:turn", claimTime, time.Time{})
		if err != nil || claim != nil {
			return claim, err
		}
		if time.Now().After(end) {
			return nil, errorf(conflict, "Another ticket is being created. Try again in a moment.")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (s *Server) askForTicket(ctx context.Context, l *link, t *tickets.Ticket) (*tickets.Made, error) {
	if l != nil {
		answer, err := l.desk.Create(ctx, t)
		if e, ok := errors.AsType[*tickets.Error](err); errors.Is(ctx.Err(), context.Canceled) {
			// The person has gone, which says nothing about the system.
		} else if ok {
			s.went(context.WithoutCancel(ctx), l, cmp.Or(e.Cause, err))
		} else {
			s.went(context.WithoutCancel(ctx), l, err)
		}
		return answer, err
	}
	number := 1
	err := s.db.Tickets(ctx, func(store.Ticket) { number++ })
	return &tickets.Made{Number: "DEMO-" + strconv.Itoa(number)}, err
}

// noTicket logs why there is no ticket. When that is certain, the next try may come at once. When it is not, one that was
// noted before stays until FlawForge knows.
func (s *Server) noTicket(c *call, claim *store.Claim, noted bool, t store.Ticket, err error) error {
	details := []any{"reqId", c.id, "cve", cmp.Or(t.CVE, t.Update), "system", t.Desk}
	ctx, text := context.WithoutCancel(c.ctx()), err.Error()
	if e, ok := errors.AsType[*tickets.Error](err); ok {
		details = append(details, "answer", e.Answer)
		if len(e.Fields) > 0 {
			details = append(details, "fields", e.Fields)
		}
		switch {
		case noted && e.Unsure:
			text += " FlawForge looks for it there. Do not create it again: it shows here in some minutes."
		case noted:
			report("A ticket that was not made could not be taken out of the list", s.db.DropTicket(ctx, t.ID))
		}
		if !e.Unsure || noted {
			report("Giving the ticket claim back failed", s.db.ReleaseBlob(ctx, claim))
		}
	}
	slog.Error("Ticket failed", append(details, failure(cmp.Or(errors.Unwrap(err), err))...)...)
	return errorf(badGateway, "%s", text)
}

// sameTicket explains why there is no second ticket.
func (s *Server) sameTicket(ctx context.Context, w *ticketWork) error {
	number := ""
	if err := w.others(func(t store.Ticket) {
		if at, err := time.Parse(time.RFC3339, t.At); err == nil && t.Team == cmp.Or(value(w.team), "all") && time.Since(at) < ticketTime {
			number = cmp.Or(number, t.Number)
		}
	}); err != nil {
		return err
	}
	if number != "" {
		return errorf(conflict, "Ticket %s was created for these hosts less than a minute ago.", number)
	}
	return errorf(conflict, "A ticket for these hosts was requested less than a minute ago. Look in the ticket system, then try again.")
}

// readTickets looks at the tickets that may have changed. One replica at a time does it.
func (s *Server) readTickets(ctx context.Context) {
	claim, err := s.db.ClaimBlob(ctx, "tickets:round", deskEvery-10*time.Second, time.Time{})
	if err != nil || claim == nil {
		report("Reading the tickets failed", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, deskRound)
	defer cancel()
	if err := s.lookAtTickets(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		report("Reading the tickets failed", err)
	}
}

// deskTurn is one system during a round.
type deskTurn struct {
	link    *link
	reader  tickets.Reader // nil when it cannot be asked now
	reads   int
	worked  bool
	checked bool // the project is there, so a ticket that is not there is really gone
}

func (s *Server) lookAtTickets(ctx context.Context) error {
	if err := s.loadDesks(ctx); err != nil {
		return err
	}
	now := s.fresh()
	if now == nil {
		return nil
	}
	turns := map[string]*deskTurn{}
	for _, l := range s.allDesks() {
		x := &deskTurn{link: l}
		turns[l.ID] = x
		if r, ok := l.desk.(tickets.Reader); ok && l.takesTickets() {
			is := &deskState{}
			if _, err := s.db.LoadBlob(ctx, deskBlob(l.ID), is); err != nil {
				return err
			}
			if time.Now().After(is.Until) {
				x.reader = r
			}
		}
	}
	// Only what this needs stays in memory: a ticket can have thousands of hosts.
	type todo struct{ id, read string }
	var list []todo
	if err := s.db.Tickets(ctx, func(t store.Ticket) {
		row := now.Ticket(t)
		x := turns[t.Desk]
		asks := x != nil && x.reader != nil && (t.State == store.TicketUnsure || t.State == store.TicketOpen && older(t.Read, stateAge))
		proves := t.State != store.TicketUnsure && t.State != store.TicketLost && (row.Left == 0 && t.Proven != "yes" && s.dueProof(t.ID) || row.Left > 0 && t.Proven != "" ||
			row.Left == 0 && t.Proven == "yes" && t.Told == "" && t.State == store.TicketOpen && x != nil && x.reader != nil && tickets.Comments(x.link.config))
		if asks || proves {
			list = append(list, todo{t.ID, t.Read})
		}
	}); err != nil {
		return err
	}
	// Those that wait longest come first.
	slices.SortStableFunc(list, func(a, b todo) int { return cmp.Compare(a.read, b.read) })
	for _, one := range list {
		if err := ctx.Err(); err != nil {
			return err
		}
		t, err := s.db.Ticket(ctx, one.id)
		if err != nil {
			return err
		}
		if t == nil {
			continue
		}
		if err := s.lookAt(ctx, now, turns[t.Desk], t); err != nil {
			return err
		}
	}
	for _, x := range turns {
		if x.worked {
			s.went(ctx, x.link, nil)
		}
	}
	return nil
}

func older(at string, age time.Duration) bool {
	then, err := time.Parse(time.RFC3339, at)
	return err != nil || time.Since(then) >= age
}

// dueProof tells whether it was not asked for a while. The answer needs all findings of a ticket from the database.
func (s *Server) dueProof(id string) bool {
	return time.Since(s.desks.proofs[id]) >= proofAge
}

// failed notes that a system does not answer, so that it is left alone for the rest of the round.
func (x *deskTurn) failed(s *Server, ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	slog.Error("The ticket system cannot be read", append([]any{"system", x.link.Name}, failure(err)...)...)
	s.went(ctx, x.link, err)
	x.reader, x.worked = nil, false
}

func (s *Server) lookAt(ctx context.Context, now *state, x *deskTurn, t *store.Ticket) error {
	if x != nil && x.reader != nil && x.reads < mostReads {
		if t.State == store.TicketUnsure {
			return s.lookFor(ctx, x, t)
		}
		if t.State == store.TicketOpen && older(t.Read, stateAge) {
			if err := s.readState(ctx, x, t); err != nil {
				return err
			}
		}
	}
	if t.State == store.TicketUnsure || t.State == store.TicketLost {
		return nil
	}
	left := now.Ticket(*t).Left
	if left > 0 {
		if t.Proven == "" {
			return nil
		}
		return s.db.ChangeTicket(ctx, t.ID, func(t *store.Ticket) bool { t.Proven = ""; return true })
	}
	if t.Proven != "yes" && s.dueProof(t.ID) {
		proven, err := s.proven(ctx, t)
		if err != nil {
			return err
		}
		if s.desks.proofs == nil || len(s.desks.proofs) > 10000 {
			s.desks.proofs = map[string]time.Time{}
		}
		s.desks.proofs[t.ID] = time.Now()
		if proven != t.Proven {
			t.Proven = proven
			if err := s.db.ChangeTicket(ctx, t.ID, func(t *store.Ticket) bool { t.Proven = proven; return true }); err != nil {
				return err
			}
		}
	}
	return s.tell(ctx, x, t)
}

// proven tells whether every finding of a ticket is recorded as fixed. One whose host or image went away, or that nobody
// reports any more, is not.
func (s *Server) proven(ctx context.Context, t *store.Ticket) (string, error) {
	var rows []triage.Change
	t.Findings(func(n int, cve string) { rows = append(rows, triage.Change{CVE: cve, Host: t.Hosts[n]}) })
	fixed, err := s.db.FixedBefore(ctx, rows)
	if err != nil {
		return "", err
	}
	if len(rows) > 0 && len(fixed) == len(rows) {
		return "yes", nil
	}
	return "no", nil
}

// lookFor finds out whether a ticket was made although there was no answer.
func (s *Server) lookFor(ctx context.Context, x *deskTurn, t *store.Ticket) error {
	at, err := time.Parse(time.RFC3339, t.At)
	if err != nil {
		return nil
	}
	x.reads++
	found, err := x.reader.Find(ctx, t.ID, at)
	if err != nil {
		x.failed(s, ctx, err)
		return ctx.Err()
	}
	x.worked = true
	if found == nil && time.Since(at) < searchFor {
		return nil // the search of a system can be some minutes behind
	}
	if found == nil && !x.checked {
		// An account that lost its rights finds nothing either.
		if _, err := x.reader.Check(ctx); err != nil {
			x.failed(s, ctx, err)
			return ctx.Err()
		}
		x.checked = true
	}
	return s.db.ChangeTicket(ctx, t.ID, func(t *store.Ticket) bool {
		if t.State != store.TicketUnsure {
			return false
		}
		if t.State = store.TicketLost; found != nil {
			t.State, t.Number, t.URL, t.Ref = store.TicketOpen, found.Number, found.URL, found.Ref
		}
		return true
	})
}

func (s *Server) readState(ctx context.Context, x *deskTurn, t *store.Ticket) error {
	x.reads++
	is, err := x.reader.State(ctx, t.Ref)
	if errors.Is(err, tickets.ErrGone) && !x.checked {
		// A token that lost its rights sees no ticket at all, and that says nothing about this one.
		if _, no := x.reader.Check(ctx); no != nil {
			err = no
		} else {
			x.checked = true
		}
	}
	gone := errors.Is(err, tickets.ErrGone)
	if err != nil && !gone {
		x.failed(s, ctx, err)
		return ctx.Err()
	}
	x.worked = true
	change := func(t *store.Ticket) bool {
		t.Read = store.Stamp(time.Now())
		switch {
		case gone:
			t.State, t.Word = store.TicketGone, ""
		case is.Open:
			t.State, t.Word, t.Number, t.URL = store.TicketOpen, is.Word, is.Number, is.URL
		default:
			t.State, t.Word, t.Number, t.URL = store.TicketClosed, is.Word, is.Number, is.URL
		}
		return true
	}
	change(t)
	return s.db.ChangeTicket(ctx, t.ID, change)
}

// tell writes the comment that everything is fixed. It is noted before, so that a replica that stops in between does
// not write it twice.
func (s *Server) tell(ctx context.Context, x *deskTurn, t *store.Ticket) error {
	if x == nil || x.reader == nil || t.Proven != "yes" || t.Told != "" || t.State != store.TicketOpen || t.Ref == "" || !tickets.Comments(x.link.config) {
		return nil
	}
	mine := false
	now := store.Stamp(time.Now())
	if err := s.db.ChangeTicket(ctx, t.ID, func(t *store.Ticket) bool {
		mine = t.Told == ""
		t.Told = now
		return mine
	}); err != nil || !mine {
		return err
	}
	about := &tickets.Fixed{Hosts: len(t.Hosts), Link: s.origin + "/tickets"}
	t.Findings(func(int, string) { about.Findings++ })
	if t.CVE != "" {
		about.Link = s.origin + "/vulnerabilities/" + url.PathEscape(t.CVE)
	}
	x.reads++
	err := x.reader.Comment(ctx, t.Ref, about)
	switch {
	case err == nil:
		x.worked = true
		slog.Info("Comment written in a ticket", "system", x.link.Name, "number", t.Number)
	case errors.Is(err, tickets.ErrGone):
	default:
		if !tickets.Unsure(err) {
			// Nothing was written, so the next round tries again.
			if err := s.db.ChangeTicket(context.WithoutCancel(ctx), t.ID, func(t *store.Ticket) bool { t.Told = ""; return true }); err != nil {
				return err
			}
		}
		x.failed(s, ctx, err)
	}
	return ctx.Err()
}
