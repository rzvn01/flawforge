package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/tickets"
)

// The connections to other scanners. One replica at a time works on those that belong to one scanner, because they
// share what was fetched, see connect.Book. What it did is in the database for the pages of all replicas.

const (
	lease      = 2 * time.Minute // after which another replica may go on when one has vanished
	leaseBeat  = 30 * time.Second
	pressAgain = time.Minute // between two fetches that somebody asks for
	checkTime  = 45 * time.Second
	firstWait  = 2 * time.Minute
)

// links are all connections, as the configuration and the database say.
type links struct {
	mu     sync.Mutex
	loaded bool
	mark   string // of the changes in the database
	all    []*link
	left   []*connect.Saved  // removed on the page, and their findings are not dealt with yet
	marks  map[string]string // of the rows of left
	busy   map[string]bool   // by scanner, while this replica works on it
	wake   chan struct{}
}

// link is one connection. A change of its settings makes a new one and stops what the old one does.
type link struct {
	ID, Name string
	Kind     *connect.Kind // nil for one that this version does not know
	config   *connect.Config
	line     *connect.Line  // nil while it cannot be used
	desk     tickets.System // of a ticket system, instead of line
	reason   *connect.Problem
	state    string // vanished, ignored or unreadable, or nothing
	entry    *connect.Entry
	saved    *connect.Saved
	mark     string // of its row, empty without one

	ctx      context.Context
	stop     context.CancelFunc
	pressed  atomic.Bool
	last     atomic.Pointer[fetched]
	wazuh    *further       // when it is a Wazuh server
	checks   *scan.WazuhAPI // of a Wazuh server, or nil without its API
	seen     time.Time      // when last was read, for the loop only
	failures atomic.Int64
}

func (l *link) paused() bool { return l.config != nil && l.config.Paused }

// runs tells whether it is asked at all.
func (l *link) runs() bool { return l.line != nil && !l.paused() }

// fetched is the state of a connection as it is stored.
type fetched struct {
	Began    time.Time      `json:"began,omitzero"`
	Alive    time.Time      `json:"alive,omitzero"` // while it runs, always less than lease ago
	Ended    time.Time      `json:"ended,omitzero"`
	Good     time.Time      `json:"good,omitzero"` // the last one without a problem
	Next     time.Time      `json:"next,omitzero"`
	Failures int            `json:"failures,omitempty"` // in a row
	Failing  time.Time      `json:"failing,omitzero"`   // since when
	Problem  string         `json:"problem,omitempty"`
	Do       string         `json:"do,omitempty"`
	Refused  bool           `json:"refused,omitempty"` // a Wazuh server answers, but nothing of it can be taken over
	Waits    bool           `json:"waits,omitempty"`   // only its own time or an administrator asks again: many tries lock an account
	Result   connect.Result `json:"result"`
}

func (f *fetched) running() bool {
	return f.Began.After(f.Ended) && time.Since(f.Alive) < lease
}

func linkBlob(name string) string     { return "connection:" + name }
func bookBlob(scanner string) string  { return "fetched:" + scanner }
func leaseBlob(scanner string) string { return "fetching:" + scanner }

// saidBlob is what administrators have confirmed about a connection, see connect.Doubt.
func saidBlob(id string) string { return "confirmed:" + id }

func (s *Server) allLinks() []*link {
	s.links.mu.Lock()
	defer s.links.mu.Unlock()
	return s.links.all
}

func (s *Server) link(id string) *link {
	all := s.allLinks()
	if i := slices.IndexFunc(all, func(l *link) bool { return l.ID == id }); i >= 0 {
		return all[i]
	}
	return nil
}

// loadConnections takes over what somebody changed on the page, on this replica or another one.
func (s *Server) loadConnections(ctx context.Context) error {
	s.links.mu.Lock()
	defer s.links.mu.Unlock()
	mark, err := s.db.ConnectionsMark(ctx)
	if err != nil || s.links.loaded && mark == s.links.mark {
		return err
	}
	rows, err := s.db.Connections(ctx)
	if err != nil {
		return err
	}
	servers, err := s.db.Links(ctx)
	if err != nil {
		return err
	}
	x := &s.links
	all, left, marks, damaged := gather(s.cfg.Connections.List, rows, x.all, s.cfg.Connections.Edit, func(l *link) {
		s.open(l)
		if l.line == nil && l.state == "" && l.Kind != nil {
			// Nobody asks it, so nobody else reads when it worked last.
			_, err := s.stateOf(ctx, l)
			report("The state of a connection cannot be read", err)
		}
	}, func(all []*link, left []*connect.Saved, add func(*link)) { leftServers(servers, all, left, add) })
	for _, id := range damaged {
		slog.Error("The stored settings of a connection cannot be read. It is not asked, and its findings stay. The page Scanners says what to do.", "connection", id)
	}
	x.all, x.left, x.marks = all, left, marks
	x.mark, x.loaded = mark, true
	s.noteDamaged(ctx, damagedConnection, damaged)
	return nil
}

// gather joins the configuration with what the database has. Links whose settings are the same go on, and those that are
// not there any more stop. Left are those that somebody removed, with the marks of their rows, and unreadable has the IDs of
// those whose settings cannot be read. Edit says whether the pages may change something. Others adds what is stored elsewhere.
func gather(entries []*connect.Entry, rows []store.Connection, before []*link, edit bool, open func(*link), others func(all []*link, left []*connect.Saved, add func(*link))) (all []*link, left []*connect.Saved, leftMarks map[string]string, unreadable []string) {
	old := map[string]*link{}
	for _, l := range before {
		old[l.ID] = l
	}
	leftMarks = map[string]string{}
	add := func(l *link) {
		if was := old[l.ID]; was != nil && was.mark == l.mark && was.state == l.state {
			delete(old, l.ID)
			all = append(all, was)
			return
		}
		open(l)
		all = append(all, l)
	}
	saved, marks, damaged := map[string]*connect.Saved{}, map[string]string{}, map[string]bool{}
	var order []string
	for _, r := range rows {
		c := &connect.Saved{}
		if err := json.Unmarshal(r.Payload, c); err != nil {
			// The others go on. This one asks nobody, and what it found stays.
			c, damaged[r.ID] = &connect.Saved{}, true
		}
		c.ID = r.ID
		if c.Leaves != "" {
			left = append(left, c)
			leftMarks[r.ID] = r.Mark
			continue
		}
		saved[r.ID], marks[r.ID] = c, r.Mark
		order = append(order, r.ID)
	}
	for _, e := range entries {
		l := &link{ID: e.Name(), entry: e}
		if c := saved[l.ID]; c != nil && c.Config != "" && c.Kind == e.Kind.ID {
			l.saved, l.mark = c, marks[l.ID]
			delete(saved, l.ID)
		} else if damaged[l.ID] {
			// It can have been paused. With changes switched off, only the configuration counts.
			if l.mark = marks[l.ID]; edit {
				l.state = "unreadable"
			}
			delete(saved, l.ID)
		}
		add(l)
	}
	for _, id := range order {
		if c := saved[id]; c != nil {
			l := &link{ID: id, saved: c, mark: marks[id]}
			if c.Config != "" {
				l.state = "vanished"
			} else if damaged[id] && edit {
				l.state = "unreadable"
			}
			add(l)
		}
	}
	if others != nil {
		others(all, left, add)
	}
	for _, l := range old {
		l.stop()
	}
	return all, left, leftMarks, slices.Sorted(maps.Keys(damaged))
}

// open makes a connection from its settings. It connects to nothing.
func (s *Server) open(l *link) {
	c, old := s.prepareLink(l)
	if c == nil {
		return
	}
	if l.line, l.reason = s.line(c); l.reason == nil && l.Kind.Asked {
		if l.wazuh, l.reason = s.furtherOf(l); l.reason != nil {
			l.line = nil
		} else if line := l.line.Connector.(*connect.WazuhLine); c.Waits == nil {
			var err error
			if l.checks, err = line.Assessor(scan.WazuhAPIConfig{Rate: int(s.cfg.WazuhAPI.RequestsPerMinute), AllowWriteUser: s.cfg.WazuhAPI.AllowWriteUser}); err != nil {
				c.Waits = connect.ExplainWazuhAPI(err, c.Second.Host())
			}
		}
	}
	if l.reason == nil && old {
		s.background(func() { s.lockAgain(l) })
	}
}

// prepareLink puts the settings of a link together. It returns nothing when they cannot be used, and whether the
// password should be locked again.
func (s *Server) prepareLink(l *link) (config *connect.Config, old bool) {
	l.ctx, l.stop = context.WithCancel(s.quit)
	used := l.saved
	if !s.cfg.Connections.Edit {
		if l.entry == nil && l.state == "" {
			l.state = "ignored"
		}
		used = nil
	}
	if l.entry != nil {
		l.Name, l.Kind = l.entry.Name(), l.entry.Kind
	} else {
		l.Name, l.Kind = cmp.Or(l.saved.Name(), l.ID), connect.KindOf(l.saved.Kind)
	}
	if l.state != "" {
		return nil, false
	}
	c, reason, old, _ := connect.Use(l.entry, used, s.cfg.Connections.Keys)
	if l.config, l.reason = c, reason; reason != nil {
		return nil, false
	}
	return c, old
}

func (s *Server) line(c *connect.Config) (*connect.Line, *connect.Problem) {
	tools, err := connect.NewTools(c, s.roots, s.cfg.Connections.Allow)
	if err == nil {
		var open connect.Connector
		if open, err = c.Kind.Open(c, tools); err == nil {
			if w, ok := open.(*connect.WazuhLine); ok {
				w.WriteUser = s.cfg.WazuhAPI.AllowWriteUser
			}
			return &connect.Line{Config: c, Connector: open}, nil
		}
	}
	if p, ok := errors.AsType[*connect.Problem](err); ok {
		return nil, p
	}
	return nil, &connect.Problem{Text: "The connection cannot be made ready.", Err: err}
}

// lockAgain locks a password with the new key, so that the one before can go.
func (s *Server) lockAgain(l *link) {
	next, err := l.saved.LockAgain(s.cfg.Connections.Keys)
	if err == nil {
		err = s.saveConnection(s.quit, next, l.mark, nil)
	}
	if err != nil && !errors.Is(err, store.ErrChanged) { // another replica did it
		report("Locking a password with the new key failed", err)
	}
}

// saveConnection keeps a connection. Nobody takes over a report meanwhile, so nothing that was fetched with the
// settings before can come after this.
func (s *Server) saveConnection(ctx context.Context, c *connect.Saved, before string, entry *store.ConnectionChange) error {
	unlock, err := s.lockReports(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	var payload json.RawMessage
	if c.Config == "" || c.Leaves != "" || len(c.Values) > 0 || c.Secret != "" || c.HasSecond() {
		if payload, err = json.Marshal(c); err != nil {
			return err
		}
	} else if before == "" {
		return nil // nothing differs from the configuration
	}
	return s.db.ChangeConnection(ctx, c.ID, before, payload, entry)
}

// fetchLoop looks after all connections.
func (s *Server) fetchLoop() {
	for {
		if err := s.loadConnections(s.quit); err != nil {
			report("The connections cannot be read", err)
		} else if s.now.Load() != nil && !s.lacking() { // or hosts of Wazuh would not be recognized
			s.startDue()
		}
		select {
		case <-s.quit.Done():
			return
		case <-s.links.wake:
		case <-time.After(s.poll):
		}
	}
}

// startDue has every scanner looked after that this replica is not working on already.
func (s *Server) startDue() {
	x := &s.links
	x.mu.Lock()
	defer x.mu.Unlock()
	by := map[string][]*link{}
	for _, l := range x.all {
		if l.runs() {
			group := groupOf(l.Kind, l.ID)
			by[group] = append(by[group], l)
		}
	}
	left := map[string][]*connect.Saved{}
	for _, c := range x.left {
		scanner := ""
		if k := connect.KindOf(c.Kind); k != nil {
			scanner = groupOf(k, c.ID)
		}
		left[scanner] = append(left[scanner], c)
		by[scanner] = by[scanner][:len(by[scanner]):len(by[scanner])]
	}
	marks := maps.Clone(x.marks)
	for scanner, list := range by {
		if x.busy[scanner] {
			continue
		}
		x.busy[scanner] = true
		s.background(func() {
			defer func() {
				x.mu.Lock()
				defer x.mu.Unlock()
				delete(x.busy, scanner)
			}()
			for _, c := range left[scanner] {
				s.finishLeaving(s.quit, scanner, c, marks[c.ID])
			}
			s.fetchDue(s.quit, scanner, list)
		})
	}
}

// claim gives this replica the scanner for itself, until free.
func (s *Server) claim(ctx context.Context, scanner string) (claim *store.Claim, free func()) {
	claim, err := s.db.ClaimBlob(ctx, leaseBlob(scanner), s.lease, time.Time{})
	report("Claiming a connection failed", err)
	return claim, func() {
		s.settle(ctx, func(ctx context.Context) error { return s.db.ReleaseBlob(ctx, claim) })
	}
}

// finishLeaving deals with the findings of a connection that was removed. Neither way counts as fixed.
func (s *Server) finishLeaving(ctx context.Context, scanner string, gone *connect.Saved, mark string) {
	claim, free := s.claim(ctx, scanner)
	if claim == nil {
		return
	}
	defer free()
	if k := connect.KindOf(gone.Kind); k != nil && k.Asked {
		if err := s.forgetServer(ctx, claim, gone, mark); !errors.Is(err, store.ErrChanged) {
			report("Removing a Wazuh server failed", err)
		}
		return
	}
	err := func() error {
		book := &connect.Book{}
		if _, err := s.db.LoadBlob(ctx, bookBlob(scanner), book); err != nil {
			return err
		}
		book.Forget(gone.ID, gone.Leaves == "forget")
		err := s.changeReports(ctx, handedBy{who: "FlawForge", claim: claim}, func(c *assets.Change, h *assets.Handed) error {
			for _, a := range s.reports.Load().All() {
				if !slices.Contains(a.From, gone.ID) {
					continue
				}
				switch a = c.Get(a.ID); {
				case len(a.From) > 1:
					c.Without(a, gone.ID) // the next round of the others makes it anew
				case gone.Leaves == "forget":
					c.Remove(a, h)
				default:
					c.Keep(a)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		return s.db.Holding(ctx, claim, func(db *store.Store) error {
			return cmp.Or(db.SaveBlob(ctx, bookBlob(scanner), book), db.DropBlob(ctx, linkBlob(gone.ID)), db.DropBlob(ctx, saidBlob(gone.ID)), db.ChangeConnection(ctx, gone.ID, mark, nil, nil))
		})
	}()
	if !errors.Is(err, store.ErrChanged) {
		report("Removing a connection failed", err)
	}
}

// stateOf reads what is stored about a connection.
func (s *Server) stateOf(ctx context.Context, l *link) (*fetched, error) {
	f := &fetched{}
	if _, err := s.db.LoadBlob(ctx, linkBlob(l.ID), f); err != nil {
		return nil, err
	}
	if own := l.last.Load(); own != nil && own.Began.Equal(f.Began) && own.Ended.After(f.Ended) {
		// This replica did the round, but its end could not be saved then, and would look like a round that still runs.
		f = own
		report("Saving the state of a connection failed", s.db.SaveBlob(ctx, linkBlob(l.ID), f))
	}
	l.last.Store(f)
	return f, nil
}

func (s *Server) fetchDue(ctx context.Context, scanner string, list []*link) {
	for _, l := range list {
		if time.Since(l.seen) > time.Minute {
			if _, err := s.stateOf(ctx, l); err != nil {
				report("The state of a connection cannot be read", err)
				return
			}
			l.seen = time.Now()
		}
		pressed := l.pressed.Load()
		if last := l.last.Load(); !pressed && last != nil && time.Now().Before(last.Next) {
			continue
		}
		claim, free := s.claim(ctx, scanner)
		if claim == nil {
			return // another replica works on it
		}
		if last, err := s.stateOf(ctx, l); err != nil {
			report("The state of a connection cannot be read", err)
		} else if pressed || !time.Now().Before(last.Next) {
			if s.fetch(l.ctx, scanner, l, last, claim) {
				l.pressed.Store(false)
			} else {
				l.seen = time.Time{} // another replica knows more
			}
		}
		free()
	}
}

// settle saves something also while the server stops.
func (s *Server) settle(ctx context.Context, save func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	report("Saving the state of a connection failed", save(ctx))
}

// fetch does one round. It returns false when another replica has taken over: then nothing of it counts any more.
func (s *Server) fetch(ctx context.Context, scanner string, l *link, before *fetched, claim *store.Claim) bool {
	now := *before
	now.Began, now.Alive = time.Now(), time.Now()
	save := func(ctx context.Context) error {
		f := now
		err := s.db.SaveHeld(ctx, claim, linkBlob(l.ID), &f)
		if !errors.Is(err, store.ErrLost) {
			l.last.Store(&f)
		}
		return err
	}
	report("Saving the state of a connection failed", save(ctx))

	working, stop := context.WithCancelCause(ctx)
	var beat sync.WaitGroup
	beat.Go(func() {
		t := time.NewTicker(s.beat)
		defer t.Stop()
		for {
			select {
			case <-working.Done():
				return
			case <-t.C:
				now.Alive = time.Now()
				// Without an answer, another replica may have the claim soon. It must not find this one still at work. Until
				// then it asks again.
				until := claim.Patience(time.Now(), s.lease, 0)
				waiting, end := context.WithTimeout(working, s.beat)
				asking, cancel := context.WithDeadline(waiting, until)
				err := cmp.Or(s.db.RenewBlob(asking, claim), save(asking))
				cancel()
				end()
				if err != nil && working.Err() == nil && !errors.Is(err, store.ErrLost) && time.Now().Before(until) {
					report("Keeping a connection claimed failed, so it is tried again", err)
					continue
				}
				if err != nil && working.Err() == nil {
					report("Keeping a connection claimed failed, so this round ends", err)
					stop(err)
					return
				}
			}
		}
	})
	result, err := s.round(working, scanner, l, claim)
	if cause := context.Cause(working); err != nil && cause != nil && ctx.Err() == nil {
		err = cause // and not that it was told to stop
	}
	stop(nil)
	beat.Wait()
	lost := func() bool {
		slog.Warn("Another replica has taken over. What was fetched here does not count.", "connection", l.Name, "kind", l.Kind.ID)
		return false
	}
	if errors.Is(err, store.ErrLost) {
		return lost()
	}

	now.Ended = time.Now()
	took := now.Ended.Sub(now.Began).Round(time.Millisecond)
	switch {
	case ctx.Err() != nil || errors.Is(err, errOutdated): // stopping and a change of the settings are no failure
		now.Next = time.Time{}
	case errors.Is(err, scan.ErrTurn): // neither is waiting for another server
		now.Next = now.Ended.Add(firstWait)
	case err != nil:
		if now.Failures++; now.Failures == 1 {
			now.Failing = now.Ended
		}
		l.failures.Add(1)
		wait := min(firstWait<<min(now.Failures-1, 10), l.config.Every)
		now.Problem, now.Do, now.Waits = "It did not work.", "The log of FlawForge says more.", false
		_, now.Refused = errors.AsType[scan.Refusal](err)
		if p, ok := errors.AsType[*connect.Problem](err); ok {
			now.Problem, now.Do = p.Text, p.Do
			if p.Wait {
				wait, now.Waits = l.config.Every, true
			}
		}
		now.Next = now.Ended.Add(wait)
		slog.Warn("Fetching failed. What was fetched before stays.", append([]any{"connection", l.Name, "kind", l.Kind.ID, "retryInMinutes", wait.Minutes()}, failure(err)...)...)
	default:
		now.Failures, now.Problem, now.Do, now.Waits, now.Refused, now.Good, now.Next, now.Result = 0, "", "", false, false, now.Ended, now.Ended.Add(l.config.Every), result
		slog.Info("Fetched", "connection", l.Name, "kind", l.Kind.ID, "reports", result.Units, "new", result.New, "assets", result.Assets, "notListedAnyMore", result.Stopped, "unreadable", result.BadCount, "seconds", took.Seconds())
	}
	s.settle(ctx, func(ctx context.Context) error { err = save(ctx); return err })
	l.seen = time.Time{} // the next look finds out whether that worked
	if errors.Is(err, store.ErrLost) {
		return lost()
	}
	return true
}

// waitsForWazuh is how long one round of a connection waits in all while Wazuh is read. A complete read takes minutes.
const waitsForWazuh = 30 * time.Minute

// afterWazuh returns a function that waits while this replica reads Wazuh. Each batch of reports makes a new state for the
// pages. Beside a complete read, with the inventory before and the next one, that is too much memory on a large site.
func (s *Server) afterWazuh() func(ctx context.Context) {
	left := waitsForWazuh
	return func(ctx context.Context) {
		for ; (s.reading.Load() || s.turns.taken()) && left > 0; left -= time.Second {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}
}

func (s *Server) round(ctx context.Context, scanner string, l *link, claim *store.Claim) (result connect.Result, err error) {
	defer func() {
		// A report from outside must not be able to stop the program again and again.
		if p := recover(); p != nil {
			slog.Error("Unhandled error", "error", "panic", "detail", fmt.Sprint(p), "stack", string(debug.Stack()))
			err = &connect.Problem{Text: "This is a mistake in FlawForge.", Do: "Please report it with the lines of the log."}
		}
	}()
	if l.Kind.Asked {
		return s.readServer(ctx, l, claim)
	}
	book := &connect.Book{}
	if _, err := s.db.LoadBlob(ctx, bookBlob(scanner), book); err != nil {
		return result, err
	}
	if err := s.syncReports(ctx); err != nil {
		return result, err
	}
	marks := map[string]string{}
	r := &connect.Round{Book: book, Lines: map[string]*connect.Line{}, IDs: map[string]bool{}, Confirmed: connect.Confirmation{}, Old: time.Duration(s.cfg.ReportDays) * 24 * time.Hour, Now: time.Now, Pause: s.afterWazuh()}
	for _, o := range s.allLinks() {
		if o.Kind == nil {
			r.IDs[o.ID] = true // nobody can ask it now, so nothing of it is gone
			continue
		}
		if o.state == "vanished" || o.Kind.Scanner != scanner {
			continue
		}
		r.IDs[o.ID], marks[o.ID] = true, o.mark
		said := map[string]time.Time{}
		if _, err := s.db.LoadBlob(ctx, saidBlob(o.ID), &said); err != nil {
			return result, err
		}
		r.Confirmed[o.ID] = said
		if o.runs() {
			r.Lines[o.ID] = o.line
			if last := o.last.Load(); o != l && last != nil && last.Failures > 0 && time.Now().Before(last.Next) {
				waits := *o.line
				waits.Connector = resting{}
				r.Lines[o.ID] = &waits
			}
		}
	}
	r.Store = &taker{s, scanner, marks, claim}
	if r.Lines[l.ID] != l.line {
		return result, errOutdated
	}
	return r.Fetch(ctx, l.line)
}

// resting stands for a connection that waits after an error. Only its own round asks it again: many questions with a
// refused password can lock the account.
type resting struct{}

func (resting) Check(context.Context) (string, error) { return "", errResting }
func (resting) List(context.Context, string) (*connect.Listing, error) {
	return nil, errResting
}
func (resting) Get(context.Context, *connect.Unit) ([]parser.Report, error) { return nil, errResting }

var errResting = &connect.Problem{Text: "It waits after an error."}

// errOutdated throws away what was fetched with settings that somebody changed meanwhile.
var errOutdated = errors.New("the settings were changed meanwhile")

// taker gives what was fetched to the same code that takes reports people hand in.
type taker struct {
	s       *Server
	scanner string
	marks   map[string]string // of the settings that the round uses
	claim   *store.Claim
}

func (t *taker) find(asset string) *assets.Asset {
	for _, a := range t.s.reports.Load().All() {
		if strings.EqualFold(a.Scanner, t.scanner) && a.Kind != assets.Host && connect.AssetKey(a.Kind, a.Name) == asset {
			return a
		}
	}
	return nil
}

func (t *taker) Assets() map[string]connect.Stored {
	out := map[string]connect.Stored{}
	for _, a := range t.s.reports.Load().All() {
		if strings.EqualFold(a.Scanner, t.scanner) && a.Kind != assets.Host {
			stored := connect.Stored{From: a.From, Also: a.Also, Stopped: a.Stopped, Asks: a.Asks, Build: a.Build, Built: a.Built, Pushed: a.Pushed, Empty: a.Findings == 0}
			if a.Earlier != nil {
				stored.Asks = 0 // what waits does so for another reason, too
			}
			out[connect.AssetKey(a.Kind, a.Name)] = stored
		}
	}
	return out
}

// imageNames are the names behind the keys of a book.
func imageNames(keys []string) (names []string) {
	for _, key := range keys {
		names = append(names, strings.TrimPrefix(key, connect.AssetKey(assets.Image, "")))
	}
	return names
}

func (t *taker) Save(ctx context.Context, b *connect.Book) error {
	return t.s.db.SaveHeld(ctx, t.claim, bookBlob(t.scanner), b)
}

func (t *taker) Apply(ctx context.Context, hands []connect.Hand) (map[string]connect.Refusal, error) {
	refused := map[string]connect.Refusal{}
	clock, err := t.s.db.Clock(ctx)
	if err != nil {
		return nil, err
	}
	err = t.s.changeReports(ctx, handedBy{who: "FlawForge", claim: t.claim}, func(c *assets.Change, h *assets.Handed) error {
		rows, err := t.s.db.Connections(ctx)
		if err != nil {
			return err
		}
		now := map[string]string{}
		for _, r := range rows {
			now[r.ID] = r.Mark
		}
		for id, mark := range t.marks {
			if now[id] != mark {
				return errOutdated
			}
		}
		h.Begun, h.Clock = t.claim.Began, clock
		names := map[string]string{}
		for _, l := range t.s.allLinks() {
			names[l.ID] = l.Name
		}
		// note says which connections read it: one image can come from several.
		note := func(r assets.Result, from []string, why string) {
			var who []string
			for _, id := range from {
				who = append(who, cmp.Or(names[id], id))
			}
			noteTaken(c, h, r, "connection:"+strings.Join(from, ","), strings.Join(who, ", "), why)
		}
		for _, hand := range hands {
			if hand.Report != nil {
				h.Builds = hand.Builds
				h.From, h.Group, h.Quiet, h.Forget, h.Less, h.Looks, h.Older, h.Sure, h.Apart = hand.From, hand.Group, hand.Quiet, hand.Forget, hand.Less, hand.Looks, hand.Older, hand.Sure, hand.Apart
				h.After = imageNames(hand.After)
				done, err := c.Take(hand.Report, h)
				if isOutage(err) || errors.Is(err, store.ErrLost) {
					return err
				}
				if older := new(assets.OlderError); errors.As(err, &older) {
					refused[hand.Asset] = connect.Refusal{} // somebody handed in a newer one
				} else if err != nil {
					refused[hand.Asset] = connect.Refusal{Text: err.Error(), Again: true}
				} else {
					note(done, hand.From, "")
					slog.Info("Report imported", append([]any{"connections", hand.From}, aboutTaken(&done)...)...)
				}
				continue
			}
			a := t.find(hand.Asset)
			if a != nil {
				a = c.Get(a.ID)
			}
			if a != nil && hand.Dated {
				c.Date(a, hand.Built, hand.Pushed, imageNames(hand.After), h)
				continue
			}
			if a != nil && a.From == nil && hand.Also != nil {
				c.ReadBy(a, hand.Also)
				continue
			}
			if a == nil || a.From == nil {
				continue // it was removed, or somebody handed in a report about it
			}
			if hand.Also != nil {
				continue // it was fetched meanwhile
			}
			if h.Overtaken(a) {
				return store.ErrLost
			}
			if hand.Out {
				if err := c.LeftOut(a, h); isOutage(err) || errors.Is(err, store.ErrLost) {
					return err
				} else if err != nil {
					refused[hand.Asset] = connect.Refusal{Text: err.Error(), Again: true}
				} else {
					stays := 0 // what was critical or exploited once
					if now := c.Get(a.ID); now != nil {
						stays = now.Findings
					}
					note(assets.Result{Scanner: a.Scanner, Host: a.Host, Name: a.Name, Gone: a.Findings - stays, Left: a.Findings - stays}, a.From, store.LeftOut)
					slog.Info("Asset is not read any more because of the settings. What is critical or exploited stays, the rest leaves, which is no fix", "scanner", a.Scanner, "kind", a.Kind, "asset", a.Name, "findings", a.Findings)
				}
				continue
			}
			if hand.Release {
				h.Quiet, h.Forget, h.Less, h.Sure = hand.Quiet, hand.Forget, hand.Less, hand.Sure
				kept, before := a.Kept, c.Unproven(a.ID)
				if err := c.Release(a, h); err != nil {
					return err
				}
				if now := c.Get(a.ID); now.Findings < a.Findings {
					note(assets.Result{Scanner: a.Scanner, Host: a.Host, Name: a.Name, Gone: a.Findings - now.Findings, Left: c.Unproven(a.ID) - before}, a.From, "")
				}
				slog.Info("Findings are gone for good, because no filter took them away", "scanner", a.Scanner, "kind", a.Kind, "asset", a.Name, "findings", kept)
			} else if to := c.Named(a, strings.TrimPrefix(hand.Into, "image:")); hand.Remove && to != nil {
				if c.Renamed(a, to, h) {
					note(assets.Result{}, a.From, "")
					slog.Info("Asset has its right name now", "scanner", a.Scanner, "kind", a.Kind, "asset", to.Name, "before", a.Name)
				} else {
					slog.Info("Asset stays beside the one with its right name, because that one lacks critical or exploited findings of it", "scanner", a.Scanner, "asset", to.Name, "before", a.Name)
				}
			} else if hand.Remove {
				note(assets.Result{Scanner: a.Scanner, Host: a.Host, Name: a.Name, Gone: a.Findings}, a.From, store.NotListed)
				if hand.Quiet {
					c.Remove(a, h)
				} else {
					c.Leave(a, h)
				}
				slog.Info("Asset removed, because nothing lists it any more. That is no fix.", "scanner", a.Scanner, "kind", a.Kind, "asset", a.Name, "findings", a.Findings)
			} else {
				c.Stop(a, hand.Since, h)
			}
		}
		return nil
	})
	return refused, err
}

// measured are the connections that should work: all but those that somebody paused, or that are not in the configuration
// any more. One whose settings cannot be used is among them, or nobody would hear of it.
func (s *Server) measured() []*link {
	s.links.mu.Lock()
	loaded := s.links.loaded
	s.links.mu.Unlock()
	all := slices.DeleteFunc(slices.Clone(s.allLinks()), func(l *link) bool { return l.paused() || l.state != "" })
	if !loaded { // the database has not been asked yet
		for _, e := range s.cfg.Connections.List {
			if c, _, _, _ := connect.Use(e, nil, s.cfg.Connections.Keys); c == nil || !c.Paused {
				all = append(all, &link{Name: e.Name(), Kind: e.Kind})
			}
		}
	}
	return all
}

func (s *Server) linkMetrics(w io.Writer, head func(name, kind, help string)) {
	all := s.measured()
	if len(all) == 0 {
		return
	}
	series := func(name, kind, help string, value func(l *link, f *fetched) float64) {
		head(name, kind, help)
		for _, l := range all {
			kind := ""
			if l.Kind != nil {
				kind = l.Kind.ID
			} else if l.saved != nil {
				kind = l.saved.Kind // which this version does not know
			}
			fmt.Fprintf(w, "%s{connection=%q,kind=%q} %v\n", name, l.Name, kind, value(l, cmp.Or(l.last.Load(), &fetched{})))
		}
	}
	unix := func(t time.Time) float64 {
		if t.IsZero() {
			return 0
		}
		return float64(t.Unix())
	}
	series("flawforge_connection_up", "gauge", "1 when the last fetch worked, 0 also when the settings cannot be used", func(l *link, f *fetched) float64 {
		if l.line != nil && f.Problem == "" && !f.Good.IsZero() {
			return 1
		}
		return 0
	})
	series("flawforge_connection_fetched_timestamp_seconds", "gauge", "Unix time of the last fetch that worked (0 before the first)", func(_ *link, f *fetched) float64 { return unix(f.Good) })
	series("flawforge_connection_seconds", "gauge", "Duration of the last fetch", func(_ *link, f *fetched) float64 {
		return max(0, f.Ended.Sub(f.Began).Round(time.Millisecond).Seconds())
	})
	series("flawforge_connection_reports", "gauge", "Reports that the source lists", func(_ *link, f *fetched) float64 { return float64(f.Result.Units) })
	series("flawforge_connection_reports_unreadable", "gauge", "Reports that cannot be read or taken", func(_ *link, f *fetched) float64 { return float64(f.Result.BadCount) })
	series("flawforge_connection_failures_total", "counter", "Failed fetches of this pod", func(l *link, _ *fetched) float64 { return float64(l.failures.Load()) })
}
