package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
)

// stream is a file that is sent while it is made, because it can be too large for the memory. An error before its first
// byte is an answer like any other. After that the connection breaks off, so that nobody takes half a file for the whole.
type stream struct {
	name, kind string
	write      func(io.Writer) error
	done       func()
}

func (a *answer) stream(r *http.Request, id string, f stream) {
	defer f.done()
	to := &pacer{a: a, f: &f, until: http.NewResponseController(a.ResponseWriter), last: time.Now().Add(mostSending)}
	if err := f.write(to); err != nil {
		if !to.begun {
			a.fail(r, id, err)
			return
		}
		report("A download broke off", err)
		panic(http.ErrAbortHandler)
	}
}

// pacer waits for a slow reader, but not for one that takes nothing.
type pacer struct {
	a     *answer
	f     *stream
	until *http.ResponseController
	last  time.Time
	begun bool
}

func (p *pacer) Write(data []byte) (int, error) {
	if !p.begun {
		p.begun = true
		h := p.a.Header()
		h.Set("Content-Type", p.f.kind)
		h.Set("Content-Disposition", `attachment; filename="`+p.f.name+`"`)
		h.Set("Cache-Control", "no-store")
		p.a.WriteHeader(http.StatusOK)
	}
	next := time.Now().Add(largeStands)
	if p.last.Before(next) {
		next = p.last
	}
	p.until.SetWriteDeadline(next)
	return p.a.Write(data)
}

// evidence makes the package for an auditor, one at a time on each replica.
func (s *Server) evidence(c *call) (any, error) {
	p, err := c.PeriodOf(c.q)
	if err != nil {
		return nil, err
	}
	name := "flawforge-evidence-" + p.First + "-to-" + p.Last + ".zip"
	write := func(out io.Writer) error { return s.writeEvidence(c, p, out) }
	if s.cfg.Live && s.db.Concurrent() {
		select {
		case s.packing <- struct{}{}:
		case <-time.After(largeWaits):
			return nil, errorf(http.StatusServiceUnavailable, "Another person is downloading evidence right now. Try again in a minute.")
		case <-c.ctx().Done():
			return nil, c.ctx().Err()
		}
		return stream{name, "application/zip", write, sync.OnceFunc(func() { <-s.packing })}, nil
	}
	// Everybody shares the one connection of SQLite, so a slow reader must not hold it.
	var data bytes.Buffer
	if err := write(&data); err != nil {
		return nil, err
	}
	return file{kind: "application/zip", name: name, data: data.Bytes()}, nil
}

func (s *Server) writeEvidence(c *call, p *app.ReportPeriod, out io.Writer) error {
	// Between two changes, the inventory in memory and the history in the database belong together.
	unlock := func() {}
	if s.guest == nil { // nothing changes the copy of a visitor but the visitor
		waiting, cancel := context.WithTimeout(c.ctx(), reportWait)
		defer cancel()
		free, err := s.lockReports(waiting)
		if err != nil {
			if waiting.Err() != nil {
				return errOtherExports
			}
			return err
		}
		unlock = sync.OnceFunc(free)
		defer unlock()
	}
	return s.db.AtOneMoment(c.ctx(), func(db *store.Store) error {
		if err := s.catchUp(c); err != nil {
			return err
		}
		unlock()
		e, err := s.evidenceFor(c, db, p)
		if err != nil {
			return err
		}
		return c.WriteEvidence(c.ctx(), db, e, out)
	})
}

func (s *Server) evidenceFor(c *call, db *store.Store, p *app.ReportPeriod) (e *app.Evidence, err error) {
	e = &app.Evidence{Period: p, User: c.who, Version: s.version, KeepDays: s.cfg.HistoryDays, SignIn: s.signInText()}
	if e.Trail, err = s.table(c, "audit"); err != nil || !c.user.Admin {
		return e, err
	}
	e.Changes = func(ctx context.Context, do func(*app.RuleChange)) error {
		return app.EachRule(ctx, c.Configured, s.db, do)
	}
	if e.Records, err = db.Records(c.ctx()); err != nil {
		return nil, err
	}
	if e.Users, err = db.Users(c.ctx()); err != nil {
		return nil, err
	}
	if e.Tokens, err = db.Tokens(c.ctx()); err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Server) signInText() string {
	const provider = "People sign in through a provider, which decides about their roles. So its own records show who had which role at what time. FlawForge notes the first sign-in of each person who had a role."
	switch w := s.signInWays(); {
	case w.SSO && w.Local:
		return provider + " There are also accounts of FlawForge."
	case w.SSO:
		return provider
	case w.Local:
		return "People sign in with accounts of FlawForge."
	}
	return "This installation has no sign-in."
}
