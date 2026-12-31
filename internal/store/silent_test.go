package store

import (
	"context"
	"errors"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store/pgtest"

	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// cutNetwork is a network between the program and the database that drops everything from a moment on, without a word.
type cutNetwork struct {
	net.Listener
	to  string
	cut atomic.Bool
}

func (n *cutNetwork) run() {
	for {
		in, err := n.Accept()
		if err != nil {
			return
		}
		out, err := net.Dial("tcp", n.to)
		if err != nil {
			in.Close()
			return
		}
		pass := func(to, from net.Conn) {
			defer to.Close()
			data := make([]byte, 32<<10)
			for {
				count, err := from.Read(data)
				if err != nil {
					return
				}
				if !n.cut.Load() {
					to.Write(data[:count])
				}
			}
		}
		go pass(in, out)
		go pass(out, in)
	}
}

// Somebody who waits for an answer gets one soon, also when the network to the database is cut without a word.
func TestSilentNetwork(t *testing.T) {
	a, _ := two(t)
	u := must(url.Parse(pgtest.Address()))(t)
	n := &cutNetwork{Listener: must(net.Listen("tcp4", "127.0.0.1:0"))(t), to: u.Host}
	defer n.Close()
	go n.run()
	var schema string
	ok(t, a.db.QueryRowContext(t.Context(), "SELECT current_schema()").Scan(&schema))
	q := u.Query()
	q.Set("options", "-c search_path="+schema)
	u.Host = n.Addr().String()
	s := must(OpenPostgres(t.Context(), withQuery(u, q), nil))(t)
	defer s.Close()
	defer func(was time.Duration) { patience = was }(patience)
	patience = 500 * time.Millisecond
	ctx := Impatient(t.Context())
	soon := func(what string, work func() error) {
		t.Helper()
		began := time.Now()
		if err := work(); !errors.Is(err, ErrSilent) || !Away(err) || time.Since(began) > testrace.Time(5*time.Second) {
			t.Errorf("%s: %v after %v", what, err, time.Since(began))
		}
	}
	ok(t, s.Sync(ctx))
	n.cut.Store(true)
	soon("reading", func() error { return s.Sync(ctx) })
	soon("saving", func() error { return s.SaveUser(ctx, User{Username: "u"}) })
	soon("a decision", func() error { return s.Append(ctx, []triage.Event{{}}, 0, "") })
	n.cut.Store(false)
	ok(t, s.Sync(ctx))
	soon("the end of a change", func() error {
		return s.within(ctx, func(s *Store) error {
			err := s.exec(ctx, "DELETE FROM triage_users WHERE username=$1", "nobody")
			n.cut.Store(true)
			return err
		})
	})
	n.cut.Store(false)
	ok(t, s.Sync(ctx))

	// What nobody waits for has no limit, and a request that somebody gave up is not the fault of the database.
	gone, stop := context.WithCancel(ctx)
	stop()
	if err := s.Sync(gone); err == nil || errors.Is(err, ErrSilent) {
		t.Error(err)
	}
}
