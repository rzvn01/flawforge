package store

import (
	"context"
	"testing"
	"time"
)

// PostgreSQL ends a transaction in which nothing happens. Work that takes longer shows that it goes on, but not for ever,
// and what was cut off has saved nothing.
func TestAwakeOnPostgres(t *testing.T) {
	every, most := awakeEvery, awakeMost
	defer func() { awakeEvery, awakeMost = every, most }()
	a, b := two(t)
	ctx := t.Context()
	c := must(a.ClaimBlob(ctx, "work", time.Minute, time.Time{}))(t)
	work := func(name string, awake bool) error {
		return a.Holding(ctx, c, func(s *Store) error {
			ok(t, s.exec(ctx, "SET LOCAL idle_in_transaction_session_timeout='500ms'"))
			ok(t, s.SaveBlob(ctx, name, "first"))
			still := s.Awake(ctx)
			for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				if awake {
					still()
				}
			}
			return s.SaveBlob(ctx, name, "second")
		})
	}
	saved := func(name string) (value string) {
		must(b.LoadBlob(ctx, name, &value))(t)
		return value
	}
	awakeEvery = 50 * time.Millisecond
	ok(t, work("awake", true))
	equal(t, "work that shows itself", saved("awake"), "second")
	if err := work("silent", false); err == nil {
		t.Error("silent work was saved")
	}
	equal(t, "silent work", saved("silent"), "")
	awakeMost = 200 * time.Millisecond
	if err := work("endless", true); err == nil {
		t.Error("work without an end was saved")
	}
	equal(t, "work without an end", saved("endless"), "")

	// The connection is lost in the middle.
	awakeMost = most
	err := a.Holding(ctx, c, func(s *Store) error {
		ok(t, s.SaveBlob(ctx, "lost", "first"))
		still := s.Awake(ctx)
		rows := must(list(ctx, s, "SELECT pg_backend_pid()", func(pid *int64) []any { return []any{pid} }))(t)
		ok(t, b.exec(ctx, "SELECT pg_terminate_backend($1::int8::int)", rows[0]))
		time.Sleep(100 * time.Millisecond)
		still()
		return nil
	})
	if err == nil {
		t.Error("saved over a connection that is gone")
	}
	equal(t, "over a connection that is gone", saved("lost"), "")
	ok(t, work("again", true))
}

// SQLite has nobody to wait for.
func TestAwakeOnSQLite(t *testing.T) {
	every := awakeEvery
	defer func() { awakeEvery = every }()
	awakeEvery = 0
	s := demo(t)
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	ok(t, s.Holding(t.Context(), must(s.ClaimBlob(t.Context(), "work", time.Minute, time.Time{}))(t), func(s *Store) error {
		if !s.began.IsZero() {
			t.Error("it would send something")
		}
		s.Awake(gone)()
		return s.SaveBlob(t.Context(), "result", "x")
	}))
}
