package store

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrSilent means that the database did not answer in time. Whether it did what it was asked for is not known.
var ErrSilent = errors.New("the database did not answer in time")

// patience is how long somebody who waits for an answer waits for each step of the database. Connections that are cut
// without a word would take up to a minute.
var patience = 10 * time.Second

type impatient struct{}

// Impatient marks the work for somebody who waits: each step of the database has a time limit then.
func Impatient(ctx context.Context) context.Context {
	return context.WithValue(ctx, impatient{}, patience)
}

// step limits one step of work that is marked, and says so when the time is over.
func step(ctx context.Context, work func(context.Context) error) error {
	limit, _ := ctx.Value(impatient{}).(time.Duration)
	if limit == 0 {
		return work(ctx)
	}
	limited, cancel := context.WithTimeoutCause(ctx, limit, ErrSilent)
	defer cancel()
	err := work(limited)
	if err != nil && context.Cause(limited) == ErrSilent {
		return errors.Join(ErrSilent, err)
	}
	return err
}

// Away tells whether an error means that the database cannot be reached at the moment, for example while another server
// takes over. The same request can work a little later.
func Away(err error) bool {
	if _, ok := errors.AsType[*pgconn.ConnectError](err); ok {
		return true
	}
	if e, ok := errors.AsType[*pgconn.PgError](err); ok {
		switch e.Code {
		case "57P01", "57P02", "57P03", "53300", "25006": // stopped, crashed, starting, full, read-only
			return true
		}
		return false
	}
	_, broken := errors.AsType[*net.OpError](err)
	return broken || errors.Is(err, ErrSilent) || errors.Is(err, io.ErrUnexpectedEOF)
}

// Collided tells whether PostgreSQL has undone a transaction because another one stood in its way. The same work can be done
// again at once.
func Collided(err error) bool {
	e, ok := errors.AsType[*pgconn.PgError](err)
	return ok && (e.Code == "40P01" || e.Code == "40001")
}
