package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/store"
)

// levelFatal is for the last line before the process ends.
const levelFatal = slog.LevelError + 4

// newLogger writes one JSON object per line, so that a log collector can read it. Never log secrets.
func newLogger(out io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(out, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) > 0 {
			return a
		}
		switch v := a.Value.Any().(type) {
		case time.Time:
			a.Value = slog.StringValue(store.Stamp(v))
		case slog.Level:
			text := strings.ToLower(v.String())
			if v == levelFatal {
				text = "fatal"
			}
			a.Value = slog.StringValue(text)
		}
		return a
	}}))
}

func fatal(msg string, details ...any) { slog.Log(context.Background(), levelFatal, msg, details...) }

// failure describes an error in the log.
func failure(err error) []any {
	root := err
	for next := errors.Unwrap(root); next != nil; next = errors.Unwrap(root) {
		root = next
	}
	out := []any{"error", strings.TrimPrefix(fmt.Sprintf("%T", root), "*"), "detail", err.Error()}
	code := errorCode(err)
	if code != "" {
		out = append(out, "code", code)
	}
	if code == "53100" { // PostgreSQL only says that there is no space, and not whose disk it means
		out = append(out, "reason", "The disk of PostgreSQL is full")
	}
	return out
}

// Windows has numbers of its own for these.
var networkErrors = []struct {
	unix    error
	windows syscall.Errno
	code    string
}{
	{syscall.ECONNREFUSED, 10061, "ECONNREFUSED"},
	{syscall.ECONNRESET, 10054, "ECONNRESET"},
	{syscall.EHOSTUNREACH, 10065, "EHOSTUNREACH"},
	{syscall.ENETUNREACH, 10051, "ENETUNREACH"},
	{syscall.EADDRINUSE, 10048, "EADDRINUSE"},
	{syscall.EACCES, 10013, "EACCES"},
	{syscall.EPERM, 10013, "EPERM"},
}

// errorCode is the short name operators search for. The names are those of PostgreSQL and of the operating system.
func errorCode(err error) string {
	if e, ok := errors.AsType[*pgconn.PgError](err); ok {
		return e.Code
	}
	if code := notify.Code(err); code != "" {
		return code
	}
	for _, e := range networkErrors {
		if errors.Is(err, e.unix) || errors.Is(err, e.windows) {
			return e.code
		}
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		return "UNABLE_TO_VERIFY_LEAF_SIGNATURE"
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "ERR_TLS_CERT_ALTNAME_INVALID"
	}
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok && e.Reason == x509.Expired {
		return "CERT_HAS_EXPIRED"
	}
	if e, ok := errors.AsType[*net.DNSError](err); ok && e.IsNotFound {
		return "ENOTFOUND"
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return "ETIMEDOUT"
	}
	return ""
}

// Waiting does not heal a wrong password, an unknown database, missing privileges, or a certificate nobody trusts.
var permanent = []string{"28P01", "28000", "3D000", "42501", "UNABLE_TO_VERIFY_LEAF_SIGNATURE", "ERR_TLS_CERT_ALTNAME_INVALID", "CERT_HAS_EXPIRED"}

func retryable(err error) bool {
	_, person := errors.AsType[*auth.Error](err)
	_, address := errors.AsType[*pgconn.ParseConfigError](err)
	_, content := errors.AsType[*store.Error](err) // of what is stored: the database itself works
	return !person && !address && !content && !errors.Is(err, store.ErrPooler) && !slices.Contains(permanent, errorCode(err))
}

const (
	firstPause   = time.Second
	longestPause = 30 * time.Second
	startTime    = 4 * time.Minute
)

// retry repeats a step of the start with growing pauses, for a database that starts at the same time.
func retry[T any](ctx context.Context, what string, step func() (T, error)) (T, error) {
	until := time.Now().Add(startTime)
	for attempt, pause := 1, firstPause; ; attempt, pause = attempt+1, min(2*pause, longestPause) {
		v, err := step()
		if err == nil || ctx.Err() != nil || !retryable(err) || time.Now().Add(pause).After(until) {
			return v, err
		}
		slog.Warn(what+" not available yet, retrying", append([]any{"attempt", attempt, "retryInSeconds", pause.Seconds()}, failure(err)...)...)
		select {
		case <-ctx.Done():
			return v, ctx.Err()
		case <-time.After(pause):
		}
	}
}

// mostCollisions is how often a step of the start is tried when other replicas start or work at the same time.
const mostCollisions = 8

// collided repeats a step of the start that PostgreSQL has undone in favour of another replica. The pauses differ, or the same
// ones would meet again.
func collided(ctx context.Context, what string, step func() error) error {
	for attempt := 1; ; attempt++ {
		err := step()
		if err == nil || ctx.Err() != nil || !store.Collided(err) || attempt == mostCollisions {
			return err
		}
		slog.Warn(what+" met another replica at start-up, trying again", append([]any{"attempt", attempt}, failure(err)...)...)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(50+rand.IntN(200*attempt)) * time.Millisecond):
		}
	}
}
