package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
)

// What goes wrong while Wazuh is read, noted for the pages of all replicas. Decisions do not pause for it: that depends on
// the age of the data, see checkAge.

// trouble is something that failed several times in a row.
type trouble struct {
	Since time.Time `json:"since"`
	Last  time.Time `json:"last"`
	Times int       `json:"times"`
	Why   string    `json:"why"`            // for administrators
	Do    string    `json:"do,omitempty"`   // what to do about it, for them too
	Sure  bool      `json:"sure,omitempty"` // it does not go away by itself
}

// shown tells whether people should know. One failure can happen on any day.
func (t *trouble) shown() bool { return t != nil && (t.Times >= 2 || t.Sure) }

const (
	looksBlob    = "wazuh:failing"   // looks at the findings
	programsBlob = "programs:unread" // lists of installed programs
)

// noteTrouble counts a failure, or forgets those before when there is none.
func (s *Server) noteTrouble(ctx context.Context, blob string, err error) error {
	if ctx.Err() != nil {
		return nil // somebody stopped it
	}
	var have trouble
	at, failed := s.db.LoadBlob(ctx, blob, &have)
	switch {
	case failed != nil:
		return failed
	case err == nil && at.IsZero():
		return nil
	case err == nil:
		return s.db.DropBlob(ctx, blob)
	}
	now := time.Now().UTC()
	if at.IsZero() {
		have = trouble{Since: now}
	}
	_, sure := errors.AsType[scan.Refusal](err)
	have.Last, have.Times, have.Why, have.Do, have.Sure = now, have.Times+1, whyFailed(err), "", sure
	if blob == looksBlob {
		have.Why, have.Do = explain(err, s.cfg.Indexer.URL, s.cfg.Indexer.Index)
	}
	return s.db.SaveBlob(ctx, blob, &have)
}

// noteLook notes how a look at the findings ended. While there is nothing of Wazuh to show, a good one counts only after
// it was saved: otherwise a failure to save would begin at one again each time.
func (s *Server) noteLook(ctx context.Context, err error) error {
	if s.looked = err == nil && s.trying(); s.looked {
		return nil
	}
	return s.noteTrouble(ctx, looksBlob, err)
}

func (s *Server) troubleWith(ctx context.Context, blob string) *trouble {
	var t trouble
	if at, err := s.db.LoadBlob(ctx, blob, &t); err != nil || at.IsZero() {
		return nil // when nobody knows, nothing is said
	}
	return &t
}

// whyFailed says in words what an error of the indexer means.
func whyFailed(err error) string {
	if why, ok := errors.AsType[scan.Refusal](err); ok {
		return why.Error()
	}
	detail := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(err.Error(), ""))
	if r := []rune(detail); len(r) > 300 {
		detail = string(r[:300]) + "…"
	}
	has := func(text string) bool { return strings.Contains(detail, text) }
	say := ""
	switch {
	case has("partial index result"):
		say = "A part of the index did not answer. Look at the health of the indexer"
	case has("large inventory drop"):
		say = "Far fewer hosts have findings than before, so the index may be half empty"
	case has("HTTP 401"):
		say = "The indexer refused the user name or the password"
	case has("HTTP 403"), has("HTTP 404"):
		say = "The index is not there, or the user may not read it"
	case has("not there any more"):
		say = "They were there before"
	case errors.Is(err, context.DeadlineExceeded):
		say = "The indexer took too long"
	case errors.Is(err, scan.ErrBusy):
		say = "The indexer is busy"
	case errorCode(err) != "":
		say = "The indexer cannot be reached"
	default:
		return detail
	}
	return fmt.Sprintf("%s (%s).", say, detail)
}

// tellTrouble adds to the row of Wazuh that the last looks failed.
func (s *Server) tellTrouble(c *call, x *connection) {
	t := s.troubleWith(c.ctx(), looksBlob)
	if !t.shown() {
		return
	}
	x.Tried, x.Since, x.State = store.Stamp(t.Last), store.Stamp(t.Since), "problem"
	if next, err := s.db.RetryAfter(c.ctx()); err == nil && next.After(t.Last) {
		x.Next = store.Stamp(next)
	}
	if !s.stale.Load() {
		x.Problem, x.Do = fmt.Sprintf("The last %d looks at Wazuh failed.", t.Times), "It is tried again by itself. What was read before stays, and decisions go on."
	} else {
		x.Do = "It is tried again by itself."
	}
	if c.user.Admin {
		x.Problem += " " + t.Why
		x.Do = strings.TrimSpace(t.Do + " " + x.Do)
	}
}
