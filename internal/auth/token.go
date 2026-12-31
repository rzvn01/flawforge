package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// A secret begins with what it is for: ff_ reads, ffr_ hands in reports and ffd_ decides.
var bearer = regexp.MustCompile(`^Bearer (ff[rd]?_[A-Za-z0-9_-]{43})$`)

// ReportToken is the kind of token that can hand in reports and nothing else.
const ReportToken = "reports"

// NewReportToken makes a token that can only hand in reports of scanners.
func NewReportToken(name, by string, length time.Duration) (secret string, t Token) {
	_, t = NewToken(name, by, length)
	secret = "ffr_" + random(32)
	t.Hash, t.Kind = tokenHash(secret), ReportToken
	return secret, t
}

// DecisionToken is the kind of token that reads, and saves and revokes decisions about vulnerabilities.
const DecisionToken = "decisions"

// NewDecisionToken makes a token that can also decide.
func NewDecisionToken(name, by string, length time.Duration) (secret string, t Token) {
	_, t = NewToken(name, by, length)
	secret = "ffd_" + random(32)
	t.Hash, t.Kind = tokenHash(secret), DecisionToken
	return secret, t
}

// CalendarToken is the kind of token that fetches the calendar of deadlines and can do nothing else. A calendar program
// cannot send a header, so it stands in the address, and only there.
const CalendarToken = "calendar"

var calendarSecret = regexp.MustCompile(`^ffc_[A-Za-z0-9_-]{43}$`)

// NewCalendarToken makes a token for the calendar of one owner team, or of all with an empty team.
func NewCalendarToken(name, by, team string, length time.Duration) (secret string, t Token) {
	_, t = NewToken(name, by, length)
	secret = "ffc_" + random(32)
	t.Hash, t.Kind, t.Team = tokenHash(secret), CalendarToken, team
	return secret, t
}

// calendarUser is who fetches the calendar. No session and no other token counts, and no error repeats the address.
func (a *Auth) calendarUser(r *http.Request) (*User, error) {
	wrong := &Error{http.StatusUnauthorized, "This address needs the token of a calendar"}
	secret := r.URL.Query().Get("token")
	if a.noTokens || !calendarSecret.MatchString(secret) {
		return nil, wrong
	}
	t, err := a.validToken(r.Context(), tokenHash(secret))
	if err != nil {
		return nil, err
	}
	if t.Kind != CalendarToken {
		return nil, wrong
	}
	if now := a.now(); t.Used == nil || !later(*t.Used, now.Add(-time.Hour)) {
		if err := a.db.UseToken(r.Context(), t.Hash, timestamp(now)); err != nil {
			return nil, err
		}
	}
	return &User{Name: "API token " + t.Name, Actor: t.actor(), Groups: []string{}, Team: t.Team, token: t.Hash}, nil
}

// NewToken makes an API token. The secret is shown once and not kept.
func NewToken(name, by string, length time.Duration) (secret string, t Token) {
	now := time.Now()
	secret = "ff_" + random(32)
	return secret, Token{Hash: tokenHash(secret), Name: name, By: by, Created: timestamp(now), Expires: timestamp(now.Add(length))}
}

func tokenHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

// tokenUser lets a script with an API token read data and never change anything, hand in reports and nothing else, or read
// and decide.
func (a *Auth) tokenUser(r *http.Request, what Ask, secret string) (*User, error) {
	now := a.now()
	t, err := a.validToken(r.Context(), tokenHash(secret))
	if err != nil {
		return nil, err
	}
	reports, decides, refused := t.Kind == ReportToken, t.Kind == DecisionToken, ""
	switch {
	case t.Kind == CalendarToken: // whatever its secret looks like: its place is the address of the calendar
		refused = "This token can only fetch the calendar"
	case reports && !what.Reports:
		refused = "This API token can only upload reports"
	case decides && !what.Data && !what.Decides:
		refused = "This API token can read data and decide about vulnerabilities, and nothing else"
	case !reports && !decides && !what.Data:
		refused = "This API token can only read data"
	}
	if refused != "" {
		return nil, &tokenError{&Error{http.StatusForbidden, refused}, t.actor()}
	}
	// Remember the last use, at most once an hour.
	if t.Used == nil || !later(*t.Used, now.Add(-time.Hour)) {
		used := timestamp(now)
		if err := a.db.UseToken(r.Context(), t.Hash, used); err != nil {
			return nil, err
		}
	}
	u := &User{Name: "API token " + t.Name, Actor: t.actor(), Groups: []string{}, Reports: reports, token: t.Hash}
	if decides {
		// What it saves says who stands behind it, so that nobody takes it for a person.
		u.Name, u.Decides, u.Maker = u.Name+" (made by "+t.By+")", true, t.Actor
	}
	return u, nil
}

// validToken returns a token that works now.
func (a *Auth) validToken(ctx context.Context, hash string) (*Token, error) {
	t, err := a.db.Token(ctx, hash)
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, unknownToken
	}
	if err := a.works(ctx, t); err != nil {
		return nil, &tokenError{err, t.actor()}
	}
	return t, nil
}

var unknownToken = &Error{http.StatusUnauthorized, "This API token is unknown or has expired"}

// works says why a token does not work now.
func (a *Auth) works(ctx context.Context, t *Token) error {
	// One without a maker could not end with an account.
	if t.Actor == "" || !later(t.Expires, a.now()) {
		return unknownToken
	}
	if name, local := strings.CutPrefix(t.Actor, "local:"); local {
		if a.cfg != nil && !a.cfg.Local {
			return &Error{http.StatusUnauthorized, "This API token has ended: FlawForge accounts are switched off, and one of them made it"}
		}
		maker, err := a.db.User(ctx, name)
		if err != nil {
			return err
		}
		if !maker.Backs(t.Created) {
			return &Error{http.StatusUnauthorized, "This API token has ended: the account that made it is no administrator any more"}
		}
	} else {
		if a.cfg != nil && !a.cfg.SSO {
			return &Error{http.StatusUnauthorized, "This API token has ended: single sign-on is switched off, and somebody who signed in with it made it"}
		}
		role, err := a.db.RoleOf(ctx, t.Actor)
		if err != nil {
			return err
		}
		if role != "" && role != "admin" {
			return &Error{http.StatusUnauthorized, "This API token has ended: the person who made it is no administrator any more"}
		}
		if a.cfg != nil { // the demo has no single sign-on
			return a.makerSignedIn(ctx, t)
		}
	}
	return nil
}

func (t *Token) actor() string { return "token:" + t.Name }

// tokenError is an error about a token that is known.
type tokenError struct {
	error
	actor string
}

func (e *tokenError) Unwrap() error { return e.error }

// TokenOf names the token that was refused, for the log, or nothing.
func TokenOf(err error) string {
	if e, ok := errors.AsType[*tokenError](err); ok {
		return e.actor
	}
	return ""
}

// makerSignedIn refuses a token when the person from single sign-on who made it has not signed in for too long.
func (a *Auth) makerSignedIn(ctx context.Context, t *Token) error {
	last, err := a.db.LastSignIn(ctx, t.Actor)
	if err != nil {
		return err
	}
	made, now := t.Created, a.now()
	if a.cfg.Suspends(last, made).After(now) {
		return nil
	}
	since := cmp.Or(last, made)
	if at, err := time.Parse(time.RFC3339, since); err == nil {
		since = at.UTC().Format("2 January 2006")
	}
	// A script can ask every few seconds, and any replica can answer it.
	first, err := a.db.UseOnce(ctx, "suspended:"+t.Hash+":"+now.UTC().Format(time.DateOnly), 24*time.Hour)
	if err != nil {
		return err
	}
	if first {
		slog.Warn("An API token is suspended: the person who made it has not signed in for too long. It works again after the next sign-in of this person as an administrator.", "token", t.Name, "maker", t.By, "since", since, "days", a.cfg.TokenMakerDays)
	}
	return &Error{http.StatusUnauthorized, "This API token is suspended: the person who made it has not signed in since " + since + ". It works again when this person signs in as an administrator"}
}

// Suspends is when a token that somebody from single sign-on made stops to work, unless this person signs in again before.
// FlawForge hears of these people only at a sign-in, so what it knows counts for a limited time. Where no sign-in is
// kept, that time begins on the day on which the token was made.
func (c *Config) Suspends(lastSignIn, made string) time.Time {
	from, err := time.Parse(time.RFC3339, cmp.Or(lastSignIn, made))
	if err != nil {
		return time.Time{} // long ago: what cannot be read does not count as a sign-in
	}
	return from.Add(time.Duration(c.TokenMakerDays) * 24 * time.Hour)
}
