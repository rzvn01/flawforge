package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/person"
)

// Store is what this package needs from the database. A missing or expired record is nil without an error.
type Store interface {
	Sessions
	Accounts
	Tokens
	Rights
}

// Rights keeps the role and the last sign-in of people from the provider: their API tokens depend on both.
type Rights interface {
	// SignedInAs hears of every single sign-on, before it counts. The role is NoRole when the person has none any more.
	SignedInAs(ctx context.Context, u *User, role string) error
	// RoleOf is the role at the last sign-in, or empty when it is not known.
	RoleOf(ctx context.Context, actor string) (string, error)
	// LastSignIn is when the person signed in last, or empty when that is not known.
	LastSignIn(ctx context.Context, actor string) (string, error)
}

// NoRole stands for somebody whom the provider lets in, but who has no role here.
const NoRole = "none"

// Sessions keeps signed-in people. IDs arrive as they are in the cookie: the store keeps
// only their SHA-256, in hexadecimal.
type Sessions interface {
	Session(ctx context.Context, id string) (json.RawMessage, error)
	// TakeSession deletes a session and returns it, in one step: of several callers only one gets it.
	TakeSession(ctx context.Context, id string) (json.RawMessage, error)
	SaveSession(ctx context.Context, id string, session any, length time.Duration) error
	// ChangeSession is SaveSession for a session that is still there. It returns false when it is not: a sign-out counts.
	ChangeSession(ctx context.Context, id string, session any, length time.Duration) (bool, error)
	// UseOnce notes for some time that something was used. It returns false when it was before.
	UseOnce(ctx context.Context, what string, length time.Duration) (bool, error)
}

// Accounts keeps the local accounts.
type Accounts interface {
	Users(ctx context.Context) ([]Account, error)
	User(ctx context.Context, username string) (*Account, error)
	SaveUser(ctx context.Context, u Account) error
	// ChangeUser changes an account from what is stored now and starts again when it was changed meanwhile, so change
	// may run several times. Nothing is written, and nil returned, when the account is gone or change returns false.
	ChangeUser(ctx context.Context, username string, change func(*Account) bool) (*Account, error)
}

// Tokens keeps the API tokens by the SHA-256 of the token.
type Tokens interface {
	Token(ctx context.Context, hash string) (*Token, error)
	// UseToken notes when a token was used. A deleted one must not come back.
	UseToken(ctx context.Context, hash, at string) error
}

// Session is somebody signed in.
type Session struct {
	User  *User  `json:"user,omitempty"`
	Rules string `json:"rules,omitempty"` // of the provider and the roles that gave the rights, see Config.rules
	Until int64  `json:"until"`           // milliseconds since 1970
}

// readSession takes the answer of the store. A session that cannot be read counts as none, so the person signs in again.
func readSession(text json.RawMessage, err error) (*Session, error) {
	if err != nil || text == nil {
		return nil, err
	}
	s := &Session{}
	if json.Unmarshal(text, s) != nil {
		return nil, nil
	}
	if s.User != nil {
		s.User.Name = person.Name(s.User.Name) // everything that this person saves gets it
	}
	return s, nil
}

func (s *Session) valid(now time.Time) bool { return s != nil && s.Until > now.UnixMilli() }

// Checks is what the answer of the provider is compared with.
type Checks struct {
	State    string `json:"expectedState"`
	Nonce    string `json:"expectedNonce"`
	Verifier string `json:"pkceCodeVerifier"`
	Next     string `json:"next"` // where the person wanted to go
}

// User is who sends a request.
type User struct {
	Name          string   `json:"name"`
	Username      string   `json:"username,omitempty"`
	Mail          string   `json:"mail,omitempty"` // of a single sign-on
	Actor         string   `json:"actor"`
	SignsInAs     string   `json:"-"` // of a single sign-on: the username at the provider
	Local         bool     `json:"local,omitempty"`
	Edit          bool     `json:"edit"`
	Admin         bool     `json:"admin"`
	Groups        []string `json:"groups"`
	TeamReader    bool     `json:"teamReader,omitempty" about:"Sees only the hosts of the teams in groups, as if there were no others."`
	TeamDecides   bool     `json:"teamDecides,omitempty" about:"With teamReader: decides on these hosts, and on no others."`
	GroupsOverage bool     `json:"groupsOverage,omitempty"`
	MustChange    bool     `json:"mustChange,omitempty"`
	Changed       string   `json:"changed,omitempty"`
	Since         string   `json:"-"` // when a local account was made: an earlier one could have the same name
	Reports       bool     `json:"-"` // a script that can hand in reports and nothing else
	Decides       bool     `json:"-"` // a script that reads, and decides about vulnerabilities
	Maker         string   `json:"-"` // of such a script: the account that made its token
	Team          string   `json:"-"` // of the calendar that a token fetches; empty for all
	token         string   // its hash, for a script
	session       string   // of a local account, as a hash
	id            string   // of the session, empty for a script
}

// Script tells whether this is an API token and not a person.
func (u *User) Script() bool { return u.token != "" }

// Account is a local account as it is stored.
type Account struct {
	Username    string   `json:"username"`
	Name        string   `json:"name"`
	Role        string   `json:"role"`
	Groups      []string `json:"groups"`
	Hash        string   `json:"hash"`
	MustChange  bool     `json:"mustChange"`
	Temporary   bool     `json:"temporary,omitempty"` // the password is one of TemporaryPassword
	Created     string   `json:"created"`
	Changed     string   `json:"changed"`               // the password; older sessions end
	Failed      int      `json:"failed,omitempty"`      // of strangers
	LockedUntil string   `json:"lockedUntil,omitempty"` // for strangers, see tries.go
	FailedSince string   `json:"failedSince,omitempty"`
	Tries       []Try    `json:"tries,omitempty"`
	Known       []Place  `json:"known,omitempty"` // the latest first
	LastLogin   string   `json:"lastLogin,omitempty"`
	Disabled    bool     `json:"disabled,omitempty"`
}

// Locked says whether too many wrong passwords keep strangers from the account now.
func (u *Account) Locked(now time.Time) bool { return later(u.LockedUntil, now) }

// Backs tells whether API tokens that the account made at a time still work: it has to be there, as an active administrator.
// A newer account can have the user name of a deleted one.
func (u *Account) Backs(made string) bool {
	at, err := time.Parse(time.RFC3339, made)
	return u != nil && !u.Disabled && u.Role == "admin" && err == nil && !later(u.Created, at)
}

// ShownName is the name of an account for everybody: its own, or else how it signs in, without the domain of a mail
// address in either.
func ShownName(own string, signsInAs ...string) string {
	return person.Name(cmp.Or(strings.TrimSpace(own), cmp.Or(signsInAs...)))
}

func (u *Account) actor() string { return "local:" + u.Username }

func (u *Account) user() *User {
	groups := u.Groups
	if groups == nil {
		groups = []string{}
	}
	return &User{
		Name: ShownName(u.Name, u.Username), Username: u.Username, Actor: u.actor(), Local: true,
		Edit: mayEdit(u.Role), Admin: u.Role == "admin", TeamReader: ofTeams(u.Role), TeamDecides: u.Role == TeamAnalyst, Groups: groups, MustChange: u.MustChange, Changed: u.Changed, Since: u.Created,
	}
}

// Token is an API token as it is stored, under the SHA-256 of the secret.
type Token struct {
	Hash    string  `json:"-"`
	Name    string  `json:"name"`
	By      string  `json:"by"`
	Actor   string  `json:"actor"` // of the one who made it
	Created string  `json:"created"`
	Expires string  `json:"expires"`
	Used    *string `json:"used"`
	Kind    string  `json:"kind,omitempty"` // ReportToken, DecisionToken, or empty for one that reads
	Team    string  `json:"team,omitempty"` // of a CalendarToken; empty for all
}

// TeamReader is the role of somebody who sees only the hosts of the own teams.
const TeamReader = "team-reader"

// TeamAnalyst sees the same as a team reader and decides on these hosts.
const TeamAnalyst = "team-analyst"

func ofTeams(role string) bool { return role == TeamReader || role == TeamAnalyst }

func mayEdit(role string) bool { return role == "analyst" || role == "admin" }

// timestamp is the form in which JavaScript writes a time.
func timestamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// later is false for a time that cannot be read.
func later(stored string, than time.Time) bool {
	t, err := time.Parse(time.RFC3339, stored)
	return err == nil && t.After(than)
}
