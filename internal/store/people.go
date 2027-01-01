package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

// Unknown keeps the JSON fields that this version does not know, so that saving a record does not lose them.
type Unknown map[string]json.RawMessage

// User is a local account.
type User struct {
	Username    string   `json:"username"`
	Name        string   `json:"name"`
	Role        string   `json:"role"`
	Groups      []string `json:"groups"`
	Hash        string   `json:"hash"`
	MustChange  bool     `json:"mustChange"`
	Temporary   bool     `json:"temporary,omitempty"` // the password was made here
	Disabled    bool     `json:"disabled,omitempty"`
	Failed      int      `json:"failed,omitempty"` // wrong passwords of strangers
	LockedUntil string   `json:"lockedUntil,omitempty"`
	FailedSince string   `json:"failedSince,omitempty"`
	Tries       []Try    `json:"tries,omitempty"`
	Known       []Place  `json:"known,omitempty"`
	LastLogin   string   `json:"lastLogin,omitempty"`
	Created     string   `json:"created"`
	Changed     string   `json:"changed"` // the password
	Unknown     Unknown  `json:",embed"`
}

// Try counts the wrong passwords of a sender, and Place is where somebody signed in; see internal/auth/tries.go.
type (
	Try struct {
		From string `json:"from"`
		N    int    `json:"n"`
		At   string `json:"at"`
	}
	Place struct {
		From string `json:"from"`
		At   string `json:"at"`
	}
)

// Token gives a script access: to read, with the kind "reports" to hand in reports, or with "decisions" to read and decide. Hash is the SHA-256 of the
// secret, which is not kept.
type Token struct {
	Hash    string  `json:"-"`
	Name    string  `json:"name"`
	By      string  `json:"by"`
	Actor   string  `json:"actor"` // of the one who made it: the token ends with that account
	Created string  `json:"created"`
	Expires string  `json:"expires"`
	Used    *string `json:"used"`
	Kind    string  `json:"kind,omitempty"`
	Team    string  `json:"team,omitempty"` // of the calendar that a token fetches
	Unknown Unknown `json:",embed"`
}

// View is a page with filters that a person saved under a name.
type View struct {
	Name    string  `json:"name"`
	Page    string  `json:"page"`
	Query   string  `json:"query"`
	Start   bool    `json:"start"`
	Unknown Unknown `json:",embed"`
}

// Look is how the pages look for a person. What is empty is as for everybody.
type Look struct {
	Look     string  `json:"look,omitempty"`
	Mode     string  `json:"mode,omitempty"`
	Density  string  `json:"density,omitempty"`
	Layout   string  `json:"layout,omitempty"`
	Language string  `json:"language,omitempty"`
	Overview string  `json:"overview,omitempty"`
	Unknown  Unknown `json:",embed"`
}

type Comment struct {
	ID    string `json:"id"`
	CVE   string `json:"cve"`
	At    string `json:"at"`
	Actor string `json:"actor"`
	Name  string `json:"name"`
	Text  string `json:"text"`
}

// Ticket was created in another system.
type Ticket struct {
	ID       string   `json:"id"`
	CVE      string   `json:"cve"`
	Pkg      string   `json:"pkg"`
	System   string   `json:"system"`
	Number   string   `json:"number"`
	URL      *string  `json:"url"`
	Team     string   `json:"team"`
	TeamName string   `json:"teamName"`
	Title    string   `json:"title"`
	Hosts    []string `json:"hosts"` // IDs
	Actor    string   `json:"actor"`
	Name     string   `json:"name"`
	At       string   `json:"at"`

	// A ticket for a step of the patch plan has no CVE. Update is the package of the step, CVEs what it removes, and On has
	// for each host the places in CVEs that count there.
	Update string   `json:"update,omitempty"`
	CVEs   []string `json:"cves,omitempty"`
	On     [][]int  `json:"on,omitempty"`

	Desk   string `json:"desk,omitempty"`   // the ID of the connection to the ticket system
	Ref    string `json:"ref,omitempty"`    // what the system finds it by
	State  string `json:"state,omitempty"`  // one of TicketOpen and so on, or empty when the system cannot be read
	Word   string `json:"word,omitempty"`   // what the system calls the state
	Read   string `json:"read,omitempty"`   // when the state was read
	Proven string `json:"proven,omitempty"` // yes: every finding is proven to be fixed. no: they are only not there any more
	Told   string `json:"told,omitempty"`   // when the comment about that was sent
	Taken  bool   `json:"taken,omitempty"`  // it was there already when somebody asked for it, and FlawForge did not know it
}

// The states of a ticket.
const (
	TicketOpen   = "open"
	TicketClosed = "closed"
	TicketGone   = "gone"   // deleted, or out of sight
	TicketUnsure = "unsure" // there was no answer when it was made, so FlawForge looks for it
	TicketLost   = "lost"   // it was looked for and is not there
)

// Made tells whether the ticket is known to be there. One is noted before its system is asked.
func (t *Ticket) Made() bool { return t.State != TicketUnsure && t.State != TicketLost }

// Findings calls each for every finding of a ticket, with the place of its host.
func (t *Ticket) Findings(each func(host int, cve string)) {
	for n := range t.Hosts {
		if t.CVE != "" {
			each(n, t.CVE)
			continue
		}
		if n < len(t.On) {
			for _, i := range t.On[n] {
				if i >= 0 && i < len(t.CVEs) {
					each(n, t.CVEs[i])
				}
			}
		}
	}
}

func (s *Store) Users(ctx context.Context) ([]User, error) {
	return payloads[User](ctx, s, "SELECT payload FROM triage_users ORDER BY username")
}

// User returns nil for an unknown name.
func (s *Store) User(ctx context.Context, username string) (*User, error) {
	return payload[User](ctx, s, "SELECT payload FROM triage_users WHERE username=$1", username)
}

// SaveUser creates or replaces an account. To change one, use ChangeUser.
func (s *Store) SaveUser(ctx context.Context, u User) error {
	if u.Groups == nil {
		u.Groups = []string{}
	}
	return s.put(ctx, "INSERT INTO triage_users(username,payload) VALUES ($1,$2) ON CONFLICT(username) DO UPDATE SET payload=excluded.payload", u, u.Username)
}

// ChangeUser changes an account from what is stored now and returns the saved record. It returns nil when the account
// does not exist or change returns false. When somebody else saves in between, change runs again on the new record:
// checking a password takes a while, and an account disabled or deleted meanwhile must stay that way.
func (s *Store) ChangeUser(ctx context.Context, username string, change func(*User) bool) (*User, error) {
	return s.ChangeUserWith(ctx, username, func(u *User) (*Record, bool) { return nil, change(u) })
}

// ChangeUserWith is ChangeUser with a record of the change, which can be nil.
func (s *Store) ChangeUserWith(ctx context.Context, username string, change func(*User) (*Record, bool)) (*User, error) {
	for range 20 {
		rows, err := texts(ctx, s, "SELECT payload FROM triage_users WHERE username=$1", username)
		if err != nil || len(rows) == 0 {
			return nil, err
		}
		var u User
		if err := unpack(rows[0], &u); err != nil {
			return nil, err
		}
		r, ok := change(&u)
		if !ok {
			return nil, nil
		}
		text, err := pack(u)
		if err != nil {
			return nil, err
		}
		saved := false
		if err := s.within(ctx, func(s *Store) error {
			n, err := s.affected(ctx, "UPDATE triage_users SET payload=$1 WHERE username=$2 AND payload=$3", text, username, rows[0])
			if saved = n == 1; err != nil || !saved {
				return err
			}
			return s.addRecord(ctx, r)
		}); err != nil {
			return nil, err
		}
		if saved {
			return &u, nil
		}
	}
	return nil, conflict("The account is being changed elsewhere. Try again.")
}

// ErrLastAdmin says that nobody would be left who can manage the accounts.
var ErrLastAdmin = errors.New("no active administrator would be left")

// KeepAdmin does work, or nothing and ErrLastAdmin when no active administrator would be left after it. Two of them can
// remove each other at the same moment, so the accounts are locked while they are counted. Work must use the store it gets.
func (s *Store) KeepAdmin(ctx context.Context, work func(*Store) error) error {
	query := "SELECT payload FROM triage_users ORDER BY username"
	if s.pool != nil {
		query += " FOR UPDATE"
	}
	return s.within(ctx, func(s *Store) error {
		active := func() (n int, err error) {
			all, err := payloads[User](ctx, s, query)
			for _, u := range all {
				if u.Role == "admin" && !u.Disabled {
					n++
				}
			}
			return n, err
		}
		before, err := active()
		if err != nil {
			return err
		}
		if err := work(s); err != nil || before == 0 {
			return err
		}
		if left, err := active(); err != nil || left > 0 {
			return err
		}
		return ErrLastAdmin
	})
}

// DeleteUser removes an account with its saved views and its look, which nobody else can see. What it said and decided stays.
func (s *Store) DeleteUser(ctx context.Context, username, owner string, r *Record) error {
	return s.within(ctx, func(s *Store) error {
		if _, err := s.remove(ctx, r, "DELETE FROM triage_users WHERE username=$1", username); err != nil {
			return err
		}
		return s.forgetOwn(ctx, owner)
	})
}

// AddUser creates an account. A request that was on its way while an earlier account of this name was deleted can have
// left a view behind.
func (s *Store) AddUser(ctx context.Context, u User, owner string, r *Record) error {
	return s.within(ctx, func(s *Store) error {
		return cmp.Or(s.forgetOwn(ctx, owner), s.SaveUser(ctx, u), s.addRecord(ctx, r))
	})
}

func (s *Store) forgetOwn(ctx context.Context, owner string) error {
	return errors.Join(s.exec(ctx, "DELETE FROM triage_views WHERE owner=$1", owner), s.exec(ctx, "DELETE FROM triage_looks WHERE owner=$1", owner))
}

func (s *Store) Tokens(ctx context.Context) ([]Token, error) {
	return s.tokens(ctx, "")
}

func (s *Store) tokens(ctx context.Context, where string, args ...any) ([]Token, error) {
	type row struct{ hash, payload string }
	rows, err := list(ctx, s, "SELECT hash, payload FROM triage_tokens"+where, func(r *row) []any { return []any{&r.hash, &r.payload} }, args...)
	if err != nil {
		return nil, err
	}
	out := make([]Token, len(rows))
	for i, r := range rows {
		if err := unpack(r.payload, &out[i]); err != nil {
			return nil, err
		}
		out[i].Hash = r.hash
	}
	return out, nil
}

// Token returns nil for an unknown hash.
func (s *Store) Token(ctx context.Context, hash string) (*Token, error) {
	all, err := s.tokens(ctx, " WHERE hash=$1", hash)
	if err != nil || len(all) == 0 {
		return nil, err
	}
	return &all[0], nil
}

func (s *Store) SaveToken(ctx context.Context, t Token) error {
	return s.put(ctx, "INSERT INTO triage_tokens(hash,payload) VALUES ($1,$2) ON CONFLICT(hash) DO UPDATE SET payload=excluded.payload", t, t.Hash)
}

// UseToken notes when a token was used, and changes nothing else of it. A deleted one does not come back.
func (s *Store) UseToken(ctx context.Context, hash, at string) error {
	return s.within(ctx, func(s *Store) error {
		t, err := s.Token(ctx, hash)
		if err != nil || t == nil {
			return err
		}
		t.Used = &at
		return s.put(ctx, "UPDATE triage_tokens SET payload=$2 WHERE hash=$1", t, hash)
	})
}

// AddToken saves a new token with the record of who made it.
func (s *Store) AddToken(ctx context.Context, t Token, r *Record) error {
	return s.within(ctx, func(s *Store) error { return cmp.Or(s.SaveToken(ctx, t), s.addRecord(ctx, r)) })
}

func (s *Store) DeleteToken(ctx context.Context, hash string, r *Record) error {
	_, err := s.remove(ctx, r, "DELETE FROM triage_tokens WHERE hash=$1", hash)
	return err
}

func (s *Store) Views(ctx context.Context, owner string) ([]View, error) {
	return payloads[View](ctx, s, "SELECT payload FROM triage_views WHERE owner=$1 ORDER BY name", owner)
}

func (s *Store) SaveView(ctx context.Context, owner string, v View) error {
	return s.put(ctx, "INSERT INTO triage_views(owner,name,payload) VALUES ($1,$2,$3) ON CONFLICT(owner,name) DO UPDATE SET payload=excluded.payload", v, owner, v.Name)
}

func (s *Store) DeleteView(ctx context.Context, owner, name string) error {
	return s.exec(ctx, "DELETE FROM triage_views WHERE owner=$1 AND name=$2", owner, name)
}

// Look returns nil for a person who chose nothing.
func (s *Store) Look(ctx context.Context, owner string) (*Look, error) {
	return payload[Look](ctx, s, "SELECT payload FROM triage_looks WHERE owner=$1", owner)
}

func (s *Store) SaveLook(ctx context.Context, owner string, l Look) error {
	return s.put(ctx, "INSERT INTO triage_looks(owner,payload) VALUES ($1,$2) ON CONFLICT(owner) DO UPDATE SET payload=excluded.payload", l, owner)
}

// Comments returns the discussion of a CVE, the oldest first.
func (s *Store) Comments(ctx context.Context, cve string) ([]Comment, error) {
	return payloads[Comment](ctx, s, "SELECT payload FROM triage_comments WHERE cve=$1 ORDER BY at", cve)
}

func (s *Store) AddComment(ctx context.Context, c Comment) error {
	return s.put(ctx, "INSERT INTO triage_comments(id,cve,at,payload) VALUES ($1,$2,$3,$4)", c, c.ID, c.CVE, c.At)
}

// DeleteComment forgets the text for good. It returns false when somebody else was faster.
func (s *Store) DeleteComment(ctx context.Context, id string, r *Record) (bool, error) {
	return s.remove(ctx, r, "DELETE FROM triage_comments WHERE id=$1", id)
}

// Tickets gives all tickets to each, the newest first. One can name thousands of hosts, so only one is in memory at a
// time. Each must not use the database.
func (s *Store) Tickets(ctx context.Context, each func(Ticket)) error {
	return s.eachTicket(ctx, each, "SELECT payload FROM triage_tickets ORDER BY at DESC")
}

// TicketsOf is Tickets for one CVE. Those for a step of the patch plan have an empty one in the table.
func (s *Store) TicketsOf(ctx context.Context, cve string, each func(Ticket)) error {
	return s.eachTicket(ctx, func(t Ticket) {
		if t.CVE == cve || slices.Contains(t.CVEs, cve) {
			each(t)
		}
	}, "SELECT payload FROM triage_tickets WHERE cve IN ($1,'') ORDER BY at DESC", cve)
}

func (s *Store) eachTicket(ctx context.Context, each func(Ticket), query string, args ...any) error {
	return step(ctx, func(ctx context.Context) error { return s.readTickets(ctx, each, query, args...) })
}

func (s *Store) readTickets(ctx context.Context, each func(Ticket), query string, args ...any) error {
	rows, err := s.run().QueryContext(ctx, query, withoutZeros(args)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var text string
		var t Ticket
		if err := rows.Scan(&text); err != nil {
			return err
		}
		if err := unpack(text, &t); err != nil {
			return err
		}
		each(t)
	}
	return rows.Err()
}

// Ticket returns nil for an unknown ID.
func (s *Store) Ticket(ctx context.Context, id string) (*Ticket, error) {
	return payload[Ticket](ctx, s, "SELECT payload FROM triage_tickets WHERE id=$1", id)
}

func (s *Store) AddTicket(ctx context.Context, t Ticket) error {
	return s.put(ctx, "INSERT INTO triage_tickets(id,cve,at,payload) VALUES ($1,$2,$3,$4)", t, t.ID, t.CVE, t.At)
}

// DropTicket forgets a ticket that was never made.
func (s *Store) DropTicket(ctx context.Context, id string) error {
	return s.exec(ctx, "DELETE FROM triage_tickets WHERE id=$1", id)
}

// ChangeTicket changes a ticket from what is stored now. It does nothing when the ticket is not there or change returns
// false.
func (s *Store) ChangeTicket(ctx context.Context, id string, change func(*Ticket) bool) error {
	for range 20 {
		rows, err := texts(ctx, s, "SELECT payload FROM triage_tickets WHERE id=$1", id)
		if err != nil || len(rows) == 0 {
			return err
		}
		var t Ticket
		if err := unpack(rows[0], &t); err != nil {
			return err
		}
		if !change(&t) {
			return nil
		}
		text, err := pack(t)
		if err != nil {
			return err
		}
		if n, err := s.affected(ctx, "UPDATE triage_tickets SET payload=$1 WHERE id=$2 AND payload=$3", text, id, rows[0]); err != nil || n == 1 {
			return err
		}
	}
	return errors.New("the ticket changes all the time")
}

// The table holds only the hash of a session key, so that reading it does not let anybody sign in.
func digest(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// SaveSession keeps a session for the given time. Sessions need PostgreSQL.
func (s *Store) SaveSession(ctx context.Context, key string, session any, lifetime time.Duration) error {
	return s.put(ctx, "INSERT INTO triage_sessions VALUES ($1,now()+$2*interval '1 second',$3) ON CONFLICT (sid) DO UPDATE SET expires=excluded.expires, payload=excluded.payload", session, digest(key), lifetime.Seconds())
}

// ChangeSession saves a session only if it still exists: one that ended must not come back.
func (s *Store) ChangeSession(ctx context.Context, key string, session any, lifetime time.Duration) (bool, error) {
	text, err := pack(session)
	if err != nil {
		return false, err
	}
	n, err := s.affected(ctx, "UPDATE triage_sessions SET expires=now()+$2*interval '1 second', payload=$3 WHERE sid=$1", digest(key), lifetime.Seconds(), text)
	return n == 1, err
}

// UseOnce notes for some time that something was used, among the sessions, and returns false when it was before.
func (s *Store) UseOnce(ctx context.Context, what string, lifetime time.Duration) (bool, error) {
	n, err := s.affected(ctx, "INSERT INTO triage_sessions VALUES ($1,now()+$2*interval '1 second','{}') ON CONFLICT (sid) DO NOTHING", digest(what), lifetime.Seconds())
	return n == 1, err
}

// Session returns nil for an unknown or expired key.
func (s *Store) Session(ctx context.Context, key string) (json.RawMessage, error) {
	return s.session(ctx, "SELECT payload FROM triage_sessions WHERE sid=$1 AND expires>now()", key)
}

// TakeSession returns a session and deletes it, so that only one request gets it.
func (s *Store) TakeSession(ctx context.Context, key string) (json.RawMessage, error) {
	return s.session(ctx, "DELETE FROM triage_sessions WHERE sid=$1 AND expires>now() RETURNING payload", key)
}

func (s *Store) session(ctx context.Context, query, key string) (json.RawMessage, error) {
	if key == "" {
		return nil, nil
	}
	rows, err := texts(ctx, s, query, digest(key))
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return json.RawMessage(rows[0]), nil
}

func (s *Store) CleanSessions(ctx context.Context) error {
	return s.exec(ctx, "DELETE FROM triage_sessions WHERE expires<=now()")
}
