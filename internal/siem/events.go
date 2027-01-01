// Package siem sends every change that the history and the audit trail have to a SIEM. It reads them afterwards: nothing
// that records a change calls it. What it sends it notes in the database, so that nothing goes twice. When the server
// stops between an answer of the target and that note, one batch goes again, with the same ids.
package siem

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Event is one change.
type Event = map[string]any

const (
	claimName = "events:round"
	stateName = "events:state"
	// Keep is how long something waits for a target that is away.
	Keep      = 7 * 24 * time.Hour
	keepFixes = 30 * 24 * time.Hour
	perSource = 500
	rounds    = 20 // batches of one call
	// The times of the history are compared as text, so this is their beginning without fraction and zone.
	layout = "2006-01-02T15:04:05"
	endOf  = "9999"
)

// State is how far the sending is. All replicas share it.
type State struct {
	Since   time.Time `json:"since"` // nothing from before it was turned on is sent
	From    string    `json:"from"`  // nothing older than this is looked at any more
	Salt    string    `json:"salt"`  // of the references to hosts and of the ids
	Dropped int       `json:"dropped,omitempty"`
	Failed  int       `json:"failed,omitempty"` // tries in a row
	Retry   time.Time `json:"retry,omitzero"`
	Problem string    `json:"problem,omitempty"`
	Sent    time.Time `json:"sent,omitzero"` // the last time the target took something
}

// Sender sends the changes of one installation.
type Sender struct {
	Store  *store.Store
	Target *Target
	Names  bool // host names and free texts leave
	// Rules are the changes of the settings.
	Rules func(context.Context) ([]app.RuleChange, error)
	Log   func(message string, args ...any)

	now func() time.Time
}

// State returns how far the sending is, the zero State before the first round.
func (s *Sender) State(ctx context.Context) (st State, err error) {
	_, err = s.Store.LoadBlob(ctx, stateName, &st)
	return st, err
}

type entry struct {
	sent  store.Sent
	body  Event
	taken string // the key of a fix that this takes back
}

// Round sends what is new. Only one replica at a time does it.
func (s *Sender) Round(ctx context.Context) error {
	if s.now == nil {
		s.now = time.Now
	}
	claim, err := s.Store.ClaimBlob(ctx, claimName, 5*time.Minute, time.Time{})
	if claim == nil || err != nil {
		return err
	}
	err = s.round(ctx, claim)
	if free := s.Store.ReleaseBlob(context.WithoutCancel(ctx), claim); err == nil {
		err = free
	}
	return err
}

func (s *Sender) save(ctx context.Context, claim *store.Claim, st *State, rows []store.Sent, taken []string) error {
	return s.Store.Holding(ctx, claim, func(db *store.Store) error {
		if err := db.MarkSent(ctx, rows, taken); err != nil {
			return err
		}
		return db.SaveBlob(ctx, stateName, st)
	})
}

func (s *Sender) round(ctx context.Context, claim *store.Claim) error {
	st, err := s.State(ctx)
	if err != nil {
		return err
	}
	if err := s.Store.Sync(ctx); err != nil {
		return err
	}
	now := s.now().UTC()
	if st.Since.IsZero() {
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return err
		}
		st = State{Since: now, From: now.Format(layout + ".000000"), Salt: hex.EncodeToString(salt)}
		// What has only a day can be from today and before now. It counts as sent.
		old, err := s.Store.UnsentOfDays(ctx, st.From[:10], endOf, 1<<30)
		if err != nil {
			return err
		}
		rows := make([]store.Sent, len(old))
		for i, u := range old {
			rows[i] = store.Sent{Key: u.Key, At: u.At}
		}
		return s.save(ctx, claim, &st, rows, nil)
	}
	if cut := now.Add(-Keep).Format(layout); cut > st.From {
		// Only what a target that was away did not take is left there.
		late, _, err := s.collect(ctx, &st, st.From, cut, 1<<30)
		if err != nil {
			return err
		}
		st.From = cut
		if len(late) > 0 {
			st.Dropped += len(late)
			s.Log("Events for the SIEM were left out: they waited longer than 7 days", "left_out", len(late), "all", st.Dropped)
		}
		if err := s.save(ctx, claim, &st, nil, nil); err != nil {
			return err
		}
		if err := s.Store.PruneSent(ctx, cut[:10], now.Add(-keepFixes).Format(layout)); err != nil {
			return err
		}
	}
	if now.Before(st.Retry) {
		return nil
	}
	for range rounds {
		batch, more, err := s.collect(ctx, &st, st.From, endOf, perSource)
		if err != nil || len(batch) == 0 {
			return err
		}
		if err := s.Store.RenewBlob(ctx, claim); err != nil {
			return err
		}
		events := make([]Event, len(batch))
		var rows []store.Sent
		var taken []string
		for i, e := range batch {
			events[i] = e.body
			rows = append(rows, e.sent)
			if e.taken != "" {
				taken = append(taken, e.taken)
			}
		}
		if failed := s.Target.Send(ctx, events); failed != nil {
			st.Failed++
			st.Retry = now.Add(min(time.Minute<<min(st.Failed-1, 6), time.Hour))
			st.Problem = failed.Error()
			s.Log("Events could not be sent to the SIEM", "problem", st.Problem, "next_try", st.Retry.Format(time.RFC3339))
			return s.save(ctx, claim, &st, nil, nil)
		}
		st.Failed, st.Retry, st.Problem, st.Sent = 0, time.Time{}, "", now
		// The target has them, also when the server stops now.
		if err := s.save(context.WithoutCancel(ctx), claim, &st, rows, taken); err != nil {
			return err
		}
		if !more {
			return nil
		}
	}
	return nil
}

// id is the same each time the same change is sent. The salt is in it: a key has the ID of its host, which is made of
// the name, and without the salt whoever gets the events could try names until one gives the id.
func (st *State) id(key string) string {
	mac := hmac.New(sha256.New, []byte(st.Salt))
	mac.Write([]byte("id|" + key))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// host is what leaves about a host. IDs of hosts from reports are made of their names, so without names everything but
// the number of a Wazuh agent goes out as a reference that nobody can turn back into a name.
func (s *Sender) host(st *State, hostID string) string {
	if s.Names || hostID == "" || strings.Trim(hostID, "0123456789") == "" {
		return hostID
	}
	mac := hmac.New(sha256.New, []byte(st.Salt))
	mac.Write([]byte(hostID))
	return "ref-" + hex.EncodeToString(mac.Sum(nil)[:10])
}

func put(e Event, field, value string) {
	if value != "" {
		e[field] = value
	}
}

// private adds what can name a host: only with Names.
func (s *Sender) private(e Event, fields ...string) {
	if !s.Names {
		return
	}
	for i := 0; i < len(fields); i += 2 {
		put(e, fields[i], fields[i+1])
	}
}

func level(n int) string {
	if n < 0 || n >= len(triage.Levels) {
		return ""
	}
	return string(triage.Levels[n])
}

func newEntry(st *State, key, at, kind string) entry {
	return entry{sent: store.Sent{Key: key, At: at}, body: Event{"id": st.id(key), "time": at, "type": kind}}
}

// collect reads what was not sent yet, the oldest first. More tells that one of the sources has more than the limit.
func (s *Sender) collect(ctx context.Context, st *State, from, to string, limit int) (out []entry, more bool, err error) {
	changes, err := s.Store.UnsentChanges(ctx, from, to, limit)
	if err != nil {
		return nil, false, err
	}
	days, err := s.Store.UnsentOfDays(ctx, from[:10], to[:min(10, len(to))], limit)
	if err != nil {
		return nil, false, err
	}
	fresh, err := s.Store.UnsentNew(ctx, from, to, limit)
	if err != nil {
		return nil, false, err
	}
	others, err := s.Store.UnsentEntries(ctx, from, to, limit)
	if err != nil {
		return nil, false, err
	}
	more = len(changes) >= limit || len(fresh) >= limit || len(days) >= limit || len(others) >= limit
	for _, u := range slices.Concat(changes, fresh, days) {
		out = append(out, s.finding(st, u))
	}
	for _, u := range others {
		e, err := s.entry(st, u)
		if err != nil {
			return nil, false, err
		}
		out = append(out, e)
	}

	decided, err := s.decisions(ctx, st, from, to)
	if err != nil {
		return nil, false, err
	}
	keys := make([]string, len(decided))
	for i := range decided {
		keys[i] = decided[i].sent.Key
	}
	had, err := s.Store.SentAlready(ctx, keys)
	if err != nil {
		return nil, false, err
	}
	decided = slices.DeleteFunc(decided, func(e entry) bool { return had[e.sent.Key] })
	if len(decided) > limit {
		slices.SortStableFunc(decided, func(a, b entry) int { return cmp.Compare(a.sent.At, b.sent.At) })
		decided, more = decided[:limit], true
	}
	out = append(out, decided...)

	if to == endOf { // a withdrawn fix is never left out
		gone, err := s.Store.Withdrawn(ctx, limit)
		if err != nil {
			return nil, false, err
		}
		more = more || len(gone) >= limit
		for _, x := range gone {
			e := newEntry(st, "withdrawn|"+x.Key, s.now().UTC().Format(time.RFC3339), "finding-fix-withdrawn")
			e.body["cve"], e.body["host"], e.body["day"], e.body["fix"] = x.CVE, s.host(st, x.Host), x.Day, st.id(x.Key)
			e.taken = x.Key
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b entry) int { return cmp.Compare(a.sent.At, b.sent.At) })
	return out, more, nil
}

func (s *Sender) finding(st *State, u store.Unsent) entry {
	c := u.Change
	e := newEntry(st, u.Key, u.At, "finding-"+u.Type)
	if u.Type == store.Fixed {
		e.sent.CVE, e.sent.Host, e.sent.Day = c.CVE, c.Host, c.Day
		if c.Proof != nil {
			proof := Event{"by": c.Proof.By}
			s.private(proof, "words", c.Proof.String())
			e.body["proof"] = proof
		}
	}
	b := e.body
	b["cve"], b["host"], b["day"] = c.CVE, s.host(st, c.Host), c.Day
	put(b, "severity", level(c.Severity))
	put(b, "package", c.Pkg)
	put(b, "scanner", c.By)
	put(b, "why", c.Why)
	s.private(b, "hostName", c.Name, "group", c.Group)
	return e
}

// entry is about what people did, a report or a ticket.
func (s *Sender) entry(st *State, u store.Unsent) (entry, error) {
	switch u.Type {
	case "record":
		var r store.Record
		if err := u.Read(&r); err != nil {
			return entry{}, err
		}
		e := newEntry(st, u.Key, u.At, r.Kind)
		put(e.body, "actor", r.Actor)
		put(e.body, "cve", r.CVE)
		s.private(e.body, "actorName", r.Name, "subject", r.Subject, "note", r.Note)
		return e, nil
	case "report":
		var r store.Taken
		if err := u.Read(&r); err != nil {
			return entry{}, err
		}
		e := newEntry(st, u.Key, u.At, "report-changed-findings")
		put(e.body, "actor", r.Actor)
		put(e.body, "scanner", r.Scanner)
		put(e.body, "why", r.Why)
		e.body["host"] = s.host(st, u.Host)
		e.body["opened"], e.body["gone"], e.body["goneWithoutProof"] = r.New, r.Gone, r.Left
		s.private(e.body, "actorName", r.Name, "hostName", r.Asset)
		return e, nil
	}
	var t store.Ticket
	if err := u.Read(&t); err != nil {
		return entry{}, err
	}
	e := newEntry(st, u.Key, u.At, "ticket-created")
	put(e.body, "actor", t.Actor)
	put(e.body, "cve", t.CVE)
	put(e.body, "system", t.System)
	s.private(e.body, "actorName", t.Name, "number", t.Number, "title", t.Title, "team", t.TeamName)
	return e, nil
}

// decisions are the entries about decisions and settings since a time. They are in memory or few.
func (s *Sender) decisions(ctx context.Context, st *State, from, to string) (out []entry, err error) {
	within := func(at string) bool { return at >= from && at < to }
	events := s.Store.Events()
	var history []*triage.Event
	for i := range events {
		history = append(history, &events[i])
	}
	approved, over := map[string]bool{}, map[string]bool{}
	for _, e := range history {
		if e.Approves != "" {
			approved[e.Approves] = true
		}
	}
	for _, e := range history {
		if e.Revokes != "" {
			over[e.Revokes] = true
		}
		if e.Replaces != "" && (!e.Waiting || approved[e.ID]) {
			over[e.Replaces] = true
		}
	}
	now := s.now().UTC()
	begin, err := time.Parse(layout, from)
	if err != nil {
		return nil, err
	}
	for _, d := range history {
		kind := "decision"
		switch {
		case d.Approves != "":
			kind = "decision-approved"
		case d.Rejected:
			kind = "decision-rejected"
		case d.Revokes != "":
			kind = "decision-revoked"
		case d.Replaces != "":
			kind = "decision-edited"
		}
		if within(d.At) {
			e := newEntry(st, "decision|"+d.ID, d.At, kind)
			s.decision(st, e.body, d)
			out = append(out, e)
		}
		// Its end date has passed, and nothing else had ended it.
		if d.Revokes != "" || d.Approves != "" || d.Rejected || over[d.ID] || d.Waiting && !approved[d.ID] {
			continue
		}
		if triage.Ended(d, now) && !triage.Ended(d, begin) && to == endOf {
			e := newEntry(st, "ended|"+d.ID, now.Format(time.RFC3339), "decision-ended")
			s.decision(st, e.body, d)
			out = append(out, e)
		}
	}
	for _, x := range s.Store.Sets() {
		if !within(x.At) {
			continue
		}
		e := newEntry(st, "set|"+x.ID, x.At, "decision-for-many-"+x.Kind)
		put(e.body, "actor", x.Actor)
		put(e.body, "set", cmp.Or(x.Set, x.ID))
		put(e.body, "expires", x.Expires)
		if x.Count > 0 {
			e.body["findings"], e.body["hosts"] = x.Count, x.Hosts
		}
		if x.Choice != nil {
			put(e.body, "package", x.Choice.Package)
			put(e.body, "severity", string(x.Choice.Severity))
		}
		s.private(e.body, "actorName", x.Name, "reason", x.Reason, "owner", x.Owner)
		out = append(out, e)
	}
	rules, err := s.Rules(ctx)
	if err != nil {
		return nil, err
	}
	for _, x := range rules {
		if !within(x.At) {
			continue
		}
		e := newEntry(st, "settings|"+x.At+"|"+x.Actor, x.At, "settings-changed")
		put(e.body, "actor", x.Actor)
		e.body["settings"] = x.Changed
		s.private(e.body, "actorName", x.Name, "text", x.Text)
		out = append(out, e)
	}
	return out, nil
}

func (s *Sender) decision(st *State, b Event, d *triage.Event) {
	put(b, "decision", d.ID)
	put(b, "actor", d.Actor)
	put(b, "cve", d.CVE)
	put(b, "scope", d.Scope)
	put(b, "severity", string(cmp.Or(d.MaxSeverity, d.Severity)))
	put(b, "state", string(d.State))
	put(b, "justification", d.Justification)
	put(b, "expires", d.Expires)
	put(b, "refersTo", cmp.Or(d.Revokes, d.Replaces, d.Approves))
	if d.Scope == "host" {
		put(b, "host", s.host(st, d.Value))
	}
	s.private(b, "actorName", d.Name, "value", d.Value, "reason", d.Reason, "owner", d.Owner)
}
