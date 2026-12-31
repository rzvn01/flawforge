package store

import (
	"context"
	"fmt"
)

// The steps of a request for an exception, for the audit trail.
const (
	ExceptionAsked   = "exception-asked"
	ExceptionRefused = "exception-refused"
	ExceptionDecided = "exception-decided" // somebody decided after it; the decision is an entry of its own
)

// MostAsks is how many requests of one person can wait for an answer.
const MostAsks = 20

// Ask is the request of somebody who can only read: an exception for a CVE on some hosts. It is no decision, and nothing
// about a finding changes by it.
type Ask struct {
	ID     string    `json:"id"`
	At     string    `json:"at"`
	Actor  string    `json:"actor"`
	Name   string    `json:"name"`
	CVE    string    `json:"cve"`
	Hosts  []AskHost `json:"hosts"`
	Reason string    `json:"reason"`
	Until  string    `json:"until"` // the last day that the person wishes

	// The answer.
	Answered string `json:"answered,omitempty"` // when
	By       string `json:"by,omitempty"`
	ByName   string `json:"byName,omitempty"`
	Refused  string `json:"refused,omitempty"`  // why not
	Decision string `json:"decision,omitempty"` // or the ID of what was decided
	State    string `json:"state,omitempty"`    // and what it said then
	Expires  string `json:"expires,omitempty"`
	Waiting  bool   `json:"waiting,omitempty"` // it waited for approval then
}

// AskHost is a host as it was called when somebody asked.
type AskHost struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Asks returns every request without an answer, and the latest 200 with one, each the newest first.
func (s *Store) Asks(ctx context.Context) ([]Ask, error) {
	open, err := payloads[Ask](ctx, s, "SELECT payload FROM triage_asks WHERE answered='' ORDER BY at DESC, id")
	if err != nil {
		return nil, err
	}
	done, err := payloads[Ask](ctx, s, "SELECT payload FROM triage_asks WHERE answered<>'' ORDER BY answered DESC, id LIMIT 200")
	return append(open, done...), err
}

// OpenAsks counts those without an answer.
func (s *Store) OpenAsks(ctx context.Context) (n int, err error) {
	return n, s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_asks WHERE answered=''").Scan(&n)
}

// AsksOf returns those of one person in the same order, the latest 50 with an answer.
func (s *Store) AsksOf(ctx context.Context, actor string) ([]Ask, error) {
	open, err := payloads[Ask](ctx, s, "SELECT payload FROM triage_asks WHERE actor=$1 AND answered='' ORDER BY at DESC, id", actor)
	if err != nil {
		return nil, err
	}
	done, err := payloads[Ask](ctx, s, "SELECT payload FROM triage_asks WHERE actor=$1 AND answered<>'' ORDER BY answered DESC, id LIMIT 50", actor)
	return append(open, done...), err
}

// Ask returns nil when there is none with this ID.
func (s *Store) Ask(ctx context.Context, id string) (*Ask, error) {
	return payload[Ask](ctx, s, "SELECT payload FROM triage_asks WHERE id=$1", id)
}

// AddAsk saves a request with its record. It returns false when the person has MostAsks without an answer: each of them
// has one of that many places, which the database gives only once, so two requests at the same moment cannot have one.
func (s *Store) AddAsk(ctx context.Context, a Ask, r *Record) (added bool, err error) {
	text, err := pack(a)
	if err != nil {
		return false, err
	}
	err = s.within(ctx, func(s *Store) error {
		for place := 1; place <= MostAsks && !added; place++ {
			n, err := s.affected(ctx, "INSERT INTO triage_asks(id,place,actor,at,answered,payload) VALUES ($1,$2,$3,$4,'',$5) ON CONFLICT DO NOTHING", a.ID, fmt.Sprintf("%02d %s", place, a.Actor), a.Actor, a.At, text)
			if err != nil {
				return err
			}
			added = n > 0
		}
		if !added {
			return nil
		}
		return s.addRecord(ctx, r)
	})
	return added && err == nil, err
}

// AnswerAsk saves the answer with its record, and makes room for another request of the person. It returns false when
// somebody else has answered meanwhile.
func (s *Store) AnswerAsk(ctx context.Context, a Ask, r *Record) (done bool, err error) {
	text, err := pack(a)
	if err != nil {
		return false, err
	}
	err = s.within(ctx, func(s *Store) error {
		n, err := s.affected(ctx, "UPDATE triage_asks SET place=$1, answered=$2, payload=$3 WHERE id=$4 AND answered=''", "-"+a.ID, a.Answered, text, a.ID)
		if done = n > 0; err != nil || !done {
			return err
		}
		return s.addRecord(ctx, r)
	})
	return done && err == nil, err
}
