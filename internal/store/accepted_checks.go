package store

import "context"

// Some insecure settings have to stay, for example because a machine would not work without them. Somebody says so once for
// the setting, with a reason and mostly with an end. It closes no finding: a setting is none.

// The kinds of the lines of the audit trail about it.
const (
	CheckAccepted = "check-accepted"
	CheckReturned = "check-returned" // it is to be corrected again
)

// AcceptedCheck says that a setting stays as it is.
type AcceptedCheck struct {
	Key    string `json:"key"`   // of the check
	Title  string `json:"title"` // as it was then
	Policy string `json:"policy"`
	Reason string `json:"reason"`
	Until  string `json:"until,omitempty"` // the first day on which it does not hold any more; empty for no end
	Actor  string `json:"actor"`
	Name   string `json:"name,omitempty"`
	At     string `json:"at"`
}

// AcceptedChecks returns all of them, the newest first, also those that are over.
func (s *Store) AcceptedChecks(ctx context.Context) ([]AcceptedCheck, error) {
	return payloads[AcceptedCheck](ctx, s, "SELECT payload FROM triage_accepted_checks ORDER BY at DESC, id LIMIT 2000")
}

// AcceptCheck saves one in the place of an earlier one for the same check, with its line of the audit trail.
func (s *Store) AcceptCheck(ctx context.Context, a AcceptedCheck, r *Record) error {
	text, err := pack(a)
	if err != nil {
		return err
	}
	return s.within(ctx, func(s *Store) error {
		if err := s.exec(ctx, "INSERT INTO triage_accepted_checks(id,at,payload) VALUES ($1,$2,$3) ON CONFLICT(id) DO UPDATE SET at=excluded.at, payload=excluded.payload", a.Key, a.At, text); err != nil {
			return err
		}
		return s.addRecord(ctx, r)
	})
}

// ReturnCheck takes one back. It returns false when there is none.
func (s *Store) ReturnCheck(ctx context.Context, key string, r *Record) (found bool, err error) {
	err = s.within(ctx, func(s *Store) error {
		n, err := s.affected(ctx, "DELETE FROM triage_accepted_checks WHERE id=$1", key)
		if found = n > 0; err != nil || !found {
			return err
		}
		return s.addRecord(ctx, r)
	})
	return found && err == nil, err
}
