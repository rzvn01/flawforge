package store

import "context"

// The kinds of things that people do beside decisions, settings and tickets.
const (
	CommentDeleted    = "comment-deleted"
	TokenCreated      = "token-created"
	TokenConfirmed    = "token-confirmed" // no new ones: the entries that exist keep their name
	TokenDeleted      = "token-deleted"
	AccountCreated    = "account-created"
	AccountChanged    = "account-changed"
	AccountDeleted    = "account-deleted"
	PasswordReset     = "password-reset"
	AssetRemoved      = "asset-removed"
	ConnectionRemoved = "connection-removed"
	DeskRemoved       = "ticket-system-removed"
	FindingTaken      = "finding-taken"           // somebody takes care of a CVE on some hosts
	FindingGivenBack  = "finding-given-back"      // and not any more
	SentAsComplete    = "report-sent-as-complete" // and critical or exploited findings left with it, see assets.Change.ByWord
	TokenStopped      = "token-stopped"           // its maker is no administrator any more
	TokenWorks        = "token-works"             // and is one again
	RoleChanged       = "role-changed"            // of an account of the sign-in provider
	HostMoved         = "host-moved"              // to another owner team, without a change of the rules
	FirstSignIn       = "first-sign-in"           // of an account of the sign-in provider with a role; the subject is its mail address
)

// Record says that somebody did something, for the audit trail. It never has a password, a token or the text of a comment
// that was deleted: somebody may have typed a password there.
type Record struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	At      string `json:"at"`
	Actor   string `json:"actor"` // who did it
	Name    string `json:"name"`
	CVE     string `json:"cve,omitempty"`
	Subject string `json:"subject,omitempty"` // what it was about
	Note    string `json:"note,omitempty"`    // what changed
	Of      string `json:"of,omitempty"`      // who wrote the comment
	OfName  string `json:"ofName,omitempty"`
	Written string `json:"written,omitempty"`
}

// Records are the oldest first.
func (s *Store) Records(ctx context.Context) ([]Record, error) {
	return payloads[Record](ctx, s, "SELECT payload FROM triage_records ORDER BY at, id")
}

func (s *Store) RecordsOf(ctx context.Context, cve string) ([]Record, error) {
	return payloads[Record](ctx, s, "SELECT payload FROM triage_records WHERE cve=$1 ORDER BY at, id", cve)
}

// addRecord belongs into the transaction of what it is about. Nil means that there is nothing to say.
func (s *Store) addRecord(ctx context.Context, r *Record) error {
	if r == nil {
		return nil
	}
	return s.put(ctx, "INSERT INTO triage_records(id,cve,at,payload) VALUES ($1,$2,$3,$4)", r, r.ID, r.CVE, r.At)
}

// AddRecordOnce keeps what is there already under the ID.
func (s *Store) AddRecordOnce(ctx context.Context, r *Record) error {
	return s.put(ctx, "INSERT INTO triage_records(id,cve,at,payload) VALUES ($1,$2,$3,$4) ON CONFLICT(id) DO NOTHING", r, r.ID, r.CVE, r.At)
}

// remove deletes one row and notes who did it, or does neither. It returns false when the row was gone already.
func (s *Store) remove(ctx context.Context, r *Record, query string, key string) (done bool, err error) {
	err = s.within(ctx, func(s *Store) error {
		n, err := s.affected(ctx, query, key)
		if done = n > 0; err != nil || !done {
			return err
		}
		return s.addRecord(ctx, r)
	})
	return done && err == nil, err
}
