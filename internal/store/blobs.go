package store

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A blob is a result that one replica fetches for all. Its claim says who works on it since when; claims also exist
// without a result, for work that must be done once.

// Claim says that one replica works on something. Another one can take over when nothing was heard of it for too long.
// Then this claim is lost, whatever its owner still believes.
type Claim struct {
	Began time.Time // when it was given, by the clock of the database
	name  string
	owner string
	pid   uint32 // of the database session that has to live too, or 0, and its lock
	key   int
	// Something is being saved. That keeps the row, so nobody else can take it, and prolonging it would only wait.
	saving sync.Mutex
	// When the owner was last sure to have been heard, by the clock of this computer that nobody can set. It is taken before
	// the database writes its own time, so it is never too late. A computer that slept does not count that time. Then its
	// owner goes on for a beat at most, and can save nothing: every save asks for the claim in the same transaction.
	spoke atomic.Pointer[time.Time]
}

// heard notes when the owner spoke last.
func (c *Claim) heard(at time.Time) { c.spoke.Store(&at) }

// Patience is how long the owner may wait for an answer of the database before it has to stop. That the database is slow, for
// example during a backup, is no reason to throw the work away. But others count the owner as silent after some time, and
// it must have stopped surely before that: the last third is for what the work needs to stop. The least is one beat, for
// after a long save, which keeps the row without a word.
func (c *Claim) Patience(now time.Time, silence, beat time.Duration) (until time.Time) {
	until = now.Add(beat)
	if at := c.spoke.Load(); at != nil && at.Add(silence*2/3).After(until) {
		return at.Add(silence * 2 / 3)
	}
	return until
}

// ErrLost says that another replica has taken over, so that what this one has worked out is too old.
var ErrLost = errors.New("another replica has taken over the work")

// Clock is the time of the database, because the clocks of the replicas can differ.
func (s *Store) Clock(ctx context.Context) (now time.Time, err error) {
	if s.pool == nil {
		return time.Now(), nil
	}
	err = s.pool.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now)
	return now, err
}

// The owner stands behind the time in the same column, so that one comparison of texts is enough for the time.
func (c *Claim) at(t time.Time) string { return Stamp(t) + " " + c.owner }

const isOwner = " AND claimed LIKE '% ' || " // with the owner

// ClaimBlob gives a claim to the one replica that may do the work now, when nobody claimed it in the time maxAge before
// at, and nil to all others. A zero time is now.
func (s *Store) ClaimBlob(ctx context.Context, name string, maxAge time.Duration, at time.Time) (*Claim, error) {
	c := &Claim{name: name, owner: uuid.New().String()}
	c.heard(time.Now())
	var err error
	if c.Began, err = s.Clock(ctx); err != nil {
		return nil, err
	}
	if at.IsZero() {
		at = c.Began
	}
	if err := s.exec(ctx, "INSERT INTO triage_blobs(name) VALUES ($1) ON CONFLICT(name) DO NOTHING", name); err != nil {
		return nil, err
	}
	// Whoever is stopped now still waits for the answer. Without it, the claim could be there and nobody would know, and all
	// others would wait until it is too old.
	asking, done := context.WithTimeout(context.WithoutCancel(ctx), claimAnswer)
	defer done()
	n, err := s.affected(asking, "UPDATE triage_blobs SET claimed=$1 WHERE name=$2 AND (claimed IS NULL OR claimed < $3)", c.at(at), name, Stamp(at.Add(-maxAge)))
	if err == nil && ctx.Err() == nil {
		if n != 1 {
			return nil, nil
		}
		return c, nil
	}
	if err != nil || n == 1 {
		giving, done := context.WithTimeout(context.WithoutCancel(ctx), claimAnswer)
		defer done()
		err = errors.Join(err, s.ReleaseBlob(giving, c))
	}
	return nil, cmp.Or(err, ctx.Err())
}

// claimAnswer is how long the database has to answer a claim of somebody who is being stopped.
const claimAnswer = 5 * time.Second

// RenewBlob tells the others that the work goes on.
func (s *Store) RenewBlob(ctx context.Context, c *Claim) error {
	if !c.saving.TryLock() {
		return nil
	}
	defer c.saving.Unlock()
	at := time.Now()
	err := s.RetryBlob(ctx, c, 0, 0)
	if err == nil {
		c.heard(at)
	}
	return err
}

// RetryBlob lets the next claim with the same maxAge succeed after wait instead of after the full time.
func (s *Store) RetryBlob(ctx context.Context, c *Claim, maxAge, wait time.Duration) error {
	now, err := s.Clock(ctx)
	if err != nil {
		return err
	}
	n, err := s.affected(ctx, "UPDATE triage_blobs SET claimed=$1 WHERE name=$2"+isOwner+"$3", c.at(now.Add(wait-maxAge)), c.name, c.owner)
	if err == nil && n != 1 {
		err = ErrLost
	}
	return err
}

// ReleaseBlob gives a claim back. One that another replica has now stays there.
func (s *Store) ReleaseBlob(ctx context.Context, c *Claim) error {
	return s.exec(ctx, "UPDATE triage_blobs SET claimed=NULL WHERE name=$1"+isOwner+"$2", c.name, c.owner)
}

// Holding saves everything that work does, or nothing and ErrLost when the claim is not there any more. Nobody can take
// it over in between. Work must use the store it gets. Without a claim, nobody else can do the work.
func (s *Store) Holding(ctx context.Context, c *Claim, work func(*Store) error) error {
	if c == nil {
		return s.within(ctx, work)
	}
	c.saving.Lock()
	defer c.saving.Unlock()
	now, err := s.Clock(ctx)
	if err != nil {
		return err
	}
	shared, last := s.pool != nil, time.Time{}
	err = s.within(ctx, func(s *Store) error {
		if shared {
			// Without its replica, the database would keep the row for hours.
			if err := s.exec(ctx, "SET LOCAL idle_in_transaction_session_timeout='60s'"); err != nil {
				return err
			}
			s.began = time.Now()
		}
		if err := s.holds(ctx, c, now); err != nil {
			return err
		}
		if err := work(s); err != nil {
			return err
		}
		// Nobody has heard anything during a long save. With the time of its beginning, a healthy owner would look silent
		// as soon as the row is free.
		last = time.Now()
		said, args := "$1||' '||$2", []any{Stamp(time.Now()), c.owner, c.name}
		if shared {
			said, args = fmt.Sprintf(stampOf, "0")+"||' '||$1::text", args[1:]
		}
		return s.exec(ctx, fmt.Sprintf("UPDATE triage_blobs SET claimed=%s WHERE name=$%d", said, len(args)), args...)
	})
	if err == nil {
		c.heard(last)
	}
	return err
}

var awakeEvery, awakeMost = 10 * time.Second, 10 * time.Minute

// Awake returns a function for long work between two statements of Holding. The work itself has to call it again and
// again, because a transaction is for one at a time. It lets PostgreSQL see that this replica is still there, but only for
// ten minutes after Holding began: nobody else can save meanwhile, so work that never ends must lose the transaction. An
// error shows in the next statement, and then nothing is saved.
func (s *Store) Awake(ctx context.Context) func() {
	last := s.began
	return func() {
		if s.began.IsZero() {
			return
		}
		if now := time.Now(); now.Sub(last) > awakeEvery && now.Sub(s.began) < awakeMost {
			_ = s.exec(ctx, "SELECT 1")
			last = now
		}
	}
}

func (s *Store) holds(ctx context.Context, c *Claim, now time.Time) error {
	// Writing the row locks it, in both databases.
	n, err := s.affected(ctx, "UPDATE triage_blobs SET claimed=$1 WHERE name=$2"+isOwner+"$3", c.at(now), c.name, c.owner)
	if err != nil {
		return err
	}
	if n == 1 && c.pid != 0 {
		// A version that knows no owners takes over without a word in the row.
		n, err = s.affected(ctx, "SELECT 1 FROM pg_locks WHERE "+holders+"$1::int8::oid AND pid=$2", c.key, int64(c.pid))
	}
	if err == nil && n != 1 {
		err = ErrLost
	}
	return err
}

// FreeBlob takes the claim away from whoever has it, for work that has to begin again now. Its owner can save nothing then.
func (s *Store) FreeBlob(ctx context.Context, name string) error {
	return s.exec(ctx, "UPDATE triage_blobs SET claimed=NULL WHERE name=$1", name)
}

// DropBlob forgets a result and its claim.
func (s *Store) DropBlob(ctx context.Context, name string) error {
	return s.exec(ctx, "DELETE FROM triage_blobs WHERE name=$1", name)
}

func (s *Store) SaveBlob(ctx context.Context, name string, value any) error {
	return s.saveBlob(ctx, name, func(to io.Writer) error { return json.NewEncoder(to).Encode(value) })
}

// SavePending saves findings that wait like SaveBlob, one after the other: all of them as one text can have hundreds of
// megabytes.
func (s *Store) SavePending(ctx context.Context, name string, all []triage.Pending) error {
	return s.saveBlob(ctx, name, func(to io.Writer) error {
		before, awake := "[", s.Awake(ctx)
		for i := range all {
			awake()
			text, err := json.Marshal(&all[i])
			if err != nil {
				return err
			}
			if _, err := io.WriteString(to, before); err != nil {
				return err
			}
			if _, err := to.Write(text); err != nil {
				return err
			}
			before = ","
		}
		if len(all) == 0 {
			_, err := io.WriteString(to, "[]")
			return err
		}
		_, err := io.WriteString(to, "]")
		return err
	})
}

func (s *Store) saveBlob(ctx context.Context, name string, write func(io.Writer) error) error {
	var data bytes.Buffer
	zip := gzip.NewWriter(&data)
	if err := write(zip); err != nil {
		return err
	}
	if err := zip.Close(); err != nil {
		return err
	}
	return s.exec(ctx, "INSERT INTO triage_blobs(name,created,data) VALUES ($1,$2,$3) ON CONFLICT(name) DO UPDATE SET created=excluded.created, data=excluded.data", name, Stamp(time.Now()), base64.StdEncoding.EncodeToString(data.Bytes()))
}

// SaveHeld is SaveBlob for the owner of a claim, see Holding.
func (s *Store) SaveHeld(ctx context.Context, c *Claim, name string, value any) error {
	return s.Holding(ctx, c, func(s *Store) error { return s.SaveBlob(ctx, name, value) })
}

// LoadBlob reads a result into value and returns when it was saved. Without a result, the time is zero.
func (s *Store) LoadBlob(ctx context.Context, name string, value any) (saved time.Time, err error) {
	return s.loadBlob(ctx, name, func(from io.Reader) error { return json.NewDecoder(from).Decode(value) })
}

// Saved returns when a result was saved, without reading it. Without a result, the time is zero.
func (s *Store) Saved(ctx context.Context, name string) (at time.Time, err error) {
	rows, err := list(ctx, s, "SELECT created FROM triage_blobs WHERE name=$1 AND data IS NOT NULL", func(r *string) []any { return []any{r} }, name)
	if err != nil || len(rows) == 0 {
		return at, err
	}
	return time.Parse(time.RFC3339, rows[0])
}

// LoadPending reads what SavePending has saved.
func (s *Store) LoadPending(ctx context.Context, name string) (all []triage.Pending, err error) {
	_, err = s.loadBlob(ctx, name, func(from io.Reader) error {
		in, read := json.NewDecoder(from), triage.NewPendingReader()
		if start, err := in.Token(); err != nil || start == nil { // null is an empty list
			return err
		}
		for in.More() {
			var text json.RawMessage
			if err := in.Decode(&text); err != nil {
				return err
			}
			p, err := read.Read(text)
			if err != nil {
				return err
			}
			all = append(all, p)
		}
		_, err := in.Token()
		return err
	})
	return all, err
}

func (s *Store) loadBlob(ctx context.Context, name string, read func(io.Reader) error) (saved time.Time, err error) {
	type row struct{ created, data string }
	rows, err := list(ctx, s, "SELECT created, data FROM triage_blobs WHERE name=$1 AND data IS NOT NULL", func(r *row) []any { return []any{&r.created, &r.data} }, name)
	if err != nil || len(rows) == 0 {
		return saved, err
	}
	zip, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, strings.NewReader(rows[0].data)))
	if err != nil {
		return saved, err
	}
	if err := read(zip); err != nil {
		return saved, err
	}
	return time.Parse(time.RFC3339, rows[0].created)
}
