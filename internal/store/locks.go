package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Locks of PostgreSQL that belong to a database session. When a replica loses its network or its power, the database
// does not notice, and keeps the session with the lock for hours. So whoever has one says so again and again over the
// same connection, in a row beside it, and the next one ends a session that has been silent for too long. That works
// through every proxy, unlike the signs of life of TCP, and needs no setting that a pooler could refuse. A pooler has to
// give each connection a session of its own, see ownSessions.
//
// The sessions have a name before they ask for a lock. One that has the name and a lock but no row lost its replica while it
// waited. One without the name is none of FlawForge, or not known to be one. Nothing tells how long it has been silent, so it
// is never ended.
const (
	lockHolder = "flawforge-lock"

	readerLock  = 712802 // reads Wazuh
	tidyLock    = 712803
	reportsLock = 712804 // changes the reports and what Wazuh said

	// How long a holder may be silent, and how often it speaks.
	silence = 2 * time.Minute
	beat    = 30 * time.Second
	// The database is rewriting a table meanwhile, and the session cannot speak.
	tidyTime = 2 * time.Hour
)

func lockName(key int) string { return "lock:" + strconv.Itoa(key) }

// stampOf is Stamp in SQL, by the clock of the database and some seconds ago.
const stampOf = `to_char((clock_timestamp() - %s * interval '1 second') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`

const holders = "locktype='advisory' AND classid=0 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()) AND objid="

// named gives the session its name, so that others know it when it gets a lock and cannot say so any more.
func named(ctx context.Context, conn *pgxpool.Conn) error {
	_, err := conn.Exec(ctx, "SET application_name='"+lockHolder+"'")
	return err
}

// tryLock returns nil when somebody else has the lock.
func (s *Store) tryLock(ctx context.Context, conn *pgxpool.Conn, key int, silence time.Duration) (*Claim, error) {
	if err := named(ctx, conn); err != nil {
		return nil, err
	}
	dead, until := false, time.Time{}
	for ; ; time.Sleep(50 * time.Millisecond) {
		var mine bool
		if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&mine); err != nil {
			return nil, err
		}
		if mine {
			return s.speak(ctx, conn, key)
		}
		if dead {
			if time.Now().After(until) {
				return nil, nil
			}
			continue
		}
		var err error
		if dead, err = s.endSilent(ctx, conn, key, silence); err != nil || !dead {
			return nil, err
		}
		until = time.Now().Add(5 * time.Second)
	}
}

// waitLock waits for the lock until the context ends.
func (s *Store) waitLock(ctx context.Context, conn *pgxpool.Conn, key int) (*Claim, error) {
	if err := named(ctx, conn); err != nil {
		return nil, err
	}
	for {
		// Also before the first wait: a request does not live long enough for a second look.
		if _, err := s.endSilent(ctx, conn, key, s.silence); err != nil {
			return nil, err
		}
		err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// The lock is one of the session and stays after the transaction.
			if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL lock_timeout=%d", min(s.silence/8, 5*time.Second).Milliseconds())); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "SELECT pg_advisory_lock($1)", key)
			return err
		})
		if err == nil {
			return s.speak(ctx, conn, key)
		}
		if pg, ok := errors.AsType[*pgconn.PgError](err); !ok || pg.Code != "55P03" {
			return nil, err
		}
	}
}

// speak writes down who has the lock now. After an error the session ends, and the lock with it.
func (s *Store) speak(ctx context.Context, conn *pgxpool.Conn, key int) (_ *Claim, err error) {
	defer func() {
		if err != nil {
			end(conn)
		}
	}()
	// The number in the handshake is that of a pooler, if there is one.
	var pid uint32
	if err := conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		return nil, err
	}
	c := &Claim{name: lockName(key), key: key, pid: pid, owner: uuid.New().String() + "-" + strconv.FormatUint(uint64(pid), 10)}
	c.heard(time.Now())
	err = conn.QueryRow(ctx, "INSERT INTO triage_blobs(name,claimed,created) VALUES ($1,"+fmt.Sprintf(stampOf, "0")+"||' '||$2::text,"+fmt.Sprintf(stampOf, "0")+`)
		ON CONFLICT(name) DO UPDATE SET claimed=excluded.claimed, created=excluded.created RETURNING clock_timestamp()`, c.name, c.owner).Scan(&c.Began)
	return c, err
}

// endSilent ends the session that has the lock when nothing was heard of it for too long. A row that is locked belongs
// to somebody who is saving something. A session with the name and without a row has been silent since its last statement,
// with which it got the lock. The session of another user of the database cannot be ended.
func (s *Store) endSilent(ctx context.Context, conn *pgxpool.Conn, key int, silence time.Duration) (ended bool, err error) {
	err = conn.QueryRow(ctx, `WITH spoken AS (SELECT claimed FROM triage_blobs WHERE name=$1), silent AS (SELECT claimed FROM triage_blobs WHERE name=$1 AND claimed < `+fmt.Sprintf(stampOf, "$2::float8")+` FOR UPDATE SKIP LOCKED)
		SELECT COALESCE(bool_or(pg_terminate_backend(l.pid)),false) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE `+holders+`$3::int8::oid AND a.usename=current_user AND (
			EXISTS (SELECT 1 FROM silent WHERE claimed LIKE '%-' || l.pid) OR
			a.application_name=$4 AND a.state LIKE 'idle%' AND a.state_change < clock_timestamp() - $2::float8 * interval '1 second' AND NOT EXISTS (SELECT 1 FROM spoken WHERE claimed LIKE '%-' || l.pid))`,
		lockName(key), silence.Seconds(), key, lockHolder).Scan(&ended)
	return ended, err
}

// keep speaks for the holder of a lock while it works on something else than this connection. The context that it returns
// ends at once with ErrLost when the connection does not answer any more: then the lock is gone, or will be soon. Stop
// returns that error, and gives the connection back to the caller. It has to be called on every way out, also when the work
// panics: the one who speaks would go on with a connection that somebody else has by then. A second call does nothing.
func (s *Store) keep(ctx context.Context, conn *pgxpool.Conn, c *Claim) (working context.Context, stop func() error) {
	working, cancel := context.WithCancelCause(ctx)
	done, over := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(over)
		t := time.NewTicker(s.beat)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
			}
			if !c.saving.TryLock() {
				continue // that keeps the row
			}
			// Only once: a question that is given up ends the session, and the lock with it.
			at := time.Now()
			asking, end := context.WithDeadline(context.WithoutCancel(ctx), c.Patience(at, s.silence, s.beat))
			said, err := conn.Exec(asking, "UPDATE triage_blobs SET claimed="+fmt.Sprintf(stampOf, "0")+"||' '||$2::text WHERE name=$1"+isOwner+"$2::text", c.name, c.owner)
			end()
			lost := err != nil || said.RowsAffected() != 1
			if !lost {
				c.heard(at)
			}
			c.saving.Unlock()
			if lost {
				cancel(fmt.Errorf("%w, or the connection to the database is gone", ErrLost))
				return
			}
		}
	}()
	return working, sync.OnceValue(func() error {
		close(done)
		<-over
		defer cancel(nil)
		if err := context.Cause(working); errors.Is(err, ErrLost) {
			return err
		}
		return nil
	})
}

// Reader is a replica that is reading Wazuh.
type Reader struct {
	PID    int       // its session
	Since  time.Time // zero when it has never said that it is alive
	Silent bool      // nothing was heard of it for too long, so it will not finish
	Other  string    // the user of the database that it is, when that is another one than here: nobody here can end it
}

// saves tells whether the holder of a lock is saving something. It keeps its row until then, and others see the time of
// before. One that vanishes in the middle loses the row after a minute, see Holding.
func (s *Store) saves(ctx context.Context, key int) (yes bool, err error) {
	err = s.pool.QueryRow(ctx, "WITH free AS (SELECT 1 FROM triage_blobs WHERE name=$1 FOR SHARE SKIP LOCKED) SELECT EXISTS(SELECT 1 FROM triage_blobs WHERE name=$1) AND NOT EXISTS(SELECT 1 FROM free)", lockName(key)).Scan(&yes)
	return yes, err
}

// Reading returns the replica that is reading the scanner now, or nil.
func (s *Store) Reading(ctx context.Context) (*Reader, error) { return s.holderOf(ctx, readerLock) }

// Changing returns who keeps the reports from being changed now, or nil.
func (s *Store) Changing(ctx context.Context) (*Reader, error) { return s.holderOf(ctx, reportsLock) }

// Foreign tells whether nobody here can do anything about a holder, not even wait: it is of another user of the database,
// and does not say that it is alive.
func (r *Reader) Foreign() bool { return r != nil && r.Other != "" && (r.Silent || r.Since.IsZero()) }

func (s *Store) holderOf(ctx context.Context, key int) (*Reader, error) {
	if s.pool == nil {
		return nil, nil
	}
	r, since := &Reader{}, ""
	// Without its own word, one with the name has been silent since its last statement.
	err := s.pool.QueryRow(ctx, "SELECT l.pid, COALESCE(b.created,''), COALESCE(b.claimed < "+fmt.Sprintf(stampOf, "$2::float8")+", a.application_name=$4 AND a.state LIKE 'idle%' AND a.state_change < clock_timestamp() - $2::float8 * interval '1 second', false), COALESCE(NULLIF(a.usename,current_user)::text,'') FROM pg_locks l LEFT JOIN pg_stat_activity a ON a.pid=l.pid LEFT JOIN triage_blobs b ON b.name=$1 AND b.claimed LIKE '%-' || l.pid WHERE "+holders+"$3::int8::oid LIMIT 1",
		lockName(key), s.silence.Seconds(), key, lockHolder).Scan(&r.PID, &since, &r.Silent, &r.Other)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Since, _ = time.Parse(time.RFC3339, since)
	if r.Silent {
		if saving, err := s.saves(ctx, key); err != nil {
			return nil, err
		} else if saving {
			r.Silent = false
		}
	}
	return r, nil
}

// Patience sets how long the holder of a lock may be silent and how often it speaks. It is for tests.
func (s *Store) Patience(silence, beat time.Duration) { s.silence, s.beat = silence, beat }

// ErrPooler says that a pooler gives the same session of the database to several connections in turn.
var ErrPooler = errors.New("DATABASE_URL leads to a connection pooler in transaction mode. FlawForge needs locks that last longer than a transaction: use session mode (for PgBouncer pool_mode=session), or connect to PostgreSQL directly")

// ownSessions fails when connections do not have a session of their own. Two that are open at the same time have two,
// always the same, unless something in between shares them out for each transaction.
func (s *Store) ownSessions(ctx context.Context) error {
	var pids [2][]uint32
	var conns [2]*pgxpool.Conn
	for i := range conns {
		conn, err := s.pool.Acquire(ctx)
		if err != nil {
			return err
		}
		defer conn.Release()
		conns[i] = conn
	}
	for range 3 {
		for i, conn := range conns {
			var pid uint32
			if err := conn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				return err
			}
			pids[i] = append(pids[i], pid)
		}
	}
	if shared(pids[0], pids[1]) {
		return ErrPooler
	}
	return nil
}

func shared(a, b []uint32) bool {
	for i := range a {
		if a[i] != a[0] || b[i] != b[0] || a[i] == b[i] {
			return true
		}
	}
	return false
}
