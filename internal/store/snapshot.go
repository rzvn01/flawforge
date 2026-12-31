package store

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"time"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rzvn01/flawforge/internal/triage"
)

// ErrPaused means that a read failed a short time ago, here or on another replica.
var ErrPaused = errors.New("refresh retry pending")

var errUnreadable = errors.New("the stored inventory cannot be decoded")

// Snapshot is an inventory that all replicas share.
type Snapshot struct {
	*triage.Inventory
	Version string
}

// Source is where a new inventory comes from and how it is stored.
type Source struct {
	// Read gets the inventory before, or nil, and returns nil when nothing is new. What it returns with an error is
	// stored all the same.
	Read func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error)
	// Held gives the claim to Read. What Read saves needs it, see Holding.
	Held   func(*Claim)
	Encode func(*triage.Inventory) ([]byte, error)
	Decode func([]byte) (*triage.Inventory, error)
	// Busy tells whether an error means that the scanner has too much to do. The pauses then get longer each time.
	Busy func(error) bool
	// Before returns the inventory of a current snapshot that comes without it. It is only asked when it is needed.
	Before func() *triage.Inventory

	// Join puts the first Wazuh server together with the others, which have rows of their own. Apart does the opposite: it
	// returns what the first one knows, and the rows that are not as they were before.
	Join  func(first *triage.Inventory, others []PartRow) (*triage.Inventory, error)
	Apart func(before, next *triage.Inventory) (first *triage.Inventory, others []PartRow, err error)
	// Aside says that Read is about another server than the first one. It is not asked then, so nothing changes about when
	// it is due, and no pause counts.
	Aside bool
}

func (src *Source) apart(before, next *triage.Inventory) (*triage.Inventory, []PartRow, error) {
	if src.Apart == nil {
		return next, nil, nil
	}
	return src.Apart(before, next)
}

// inventory completes the snapshot in use.
func (v *Snapshot) inventory(src Source) *triage.Inventory {
	if v.Inventory == nil && src.Before != nil {
		v.Inventory = src.Before()
	}
	return v.Inventory
}

type stored struct {
	version   string
	reporting int
	due       bool
}

// Checked returns when the scanner was last looked at, as far as this replica knows. An inventory without news stays.
func (s *Store) Checked() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checked
}

// Snapshot returns the inventory that should replace current, or nil when there is none. When the last look at the
// scanner is older than maxAge, one replica reads it and the others keep what they have. What is stored already comes
// first, because a read builds on it. It needs PostgreSQL.
func (s *Store) Snapshot(ctx context.Context, current *Snapshot, maxAge time.Duration, src Source) (*Snapshot, error) {
	if s.pool == nil {
		return nil, errors.New("snapshots need PostgreSQL")
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Release()
	last, err := s.lastStored(ctx, conn, maxAge)
	if err != nil {
		return nil, err
	}
	if last == nil {
		// A failover empties the table. Until the next read ends, nobody could save a decision. And when nobody has the
		// inventory in memory either, the copy says what was there: which hosts were held, and since when each finding is known.
		if current != nil {
			err = putBack(ctx, conn, current, src)
		} else {
			err = s.restore(ctx, conn, src)
		}
		if err != nil {
			return nil, err
		}
		if last, err = s.lastStored(ctx, conn, maxAge); err != nil {
			return nil, err
		}
	}
	unreadable := ""
	if last.newer(current) {
		next, err := load(ctx, conn, src)
		if !last.due || !errors.Is(err, errUnreadable) {
			return next, err
		}
		unreadable = last.version // it must not stop the read that replaces it
	}
	if last == nil && src.Aside {
		return nil, nil // the first server comes first
	}
	if last == nil || last.due || src.Aside {
		if err := paused(ctx, conn); err != nil && !src.Aside {
			return nil, err
		}
		claim, err := s.tryLock(ctx, conn, readerLock, s.silence)
		if err != nil {
			return nil, err
		}
		if claim != nil {
			defer end(conn)
			// Another replica may have finished in between.
			if last, err = s.lastStored(ctx, conn, maxAge); err != nil {
				return nil, err
			}
			if last == nil && !src.Aside || last != nil && (last.due || src.Aside) && (!last.newer(current) || last.version == unreadable && !src.Aside) {
				if err := paused(ctx, conn); err != nil && !src.Aside {
					return nil, err
				}
				if src.Held != nil {
					src.Held(claim)
				}
				next, err := s.refresh(ctx, conn, claim, current, last, src)
				if err != nil && !src.Aside {
					pause(ctx, conn, src.Busy != nil && src.Busy(err))
				}
				return next, err
			}
		}
	}
	if !last.newer(current) {
		return nil, nil
	}
	return load(ctx, conn, src)
}

// newer tells whether there is a stored inventory other than the one in use.
func (v *stored) newer(current *Snapshot) bool {
	return v != nil && (current == nil || current.Version != v.version)
}

func load(ctx context.Context, conn *pgxpool.Conn, src Source) (*Snapshot, error) {
	next := &Snapshot{}
	var data []byte
	var others []PartRow
	// All rows of one moment: another replica can be storing the next ones.
	err := pgx.BeginTxFunc(ctx, conn, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		if err = tx.QueryRow(ctx, "SELECT version::text,data FROM triage_cache WHERE id=1").Scan(&next.Version, &data); err == nil && src.Join != nil {
			others, err = partRows(ctx, tx)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if next.Inventory, err = src.Decode(data); err != nil {
		return nil, fmt.Errorf("%w: %w", errUnreadable, err)
	}
	if len(others) > 0 {
		if next.Inventory, err = src.Join(next.Inventory, others); err != nil {
			return nil, err
		}
	}
	return next, nil
}

// putBack stores the inventory in use again, unless another replica was faster.
func putBack(ctx context.Context, conn *pgxpool.Conn, current *Snapshot, src Source) error {
	inv, _, err := src.apart(nil, current.inventory(src)) // the rows of the others survive a crash
	if err != nil {
		return err
	}
	data, err := src.Encode(inv)
	if err != nil {
		return err
	}
	_, err = conn.Exec(ctx, "INSERT INTO triage_cache(id,version,created,host_count,data,reporting) VALUES (1,$1,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING",
		current.Version, inv.Updated, len(inv.Hosts), data, len(inv.AgentsReporting()))
	return err
}

// save copies the inventory once a day to a table that is written to the log of PostgreSQL. The cache is not: it has the
// same megabytes after every change.
func save(ctx context.Context, conn *pgxpool.Conn) error {
	_, err := conn.Exec(ctx, `INSERT INTO triage_cache_saved (id,saved,data) SELECT id, created, data FROM triage_cache WHERE id=1 AND NOT EXISTS (SELECT 1 FROM triage_cache_saved WHERE id=1 AND saved > now()-interval '20 hours')
		ON CONFLICT(id) DO UPDATE SET saved=excluded.saved, data=excluded.data`)
	return err
}

// restore puts the copy in the place of the cache. What was fixed since then is left out, or it would be fixed twice.
func (s *Store) restore(ctx context.Context, conn *pgxpool.Conn, src Source) error {
	var saved time.Time
	var data []byte
	err := conn.QueryRow(ctx, "SELECT saved, data FROM triage_cache_saved WHERE id=1").Scan(&saved, &data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	inv, err := src.Decode(data)
	if err != nil {
		slog.Warn("The copy of the inventory cannot be read, so everything is read anew", "detail", err.Error())
		return nil
	}
	fixes, err := s.FixesSince(ctx, saved.UTC().Format(time.DateOnly))
	if err != nil {
		return err
	}
	inv = inv.Without(fixes)
	data, err = src.Encode(inv)
	if err != nil {
		return err
	}
	if _, err = conn.Exec(ctx, "INSERT INTO triage_cache(id,version,created,checked,host_count,data,reporting) VALUES (1,$1,$2,$2,$3,$4,$5) ON CONFLICT(id) DO NOTHING",
		uuid.New().String(), saved, len(inv.Hosts), data, len(inv.AgentsReporting())); err == nil {
		slog.Warn("The database has lost the inventory. Its copy is used until Wazuh is read again.", "copied", saved.UTC().Format(time.RFC3339), "hosts", len(inv.Hosts), "findings", inv.Count())
	}
	return err
}

func (s *Store) lastStored(ctx context.Context, conn *pgxpool.Conn, maxAge time.Duration) (*stored, error) {
	var v stored
	var checked time.Time
	// Without a look since then, such as after putBack, there is only the time of creation.
	err := conn.QueryRow(ctx, "SELECT version::text,COALESCE(reporting,0),GREATEST(checked,created),GREATEST(checked,created) <= now()-$1*interval '1 second' FROM triage_cache WHERE id=1", maxAge.Seconds()).Scan(&v.version, &v.reporting, &checked, &v.due)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.setChecked(checked)
	return &v, nil
}

func (s *Store) setChecked(at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checked = at
}

func paused(ctx context.Context, conn *pgxpool.Conn) error {
	var yes bool
	err := conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM triage_refresh WHERE id=1 AND retry_after>now())").Scan(&yes)
	if err == nil && yes {
		return ErrPaused
	}
	return err
}

// pause keeps all replicas from reading for two minutes. While the scanner is busy it takes 2, 4, 8, 16 and then 30
// minutes, more or less, so that not everybody who waits for it comes back at once.
// RetryAfter is when a read that failed is tried again. The zero time means at the next turn.
func (s *Store) RetryAfter(ctx context.Context) (at time.Time, err error) {
	if s.pool == nil {
		return at, nil
	}
	err = s.pool.QueryRow(ctx, "SELECT retry_after FROM triage_refresh WHERE id=1 AND retry_after>now()").Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	return at, err
}

func pause(ctx context.Context, conn *pgxpool.Conn, busy bool) {
	// A replica that shuts down did not fail: the next one may read at once.
	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	// The caller reports why the read failed. Without the pause, the next try only comes sooner.
	if !busy {
		_, _ = conn.Exec(ctx, "INSERT INTO triage_refresh(id,retry_after) VALUES(1,now()+interval '2 minutes') ON CONFLICT(id) DO UPDATE SET retry_after=excluded.retry_after")
		return
	}
	_, _ = conn.Exec(ctx, `INSERT INTO triage_refresh AS r (id,retry_after,failures) VALUES(1,now()+$1::float8*interval '2 minutes',1)
		ON CONFLICT(id) DO UPDATE SET failures=r.failures+1, retry_after=now()+$1::float8*LEAST(30,2^LEAST(r.failures+1,5))*interval '1 minute'`, 0.8+0.4*rand.Float64())
}

func (s *Store) refresh(ctx context.Context, conn *pgxpool.Conn, claim *Claim, current *Snapshot, last *stored, src Source) (*Snapshot, error) {
	var before *triage.Inventory
	if current != nil {
		before = current.inventory(src)
	}
	most := 0
	if last != nil {
		most = last.reporting
	}
	if before != nil {
		most = max(most, len(before.AgentsReporting()))
	}
	working, stop := s.keep(ctx, conn, claim)
	defer stop()
	inv, failed := src.Read(working, before)
	if src.Aside {
		if err := stop(); err != nil || inv == nil {
			return nil, cmp.Or(err, failed)
		}
		next := &Snapshot{inv, uuid.New().String()}
		_, others, err := src.apart(before, inv)
		if err != nil {
			return nil, err
		}
		return next, pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			// The row of the first server stays as it is, with another version for everybody who has the earlier one.
			if _, err := tx.Exec(ctx, "UPDATE triage_cache SET previous=version, version=$1 WHERE id=1", next.Version); err != nil {
				return err
			}
			return savePartRows(ctx, tx, others)
		})
	}
	if err := stop(); err != nil {
		return nil, err
	}
	if inv == nil && failed != nil {
		return nil, failed
	}
	var next *Snapshot
	if inv == nil {
		if _, err := conn.Exec(ctx, "UPDATE triage_cache SET checked=now() WHERE id=1"); err != nil {
			return nil, err
		}
	} else {
		first, others, err := src.apart(before, inv)
		if err != nil {
			return nil, err
		}
		if first != inv { // the others have been compared already
			if before != nil {
				before = before.FirstPart()
			}
			most = 0
			if last != nil {
				most = last.reporting
			}
		}
		count := len(first.AgentsReporting())
		// With Watch, the reader has compared the agents itself and knows which were removed.
		if first.Watch == nil && triage.LostMany(before, first, most) {
			return nil, errors.New("large inventory drop")
		}
		next = &Snapshot{inv, uuid.New().String()}
		data, err := src.Encode(first)
		if err != nil {
			return nil, err
		}
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if err := savePartRows(ctx, tx, others); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO triage_cache AS c (id,version,created,checked,host_count,data,reporting) VALUES (1,$1,now(),now(),$2,$3,$4)
			ON CONFLICT(id) DO UPDATE SET previous=c.version, version=excluded.version, created=excluded.created, checked=excluded.checked, host_count=excluded.host_count, data=excluded.data, reporting=excluded.reporting`,
				next.Version, len(first.Hosts), data, count)
			return err
		}); err != nil {
			return nil, err
		}
		if err := save(ctx, conn); err != nil {
			slog.Warn("The inventory could not be copied to the table that survives a crash of the database", "detail", err.Error())
		}
	}
	s.setChecked(time.Now())
	if failed != nil {
		return next, failed
	}
	_, err := conn.Exec(ctx, "DELETE FROM triage_refresh WHERE id=1")
	return next, err
}

// end closes the database session, and with it every lock and setting that belongs to it.
func end(conn *pgxpool.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn.Conn().Close(ctx)
}
