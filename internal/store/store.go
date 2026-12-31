// Package store keeps what people decided and what changed over time in PostgreSQL, or in SQLite for the demo.
//
// Existing installations have these tables, and during an upgrade two versions work on them at the same time. Table
// names, JSON fields, time formats and the numbers of the advisory locks are therefore fixed.
package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"modernc.org/sqlite"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Error is a problem the person can do something about, with the HTTP status that fits it.
type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string { return e.Text }

func conflict(text string) *Error { return &Error{http.StatusConflict, text} }

// Store is safe for concurrent use. Decisions, settings and the trend are also held in memory; Sync and SyncTrend add
// what other replicas saved.
type Store struct {
	db     *sql.DB
	tx     *sql.Tx       // see within
	began  time.Time     // when Holding began, with PostgreSQL only
	pool   *pgxpool.Pool // nil with SQLite
	shared *Store        // has the history of the findings, see Image.Over
	whole  *Store        // of one that is a transaction: the store that began it

	silence, beat time.Duration // see locks.go

	saving   sync.Mutex
	mu       sync.RWMutex
	events   []triage.Event
	settings Saves
	// The marks of the last ones.
	lastEvent, lastSetting string
	sets                   []triage.SetEntry // see sets.go
	lastSet                string
	ratings                []Rating // see ratings.go
	lastRating             string
	trend                  []TrendPoint
	checked                time.Time
}

// TrendPoint is the number of findings per level on one day.
type TrendPoint struct {
	Date   string `json:"date"`
	Values []int  `json:"values"`
	// Stored reports that could not be read on this day: their findings are not in the values.
	Unreadable int `json:"unreadable,omitempty"`
}

// Stamp writes a time like JavaScript does. The database compares times as text, so all must have the same form.
func Stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func (s *Store) Ping(ctx context.Context) error { return s.exec(ctx, "SELECT 1") }

func (s *Store) Close() error {
	err := s.db.Close()
	if s.pool != nil {
		s.pool.Close()
	}
	return err
}

// Events returns the decision history. Its length is the revision that Append asks for.
func (s *Store) Events() []triage.Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clip(s.events)
}

// Trend returns the days in order, the latest last.
func (s *Store) Trend() []TrendPoint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.trend
}

type entry struct {
	seq     int
	payload string
}

// mark tells an entry apart from another one with the same number: its first 60 characters and its length, as the database
// counts them. Every entry that is read gets one, so it makes no copy of the whole text first.
func mark(payload string) string {
	length, start := 0, len(payload)
	for i := range payload {
		if length == 60 {
			start = i
		}
		length++
	}
	return payload[:start] + strconv.Itoa(length)
}

// added is a decoded entry.
type added[T any] struct {
	seq   int
	mark  string
	value T
}

// onePart is how many entries are read at once. A decision about all hosts can have a megabyte.
const onePart = 50

// entries returns what was added to a table after the last entry in memory. A database that failed over to a copy can
// have lost that one: then all entries are returned and lost is true.
func entries[T any](ctx context.Context, s *Store, table string, have int, last string, atOnce int, share func(*T)) (more []added[T], lost bool, err error) {
	read := func(from int) ([]entry, error) {
		return list(ctx, s, "SELECT seq, CASE WHEN seq=$1 THEN substr(payload,1,60)||length(payload) ELSE payload END FROM "+table+" WHERE seq>=$2 ORDER BY seq LIMIT $3", func(e *entry) []any { return []any{&e.seq, &e.payload} }, have, from, atOnce)
	}
	part, err := read(have)
	if err != nil {
		return nil, false, err
	}
	if have > 0 && (len(part) == 0 || part[0] != entry{have, last}) {
		slog.Error("The database has lost entries that were saved. Reading all of them again.", "table", table, "had", have)
		have, lost = 0, true
		if part, err = read(0); err != nil {
			return nil, true, err
		}
	}
	for {
		for _, e := range part {
			if have > 0 && e.seq == have {
				continue
			}
			var v T
			if err := unpack(e.payload, &v); err != nil {
				return nil, lost, err
			}
			share(&v)
			more = append(more, added[T]{e.seq, mark(e.payload), v})
		}
		if len(part) < atOnce {
			return more, lost, nil
		}
		if part, err = read(part[len(part)-1].seq + 1); err != nil {
			return nil, lost, err
		}
	}
}

// sharing returns a function that keeps each host ID, and each list of them, once: most decisions are about the same hosts.
// The same goes for the note of decisions that were saved together.
func (s *Store) sharing() func(*triage.Event) {
	ids, last, note := map[string]string{}, []string(nil), ""
	if have := s.Events(); len(have) > 0 {
		last, note = have[len(have)-1].Hosts, have[len(have)-1].Reason
		for i := range have {
			for _, id := range have[i].Hosts {
				ids[id] = id
			}
		}
	}
	return func(e *triage.Event) {
		if e.Reason == note {
			e.Reason = note
		}
		note = e.Reason
		if len(e.Hosts) == 0 {
			return
		}
		if slices.Equal(e.Hosts, last) {
			e.Hosts = last
			return
		}
		for i, id := range e.Hosts {
			known, ok := ids[id]
			if !ok {
				known = strings.Clone(id)
				ids[known] = known
			}
			e.Hosts[i] = known
		}
		last = slices.Clip(e.Hosts)
	}
}

// Sync reads the decisions and settings that were saved since the last call.
func (s *Store) Sync(ctx context.Context) error {
	s.mu.RLock()
	events, lastEvent := len(s.events), s.lastEvent
	s.mu.RUnlock()
	var share func(*triage.Event) // made when there is something new
	decisions, lostEvents, err := entries(ctx, s, "triage_events", events, lastEvent, onePart, func(e *triage.Event) {
		if share == nil {
			share = s.sharing()
		}
		if e.Checked {
			e.State, e.Checked = triage.Checked, false // see triage.Event
		}
		share(e)
	})
	if err != nil {
		return err
	}
	changes, lostSettings, err := s.syncSettings(ctx)
	if err != nil {
		return err
	}
	if err := s.SyncSets(ctx); err != nil {
		return err
	}
	if err := s.SyncRatings(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if lostEvents {
		s.events = nil
	}
	if lostSettings {
		s.settings = Saves{}
	}
	if err := extend(&s.events, &s.lastEvent, decisions, "The decision history", "triage_events"); err != nil {
		return err
	}
	return s.addSettings(changes)
}

// extend adds the entries that are not in the list yet: another call may have added some of them meanwhile.
func extend[T any](have *[]T, last *string, more []added[T], what, table string) error {
	*have = slices.Grow(*have, len(more)) // once, not again and again while all of them are read at the start
	for _, e := range more {
		if e.seq <= len(*have) {
			continue
		}
		if e.seq != len(*have)+1 {
			return gap(what, table, len(*have)+1, e.seq)
		}
		*have, *last = append(*have, e.value), e.mark
	}
	return nil
}

func gap(what, table string, missing, next int) *Error {
	return &Error{http.StatusServiceUnavailable, fmt.Sprintf("%s has a gap: entry %d is missing in the table %s of the database, and the next one there is %d. Nothing of it is used. Restore the table from a backup", what, missing, table, next)}
}

// These say that somebody else saved first. What was to be saved may still be right.
var (
	errBehind = conflict("Data changed. Refresh and retry.")
	errTaken  = conflict("Another analyst saved a change. Refresh and retry.")
)

// Behind tells whether Append failed only because somebody else was faster.
func Behind(err error) bool { return err == errBehind || err == errTaken }

// Append saves decisions, all or none. It fails with status 409 when the history is longer than revision, or when
// version is older than the stored snapshot and the one before: a replica needs a moment to load a new one. SQLite has
// no snapshots, so version is not checked there.
func (s *Store) Append(ctx context.Context, events []triage.Event, revision int, version string) error {
	if len(events) == 0 {
		return &Error{http.StatusBadRequest, "Nothing to save"}
	}
	if !s.saving.TryLock() {
		return errBehind
	}
	defer s.saving.Unlock()
	if len(s.Events()) != revision {
		return errBehind
	}
	tx, commit, undo, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer undo()
	in := &Store{db: s.db, tx: tx}
	if s.pool != nil && version != "" {
		// The lock keeps a new snapshot out until the decisions are saved.
		found, err := texts(ctx, in, "SELECT 'x' FROM triage_cache WHERE id=1 AND (version=$1 OR previous=$1) FOR SHARE", version)
		if err != nil {
			return err
		}
		if len(found) == 0 {
			return conflict("Inventory changed. Reload and preview again.")
		}
	}
	last := ""
	for i := range events {
		text, err := pack(&events[i])
		if err != nil {
			return err
		}
		last = mark(text)
		err = in.exec(ctx, "INSERT INTO triage_events(seq,payload) VALUES ($1,$2)", revision+1+i, text)
		if taken(err) {
			return errTaken
		}
		if err != nil {
			return err
		}
	}
	if err := commit(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == revision {
		s.events, s.lastEvent = append(s.events, events...), last
	}
	return nil
}

// SyncTrend reads the last 90 days.
func (s *Store) SyncTrend(ctx context.Context) error {
	points, err := payloads[TrendPoint](ctx, s, "SELECT payload FROM triage_trend ORDER BY day DESC LIMIT 90")
	if err != nil {
		return err
	}
	slices.Reverse(points)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trend = points
	return nil
}

// RecordTrend saves the figures of a day in place of earlier ones for that day.
func (s *Store) RecordTrend(ctx context.Context, p TrendPoint) error {
	if err := s.put(ctx, "INSERT INTO triage_trend(day,payload) VALUES ($1,$2) ON CONFLICT(day) DO UPDATE SET payload=excluded.payload", p, p.Date); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A copy, because callers of Trend may still read the old list.
	next := slices.Clone(s.trend)
	if i := slices.IndexFunc(next, func(q TrendPoint) bool { return q.Date == p.Date }); i >= 0 {
		next[i] = p
	} else {
		next = append(next, p)
	}
	s.trend = next
	return nil
}

// runner is the database, or the transaction of a store that within made.
type runner interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (s *Store) run() runner {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

// within saves everything that work does, or nothing. SQLite has one connection, so work must use the store it gets.
func (s *Store) within(ctx context.Context, work func(*Store) error) error {
	if s.tx != nil {
		return work(s) // it is part of something larger
	}
	tx, commit, undo, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer undo()
	if err := work(&Store{db: s.db, tx: tx, whole: s}); err != nil {
		return err
	}
	return commit()
}

// begin starts a transaction. The first and the last step have the time limit of step, but not its context: with that the
// whole transaction would end.
func (s *Store) begin(ctx context.Context) (tx *sql.Tx, commit func() error, undo func(), err error) {
	ctx, stop := context.WithCancel(ctx)
	limited := func(work func() error) error {
		limit, _ := ctx.Value(impatient{}).(time.Duration)
		if limit == 0 {
			return work()
		}
		timer := time.AfterFunc(limit, stop)
		err := work()
		if !timer.Stop() && err != nil {
			return errors.Join(ErrSilent, err)
		}
		return err
	}
	if err = limited(func() error { tx, err = s.db.BeginTx(ctx, nil); return err }); err != nil {
		stop()
		return nil, nil, nil, err
	}
	return tx, func() error { return limited(tx.Commit) }, func() { tx.Rollback(); stop() }, nil
}

func (s *Store) exec(ctx context.Context, query string, args ...any) error {
	_, err := s.affected(ctx, query, args...)
	return err
}

// put runs a statement that takes a JSON payload after its other arguments.
func (s *Store) put(ctx context.Context, query string, payload any, args ...any) error {
	text, err := pack(payload)
	if err != nil {
		return err
	}
	return s.exec(ctx, query, append(args, text)...)
}

// affected returns how many rows a statement changed.
func (s *Store) affected(ctx context.Context, query string, args ...any) (n int64, err error) {
	err = step(ctx, func(ctx context.Context) error {
		done, err := s.run().ExecContext(ctx, query, withoutZeros(args)...)
		if err == nil {
			n, err = done.RowsAffected()
		}
		return err
	})
	return n, err
}

// withoutZeros replaces what PostgreSQL refuses in a text: the character 0, and bytes that are no UTF-8. Names from scanned
// hosts can have them, and so can an address that somebody types.
func withoutZeros(args []any) []any {
	for i, arg := range args {
		if text, ok := arg.(string); ok && (strings.Contains(text, "\x00") || !utf8.ValidString(text)) {
			args[i] = withoutZero(strings.ToValidUTF8(text, "\uFFFD"))
		}
	}
	return args
}

// withoutZero is for texts inside JSON too, where the character is written as an escape that withoutZeros does not see.
func withoutZero(text string) string { return strings.ReplaceAll(text, "\x00", " ") }

// list reads all rows. fields names the places in T that the columns go to. The result is never nil, because a page
// expects an empty JSON list.
func list[T any](ctx context.Context, s *Store, query string, fields func(*T) []any, args ...any) (out []T, err error) {
	err = step(ctx, func(ctx context.Context) error {
		out, err = readAll(ctx, s, query, fields, args...)
		return err
	})
	return out, err
}

func readAll[T any](ctx context.Context, s *Store, query string, fields func(*T) []any, args ...any) ([]T, error) {
	rows, err := s.run().QueryContext(ctx, query, withoutZeros(args)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var v T
		if err := rows.Scan(fields(&v)...); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func texts(ctx context.Context, s *Store, query string, args ...any) ([]string, error) {
	return list(ctx, s, query, func(t *string) []any { return []any{t} }, args...)
}

// payloads reads rows of one JSON column.
func payloads[T any](ctx context.Context, s *Store, query string, args ...any) ([]T, error) {
	rows, err := texts(ctx, s, query, args...)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(rows))
	for i, text := range rows {
		if err := unpack(text, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// payload is payloads for at most one row. Without a row it returns nil.
func payload[T any](ctx context.Context, s *Store, query string, args ...any) (*T, error) {
	rows, err := payloads[T](ctx, s, query, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

func pack(v any) (string, error) {
	var text bytes.Buffer
	to := json.NewEncoder(&text)
	to.SetEscapeHTML(false)
	err := to.Encode(v)
	return strings.TrimSuffix(text.String(), "\n"), err
}

// tuples writes the placeholders of several rows: ($1,$2),($3,$4).
func tuples(rows, columns int) string {
	var b strings.Builder
	for i := range rows * columns {
		switch {
		case i == 0:
			b.WriteByte('(')
		case i%columns == 0:
			b.WriteString("),(")
		default:
			b.WriteByte(',')
		}
		b.WriteString("$" + strconv.Itoa(i+1))
	}
	b.WriteByte(')')
	return b.String()
}

// taken tells whether a statement failed because a row with the same key exists.
func taken(err error) bool {
	if pg, ok := errors.AsType[*pgconn.PgError](err); ok {
		return pg.Code == "23505"
	}
	const constraint = 19 // the low byte of every constraint error
	lite, ok := errors.AsType[*sqlite.Error](err)
	return ok && lite.Code()&0xff == constraint
}
