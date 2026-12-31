package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The kinds of a change.
const (
	Fixed    = "fixed"
	Reopened = "reopened"
)

// Change is a finding that was fixed or came back, as it is recorded. Days and OnTime are nil for one that came back.
type Change struct {
	Day      string        `json:"day"`
	CVE      string        `json:"cve"`
	Host     string        `json:"host"` // ID
	Kind     string        `json:"kind"`
	Severity int           `json:"severity"`
	Days     *int          `json:"days"`   // from the first detection to the fix
	OnTime   *int          `json:"ontime"` // 1 when fixed before its deadline, otherwise 0
	Name     string        `json:"name"`   // of the host
	Group    string        `json:"grp"`
	Pkg      string        `json:"pkg,omitempty"`   // on this host; empty when it was not recorded
	By       string        `json:"by,omitempty"`    // the scanner that found it again; empty when that was not recorded
	Why      string        `json:"why,omitempty"`   // of Unreported
	Proof    *triage.Proof `json:"proof,omitempty"` // only in a history
}

type DayCount struct {
	Day, Kind string
	N         int
}

type TeamCount struct {
	Team          string
	Open, Overdue int
}

type TeamDay struct {
	Day     string `json:"day"`
	Open    int    `json:"open"`
	Overdue int    `json:"overdue"`
}

var lastNoted struct {
	sync.Mutex
	at time.Time
}

// later is the time now, and later than whatever it returned before: a clock can stand still for some milliseconds.
func later() string {
	lastNoted.Lock()
	defer lastNoted.Unlock()
	now := time.Now().UTC().Truncate(time.Microsecond)
	if !now.After(lastNoted.at) {
		now = lastNoted.at.Add(time.Microsecond)
	}
	lastNoted.at = now
	return now.Format("2006-01-02T15:04:05.000000Z")
}

// AddChanges records changes of one kind on one day, whatever day the rows name. A change that is recorded already
// stays as it is.
func (s *Store) AddChanges(ctx context.Context, kind, day string, rows []triage.Change) error {
	if kind == Fixed && s.tx == nil { // what the decisions for many findings lose with it is noted at the same moment, or neither
		return s.within(ctx, func(s *Store) error { return s.AddChanges(ctx, kind, day, rows) })
	}
	at, again := later(), "NOTHING"
	if kind == Reopened {
		// Back, repaired, and back again on one day: the last time counts. But what Wazuh has found once needs a proof.
		again = "UPDATE SET at=excluded.at, pkg=excluded.pkg, code=COALESCE(triage_changes.code, excluded.code), found=CASE WHEN triage_changes.found='" + triage.Wazuh + "' THEN triage_changes.found ELSE excluded.found END"
	}
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			var days, onTime, code any
			if kind == Fixed {
				days, onTime = r.Days, r.OnTime
			} else if kind == Reopened && r.Rated > 0 {
				code = int(r.Rated)
			}
			args = append(args, day, r.CVE, r.Host, kind, r.Severity, days, onTime, r.Name, r.Group, at, orNull(r.Pkg), orNull(r.By), code)
		}
		if kind == Fixed {
			// Fixed, back, and fixed again on one day is fixed once. There is one row for a day, so the one that says that it
			// came back goes, or the finding would count as open for ever. But when the day began with it fixed, it has come back
			// once more than it says, and the row stays: then the fix is the last thing of that day.
			var pairs []any
			for _, r := range part {
				pairs = append(pairs, r.CVE, r.Host)
			}
			on := " AND (cve, host) IN (VALUES " + tuples(len(part), 2) + ") AND day=$" + strconv.Itoa(2*len(part)+1)
			if err := s.exec(ctx, "DELETE FROM triage_changes WHERE kind='reopened'"+on+` AND EXISTS (SELECT 1 FROM triage_changes f WHERE f.kind='fixed' AND f.day=triage_changes.day AND f.cve=triage_changes.cve AND f.host=triage_changes.host)
				AND NOT EXISTS (SELECT 1 FROM triage_changes e WHERE e.kind='fixed' AND e.day<triage_changes.day AND e.cve=triage_changes.cve AND e.host=triage_changes.host
					AND NOT EXISTS (SELECT 1 FROM triage_changes r WHERE r.kind='reopened' AND r.day<triage_changes.day AND r.cve=e.cve AND r.host=e.host AND (r.day>e.day OR r.day=e.day AND COALESCE(r.at,'')>COALESCE(e.at,''))))`, append(pairs, day)...); err != nil {
				return err
			}
			if err := s.exec(ctx, "UPDATE triage_changes SET at=$"+strconv.Itoa(2*len(part)+2)+" WHERE kind='fixed'"+on+" AND EXISTS (SELECT 1 FROM triage_changes r WHERE r.kind='reopened' AND r.day=triage_changes.day AND r.cve=triage_changes.cve AND r.host=triage_changes.host)", append(pairs, day, at)...); err != nil {
				return err
			}
		}
		if err := s.exec(ctx, "INSERT INTO triage_changes(day,cve,host,kind,severity,days,ontime,name,grp,at,pkg,found,code) VALUES "+tuples(len(part), 13)+" ON CONFLICT(cve,host,kind,day) DO "+again, args...); err != nil {
			return err
		}
	}
	if kind == Fixed {
		return errors.Join(s.addProofs(ctx, day, rows), s.leaveSets(ctx, rows))
	}
	return nil
}

// orNull stores nothing for an empty text.
func orNull(text string) any {
	if text == "" {
		return nil
	}
	return text
}

// SeenAgainSince returns what Wazuh found again since a day, and is neither fixed since then nor waiting.
func (s *Store) SeenAgainSince(ctx context.Context, day string) ([]triage.Change, error) {
	return list(ctx, s, `SELECT day, cve, host, severity, name, COALESCE(grp,''), COALESCE(pkg,''), COALESCE(code,0) FROM triage_changes c WHERE kind='reopened' AND day >= $1 AND COALESCE(found,$2)=$2
		AND NOT EXISTS (SELECT 1 FROM triage_changes f WHERE f.cve=c.cve AND f.host=c.host AND f.kind='fixed' AND (f.day > c.day OR f.day=c.day AND COALESCE(f.at,'9') >= COALESCE(c.at,'')))
		AND NOT EXISTS (SELECT 1 FROM triage_pending p WHERE p.cve=c.cve AND p.host=c.host) ORDER BY day, cve, host`, func(c *triage.Change) []any {
		return []any{&c.Day, &c.CVE, &c.Host, &c.Severity, &c.Name, &c.Group, &c.Pkg, &c.Rated}
	}, day, triage.Wazuh)
}

// LeaveUnproven records findings that leave without a repair, and forgets that they waited. One whose CVE is still open on its
// host has no row, and is forgotten all the same.
func (s *Store) LeaveUnproven(ctx context.Context, day string, rows []triage.Change, settled []triage.Pending) error {
	if len(rows)+len(settled) == 0 {
		return nil
	}
	return s.within(ctx, func(s *Store) error {
		if err := s.AddLeft(ctx, day, rows); err != nil {
			return err
		}
		return s.DropPending(ctx, settled)
	})
}

// Settle records fixes and forgets that they were waiting, both or nothing: a fix that is still waiting after it was
// recorded would count again on another day.
func (s *Store) Settle(ctx context.Context, fixed map[string][]triage.Change, settled []triage.Pending) error {
	return s.within(ctx, func(s *Store) error {
		for _, day := range slices.Sorted(maps.Keys(fixed)) {
			if err := s.AddChanges(ctx, Fixed, day, fixed[day]); err != nil {
				return err
			}
		}
		return s.DropPending(ctx, settled)
	})
}

// PruneChanges deletes the changes before a day, and the fixes that wait since then: their hosts are gone. Decisions,
// settings, comments and records are never deleted.
func (s *Store) PruneChanges(ctx context.Context, before string) error {
	return errors.Join(s.exec(ctx, "DELETE FROM triage_pending WHERE since < $1", before), s.pruneTaken(ctx, before), s.exec(ctx, "DELETE FROM triage_left WHERE day < $1", before), s.exec(ctx, "DELETE FROM triage_restored WHERE day < $1", before), s.exec(ctx, "DELETE FROM triage_proofs WHERE day < $1", before), s.exec(ctx, "DELETE FROM triage_changes WHERE day < $1", before))
}

// FixedBefore returns the rows whose finding was recorded as fixed and not as reopened since. A finding that was
// reopened once must not count again each time a re-scan removes and rewrites it.
func (s *Store) FixedBefore(ctx context.Context, rows []triage.Change) ([]triage.Change, error) {
	var cves []string
	for _, r := range rows {
		cves = append(cves, r.CVE)
	}
	slices.Sort(cves)
	type key struct{ cve, host, kind string }
	last := map[key]string{}
	for part := range slices.Chunk(slices.Compact(cves), 500) {
		var args []any
		for _, cve := range part {
			args = append(args, cve)
		}
		found, err := list(ctx, s, "SELECT cve, host, kind, MAX(day || ' ' || COALESCE(at,'')) FROM triage_changes WHERE cve IN "+tuples(1, len(part))+" GROUP BY cve, host, kind", func(c *Change) []any {
			return []any{&c.CVE, &c.Host, &c.Kind, &c.Day}
		}, args...)
		if err != nil {
			return nil, err
		}
		for _, c := range found {
			last[key{c.CVE, c.Host, c.Kind}] = c.Day
		}
	}
	var out []triage.Change
	for _, r := range rows {
		if last[key{r.CVE, r.Host, Fixed}] > last[key{r.CVE, r.Host, Reopened}] {
			out = append(out, r)
		}
	}
	return out, nil
}

// WithFixes returns those of some hosts that have a fix in the history.
func (s *Store) WithFixes(ctx context.Context, hosts []string) (map[string]bool, error) {
	out := map[string]bool{}
	for part := range slices.Chunk(hosts, 500) {
		args := make([]any, len(part))
		for i, h := range part {
			args[i] = h
		}
		some, err := texts(ctx, s, "SELECT DISTINCT host FROM triage_changes WHERE kind='fixed' AND host IN "+tuples(1, len(part)), args...)
		if err != nil {
			return nil, err
		}
		for _, h := range some {
			out[h] = true
		}
	}
	return out, nil
}

func (s *Store) HasChanges(ctx context.Context) (yes bool, err error) {
	err = step(ctx, func(ctx context.Context) error {
		return s.past().db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM triage_changes)").Scan(&yes)
	})
	return
}

// ChangesByDay counts the fixes and the returns since a day.
func (s *Store) ChangesByDay(ctx context.Context, since string, hosts []string) ([]DayCount, error) {
	joins, kind := counted("")
	some, args := s.onHosts(hosts, []any{since})
	return list(ctx, s.past(), "SELECT c.day, "+kind+", COUNT(*) FROM triage_changes c"+joins+" WHERE c.day >= $1 AND "+kind+" IN ('fixed','reopened')"+some+" GROUP BY 1, 2 ORDER BY 1", func(c *DayCount) []any {
		return []any{&c.Day, &c.Kind, &c.N}
	}, args...)
}

// onHosts is the condition for the changes of some hosts, or of all when there is no list. The list is one argument, see where.
func (s *Store) onHosts(hosts []string, args []any) (string, []any) {
	if hosts == nil {
		return "", args
	}
	_, list := s.where(&Span{Hosts: hosts})
	at := "$" + strconv.Itoa(len(args)+1)
	if s.pool != nil {
		return " AND c.host IN (SELECT jsonb_array_elements_text(" + at + "::text::jsonb))", append(args, list...)
	}
	return " AND +c.host IN (SELECT value FROM json_each(" + at + "))", append(args, list...)
}

func (s *Store) changes(ctx context.Context, rest string, args ...any) ([]Change, error) {
	return list(ctx, s.past(), "SELECT day, cve, host, kind, severity, days, ontime, name, COALESCE(grp,''), COALESCE(pkg,''), COALESCE(found,'') FROM triage_changes "+rest, changeFields, args...)
}

func changeFields(c *Change) []any {
	return []any{&c.Day, &c.CVE, &c.Host, &c.Kind, &c.Severity, &c.Days, &c.OnTime, &c.Name, &c.Group, &c.Pkg, &c.By}
}

// ChangesOfCVE returns the changes of a CVE, the newest first.
func (s *Store) ChangesOfCVE(ctx context.Context, cve string, limit int) ([]Change, error) {
	return s.changes(ctx, "WHERE cve=$1 ORDER BY day DESC, COALESCE(at,'') DESC LIMIT $2", cve, limit)
}

// HistoryOfCVE has also the findings that are not reported any more without a repair.
func (s *Store) HistoryOfCVE(ctx context.Context, cve string, limit int) ([]Change, error) {
	a, err := s.ChangesOfCVE(ctx, cve, limit)
	b, more := s.left(ctx, "WHERE cve=$1 ORDER BY day DESC LIMIT $2", cve, limit)
	c, failed := s.restored(ctx, "WHERE cve=$1 ORDER BY day DESC LIMIT $2", cve, limit)
	all := newest(c, newest(a, b, limit), limit)
	return all, errors.Join(err, more, failed, s.withProofs(ctx, all, "cve", cve))
}

// HistoryOfHost is the same for a host.
func (s *Store) HistoryOfHost(ctx context.Context, host string, limit int, others ...string) ([]Change, error) {
	a, err := s.ChangesOfHost(ctx, host, limit, others...)
	where, args := underAny(host, limit, others)
	b, more := s.left(ctx, where, args...)
	c, failed := s.restored(ctx, where, args...)
	more = errors.Join(more, failed)
	all := newest(c, newest(a, b, limit), limit)
	for _, id := range append([]string{host}, others...) {
		more = errors.Join(more, s.withProofs(ctx, all, "host", id))
	}
	return all, errors.Join(err, more)
}

// ChangesOfHost returns the changes on a host, the newest first. The history can have it under other IDs too.
func (s *Store) ChangesOfHost(ctx context.Context, host string, limit int, others ...string) ([]Change, error) {
	where, args := underAny(host, limit, others)
	return s.changes(ctx, where, args...)
}

func underAny(host string, limit int, others []string) (string, []any) {
	args := []any{host}
	for _, id := range others {
		args = append(args, id)
	}
	return "WHERE host IN " + tuples(1, len(args)) + fmt.Sprintf(" ORDER BY day DESC, cve LIMIT $%d", len(args)+1), append(args, limit)
}

// since returns the changes from a day on, the first argument, each with the kind that it counts as today.
func (s *Store) since(ctx context.Context, rest string, args ...any) ([]Change, error) {
	joins, kind := counted("")
	return list(ctx, s.past(), "SELECT c.day, c.cve, c.host, "+kind+", c.severity, c.days, c.ontime, c.name, COALESCE(c.grp,''), COALESCE(c.pkg,''), COALESCE(c.found,'') FROM triage_changes c"+joins+" WHERE c.day >= $1"+rest, changeFields, args...)
}

// RecentChanges returns the changes since a day, the newest first.
func (s *Store) RecentChanges(ctx context.Context, since string, limit int) ([]Change, error) {
	return s.since(ctx, " ORDER BY c.day DESC, c.kind, c.cve LIMIT $2", since, limit)
}

// ChangeColumns are the columns of the list of changes that can be filtered.
var ChangeColumns = []string{"cve", "day", "days", "host", "kind", "severity"}

// changeSays is what a change says in a column, as the page writes it. Both kinds of database understand it.
func changeSays(as, column string) string {
	switch column {
	case "day":
		month := "CASE substr(c.day,6,2)"
		for i, name := range strings.Fields("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec") {
			month += fmt.Sprintf(" WHEN '%02d' THEN '%s'", i+1, name)
		}
		return "(CAST(CAST(substr(c.day,9,2) AS INTEGER) AS TEXT)||' '||" + month + " END||' '||substr(c.day,1,4))"
	case "severity":
		return "(CASE c.severity WHEN 4 THEN 'Critical' WHEN 3 THEN 'High' WHEN 2 THEN 'Medium' WHEN 1 THEN 'Low' ELSE 'Unknown' END)"
	case "days": // only a fix took time
		return "(CASE WHEN " + as + "='fixed' THEN COALESCE(CAST(c.days AS TEXT),'') ELSE '' END)"
	case "kind":
		return as
	case "host":
		return "c.name"
	}
	return "c.cve"
}

// someChanges is the condition for changes of one kind that the filters of the columns let through.
func someChanges(as, kind string, by columns.Filters, args []any) (string, []any) {
	some := ""
	value := func(x any) string {
		args = append(args, x)
		return "$" + strconv.Itoa(len(args))
	}
	among := func(texts []string) string {
		out := make([]string, len(texts))
		for i, text := range texts {
			out[i] = value(text)
		}
		return "(" + strings.Join(out, ",") + ")"
	}
	if kind != "" {
		some += " AND " + as + "=" + value(kind)
	}
	for _, name := range slices.Sorted(maps.Keys(by)) {
		f, says := by[name], changeSays(as, name)
		if sign, limit, ok := columns.Compared(f.Text); ok { // only the time to a fix is a figure
			if name != "days" {
				some += " AND 1=0"
			} else {
				some += " AND " + as + "='fixed' AND c.days" + sign + strconv.FormatFloat(limit, 'f', -1, 64)
			}
		} else if text := strings.TrimSpace(f.Text); text != "" {
			some += " AND lower(" + says + ") LIKE lower(" + value("%"+strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(text)+"%") + ") ESCAPE '!'"
		}
		switch {
		case f.Only == nil:
		case len(*f.Only) == 0:
			some += " AND 1=0"
		default:
			some += " AND " + says + " IN " + among(*f.Only)
		}
		if len(f.Not) > 0 {
			some += " AND " + says + " NOT IN " + among(f.Not)
		}
	}
	return some, args
}

// ChangeValues counts what the changes since a day say in a column.
func (s *Store) ChangeValues(ctx context.Context, since, kind string, hosts []string, by columns.Filters, column string, limit int) (out []columns.Value, total int, err error) {
	joins, as := counted("")
	of, args := s.onHosts(hosts, []any{since})
	some, args := someChanges(as, kind, by.ToChoose(column), args)
	some = of + some
	says := changeSays(as, column)
	order := map[string]string{"day": "MIN(c.day)", "severity": "MIN(c.severity)", "days": "MIN(c.days)"}[column]
	if order == "" {
		order = "1"
	}
	rows, err := s.past().db.QueryContext(ctx, "SELECT "+says+", COUNT(*), COUNT(*) OVER () FROM triage_changes c"+joins+" WHERE c.day >= $1"+some+" GROUP BY 1 ORDER BY "+order+", 1 LIMIT "+strconv.Itoa(limit), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out = []columns.Value{}
	for rows.Next() {
		var v columns.Value
		if err := rows.Scan(&v.Text, &v.Rows, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// ChangesPage returns some of the changes since a day that count as one kind, or of all, the newest first, and how many there
// are.
func (s *Store) ChangesPage(ctx context.Context, since, kind string, hosts []string, by columns.Filters, sort string, up bool, limit, offset int) (rows []Change, total int, err error) {
	joins, as := counted("")
	of, args := s.onHosts(hosts, []any{since})
	some, args := someChanges(as, kind, by, args)
	some = of + some
	if err = s.past().db.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_changes c"+joins+" WHERE c.day >= $1"+some, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// Only these words come into the statement. What has no value comes last.
	order := map[string]string{"kind": as, "cve": "c.cve", "host": "c.name", "severity": "c.severity", "days": "c.days"}[sort]
	way := map[bool]string{true: " ASC", false: " DESC"}[up]
	switch {
	case sort == "days":
		order = as + "<>'fixed', c.days" + way + ", c.day DESC" // the others took no time
	case order != "":
		order += way + ", c.day DESC"
	case sort == "day":
		order = "c.day" + way
	default:
		order = "c.day DESC"
	}
	n := len(args)
	rows, err = s.since(ctx, some+" ORDER BY "+order+", c.kind, c.cve, c.host LIMIT $"+strconv.Itoa(n+1)+" OFFSET $"+strconv.Itoa(n+2), append(args, limit, offset)...)
	return rows, total, err
}

// AddPending remembers findings that disappeared. For one that is waiting already, the last time counts: it was back in
// between.
func (s *Store) AddPending(ctx context.Context, rows []triage.Pending) error {
	if len(rows) == 0 {
		return nil
	}
	return s.within(ctx, func(s *Store) error {
		for part := range slices.Chunk(rows, 1000) {
			var args []any
			for i := range part {
				r := &part[i]
				text, err := pack(r)
				if err != nil {
					return err
				}
				args = append(args, r.CVE, r.Host, Stamp(r.Since), text)
			}
			if err := s.exec(ctx, "INSERT INTO triage_pending(cve,host,since,payload) VALUES "+tuples(len(part), 4)+" ON CONFLICT(cve,host) DO UPDATE SET since=excluded.since, payload=excluded.payload", args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) Pending(ctx context.Context) ([]triage.Pending, error) { return s.pending(ctx, "") }

func (s *Store) pending(ctx context.Context, where string, args ...any) ([]triage.Pending, error) {
	rows, err := s.run().QueryContext(ctx, "SELECT since, payload FROM triage_pending "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out, read := []triage.Pending{}, triage.NewPendingReader()
	var payload sql.RawBytes
	for rows.Next() {
		var since string
		if err := rows.Scan(&since, &payload); err != nil {
			return nil, err
		}
		p, err := read.Read(payload)
		if err != nil {
			return nil, err
		}
		if p.Since, err = time.Parse(time.RFC3339, since); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) DropPending(ctx context.Context, rows []triage.Pending) error {
	if len(rows) == 0 {
		return nil
	}
	return s.within(ctx, func(s *Store) error {
		for part := range slices.Chunk(rows, 500) {
			var args []any
			for _, r := range part {
				args = append(args, r.CVE, r.Host)
			}
			if err := s.exec(ctx, "DELETE FROM triage_pending WHERE (cve, host) IN (VALUES "+tuples(len(part), 2)+")", args...); err != nil {
				return err
			}
		}
		return nil
	})
}

// Tidy gives the space of deleted pending rows back to the disk and returns the number of bytes. A re-scan adds and
// removes hundreds of thousands of rows, and PostgreSQL keeps the file at its largest size. The table is locked while
// it is rewritten, so this happens only above 50 MB and when the rows fill less than a quarter of that.
func (s *Store) Tidy(ctx context.Context) (freed int64, err error) {
	if s.pool == nil {
		return 0, nil
	}
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Release()
	defer end(conn)
	// One replica is enough.
	if mine, err := s.tryLock(ctx, conn, tidyLock, tidyTime); err != nil || mine == nil {
		return 0, err
	}

	const size = "SELECT pg_total_relation_size('triage_pending')"
	var before, used, after int64
	if err := conn.QueryRow(ctx, size).Scan(&before); err != nil || before <= 50<<20 {
		return 0, err
	}
	if err := conn.QueryRow(ctx, "SELECT COALESCE(SUM(pg_column_size(p)),0) FROM triage_pending p").Scan(&used); err != nil || used*4 >= before {
		return 0, err
	}
	// Every other statement on the table queues behind a VACUUM that waits for its lock.
	if _, err := conn.Exec(ctx, "SET lock_timeout='3s'"); err != nil {
		return 0, err
	}
	if _, err := conn.Exec(ctx, "VACUUM (FULL, ANALYZE) triage_pending"); err != nil {
		if pg, ok := errors.AsType[*pgconn.PgError](err); ok && pg.Code == "55P03" {
			return 0, nil // in use; the next call tries again
		}
		return 0, err
	}
	err = conn.QueryRow(ctx, size).Scan(&after)
	return before - after, err
}

// RecordTeams saves the open findings of every team for a day.
func (s *Store) RecordTeams(ctx context.Context, day string, rows []TeamCount) error {
	if len(rows) == 0 {
		return nil
	}
	var args []any
	for _, r := range rows {
		if err := s.exec(ctx, "INSERT INTO triage_team_trend(day,team,open,overdue) VALUES ($1,$2,$3,$4) ON CONFLICT(day,team) DO UPDATE SET open=excluded.open, overdue=excluded.overdue", day, r.Team, r.Open, r.Overdue); err != nil {
			return err
		}
		args = append(args, r.Team)
	}
	// A team that lost its last host today must not count twice in the sum for the fleet.
	return s.exec(ctx, fmt.Sprintf("DELETE FROM triage_team_trend WHERE team NOT IN %s AND day=$%d", tuples(1, len(rows)), len(rows)+1), append(args, day)...)
}

// TeamTrend returns the figures of a team per day. "all" adds up every team of that day, also teams removed since.
func (s *Store) TeamTrend(ctx context.Context, team, since string) ([]TeamDay, error) {
	fields := func(t *TeamDay) []any { return []any{&t.Day, &t.Open, &t.Overdue} }
	if team == "all" {
		return list(ctx, s.past(), "SELECT day, SUM(open), SUM(overdue) FROM triage_team_trend WHERE day >= $1 GROUP BY day ORDER BY day", fields, since)
	}
	return list(ctx, s.past(), "SELECT day, open, overdue FROM triage_team_trend WHERE team=$1 AND day >= $2 ORDER BY day", fields, team, since)
}

// stillFixed are the fixes since a day that still count: the finding has not come back, and does not wait again.
const stillFixed = `FROM triage_changes c WHERE kind='fixed' AND day >= $1
		AND NOT EXISTS (SELECT 1 FROM triage_changes r WHERE r.cve=c.cve AND r.host=c.host AND (r.day > c.day OR r.day=c.day AND r.at > c.at))
		AND NOT EXISTS (SELECT 1 FROM triage_pending p WHERE p.cve=c.cve AND p.host=c.host)`

// withoutProof are those of them that nobody has proven.
const withoutProof = stillFixed + `
		AND NOT EXISTS (SELECT 1 FROM triage_proofs p WHERE p.cve=c.cve AND p.host=c.host AND p.day=c.day)`

// FixesSince returns the fixes since a day whose finding has not come back, with a proof or without one.
func (s *Store) FixesSince(ctx context.Context, day string) ([]triage.Change, error) {
	return s.fixes(ctx, stillFixed, day)
}

// UnprovenSince returns those of them without a proof.
func (s *Store) UnprovenSince(ctx context.Context, day string) ([]triage.Change, error) {
	return s.fixes(ctx, withoutProof, day)
}

func (s *Store) fixes(ctx context.Context, which, day string) ([]triage.Change, error) {
	return list(ctx, s, `SELECT day, cve, host, severity, COALESCE(days,0), COALESCE(ontime,0), name, COALESCE(grp,''), COALESCE(pkg,'') `+which+` ORDER BY day, cve, host`, func(c *triage.Change) []any {
		return []any{&c.Day, &c.CVE, &c.Host, &c.Severity, &c.Days, &c.OnTime, &c.Name, &c.Group, &c.Pkg}
	}, day)
}

// checkedBlob has the time of the last check of fixes without a proof, by the rule that a kernel counts only when it is known
// to run.
const checkedBlob = "fixes:checked:kernels"

// waitingBlob has the day from which fixes are checked while some of them wait for the list of their host. It is empty when none
// does.
const waitingBlob = "fixes:waiting"

// CheckFrom returns the day from which fixes have to be checked: the given one, or an earlier one from which some still wait.
func (s *Store) CheckFrom(ctx context.Context, day string) (string, error) {
	first := ""
	if _, err := s.LoadBlob(ctx, waitingBlob, &first); err != nil {
		return "", err
	}
	if first == "" {
		return day, nil
	}
	return min(first, day), nil
}

// KeepChecking has the fixes since a day checked until TakeBack was about all of them.
func (s *Store) KeepChecking(ctx context.Context, day string) error {
	first := ""
	if _, err := s.LoadBlob(ctx, waitingBlob, &first); err != nil || first == day {
		return err
	}
	return s.SaveBlob(ctx, waitingBlob, day)
}

// Unchecked tells whether a fix since that day has no proof and came after the last check. Those from the first
// days are like that, and most of them have no time either. While some wait, all count.
func (s *Store) Unchecked(ctx context.Context, day string) (bool, error) {
	first, last := "", ""
	if _, err := s.LoadBlob(ctx, waitingBlob, &first); err != nil {
		return false, err
	}
	if first == "" {
		if _, err := s.LoadBlob(ctx, checkedBlob, &last); err != nil {
			return false, err
		}
	}
	found, err := list(ctx, s, `SELECT cve `+withoutProof+` AND (c.at IS NULL OR c.at > $2) LIMIT 1`, func(cve *string) []any { return []any{cve} }, day, last)
	return len(found) > 0, err
}

// CheckTime is what a check of fixes has to note: the time before it has read them. One that another replica records
// meanwhile is for the next check.
func CheckTime() string { return later() }

// TakeBack removes fixes that were none. Their findings wait again, as if they had never been fixed. Those in lost are not
// open, they only lose the word "fixed" and keep their day. All that were checked get the time of the check.
// Unless it was about all, the next check looks at them once more.
func (s *Store) TakeBack(ctx context.Context, at string, all bool, checked []triage.Change, rows, lost []triage.Pending) error {
	return s.within(ctx, func(s *Store) error {
		for part := range slices.Chunk(slices.Concat(rows, lost), 300) {
			var args []any
			for _, r := range part {
				args = append(args, r.CVE, r.Host, r.Day)
			}
			if err := s.exec(ctx, "DELETE FROM triage_changes WHERE kind='fixed' AND (cve, host, day) IN (VALUES "+tuples(len(part), 3)+")", args...); err != nil {
				return err
			}
		}
		for part := range slices.Chunk(checked, 300) {
			var args []any
			for _, r := range part {
				args = append(args, r.CVE, r.Host, r.Day)
			}
			if err := s.exec(ctx, "UPDATE triage_changes SET at=$"+strconv.Itoa(3*len(part)+1)+" WHERE kind='fixed' AND at IS NULL AND (cve, host, day) IN (VALUES "+tuples(len(part), 3)+")", append(args, at)...); err != nil {
				return err
			}
		}
		if err := s.AddPending(ctx, rows); err != nil {
			return err
		}
		left := map[string][]triage.Change{}
		for _, r := range lost {
			left[r.Day] = append(left[r.Day], r.Change)
		}
		for day, rows := range left {
			if err := s.AddLeft(ctx, day, rows); err != nil {
				return err
			}
		}
		if !all {
			return nil
		}
		if err := s.SaveBlob(ctx, waitingBlob, ""); err != nil {
			return err
		}
		return s.SaveBlob(ctx, checkedBlob, at)
	})
}

// BlobMark changes with every save of a blob. It is empty without one.
func (s *Store) BlobMark(ctx context.Context, name string) (string, error) {
	rows, err := list(ctx, s, "SELECT COALESCE(created,'') FROM triage_blobs WHERE name=$1", func(t *string) []any { return []any{t} }, name)
	if err != nil || len(rows) == 0 {
		return "", err
	}
	return rows[0], nil
}
