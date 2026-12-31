package store

import (
	"cmp"
	"context"
	"database/sql"
	"slices"
	"time"
)

// ScanDay says that a scanner looked at a host on a day. Without a host and a scanner it says that FlawForge itself ran:
// on other days nobody knows what was scanned.
type ScanDay struct{ Host, Scanner, Day string }

// ScanMonth has a bit for each day of a month, the lowest one for the first.
type ScanMonth struct {
	Host, Scanner, Month string // 2026-12
	Days                 int
}

// RecordScans adds days to those that are known.
func (s *Store) RecordScans(ctx context.Context, rows []ScanDay) error {
	months := map[ScanMonth]int{}
	for _, r := range rows {
		if at, err := time.Parse(time.DateOnly, r.Day); err == nil {
			months[ScanMonth{Host: r.Host, Scanner: r.Scanner, Month: r.Day[:7]}] |= 1 << (at.Day() - 1)
		}
	}
	list := make([]ScanMonth, 0, len(months))
	for m, days := range months {
		m.Days = days
		list = append(list, m)
	}
	// Replicas that write at the same time must not wait for each other in a circle.
	slices.SortFunc(list, func(a, b ScanMonth) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Scanner, b.Scanner), cmp.Compare(a.Month, b.Month))
	})
	for part := range slices.Chunk(list, 500) {
		var args []any
		for _, m := range part {
			args = append(args, m.Host, m.Scanner, m.Month, m.Days)
		}
		if err := s.exec(ctx, "INSERT INTO triage_scans AS s (host,scanner,month,days) VALUES "+tuples(len(part), 4)+
			" ON CONFLICT(host,scanner,month) DO UPDATE SET days=s.days|excluded.days WHERE s.days|excluded.days<>s.days", args...); err != nil {
			return err
		}
	}
	return nil
}

// Scans returns the months of a time, both included, ordered by host and scanner.
func (s *Store) Scans(ctx context.Context, first, last string) ([]ScanMonth, error) {
	return list(ctx, s.past(), "SELECT host, scanner, month, days FROM triage_scans WHERE month>=$1 AND month<=$2 ORDER BY host, scanner, month", func(m *ScanMonth) []any {
		return []any{&m.Host, &m.Scanner, &m.Month, &m.Days}
	}, first[:7], last[:7])
}

// ScansSince is the first day on which FlawForge noted what was scanned, empty when there is none.
func (s *Store) ScansSince(ctx context.Context) (string, error) {
	rows, err := list(ctx, s.past(), "SELECT month, days FROM triage_scans WHERE host='' AND scanner='' ORDER BY month LIMIT 1", func(m *ScanMonth) []any { return []any{&m.Month, &m.Days} })
	if err != nil || len(rows) == 0 || rows[0].Days == 0 {
		return "", err
	}
	first, err := time.Parse("2006-01", rows[0].Month)
	for day := range 31 {
		if rows[0].Days&(1<<day) != 0 {
			return first.AddDate(0, 0, day).Format(time.DateOnly), err
		}
	}
	return "", err
}

// renameScans gives the days of a host to its new ID.
func (s *Store) renameScans(ctx context.Context, old, now string) error {
	return cmp.Or(s.exec(ctx, "INSERT INTO triage_scans AS s (host,scanner,month,days) SELECT $1, o.scanner, o.month, o.days FROM triage_scans o WHERE o.host=$2 ON CONFLICT(host,scanner,month) DO UPDATE SET days=s.days|excluded.days", now, old),
		s.exec(ctx, "DELETE FROM triage_scans WHERE host=$1", old))
}

// EachChange gives every fix, every return, everything that is not reported any more and every fix that was taken back
// since a day, with its proof, ordered by CVE and host. A fix has the kind that it counts as at the end of the last day. There
// can be a million, so one is in memory at a time. Do must not use the database.
func (s *Store) EachChange(ctx context.Context, first, last string, do func(*Change, string) error) error {
	joins, kind := counted("$2")
	rows, err := s.past().run().QueryContext(ctx, `SELECT c.day, c.cve, c.host, `+kind+`, c.severity, c.days, c.ontime, c.name, COALESCE(c.grp,''), c.why, COALESCE(c.pkg,''), COALESCE(c.found,''), COALESCE(c.proof, p.proof, '') FROM (
			SELECT day, cve, host, kind, severity, days, ontime, name, grp, '' AS why, pkg, found, at, CAST(NULL AS TEXT) AS proof FROM triage_changes WHERE day>=$1
			UNION ALL SELECT l.day, l.cve, l.host, '`+Unreported+`', l.severity, l.days, NULL, l.name, l.grp, l.why, l.pkg, NULL, NULL, seen.proof FROM triage_left l LEFT JOIN triage_proofs seen ON seen.cve=l.cve AND seen.host=l.host AND seen.day=l.day WHERE l.day>=$1
			UNION ALL SELECT day, cve, host, '`+Restored+`', severity, NULL, NULL, name, grp, '', pkg, NULL, NULL, proof FROM triage_restored WHERE day>=$1) c`+joins+" ORDER BY c.cve, c.host, c.day, c.kind", first, last)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c Change
		var proof string
		if err := rows.Scan(&c.Day, &c.CVE, &c.Host, &c.Kind, &c.Severity, &c.Days, &c.OnTime, &c.Name, &c.Group, &c.Why, &c.Pkg, &c.By, &proof); err != nil {
			return err
		}
		if err := do(&c, proof); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ConnectionChangesIn are the changes of all connections in a time, the oldest first.
func (s *Store) ConnectionChangesIn(ctx context.Context, first, last string) ([]ConnectionChange, error) {
	return payloads[ConnectionChange](ctx, s, "SELECT payload FROM triage_connection_changes WHERE substr(at,1,10)>=$1 AND substr(at,1,10)<=$2 ORDER BY at, id", first, last)
}

// AtOneMoment lets work read the database as it is at one moment, however long that takes. With SQLite it is the database
// itself: there everything uses one connection.
func (s *Store) AtOneMoment(ctx context.Context, work func(*Store) error) error {
	if s.pool == nil {
		return work(s)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var one int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM triage_blobs").Scan(&one); err != nil { // the moment begins with the first question
		return err
	}
	return work(&Store{db: s.db, tx: tx, pool: s.pool})
}

// Concurrent tells whether several people can use the database at the same time. SQLite has one connection for all.
func (s *Store) Concurrent() bool { return s.pool != nil }
