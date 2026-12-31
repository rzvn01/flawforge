package store

import (
	"context"
	"slices"
	"strconv"
)

// The kinds of a fix that does not count as one: its finding came back in the time that is asked about, or nothing says what
// was seen. Wherever fixes are counted, Fixed stands only for the others.
const (
	FoundAgain = "found-again"
	NoRecord   = "no-record"
)

// counted is what a change c counts as in a time that begins on the day $1 and ends on the day until, an argument too. An
// empty one means now. Joins belong behind the changes, and kind is the expression for the word.
func counted(until string) (joins, kind string) {
	if until != "" {
		until = " AND day<=" + until
	}
	joins = " LEFT JOIN triage_proofs p ON c.kind='fixed' AND p.cve=c.cve AND p.host=c.host AND p.day=c.day" +
		" LEFT JOIN (SELECT cve, host, MAX(day||' '||COALESCE(at,'')) AS last FROM triage_changes WHERE kind='reopened' AND day>=$1" + until + " GROUP BY cve, host) r ON c.kind='fixed' AND r.cve=c.cve AND r.host=c.host"
	kind = "CASE WHEN c.kind<>'fixed' THEN c.kind WHEN r.last>c.day||' '||COALESCE(c.at,'') THEN '" + FoundAgain + "' WHEN p.cve IS NOT NULL THEN 'fixed' ELSE '" + NoRecord + "' END"
	return
}

// countedIn gives the changes of a time for a query, with the joins of counted, and the arguments so far.
func (s *Store) countedIn(p *Span) (from, kind string, args []any) {
	hosts, args := s.where(p)
	joins, kind := counted("$2")
	return " FROM (SELECT * FROM triage_changes WHERE day>=$1 AND day<=$2" + hosts + ") c" + joins, kind, append([]any{p.First, p.Last}, args...)
}

// Repair is a number of changes of a time on one host that are alike.
type Repair struct {
	Host string
	// Fixed, FoundAgain, NoRecord or Reopened.
	Kind     string
	Severity int
	// Of a fix: from the first day of the finding to it, and whether that was within the deadline.
	Days   int
	OnTime bool
	N      int
}

// EachRepair gives the fixes and the returns of a time, one group at a time, so that a long history does not have to be in
// memory. Do must not use the database.
func (s *Store) EachRepair(ctx context.Context, p Span, do func(*Repair)) error {
	from, kind, args := s.countedIn(&p)
	rows, err := s.past().run().QueryContext(ctx, "SELECT c.host, "+kind+", c.severity, COALESCE(c.days,0), COALESCE(c.ontime,0), COUNT(*)"+from+" GROUP BY 1, 2, 3, 4, 5", withoutZeros(args)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Repair
		var onTime int
		if err := rows.Scan(&r.Host, &r.Kind, &r.Severity, &r.Days, &onTime, &r.N); err != nil {
			return err
		}
		r.OnTime = onTime > 0
		do(&r)
	}
	return rows.Err()
}

// EachGone gives the findings of some CVEs that were fixed or not reported any more after a day. Do must not use the database.
func (s *Store) EachGone(ctx context.Context, after string, cves []string, do func(*Change)) error {
	for part := range slices.Chunk(cves, 500) {
		args := make([]any, len(part), len(part)+1)
		for i, cve := range part {
			args[i] = cve
		}
		which := " WHERE cve IN " + tuples(1, len(part)) + " AND days IS NOT NULL AND day>$" + strconv.Itoa(len(part)+1)
		if err := s.eachGone(ctx, "SELECT day, cve, host, severity, days FROM triage_changes"+which+" AND kind='fixed' UNION ALL SELECT day, cve, host, severity, days FROM triage_left"+which, append(args, after), do); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) eachGone(ctx context.Context, query string, args []any, do func(*Change)) error {
	rows, err := s.past().run().QueryContext(ctx, query, withoutZeros(args)...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c Change
		if err := rows.Scan(&c.Day, &c.CVE, &c.Host, &c.Severity, &c.Days); err != nil {
			return err
		}
		do(&c)
	}
	return rows.Err()
}
