package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Unreported is a finding that no scanner reports any more although nothing shows that it was repaired. It has a table of
// its own, so that no figure of fixes counts it.
const Unreported = "unreported"

// AddLeft records them for a day, with the reason in Why.
func (s *Store) AddLeft(ctx context.Context, day string, rows []triage.Change) error {
	if s.tx == nil {
		return s.within(ctx, func(s *Store) error { return s.AddLeft(ctx, day, rows) })
	}
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			args = append(args, day, r.CVE, r.Host, r.Severity, r.Days, r.Name, r.Group, r.Why, orNull(r.Pkg))
		}
		if err := s.exec(ctx, "INSERT INTO triage_left(day,cve,host,severity,days,name,grp,why,pkg) VALUES "+tuples(len(part), 9)+" ON CONFLICT DO NOTHING", args...); err != nil {
			return err
		}
	}
	return errors.Join(s.addProofs(ctx, day, rows), s.leaveSets(ctx, rows))
}

// addProofs keeps what was seen. The last one of a day counts.
func (s *Store) addProofs(ctx context.Context, day string, rows []triage.Change) error {
	rows = slices.DeleteFunc(slices.Clone(rows), func(r triage.Change) bool { return r.Proof == nil })
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			text, err := pack(r.Proof)
			if err != nil {
				return err
			}
			args = append(args, day, r.CVE, r.Host, text)
		}
		if err := s.exec(ctx, "INSERT INTO triage_proofs(day,cve,host,proof) VALUES "+tuples(len(part), 4)+" ON CONFLICT(cve,host,day) DO UPDATE SET proof=excluded.proof", args...); err != nil {
			return err
		}
	}
	return nil
}

// withProofs adds what was seen to changes, which are all of one CVE or of one host.
func (s *Store) withProofs(ctx context.Context, rows []Change, column, value string) error {
	type row struct{ day, cve, host, proof string }
	list, err := list(ctx, s.past(), "SELECT day, cve, host, proof FROM triage_proofs WHERE "+column+"=$1", func(r *row) []any { return []any{&r.day, &r.cve, &r.host, &r.proof} }, value)
	if err != nil {
		return err
	}
	type key struct{ day, cve, host string }
	of := map[key]string{}
	for _, r := range list {
		of[key{r.day, r.cve, r.host}] = r.proof
	}
	for i := range rows {
		text := of[key{rows[i].Day, rows[i].CVE, rows[i].Host}]
		if text == "" || rows[i].Kind == Reopened || rows[i].Kind == Restored {
			continue
		}
		rows[i].Proof = &triage.Proof{}
		if err := json.Unmarshal([]byte(text), rows[i].Proof); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) left(ctx context.Context, rest string, args ...any) ([]Change, error) {
	rows, err := list(ctx, s.past(), "SELECT day, cve, host, severity, days, name, COALESCE(grp,''), why, COALESCE(pkg,'') FROM triage_left l "+rest, func(c *Change) []any {
		return []any{&c.Day, &c.CVE, &c.Host, &c.Severity, &c.Days, &c.Name, &c.Group, &c.Why, &c.Pkg}
	}, args...)
	for i := range rows {
		rows[i].Kind = Unreported
	}
	return rows, err
}

// Known returns where some CVEs were fixed, lost or found again before a day, each host once.
func (s *Store) Known(ctx context.Context, cves []string, before string) (all []Change, err error) {
	for part := range slices.Chunk(cves, 500) {
		args := make([]any, len(part), len(part)+1)
		for i, cve := range part {
			args[i] = cve
		}
		which := " WHERE cve IN " + tuples(1, len(part)) + " AND day<$" + strconv.Itoa(len(part)+1)
		var parts []string
		for _, table := range []string{"triage_changes", "triage_left", "triage_restored"} {
			parts = append(parts, "SELECT cve, host, name, COALESCE(grp,'') AS grp FROM "+table+which)
		}
		rows, err := list(ctx, s, strings.Join(parts, " UNION "), func(c *Change) []any { return []any{&c.CVE, &c.Host, &c.Name, &c.Group} }, append(args, before)...)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
	}
	return all, nil
}

// LeftOf returns the first day of each finding that a host lost without a repair, and that was not fixed since.
func (s *Store) LeftOf(ctx context.Context, host string) (map[string]int, error) {
	rows, err := s.left(ctx, "WHERE host=$1 AND NOT EXISTS (SELECT 1 FROM triage_changes c WHERE c.cve=l.cve AND c.host=l.host AND c.kind='fixed' AND c.day>=l.day)", host)
	out := map[string]int{}
	for _, r := range rows {
		at, bad := time.Parse(time.DateOnly, r.Day)
		if bad != nil || r.Days == nil {
			continue
		}
		on := int(at.Unix() / 86400)
		if first, ok := out[r.CVE]; !ok || on-*r.Days < first {
			out[r.CVE] = on - *r.Days
		}
	}
	return out, err
}

// LeftCount is a number of findings that were not reported any more on a day, so many days after they were found.
type LeftCount struct {
	Day, Why string
	Days     *int
	N        int
}

// LeftIn counts what left in a time without a fix.
func (s *Store) LeftIn(ctx context.Context, p Span) ([]LeftCount, error) {
	hosts, args := s.where(&p)
	return list(ctx, s.past(), "SELECT day, why, days, COUNT(*) FROM triage_left WHERE day>=$1 AND day<=$2"+hosts+" GROUP BY day, why, days", func(c *LeftCount) []any { return []any{&c.Day, &c.Why, &c.Days, &c.N} }, append([]any{p.First, p.Last}, args...)...)
}

// newest puts two lists of changes together, the newest first.
func newest(a, b []Change, limit int) []Change {
	all := slices.Concat(a, b)
	slices.SortStableFunc(all, func(x, y Change) int {
		switch {
		case x.Day > y.Day:
			return -1
		case x.Day < y.Day:
			return 1
		}
		return 0
	})
	return all[:min(limit, len(all))]
}
