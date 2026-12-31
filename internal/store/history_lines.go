package store

import (
	"context"
	"slices"
	"strconv"
)

// HistoryLine names one line of the history of a host on a day: there is one for each kind and CVE. The kinds are Fixed,
// Reopened and Unreported.
func HistoryLine(kind, cve string) string { return kind + " " + cve }

// HistoryOn counts the lines of history that hosts got on one day: fixes, findings that came back, and those that left
// without a repair. A host without any is not in the answer.
func (s *Store) HistoryOn(ctx context.Context, day string, hosts []string) (map[string]int, error) {
	type count struct {
		host string
		n    int
	}
	out := map[string]int{}
	for part := range slices.Chunk(hosts, 500) {
		args := make([]any, 0, len(part)+1)
		for _, h := range part {
			args = append(args, h)
		}
		args = append(args, day)
		on := " WHERE host IN " + tuples(1, len(part)) + " AND day=$" + strconv.Itoa(len(part)+1) + " GROUP BY host"
		for _, table := range []string{"triage_changes", "triage_left"} {
			rows, err := list(ctx, s, "SELECT host, COUNT(*) FROM "+table+on, func(c *count) []any { return []any{&c.host, &c.n} }, args...)
			if err != nil {
				return nil, err
			}
			for _, r := range rows {
				out[r.host] += r.n
			}
		}
	}
	return out, nil
}

// HistoryOf returns the lines that one host got on one day, as HistoryLine names them.
func (s *Store) HistoryOf(ctx context.Context, day, host string) (map[string]bool, error) {
	type line struct{ kind, cve string }
	rows, err := list(ctx, s, "SELECT kind, cve FROM triage_changes WHERE host=$1 AND day=$2 UNION ALL SELECT '"+Unreported+"', cve FROM triage_left WHERE host=$1 AND day=$2",
		func(l *line) []any { return []any{&l.kind, &l.cve} }, host, day)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(rows))
	for _, r := range rows {
		out[HistoryLine(r.kind, r.cve)] = true
	}
	return out, nil
}
