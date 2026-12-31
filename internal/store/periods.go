package store

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// The tables behind the comparison of two dates.
var periodTables = []string{
	// What each day ended with: for all hosts, for every team and for every host group.
	"CREATE TABLE IF NOT EXISTS triage_days (scope TEXT NOT NULL, day TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (scope, day))",
	// When a host was first and last there, and what it had then.
	"CREATE TABLE IF NOT EXISTS triage_hosts (host TEXT PRIMARY KEY, name TEXT NOT NULL, grp TEXT NOT NULL, team TEXT NOT NULL, first_day TEXT NOT NULL, last_day TEXT NOT NULL, findings INTEGER NOT NULL, critical INTEGER NOT NULL)",
	// On which days a scanner looked at a host, a bit for each day of the month. See ScanDay.
	"CREATE TABLE IF NOT EXISTS triage_scans (host TEXT NOT NULL, scanner TEXT NOT NULL, month TEXT NOT NULL, days INTEGER NOT NULL, PRIMARY KEY (host, scanner, month))",
	// The package of a CVE that no host has any more. Nothing else remembers it.
	"CREATE TABLE IF NOT EXISTS triage_packages (cve TEXT PRIMARY KEY, pkg TEXT NOT NULL)",
}

// Standing is where a part of the fleet stands: findings by severity, all, open and past due.
type Standing struct {
	Findings [5]int `json:"findings"`
	Open     [5]int `json:"open"`
	Late     [5]int `json:"late"`
	// Open findings of known exploited CVEs, nil when the list was not loaded.
	Exploited *int `json:"exploited"`
	Hosts     int  `json:"hosts"`
	// Findings whose risk is accepted. The first days have none.
	Accepted *[5]int `json:"accepted,omitempty"`
	// Stored reports that could not be read on this day: their findings are in none of the figures.
	Unreadable int `json:"unreadable,omitempty"`
}

// StandingDay is a standing at the end of a day.
type StandingDay struct {
	Day string
	Standing
}

// HostDay is a host as it was on a day.
type HostDay struct {
	ID, Name, Group, Team string
	Findings, Critical    int
}

// KnownHost is a host with the first and the last day on which it was there.
type KnownHost struct {
	HostDay
	First, Last string
}

// RecordStandings saves the figures of a day in place of earlier ones for that day.
func (s *Store) RecordStandings(ctx context.Context, day string, by map[string]*Standing) error {
	scopes := make([]string, 0, len(by))
	for scope := range by {
		scopes = append(scopes, scope)
	}
	slices.Sort(scopes) // replicas that write at the same time must not wait for each other in a circle
	for part := range slices.Chunk(scopes, 500) {
		var args []any
		for _, scope := range part {
			text, err := pack(by[scope])
			if err != nil {
				return err
			}
			args = append(args, scope, day, text)
		}
		if err := s.exec(ctx, "INSERT INTO triage_days(scope,day,payload) VALUES "+tuples(len(part), 3)+" ON CONFLICT(scope,day) DO UPDATE SET payload=excluded.payload", args...); err != nil {
			return err
		}
	}
	return nil
}

// Standings returns the days of a scope in order, both ends included.
func (s *Store) Standings(ctx context.Context, scope, from, to string) ([]StandingDay, error) {
	type row struct{ day, payload string }
	rows, err := list(ctx, s.past(), "SELECT day, payload FROM triage_days WHERE scope=$1 AND day>=$2 AND day<=$3 ORDER BY day", func(r *row) []any { return []any{&r.day, &r.payload} }, scope, from, to)
	if err != nil {
		return nil, err
	}
	out := make([]StandingDay, len(rows))
	for i, r := range rows {
		out[i].Day = r.day
		if err := json.Unmarshal([]byte(r.payload), &out[i].Standing); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// TrendBetween returns the findings by severity per day, both ends included.
func (s *Store) TrendBetween(ctx context.Context, from, to string) ([]TrendPoint, error) {
	return payloads[TrendPoint](ctx, s.past(), "SELECT payload FROM triage_trend WHERE day>=$1 AND day<=$2 ORDER BY day", from, to)
}

// FirstChange is the first day on which something was fixed or came back, empty when there is none. It can lie before the first figures.
func (s *Store) FirstChange(ctx context.Context) (string, error) {
	first, err := texts(ctx, s.past(), "SELECT COALESCE(MIN(day),'') FROM triage_changes")
	if err != nil {
		return "", err
	}
	return first[0], nil
}

// Beginning is the first day of which there are figures, empty when there is none.
func (s *Store) Beginning(ctx context.Context) (string, error) {
	first, err := texts(ctx, s.past(), "SELECT COALESCE(MIN(day),'') FROM triage_team_trend UNION ALL SELECT COALESCE(MIN(day),'') FROM triage_days")
	if err != nil {
		return "", err
	}
	day := ""
	for _, d := range first {
		if day == "" || d != "" && d < day {
			day = d
		}
	}
	return day, nil
}

// RecordHosts notes the hosts of a day. The days can come in any order.
func (s *Store) RecordHosts(ctx context.Context, day string, rows []HostDay) error {
	rows = slices.SortedFunc(slices.Values(rows), func(a, b HostDay) int { return cmp.Compare(a.ID, b.ID) })
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			args = append(args, r.ID, r.Name, r.Group, r.Team, day, day, r.Findings, r.Critical)
		}
		if err := s.exec(ctx, "INSERT INTO triage_hosts AS h (host,name,grp,team,first_day,last_day,findings,critical) VALUES "+tuples(len(part), 8)+` ON CONFLICT(host) DO UPDATE SET
			first_day=CASE WHEN excluded.first_day<h.first_day THEN excluded.first_day ELSE h.first_day END, last_day=CASE WHEN excluded.last_day>h.last_day THEN excluded.last_day ELSE h.last_day END,
			grp=CASE WHEN excluded.last_day>=h.last_day THEN excluded.grp ELSE h.grp END, team=CASE WHEN excluded.last_day>=h.last_day THEN excluded.team ELSE h.team END,
			findings=CASE WHEN excluded.last_day>=h.last_day THEN excluded.findings ELSE h.findings END, critical=CASE WHEN excluded.last_day>=h.last_day THEN excluded.critical ELSE h.critical END
			WHERE excluded.first_day<h.first_day OR excluded.last_day>h.last_day OR excluded.last_day=h.last_day AND (excluded.findings<>h.findings OR excluded.critical<>h.critical OR excluded.grp<>h.grp OR excluded.team<>h.team)`, args...); err != nil {
			return err
		}
	}
	return nil
}

// renameKnown gives a host its new ID, so that it does not look like one that left and another one that joined.
func (s *Store) renameKnown(ctx context.Context, old, now string) error {
	if err := s.renameScans(ctx, old, now); err != nil {
		return err
	}
	for _, query := range []string{
		"UPDATE triage_hosts SET first_day=(SELECT o.first_day FROM triage_hosts o WHERE o.host=$2) WHERE host=$1 AND first_day>(SELECT o.first_day FROM triage_hosts o WHERE o.host=$2)",
		"DELETE FROM triage_hosts WHERE host=$2 AND EXISTS (SELECT 1 FROM triage_hosts o WHERE o.host=$1)",
		"UPDATE triage_hosts SET host=$1 WHERE host=$2",
	} {
		if err := s.exec(ctx, query, now, old); err != nil {
			return err
		}
	}
	return nil
}

// KnownHosts returns every host that was ever noted.
func (s *Store) KnownHosts(ctx context.Context) ([]KnownHost, error) {
	return list(ctx, s.past(), "SELECT host, name, grp, team, first_day, last_day, findings, critical FROM triage_hosts ORDER BY host", func(h *KnownHost) []any {
		return []any{&h.ID, &h.Name, &h.Group, &h.Team, &h.First, &h.Last, &h.Findings, &h.Critical}
	})
}

// KeepPackages remembers the packages of CVEs that are about to go.
func (s *Store) KeepPackages(ctx context.Context, byCVE map[string]string) error {
	cves := make([]string, 0, len(byCVE))
	for cve := range byCVE {
		cves = append(cves, cve)
	}
	slices.Sort(cves)
	for part := range slices.Chunk(cves, 1000) {
		var args []any
		for _, cve := range part {
			args = append(args, cve, byCVE[cve])
		}
		if err := s.exec(ctx, "INSERT INTO triage_packages(cve,pkg) VALUES "+tuples(len(part), 2)+" ON CONFLICT(cve) DO UPDATE SET pkg=excluded.pkg", args...); err != nil {
			return err
		}
	}
	return nil
}

// Packages returns the packages that KeepPackages has.
func (s *Store) Packages(ctx context.Context) (map[string]string, error) {
	type row struct{ cve, pkg string }
	rows, err := list(ctx, s.past(), "SELECT cve, pkg FROM triage_packages", func(r *row) []any { return []any{&r.cve, &r.pkg} })
	out := make(map[string]string, len(rows))
	for _, r := range rows {
		out[r.cve] = r.pkg
	}
	return out, err
}

// PrunePeriods forgets the hosts that were gone before a day, and the packages that no change needs any more.
func (s *Store) PrunePeriods(ctx context.Context, before string) error {
	if err := cmp.Or(s.exec(ctx, "DELETE FROM triage_hosts WHERE last_day < $1", before), s.exec(ctx, "DELETE FROM triage_scans WHERE month < $1", before[:7])); err != nil {
		return err
	}
	return s.exec(ctx, "DELETE FROM triage_packages WHERE NOT EXISTS (SELECT 1 FROM triage_changes c WHERE c.cve=triage_packages.cve) AND NOT EXISTS (SELECT 1 FROM triage_pending p WHERE p.cve=triage_packages.cve)")
}

// Span is a time, both days included, and the hosts that count; nil means all.
type Span struct {
	First, Last string
	Hosts       []string
}

// where writes the condition for the hosts of a span as the third argument. The whole list is one argument, however long
// it is: their number has a limit, and SQLite takes long to read many.
func (s *Store) where(p *Span) (string, []any) {
	if p.Hosts == nil {
		return "", nil
	}
	ids := make([]string, len(p.Hosts))
	for i, id := range p.Hosts {
		ids[i] = withoutZero(id) // as it was stored; json would hide the character from the check of all arguments
	}
	hosts, _ := json.Marshal(ids)
	if s.pool != nil {
		return " AND host IN (SELECT jsonb_array_elements_text($3::text::jsonb))", []any{string(hosts)}
	}
	// The plus sign keeps SQLite from going through all changes of each host.
	return " AND +host IN (SELECT value FROM json_each($3))", []any{string(hosts)}
}

// inPackages writes the condition for some packages, given from the argument n on. An empty one stands for the changes
// without a package.
func inPackages(n int, packages []string) (string, []any) {
	places, args := make([]string, len(packages)), make([]any, len(packages))
	for i, name := range packages {
		places[i], args[i] = "$"+strconv.Itoa(n+i), name
	}
	return " AND COALESCE(pkg,'') IN (" + strings.Join(places, ",") + ")", args
}

// CVESum is a number of fixes of one severity on a CVE, for each package it was in.
type CVESum struct {
	CVE, Pkg    string
	Severity, N int
}

// CVESums adds up the fixes of a time per CVE and package.
func (s *Store) CVESums(ctx context.Context, p Span) ([]CVESum, error) {
	from, kind, args := s.countedIn(&p)
	return list(ctx, s.past(), "SELECT c.cve, COALESCE(c.pkg,''), c.severity, COUNT(*)"+from+" WHERE "+kind+"='fixed' GROUP BY 1, 2, 3", func(c *CVESum) []any {
		return []any{&c.CVE, &c.Pkg, &c.Severity, &c.N}
	}, args...)
}

// Passing is a number of findings of a CVE that were fixed on a day, so many days after they were found.
type Passing struct {
	CVE, Pkg, Day     string
	Severity, Days, N int
}

const passing = " WHERE kind='fixed' AND day>=$1 AND days<=$2 AND NOT EXISTS (SELECT 1 FROM triage_changes r WHERE r.cve=c.cve AND r.host=c.host AND r.kind='reopened' AND r.day>=$1 AND (r.day<c.day OR r.day=c.day AND r.at<c.at))"

// Passings returns the findings that were fixed since the first day, also after the last one, and at most so many days
// after they were found. One that came back in between is left out: its return counts, not that it was found again.
func (s *Store) Passings(ctx context.Context, p Span, days int) ([]Passing, error) {
	hosts, args := s.where(&p)
	return list(ctx, s.past(), "SELECT cve, COALESCE(pkg,''), day, severity, days, COUNT(*) FROM triage_changes c"+passing+hosts+" GROUP BY 1, 2, 3, 4, 5", func(c *Passing) []any {
		return []any{&c.CVE, &c.Pkg, &c.Day, &c.Severity, &c.Days, &c.N}
	}, append([]any{p.First, days}, args...)...)
}

// HostTime is a host on which a finding in a package was fixed, and when.
type HostTime struct {
	Pkg, Host, Day string
	Days           int
}

// PassingHosts returns the hosts behind Passings for some packages.
func (s *Store) PassingHosts(ctx context.Context, p Span, days int, packages []string) ([]HostTime, error) {
	if len(packages) == 0 {
		return nil, nil
	}
	hosts, args := s.where(&p)
	args = append([]any{p.First, days}, args...)
	of, names := inPackages(len(args)+1, packages)
	return list(ctx, s.past(), "SELECT DISTINCT COALESCE(pkg,''), host, day, days FROM triage_changes c"+passing+hosts+of, func(h *HostTime) []any {
		return []any{&h.Pkg, &h.Host, &h.Day, &h.Days}
	}, append(args, names...)...)
}

// FixedOn counts per package the hosts, images and apps on which something in it was fixed in a time.
func (s *Store) FixedOn(ctx context.Context, p Span, packages []string) (map[string]map[string]int, error) {
	if len(packages) == 0 {
		return nil, nil
	}
	type row struct {
		name, kind string
		n          int
	}
	from, kind, args := s.countedIn(&p)
	of, names := inPackages(len(args)+1, packages)
	rows, err := list(ctx, s.past(), "SELECT COALESCE(pkg,''), CASE WHEN c.host LIKE 'image:%' THEN 'image' WHEN c.host LIKE 'app:%' THEN 'app' ELSE 'host' END, COUNT(DISTINCT c.host)"+from+
		" WHERE "+kind+"='fixed'"+of+" GROUP BY 1, 2", func(r *row) []any { return []any{&r.name, &r.kind, &r.n} }, append(args, names...)...)
	out := make(map[string]map[string]int, len(rows))
	for _, r := range rows {
		if out[r.name] == nil {
			out[r.name] = map[string]int{}
		}
		out[r.name][r.kind] = r.n
	}
	return out, err
}

// Pair is a CVE on a host.
type Pair struct{ CVE, Host string }

// ReopenedSince returns the findings that came back since a day.
func (s *Store) ReopenedSince(ctx context.Context, since string) (map[Pair]bool, error) {
	rows, err := list(ctx, s.past(), "SELECT DISTINCT cve, host FROM triage_changes WHERE kind='reopened' AND day>=$1", func(p *Pair) []any { return []any{&p.CVE, &p.Host} }, since)
	out := make(map[Pair]bool, len(rows))
	for _, p := range rows {
		out[p] = true
	}
	return out, err
}

// ChangedHosts returns the hosts with changes since a day while they were in a group.
func (s *Store) ChangedHosts(ctx context.Context, since, group string) ([]string, error) {
	return texts(ctx, s.past(), "SELECT DISTINCT host FROM triage_changes WHERE day>=$1 AND grp=$2", since, group)
}
