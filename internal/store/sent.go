package store

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Sent is something that went to the SIEM, so that it does not go again. CVE, Host and Day are set for a fix only: the
// history can take one back, and then the SIEM has to hear that.
type Sent struct{ Key, At, CVE, Host, Day string }

// Unsent is an entry of the history or of the audit trail that was not sent yet. Change is set for one about a finding,
// Payload and Host for the others.
type Unsent struct {
	Key, At, Type string
	Change        Change
	Host, Payload string
}

// Read gives the entry of one without a Change.
func (u *Unsent) Read(into any) error { return unpack(u.Payload, into) }

const notSent = " AND NOT EXISTS (SELECT 1 FROM triage_sent x WHERE x.key="

// UnsentChanges are the findings that were fixed or came back from one time until before another, the oldest first.
func (s *Store) UnsentChanges(ctx context.Context, from, to string, limit int) ([]Unsent, error) {
	type row struct {
		Unsent
		proof string
	}
	rows, err := list(ctx, s, `SELECT c.kind||'|'||c.cve||'|'||c.host||'|'||c.day||'|'||c.at, c.at, c.kind, c.day, c.cve, c.host, c.severity, c.days, c.ontime, c.name, COALESCE(c.grp,''), COALESCE(c.pkg,''), COALESCE(c.found,''),
		CASE WHEN c.kind='fixed' THEN COALESCE((SELECT p.proof FROM triage_proofs p WHERE p.cve=c.cve AND p.host=c.host AND p.day=c.day),'') ELSE '' END
		FROM triage_changes c WHERE c.at >= $1 AND c.at < $2`+notSent+`c.kind||'|'||c.cve||'|'||c.host||'|'||c.day||'|'||c.at) ORDER BY c.at, c.cve, c.host LIMIT $3`, func(r *row) []any {
		c := &r.Change
		return []any{&r.Key, &r.At, &r.Type, &c.Day, &c.CVE, &c.Host, &c.Severity, &c.Days, &c.OnTime, &c.Name, &c.Group, &c.Pkg, &c.By, &r.proof}
	}, from, to, limit)
	if err != nil {
		return nil, err
	}
	out := make([]Unsent, len(rows))
	for i := range rows {
		out[i] = rows[i].Unsent
		out[i].Change.Kind = out[i].Type
		if rows[i].proof != "" {
			out[i].Change.Proof = &triage.Proof{}
			if err := json.Unmarshal([]byte(rows[i].proof), out[i].Change.Proof); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// New is the type of a finding that was never there before. The history has no such entry: only the SIEM gets it.
const New = "new"

// AddNew notes new findings for the SIEM, leaving out those that the history knows. When the same read is compared again, it
// notes nothing twice.
func (s *Store) AddNew(ctx context.Context, day string, rows []triage.Change) error {
	cves := make([]string, len(rows))
	for i := range rows {
		cves[i] = rows[i].CVE
	}
	slices.Sort(cves)
	before, err := s.Known(ctx, slices.Compact(cves), endOfDays)
	if err != nil {
		return err
	}
	known := make(map[[2]string]bool, len(before))
	for i := range before {
		known[[2]string{before[i].CVE, before[i].Host}] = true
	}
	at := later()
	for part := range slices.Chunk(slices.DeleteFunc(slices.Clone(rows), func(c triage.Change) bool { return known[[2]string{c.CVE, c.Host}] }), 500) {
		var args []any
		for _, r := range part {
			args = append(args, day, r.CVE, r.Host, r.Severity, r.Name, r.Group, orNull(r.Pkg), at)
		}
		if err := s.exec(ctx, "INSERT INTO triage_new(day,cve,host,severity,name,grp,pkg,at) VALUES "+tuples(len(part), 8)+" ON CONFLICT(cve,host,day) DO NOTHING", args...); err != nil {
			return err
		}
	}
	return nil
}

const endOfDays = "9999"

// UnsentNew are the new findings from one time until before another, the oldest first.
func (s *Store) UnsentNew(ctx context.Context, from, to string, limit int) ([]Unsent, error) {
	const key = "'" + New + "|'||n.cve||'|'||n.host||'|'||n.day"
	rows, err := list(ctx, s, "SELECT "+key+", n.at, n.day, n.cve, n.host, n.severity, n.name, COALESCE(n.grp,''), COALESCE(n.pkg,'') FROM triage_new n WHERE n.at >= $1 AND n.at < $2"+notSent+key+") ORDER BY n.at, n.cve, n.host LIMIT $3", func(u *Unsent) []any {
		c := &u.Change
		return []any{&u.Key, &u.At, &c.Day, &c.CVE, &c.Host, &c.Severity, &c.Name, &c.Group, &c.Pkg}
	}, from, to, limit)
	for i := range rows {
		rows[i].Type, rows[i].Change.Kind, rows[i].Change.By = New, New, triage.Wazuh
	}
	return rows, err
}

// UnsentOfDays are the findings that left without a repair and those that were restored. Both have a day and no time.
func (s *Store) UnsentOfDays(ctx context.Context, from, to string, limit int) ([]Unsent, error) {
	const key = "l.cve||'|'||l.host||'|'||l.day"
	var out []Unsent
	for _, x := range []struct{ kind, table, why string }{{Unreported, "triage_left", "l.why"}, {Restored, "triage_restored", "''"}} {
		rows, err := list(ctx, s, "SELECT '"+x.kind+"|'||"+key+", l.day, l.cve, l.host, l.severity, l.name, COALESCE(l.grp,''), COALESCE(l.pkg,''), "+x.why+" FROM "+x.table+" l WHERE l.day >= $1 AND l.day < $2"+notSent+"'"+x.kind+"|'||"+key+") ORDER BY l.day, l.cve, l.host LIMIT $3", func(u *Unsent) []any {
			c := &u.Change
			return []any{&u.Key, &c.Day, &c.CVE, &c.Host, &c.Severity, &c.Name, &c.Group, &c.Pkg, &c.Why}
		}, from, to, limit)
		if err != nil {
			return nil, err
		}
		for _, u := range rows {
			u.Type, u.At, u.Change.Kind = x.kind, u.Change.Day, x.kind
			out = append(out, u)
		}
	}
	return out, nil
}

// isMade is Ticket.Made for the table. A quote in a text is escaped there, so a title cannot look like a state.
const isMade = ` AND t.payload NOT LIKE '%"state":"` + TicketUnsure + `"%' AND t.payload NOT LIKE '%"state":"` + TicketLost + `"%'`

// UnsentEntries are what people did, the reports that opened or closed findings, and the tickets that are known to be there.
func (s *Store) UnsentEntries(ctx context.Context, from, to string, limit int) ([]Unsent, error) {
	var out []Unsent
	for _, x := range []struct{ kind, table, host, only string }{{"record", "triage_records", "''", ""}, {"report", "triage_taken", "t.host", ""}, {"ticket", "triage_tickets", "''", isMade}} {
		rows, err := list(ctx, s, "SELECT '"+x.kind+"|'||t.id, t.at, "+x.host+", t.payload FROM "+x.table+" t WHERE t.at >= $1 AND t.at < $2"+x.only+notSent+"'"+x.kind+"|'||t.id) ORDER BY t.at, t.id LIMIT $3", func(u *Unsent) []any {
			return []any{&u.Key, &u.At, &u.Host, &u.Payload}
		}, from, to, limit)
		if err != nil {
			return nil, err
		}
		for _, u := range rows {
			u.Type = x.kind
			out = append(out, u)
		}
	}
	return out, nil
}

// Withdrawn are fixes that were sent and that the history does not have any more.
func (s *Store) Withdrawn(ctx context.Context, limit int) ([]Sent, error) {
	return list(ctx, s, `SELECT x.key, x.at, x.cve, x.host, x.day FROM triage_sent x WHERE x.cve<>''
		AND NOT EXISTS (SELECT 1 FROM triage_changes c WHERE c.cve=x.cve AND c.host=x.host AND c.kind='fixed' AND c.day=x.day) ORDER BY x.at, x.key LIMIT $1`, func(x *Sent) []any {
		return []any{&x.Key, &x.At, &x.CVE, &x.Host, &x.Day}
	}, limit)
}

// SentAlready tells which of some keys went already.
func (s *Store) SentAlready(ctx context.Context, keys []string) (map[string]bool, error) {
	out := map[string]bool{}
	for part := range slices.Chunk(keys, 500) {
		args := make([]any, len(part))
		for i, k := range part {
			args[i] = k
		}
		found, err := texts(ctx, s, "SELECT key FROM triage_sent WHERE key IN "+tuples(1, len(part)), args...)
		if err != nil {
			return nil, err
		}
		for _, k := range found {
			out[k] = true
		}
	}
	return out, nil
}

// MarkSent notes what the SIEM has. Those in withdrawn are fixes that it now knows to be none.
func (s *Store) MarkSent(ctx context.Context, rows []Sent, withdrawn []string) error {
	for part := range slices.Chunk(rows, 500) {
		var args []any
		for _, r := range part {
			args = append(args, r.Key, r.At, r.CVE, r.Host, r.Day)
		}
		if err := s.exec(ctx, "INSERT INTO triage_sent(key,at,cve,host,day) VALUES "+tuples(len(part), 5)+" ON CONFLICT(key) DO NOTHING", args...); err != nil {
			return err
		}
	}
	for _, key := range withdrawn {
		if err := s.exec(ctx, "UPDATE triage_sent SET cve='' WHERE key=$1", key); err != nil {
			return err
		}
	}
	return nil
}

// PruneSent forgets what is too old to be sent again. Fixes stay longer: one can still be taken back.
func (s *Store) PruneSent(ctx context.Context, before, fixesBefore string) error {
	if err := s.exec(ctx, "DELETE FROM triage_new WHERE at < $1", before); err != nil {
		return err
	}
	return s.exec(ctx, "DELETE FROM triage_sent WHERE at < $1 AND (cve='' OR at < $2)", before, fixesBefore)
}
