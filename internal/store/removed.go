package store

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Until 25 December 2026, a finding counted as fixed when its program was missing for a day. When a list of programs was wrong for
// longer, the program is there again later, or somebody installs the old version again. So everything about such a finding is kept
// for a year, and it can be open again as it was.

// Restored is a finding that is open again because its removed program is back. The fix leaves the figures, so this is only a
// line in the history, with a table of its own: no figure counts it.
const Restored = "restored"

// AddRemoved keeps findings that were just recorded as fixed because a program was missing. Day is that of the fix.
func (s *Store) AddRemoved(ctx context.Context, rows []triage.Pending) error {
	for part := range slices.Chunk(rows, 1000) {
		var args []any
		for i := range part {
			text, err := pack(&part[i])
			if err != nil {
				return err
			}
			args = append(args, part[i].CVE, cmp.Or(part[i].FixedOn, part[i].Host), part[i].Day, text)
		}
		if err := s.exec(ctx, "INSERT INTO triage_removed(cve,host,day,payload) VALUES "+tuples(len(part), 4)+" ON CONFLICT(cve,host) DO UPDATE SET day=excluded.day, payload=excluded.payload", args...); err != nil {
			return err
		}
	}
	return nil
}

const (
	// removedFor is how long a finding is kept after its program was removed.
	removedFor = 365
	// removedMost is how many are kept for more than the first days, the newest ones.
	removedMost = 50_000
)

// Removed returns those that still count as fixed and whose turn it is: all of the last days, and of the older ones those
// whose fix is a number of whole weeks ago. It forgets those that are too old or too many.
func (s *Store) Removed(ctx context.Context, now time.Time, days int) ([]triage.Pending, error) {
	return s.removed(ctx, now, days, removedMost)
}

func (s *Store) removed(ctx context.Context, now time.Time, days, most int) ([]triage.Pending, error) {
	ago := func(days int) string { return now.UTC().AddDate(0, 0, -days).Format(time.DateOnly) }
	if err := s.exec(ctx, "DELETE FROM triage_removed WHERE day < $1", ago(removedFor)); err != nil {
		return nil, err
	}
	if err := s.exec(ctx, "DELETE FROM triage_removed WHERE day < $1 AND day <= (SELECT day FROM triage_removed ORDER BY day DESC LIMIT 1 OFFSET $2)", ago(days), most); err != nil {
		return nil, err
	}
	args := []any{ago(days)}
	for n := (days/7 + 1) * 7; n <= removedFor; n += 7 {
		args = append(args, ago(n))
	}
	type row struct{ host, text string }
	rows, err := list(ctx, s, "SELECT host, payload FROM triage_removed r WHERE EXISTS (SELECT 1 FROM triage_changes c WHERE c.kind='fixed' AND c.cve=r.cve AND c.host=r.host AND c.day=r.day) AND (r.day >= $1 OR r.day IN "+tuples(1, len(args))+") ORDER BY cve, host", func(r *row) []any { return []any{&r.host, &r.text} }, args...)
	if err != nil {
		return nil, err
	}
	out, read := make([]triage.Pending, len(rows)), triage.NewPendingReader()
	for i, r := range rows {
		if out[i], err = read.Read([]byte(r.text)); err != nil {
			return nil, err
		}
		if out[i].FixedOn = r.host; triage.ServerOf(out[i].Host) == "" {
			out[i].Host = r.host // it can have another ID since
		}
	}
	return out, nil
}

// Back is a finding whose removed program is there again.
type Back struct {
	Fix  triage.Change  // as it was recorded, with what is seen now in Proof
	Open triage.Pending // as it waits from now on
}

// Restore opens findings again, and tells how many: another replica can have been faster. Their fixes leave the figures.
func (s *Store) Restore(ctx context.Context, day string, rows []Back) (n int, err error) {
	err = s.within(ctx, func(s *Store) error {
		for part := range slices.Chunk(rows, 300) {
			var args []any
			for _, r := range part {
				args = append(args, r.Fix.CVE, r.Fix.Host, r.Fix.Day)
			}
			type key struct{ cve, host, day string }
			still, err := list(ctx, s, "SELECT cve, host, day FROM triage_changes WHERE kind='fixed' AND (cve, host, day) IN (VALUES "+tuples(len(part), 3)+")", func(k *key) []any { return []any{&k.cve, &k.host, &k.day} }, args...)
			if err != nil {
				return err
			}
			part = slices.DeleteFunc(slices.Clone(part), func(r Back) bool { return !slices.Contains(still, key{r.Fix.CVE, r.Fix.Host, r.Fix.Day}) })
			for _, table := range []string{"triage_changes WHERE kind='fixed' AND", "triage_proofs WHERE", "triage_removed WHERE"} {
				if err := s.exec(ctx, "DELETE FROM "+table+" (cve, host, day) IN (VALUES "+tuples(len(args)/3, 3)+")", args...); err != nil {
					return err
				}
			}
			if len(part) == 0 {
				continue
			}
			var notes []any
			open := make([]triage.Pending, len(part))
			for i := range part {
				r := &part[i]
				open[i] = r.Open
				proof, err := pack(r.Fix.Proof)
				if err != nil {
					return err
				}
				notes = append(notes, day, r.Fix.CVE, r.Fix.Host, r.Fix.Severity, r.Fix.Name, r.Fix.Group, orNull(r.Fix.Pkg), proof)
			}
			if err := s.exec(ctx, "INSERT INTO triage_restored(day,cve,host,severity,name,grp,pkg,proof) VALUES "+tuples(len(part), 8)+" ON CONFLICT DO NOTHING", notes...); err != nil {
				return err
			}
			if err := s.AddPending(ctx, open); err != nil {
				return err
			}
			n += len(part)
		}
		return nil
	})
	return n, err
}

func (s *Store) restored(ctx context.Context, rest string, args ...any) ([]Change, error) {
	type row struct {
		Change
		proof string
	}
	rows, err := list(ctx, s.past(), "SELECT day, cve, host, severity, name, COALESCE(grp,''), COALESCE(pkg,''), proof FROM triage_restored l "+rest, func(c *row) []any {
		return []any{&c.Day, &c.CVE, &c.Host, &c.Severity, &c.Name, &c.Group, &c.Pkg, &c.proof}
	}, args...)
	out := make([]Change, len(rows))
	for i := range rows {
		out[i] = rows[i].Change
		out[i].Kind, out[i].Proof = Restored, &triage.Proof{}
		if err := json.Unmarshal([]byte(rows[i].proof), out[i].Proof); err != nil {
			return nil, err
		}
	}
	return out, err
}
