package store

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The history says what was seen, for fixes and for what left without one. What left keeps its first day.
func TestProofsAndWhatLeft(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	seen := &triage.Proof{By: "Trivy", At: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC), Seen: []triage.Seen{{Name: "openssl", Before: "3.0.1", Now: "3.0.2"}, {Name: "zlib", Before: "1.2"}}}
	row := func(cve, why string, days int, p *triage.Proof) triage.Change {
		return triage.Change{CVE: cve, Host: "image:a", Name: "a", Group: "G", Severity: 3, Days: days, Why: why, Proof: p}
	}
	ok(t, s.ChangeReports(ctx, &ReportsChange{Day: "2027-01-02", Fixed: []triage.Change{row("CVE-1", "", 9, seen)}, Left: []triage.Change{row("CVE-2", triage.WhyQuiet, 40, &triage.Proof{Scans: 4, Since: seen.At})}}))
	rows, err := s.HistoryOfHost(ctx, "image:a", 10)
	ok(t, err)
	equal(t, "rows", len(rows), 2)
	for _, r := range rows {
		want := map[string]string{"CVE-1": "openssl 3.0.1 is now 3.0.2; zlib 1.2 is gone (Trivy, 2027-01-02)", "CVE-2": "not found by 4 scans since 2027-01-02"}[r.CVE]
		if r.Proof.String() != want || (r.Kind == Fixed) != (r.CVE == "CVE-1") || (r.Why == "") != (r.CVE == "CVE-1") {
			t.Errorf("%+v %q", r, r.Proof)
		}
	}
	rows, err = s.HistoryOfCVE(ctx, "CVE-2", 10)
	ok(t, err)
	if len(rows) != 1 || rows[0].Kind != Unreported || rows[0].Proof == nil {
		t.Errorf("%+v", rows)
	}
	first := int(time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC).Unix()/86400) - 40
	left, err := s.LeftOf(ctx, "image:a")
	ok(t, err)
	equal(t, "first day", left, map[string]int{"CVE-2": first})
	// After a fix, a finding that comes back is a new one.
	ok(t, s.AddChanges(ctx, Fixed, "2027-02-01", []triage.Change{row("CVE-2", "", 1, nil)}))
	left, err = s.LeftOf(ctx, "image:a")
	ok(t, err)
	equal(t, "after a fix", left, map[string]int{})
	// It goes with the host, and in the end.
	mark, err := s.Reports(ctx, "", nil)
	ok(t, err)
	ok(t, s.ChangeReports(ctx, &ReportsChange{Before: mark.Mark, Day: "2027-02-01", Renamed: map[string]string{"image:a": "image:b"}}))
	rows, err = s.HistoryOfHost(ctx, "image:b", 10)
	ok(t, err)
	equal(t, "renamed", len(rows), 3)
	ok(t, s.PruneChanges(ctx, "2027-03-01"))
	rows, err = s.HistoryOfHost(ctx, "image:b", 10)
	ok(t, err)
	equal(t, "pruned", len(rows), 0)
}

// Two fixes on one day with a return between them are one fix, and the finding can come back after it.
func TestTwoFixesOnOneDay(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	row := []triage.Change{{CVE: "CVE-1", Host: "a", Name: "A"}, {CVE: "CVE-2", Host: "a", Name: "A"}}
	for _, kind := range []string{Fixed, Reopened, Fixed} {
		ok(t, s.AddChanges(ctx, kind, "2027-01-02", row[:1]))
	}
	ok(t, s.AddChanges(ctx, Reopened, "2027-01-02", row[1:]))
	rows, err := s.ChangesOfHost(ctx, "a", 10)
	ok(t, err)
	kinds := map[string]string{}
	for _, r := range rows {
		kinds[r.CVE] += r.Kind + " "
	}
	equal(t, "kinds", kinds, map[string]string{"CVE-1": "fixed ", "CVE-2": "reopened "})
}

// What was fixed on an earlier day comes back and goes several times on one day. The history has to say that it was back in
// between, and end with what is true, whoever asks.
func TestBackAndFixedSeveralTimesOnOneDay(t *testing.T) {
	const before, today = "2027-01-01", "2027-01-02"
	for _, c := range []struct {
		what  string
		steps [][2]string
		want  string // the newest first
		fixed bool
	}{
		{"fixed, back, fixed", [][2]string{{Fixed, today}, {Reopened, today}, {Fixed, today}}, "fixed ", true},
		{"back and fixed", [][2]string{{Fixed, before}, {Reopened, today}, {Fixed, today}}, "fixed reopened fixed ", true},
		{"and back again", [][2]string{{Fixed, before}, {Reopened, today}, {Fixed, today}, {Reopened, today}}, "reopened fixed fixed ", false},
		{"and fixed again", [][2]string{{Fixed, before}, {Reopened, today}, {Fixed, today}, {Reopened, today}, {Fixed, today}}, "fixed reopened fixed ", true},
		{"three times", [][2]string{{Fixed, before}, {Reopened, today}, {Fixed, today}, {Reopened, today}, {Fixed, today}, {Reopened, today}, {Fixed, today}}, "fixed reopened fixed ", true},
		{"it was open at the end of the day before", [][2]string{{Fixed, before}, {Reopened, before}, {Fixed, today}, {Reopened, today}, {Fixed, today}}, "fixed reopened fixed ", true},
		{"open again in the end", [][2]string{{Fixed, before}, {Reopened, before}, {Fixed, today}, {Reopened, today}}, "reopened fixed reopened fixed ", false},
	} {
		ctx, s := t.Context(), demo(t)
		row := []triage.Change{{CVE: "CVE-1", Host: "a", Name: "A", Severity: 3}}
		other := []triage.Change{{CVE: "CVE-1", Host: "b", Name: "B", Severity: 3}, {CVE: "CVE-2", Host: "a", Name: "A", Severity: 3}}
		ok(t, s.AddChanges(ctx, Fixed, before, other))
		ok(t, s.AddChanges(ctx, Reopened, today, other))
		for _, step := range c.steps {
			ok(t, s.AddChanges(ctx, step[0], step[1], row))
		}
		rows, err := s.ChangesOfCVE(ctx, "CVE-1", 20)
		ok(t, err)
		kinds := map[string]string{}
		for _, r := range rows {
			kinds[r.Host] += r.Kind + " "
		}
		equal(t, c.what, kinds, map[string]string{"a": c.want, "b": "reopened fixed "})
		back, err := s.FixedBefore(ctx, append(row, other...))
		ok(t, err)
		equal(t, c.what+": is it fixed", len(back) == 1, c.fixed)
		seen, err := s.SeenAgainSince(ctx, before)
		ok(t, err)
		equal(t, c.what+": open for others", len(seen) == 2, c.fixed)
	}
}

// The report about a time counts what left in it, by the reason.
func TestWhatLeftInATime(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	for day, cve := range map[string]string{"2027-01-02": "CVE-1", "2027-01-05": "CVE-2", "2027-01-06": "CVE-3"} {
		ok(t, s.AddLeft(ctx, day, []triage.Change{{CVE: cve, Host: "image:a", Name: "a", Days: 4, Why: triage.WhyQuiet}, {CVE: cve, Host: "host:b", Name: "b", Days: 9, Why: triage.WhyNewVersion}}))
	}
	count := func(p Span) map[string]int {
		out := map[string]int{}
		for _, x := range must(s.LeftIn(ctx, p))(t) {
			out[x.Why] += x.N
		}
		return out
	}
	equal(t, "all hosts", count(Span{First: "2027-01-03", Last: "2027-01-06"}), map[string]int{triage.WhyQuiet: 2, triage.WhyNewVersion: 2})
	equal(t, "one host", count(Span{First: "2027-01-01", Last: "2027-01-05", Hosts: []string{"host:b"}}), map[string]int{triage.WhyNewVersion: 2})
}
