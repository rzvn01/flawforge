package store

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The history keeps the score with which Wazuh found a finding again. A report that names it later on the same day takes
// nothing away, and a row from the first days has none. The severity of a row is that of its first writer, so the code can be
// of another one.
func TestTheScoreOfWhatCameBack(t *testing.T) {
	s, ctx := must(OpenSQLite(t.Context(), ":memory:"))(t), t.Context()
	defer s.Close()
	const day = "2027-01-05"
	row := func(host string, severity int, code uint16, by string) []triage.Change {
		return []triage.Change{{CVE: "CVE-1", Host: host, Severity: severity, Name: "n", By: by, Rated: code}}
	}
	ok(t, s.AddChanges(ctx, Reopened, day, row("rated", 3, 3<<7|76, triage.Wazuh)))
	ok(t, s.AddChanges(ctx, Reopened, day, row("rated", 3, 0, "Trivy")))
	ok(t, s.AddChanges(ctx, Reopened, day, row("twice", 3, 3<<7|76, triage.Wazuh)))
	ok(t, s.AddChanges(ctx, Reopened, day, row("twice", 1, 1<<7|21, triage.Wazuh))) // the row keeps the severity of the first one
	ok(t, s.AddChanges(ctx, Reopened, day, row("bare", 3, 0, triage.Wazuh)))
	ok(t, s.AddChanges(ctx, Reopened, day, row("report first", 4, 0, "Trivy")))
	ok(t, s.AddChanges(ctx, Reopened, day, row("report first", 3, 3<<7|76, triage.Wazuh))) // whoever reads it compares the two
	ok(t, s.exec(ctx, "INSERT INTO triage_changes(day,cve,host,kind,severity,name) VALUES ($1,'CVE-1','not noted','reopened',3,'n')", day))
	got := map[string][2]int{}
	for _, c := range must(s.SeenAgainSince(ctx, day))(t) {
		got[c.Host] = [2]int{c.Severity, int(c.Rated)}
	}
	equal(t, "severity and code", got, map[string][2]int{"rated": {3, 3<<7 | 76}, "twice": {3, 3<<7 | 76}, "bare": {3, 0}, "report first": {4, 3<<7 | 76}, "not noted": {3, 0}})
}
