package app

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Only fixes with a proof, that did not come back, count in the time to fix.
func TestTimeToFixCountsOnlyProvenFixes(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	w := small("off", now)
	w.Settings.Owners = map[string]string{"g": "Web team"}
	w.Settings.HostOwners = []triage.TeamRule{{Match: "Web", Team: "g"}}
	w = NewWorld(w.Inv, nil, w.Settings, nil, nil, 7, 7, w.Now)
	host := w.Inv.Hosts[0].ID
	if err := w.RecordDay(t.Context(), db, "2027-02-01"); err != nil {
		t.Fatal(err)
	}
	proof := &triage.Proof{By: "Wazuh", Again: true}
	var fixed []triage.Change
	for i := range 10 {
		c := triage.Change{CVE: "CVE-2027-" + string(rune('a'+i)), Host: host, Severity: 4, Days: i + 1, Proof: proof}
		if i < 4 {
			c.OnTime = 1
		}
		fixed = append(fixed, c)
	}
	unproven := triage.Change{CVE: "CVE-2027-u", Host: host, Severity: 4, Days: 500, OnTime: 1}
	back := triage.Change{CVE: "CVE-2027-back", Host: host, Severity: 4, Days: 600, OnTime: 1, Proof: proof}
	gone := triage.Change{CVE: "CVE-2027-gone", Host: "not-here", Severity: 3, Days: 700, Why: triage.WhyNewVersion}
	for _, err := range []error{
		db.AddChanges(t.Context(), store.Fixed, "2027-02-10", append(slices.Clone(fixed), unproven, back)),
		db.AddChanges(t.Context(), store.Reopened, "2027-02-12", []triage.Change{back}),
		db.AddLeft(t.Context(), "2027-02-12", []triage.Change{gone}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	p, _ := w.PeriodOf(nil) // the last 30 days
	m, err := w.Management(t.Context(), db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	r := m.Repairs
	all := r.Levels[0]
	if all.Fixes != 10 || *all.Median != 5 || *all.P90 != 9 || all.InTime != 4 {
		t.Errorf("all: %+v, median %v, p90 %v", all, *all.Median, *all.P90)
	}
	if r.CameBack != 1 || r.Unproven != 1 || *r.Gone != 1 || r.From == nil || *r.From != "2027-02-01" {
		t.Errorf("apart: %+v, from %v", r, r.From)
	}
	// Every other place says the same as this part.
	if f := m.Fixes; f.Fixed != 10 || f.OnTime != 4 || *f.MedianDays != 5 || f.Reopened != 1 || m.Fixed.Findings != 10 || m.Balance.All.Fixed != 10 {
		t.Errorf("fixes %+v, median %d, %d by package, %d in the table", f, *f.MedianDays, m.Fixed.Findings, m.Balance.All.Fixed)
	}
	says(t, "the file", csvText(m.Table()), "Not counted as fixed,Found again later,,1", "Not counted as fixed,No record of what was seen,,1")
	says(t, "the monthly mail", strings.Join(w.Monthly(allTeams, m).Deadlines, "\n"), "Fixed within the deadline: 40%, 4 of 10", "Median time to fix: 5 days", "Not counted as fixed: 1 found again later, 1 without a record of what was seen")
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	month, err := w.Remediation(t.Context(), db, ReportDays, "")
	if err != nil {
		t.Fatal(err)
	}
	last, err := w.LastDays(t.Context(), db, 7, allTeams, 730)
	if err != nil {
		t.Fatal(err)
	}
	says(t, "the weekly mail", w.Weekly(allTeams, teams, month, nil, last).Message("https://app.example").Text(), "Fixed: 10, 40% within the deadline", "Not counted as fixed: 1 found again later, 1 without a record of what was seen", "Reopened: 1", "Median time to fix: 5 days")
	// A team sees the fixes and the ages of its own hosts only.
	of, err := w.Management(t.Context(), db, p, noTeam, "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if n := of.Repairs.Levels[0].Fixes; n != 0 {
		t.Errorf("another team has %d fixes", n)
	}
	if len(of.Repairs.Teams) != 0 {
		t.Errorf("teams in the report of one: %+v", of.Repairs.Teams)
	}
	open := 0
	for _, n := range all.Ages {
		open += n
	}
	if want := total(&w.stands()[allTeams].Open); open != want {
		t.Errorf("%d open by age, %d open", open, want)
	}
	// A period before the history: nothing is known, and no figure says nought.
	before := &ReportPeriod{First: "2026-01-01", Last: "2026-01-31"}
	before.first, _ = dayNumber(before.First)
	before.last, _ = dayNumber(before.Last)
	m, err = w.Management(t.Context(), db, before, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if m.Repairs.From != nil || m.Repairs.Gone != nil || m.Repairs.Levels[0].Median != nil {
		t.Errorf("before the history: %+v", m.Repairs)
	}
}
