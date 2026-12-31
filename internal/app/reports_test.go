package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// history is a database with three fixes of today, one of them on a host that is gone since.
func history(t *testing.T, now time.Time) *store.Store {
	t.Helper()
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	proof := &triage.Proof{By: triage.Wazuh, Again: true}
	rows := []triage.Change{{CVE: "CVE-7", Host: "1", Name: "web-1", Days: 3, OnTime: 1, Proof: proof}, {CVE: "CVE-8", Host: "1", Name: "web-1", Days: 3, OnTime: 1, Proof: proof}, {CVE: "CVE-7", Host: "gone", Name: "gone", Days: 90, Proof: proof}}
	if err := db.AddChanges(t.Context(), store.Fixed, now.Format(time.DateOnly), rows); err != nil {
		t.Fatal(err)
	}
	return db
}

func TestTheWeeklyMessageCountsLikeTheReport(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	db, w := history(t, now), small("off", now)
	month, err := w.Remediation(t.Context(), db, ReportDays, "")
	if err != nil {
		t.Fatal(err)
	}
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	if m := w.Weekly(allTeams, teams, month, nil, nil); m.Fixed != month.Fixed || m.Fixed != 3 || m.OnTime != 2 {
		t.Errorf("%d fixed and %d in time, the report has %d", m.Fixed, m.OnTime, month.Fixed)
	}
}

// The report can count more changes than a file can hold. The file must say so.
func TestAnExportThatIsNotComplete(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	db, w := history(t, now), small("off", now)
	defer func(n int) { mostChanges = n }(mostChanges)
	for most, last := range map[int]string{2: "Only the latest 2 changes are listed. Choose a shorter period for all of them.", 3: now.Format(time.DateOnly)} {
		mostChanges = most
		rows, err := w.ChangesTable(t.Context(), db, 30, "", "", nil, "", false)
		if err != nil {
			t.Fatal(err)
		}
		if got := rows[len(rows)-1][0]; got != last {
			t.Errorf("with room for %d the last row says %q", most, got)
		}
	}
	// In another order the rows that are missing are not the oldest ones.
	mostChanges = 2
	rows, err := w.ChangesTable(t.Context(), db, 30, store.Fixed, "", nil, "cve", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := rows[len(rows)-1][0]; got != "Only the first 2 changes are listed. Choose a shorter period for all of them." {
		t.Errorf("by CVE the last row says %q", got)
	}
}

// Somebody who cleaned a host must see why it still shows findings, and when that ends.
func TestAHeldHostSaysWhy(t *testing.T) {
	w := small("off", time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC))
	h := triage.Host{HeldSince: "2027-03-01T10:00:00.000Z", Agent: &triage.Agent{Status: "active"}}
	const why = "Since 2027-03-01 10:00 UTC, Wazuh lists no findings for this host, or far fewer. They were fixed, or Wazuh lost them for a while. The earlier ones are shown until this is certain: "
	if got := value(w.outOfDate(&h)); got != why+"that can take until 2027-03-03 10:00 UTC, and longer while the programs with these findings are installed unchanged" {
		t.Error(got)
	}
	h.Agent.Status = "disconnected"
	if got := value(w.outOfDate(&h)); got != why+"the host must connect to Wazuh first" {
		t.Error(got)
	}
}

// A machine that was enrolled again has no findings until Wazuh has scanned it. It must not look clean.
func TestAHostEnrolledAgainSaysSo(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	site := func(findings map[string][]triage.Finding) *World {
		inv := triage.Make([]triage.Host{{ID: "012@web", Name: "web", Agent: &triage.Agent{Status: "active", LastSeen: "2027-03-01T12:00:00Z"}}, {ID: "002@db", Name: "db"}}, findings)
		inv.Past = []triage.Past{{Host: "001@web", Name: "web", Left: int(now.Unix()/86400) - 1, Count: 20}}
		s := config.Standard()
		return NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now })
	}
	page, err := site(nil).HostPage("012@web")
	if err != nil {
		t.Fatal(err)
	}
	const want = "Enrolled in Wazuh again: as 001 it had 20 findings until 2027-02-28. Wazuh has found nothing under the new ID yet, so it is not known how many of them are still there"
	if got := value(page.Stale); got != want {
		t.Errorf("%q", got)
	}
	if page, _ = site(map[string][]triage.Finding{"CVE-1": {{Host: 0, Level: 3}}}).HostPage("012@web"); page.Stale != nil {
		t.Errorf("after the scan: %q", *page.Stale)
	}
}
