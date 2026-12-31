package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh lost a finding and has it again, and the row that waited stays until the read after that one. In that read the host
// has left. The row goes with it: a report about the machine would get its first day months later. One that is still missing
// stays, because the host can come back.
func TestAHostLeavesWhenItsFindingIsBack(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const os = "Ubuntu 22.04"
	read := func(day time.Time, hosts map[string][]string) *triage.Inventory {
		b := triage.NewBuilder()
		for id, cves := range hosts {
			for _, cve := range append(cves, "CVE-2027-0009") {
				if err := b.Add(&triage.Host{ID: id, Name: id, OS: os, Agent: &triage.Agent{Status: "active"}}, &triage.Record{CVE: cve, Package: "tool", Version: "1"}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return b.Finish(day)
	}
	prev := read(at, map[string][]string{"001@a": {"CVE-2027-0001"}, "002@b": nil})
	for name, next := range map[string]*triage.Inventory{"left": read(at.Add(time.Hour), map[string][]string{"002@b": nil}), "still there": read(at.Add(time.Hour), map[string][]string{"001@a": {"CVE-2027-0001"}, "002@b": nil})} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var rows []triage.Pending
		for _, cve := range []string{"CVE-2027-0001", "CVE-2027-0002"} {
			rows = append(rows, triage.Pending{Change: triage.Change{CVE: cve, Host: "001@a", Day: "2026-12-01", Severity: 3}, Since: at.AddDate(0, 0, -40), Noted: at.AddDate(0, 0, -40), Family: os, Packages: []string{"tool"}, Programs: []triage.Program{{Name: "tool"}}})
		}
		if err := db.AddPending(t.Context(), rows); err != nil {
			t.Fatal(err)
		}
		w := &World{Now: func() time.Time { return at.Add(time.Hour) }, Inv: prev}
		if _, err := w.Record(t.Context(), db, next, 24*time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		left, err := db.Pending(t.Context())
		if err != nil || len(left) != 1 || left[0].CVE != "CVE-2027-0002" {
			t.Errorf("%s: %v %+v", name, err, left)
		}
	}
}
