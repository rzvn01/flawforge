package server

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// lister is a scanner with one host that also knows what is installed there.
type lister struct {
	found   []string // CVEs of openssl
	version string   // of openssl; empty when it was removed
	asking  func()   // runs while it is asked for programs
	asked   [][]string
}

func (l *lister) Detail(context.Context, string) (*scan.Detail, error) { return nil, nil }

func (l *lister) Read(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	b := triage.NewBuilder()
	h := &triage.Host{ID: "001@web", Name: "web", OS: "Ubuntu 22.04", Agent: &triage.Agent{Status: "active", LastSeen: time.Now().Format(time.RFC3339)}}
	for _, cve := range append(l.found, "CVE-2026-0001") {
		if err := b.Add(h, &triage.Record{CVE: cve, Severity: "High", Package: "openssl", Version: "3.0.1", Condition: "Package less than 3.0.9", Seen: time.Now()}); err != nil {
			return nil, err
		}
	}
	return b.Finish(time.Now()), nil
}

func (l *lister) Installed(_ context.Context, agents, names []string) (map[string]map[string][]string, error) {
	slices.Sort(names)
	l.asked = append(l.asked, names)
	if l.asking != nil {
		l.asking()
	}
	list := map[string][]string{}
	if l.version != "" {
		list["openssl"] = []string{l.version}
	}
	return map[string]map[string][]string{"001": list}, nil
}

func snapshotOf(inv *triage.Inventory, n int) *store.Snapshot {
	return &store.Snapshot{Inventory: inv, Version: fmt.Sprint(n)}
}

// Wazuh loses a finding whose program is still installed, next to a report about the same host.
func TestLostFindingsNextToReports(t *testing.T) {
	const cve = "CVE-2026-0002"
	x := &lister{found: []string{cve}, version: "3.0.1"}
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	s.scanner = x
	n := 0
	read := func() {
		t.Helper()
		n++
		s.programs = map[string]time.Time{} // six hours later
		if s.inventory == nil {
			readNow(t, s, fmt.Sprint(n))
			return
		}
		next, err := s.scan(t.Context(), s.inventory.Inventory.Base())
		ok(t, err)
		ok(t, s.take(t.Context(), snapshotOf(next, n), time.Now()))
	}
	state := func(what string, waiting, fixed int) {
		t.Helper()
		all, err := s.db.Pending(t.Context())
		ok(t, err)
		rows, err := s.db.ChangesOfCVE(t.Context(), cve, 10)
		ok(t, err)
		if len(all) != waiting || len(rows) != fixed {
			t.Fatalf("%s: %d wait and %d are fixed, expected %d and %d", what, len(all), len(rows), waiting, fixed)
		}
	}
	read()
	// The report calls the package by another name and knows another version that fixes it.
	reported := finding(cve, "High", "3.0.1", "2.0")
	reported.Package = "libssl3"
	hand(t, s, "trivy", "host", "web", reported)
	if len(s.fresh().Inv.CVEs[0].Conditions) != 2 {
		t.Fatal("the report is not part of the inventory")
	}

	x.found = nil
	read()
	state("lost while the report has it", 1, 0)
	waits, _ := s.db.Pending(t.Context())
	if want := []triage.Program{{Name: "openssl", Condition: "Package less than 3.0.9", Versions: "3.0.1", Noted: 1}}; !slices.Equal(waits[0].Programs, want) {
		t.Errorf("only the program of Wazuh counts: %+v", waits[0].Programs)
	}
	equal(t, "asked for", x.asked, "[[openssl]]")

	// The report comes while Wazuh is asked. It must not wait for that, and the fix still needs the program gone.
	came := make(chan struct{})
	x.asking = func() {
		go func() {
			defer close(came)
			hand(t, s, "trivy", "host", "web")
		}()
		select {
		case <-came:
		case <-time.After(10 * time.Second):
			t.Error("a report has to wait while Wazuh is asked")
		}
	}
	read()
	<-came
	x.asking = nil
	state("gone everywhere, but still installed", 1, 0)
	read()
	state("the same again", 1, 0)
	x.version = "3.0.9"
	read()
	state("updated", 0, 1)
	read()
	state("once is enough", 0, 1)
}

// returning is a lister whose findings all have the day that the scanner gives them now.
type returning struct {
	*lister
	day     uint16
	reading func() // runs while it is read
}

func (r *returning) Read(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
	if r.reading != nil {
		r.reading()
	}
	next, err := r.lister.Read(ctx, before)
	if err == nil {
		for p := range next.Seen {
			next.Seen[p] = r.day
		}
	}
	return next, err
}

// Only what waits knows the first day of a finding that was away. When that cannot be loaded for a moment, the read fails
// and is made again: a read without it would give the finding that is back a new first day for good.
func TestAFirstDayOutlivesABriefFailure(t *testing.T) {
	const cve = "CVE-2026-0002"
	now := uint16(time.Now().Unix() / 86400)
	first := now - 40
	x := &returning{lister: &lister{found: []string{cve}, version: "3.0.1"}, day: first}
	file := filepath.Join(t.TempDir(), "a.sqlite")
	s := onFile(t, liveSettings(t, newIndexer(t, nil), nil), file, "a")
	s.scanner = x
	readNow(t, s, "1")
	x.found = nil
	readNow(t, s, "2")
	waits, err := s.db.Pending(t.Context())
	ok(t, err)
	equal(t, "waiting", len(waits), 1)

	db, err := sql.Open("sqlite", file+"?_pragma=busy_timeout(5000)")
	ok(t, err)
	defer db.Close()
	_, err = db.Exec("ALTER TABLE triage_pending RENAME TO away")
	ok(t, err)
	repair := sync.OnceFunc(func() {
		_, err := db.Exec("ALTER TABLE away RENAME TO triage_pending")
		ok(t, err)
	})
	x.found, x.day, x.reading = []string{cve}, now, repair // everything after the first question works again
	next, err := s.scan(t.Context(), s.inventory.Inventory.Base())
	s.reading.Store(false)
	if err == nil {
		t.Error("it was read without what waits")
		ok(t, s.take(t.Context(), snapshotOf(next, 3), time.Now()))
	}
	repair()
	readNow(t, s, "4")
	inv := s.inventory.Inventory.Base()
	equal(t, "the first day", inv.Seen[inv.Finding(inv.CVE(cve), inv.Host("001@web"))], first)
}

// While a report still has it, a finding that is certainly gone from Wazuh does not wait any more; the report decides.
func TestGoneFromWazuhAndStillReported(t *testing.T) {
	const cve = "CVE-2026-0002"
	x := &lister{found: []string{cve}, version: "3.0.1"}
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	s.scanner = x
	readNow(t, s, "1")
	hand(t, s, "greenbone", "host", "web", finding(cve, "High", "3.0.1", "3.0.9"))
	s.fresh()
	x.found, x.version = nil, "3.0.9"
	next, err := s.scan(t.Context(), s.inventory.Inventory.Base())
	ok(t, err)
	ok(t, s.take(t.Context(), snapshotOf(next, 2), time.Now()))
	all, err := s.db.Pending(t.Context())
	ok(t, err)
	rows, err := s.db.ChangesOfCVE(t.Context(), cve, 10)
	ok(t, err)
	equal(t, "waiting and fixed", []int{len(all), len(rows)}, "[0 0]")
	hand(t, s, "greenbone", "host", "web")
	rows, err = s.db.ChangesOfCVE(t.Context(), cve, 10)
	ok(t, err)
	equal(t, "fixed by the report", len(rows), 1)
}
