package app

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A CVE is in two packages, and both are installed on a host. Wazuh has lost the record of one of them before anybody read
// it. When the other one is repaired, the CVE is still there, as the hosts beside it show.
func TestAnotherPackageWithTheCVE(t *testing.T) {
	type list = map[string][]string
	for _, os := range []string{"Ubuntu 22.04.5 LTS", "Microsoft Windows Server 2019 Standard 10.0.17763.6414"} {
		for _, c := range []struct {
			what    string
			other   string // the system of the host beside it
			keeps   bool   // that one is still reported when the finding is due
			limit   string // of the other package
			has     list
			closes  bool
			program string // that the page names
		}{
			{"the other one is as old as before", os, true, "Package less than 5", list{"one": {"9"}, "two": {"4"}}, false, "two"},
			{"the same, and nobody else has it any more", os, false, "Package less than 5", list{"one": {"9"}, "two": {"4"}}, false, "two"},
			{"an old one that no host was reported with", os, true, "Package less than 5", list{"one": {"9"}, "two": {"3"}}, false, "two"},
			{"it is not installed", os, true, "Package less than 5", list{"one": {"9"}}, true, ""},
			{"it is repaired as well", os, true, "Package less than 5", list{"one": {"9"}, "two": {"9"}}, true, ""},
			{"nobody can judge its version", os, true, "Package less than 5", list{"one": {"9"}, "two": {"build"}}, false, "two"},
			{"no limit is known, and it is another version", os, true, "Package default status", list{"one": {"9"}, "two": {"9"}}, false, "two"},
			{"only another system has it", "Red Hat Enterprise Linux 9.8 (Plow)", true, "Package less than 5", list{"one": {"9"}, "two": {"4"}}, true, ""},
			{"a part of the list, without it", os, true, "Package less than 5", list{"one": {"9"}, triage.PartOfList: nil}, false, ""},
		} {
			db, err := store.OpenSQLite(t.Context(), ":memory:")
			if err != nil {
				t.Fatal(err)
			}
			at, s := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), config.Standard()
			read := func(first, second bool) *triage.Inventory {
				b := triage.NewBuilder()
				add := func(id, system string, r rec) {
					r.Severity, r.Seen = "High", at
					if err := b.Add(&triage.Host{ID: id + "@pc", Name: "pc", OS: system, Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}, &r); err != nil {
						t.Fatal(err)
					}
				}
				for id, system := range map[string]string{"001": os, "002": c.other} {
					add(id, system, rec{CVE: "OTHER", Package: "s", Version: "1", Condition: "Package less than 2"})
				}
				if first {
					add("001", os, rec{CVE: "X", Package: "one", Version: "4", Condition: "Package less than 5"})
				}
				if second {
					add("002", c.other, rec{CVE: "X", Package: "two", Version: "4", Condition: c.limit})
				}
				return b.Finish(at)
			}
			inv, asked := read(true, true), map[string]bool{}
			for n := range 4 {
				at = at.Add(30 * time.Hour)
				next := read(false, c.keeps || n == 0)
				if _, err := NewWorld(inv, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, func(_, names []string) map[string]map[string][]string {
					for _, name := range names {
						asked[name] = true
					}
					return map[string]map[string][]string{"001": c.has}
				}); err != nil {
					t.Fatal(err)
				}
				inv = next
			}
			waits, err := db.Pending(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			rows, err := db.HistoryOfCVE(t.Context(), "X", 9)
			if err != nil {
				t.Fatal(err)
			}
			waiting, program := 0, ""
			for _, p := range waits {
				if p.CVE == "X" && p.Host == "001@pc" {
					waiting, program = waiting+1, p.Program
				}
			}
			fixed := len(rows) == 1 && rows[0].Kind == store.Fixed
			if fixed != c.closes || (waiting == 1) == c.closes || program != c.program {
				t.Errorf("%s, %s: fixed %v, %d wait, because of %q", os, c.what, fixed, waiting, program)
			}
			if c.other == os && !asked["two"] {
				t.Errorf("%s, %s: nobody has asked for it: %v", os, c.what, fmt.Sprint(asked))
			}
			db.Close()
		}
	}
}

// Wazuh reports a CVE with a lower severity for a while, and then with the one of before. The inventory with that one is not
// in use yet, for example because the program ends. Until it is, the pages have to go on with the higher severity.
func TestHigherSeverityIsBackOnlyInTheNextInventory(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	at, s := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), config.Standard()
	read := func(records ...rec) *triage.Inventory {
		b := triage.NewBuilder()
		for _, r := range append(records, rec{CVE: "OTHER", Severity: "Low", Package: "s", Version: "1", Condition: "Package less than 2"}) {
			r.Seen = at
			if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: "Ubuntu 22.04.5 LTS", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}, &r); err != nil {
				t.Fatal(err)
			}
		}
		return b.Finish(at)
	}
	one := rec{CVE: "X", Severity: "Critical", Package: "one", Version: "4", Condition: "Package less than 5"}
	two := rec{CVE: "X", Severity: "Low", Package: "two", Version: "4", Condition: "Package less than 5"}
	record := func(prev, next *triage.Inventory) int {
		if _, err := NewWorld(prev, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, nil); err != nil {
			t.Fatal(err)
		}
		waits, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return len(waits)
	}
	both, low := read(one, two), read(two)
	if n := record(both, low); n != 1 {
		t.Fatalf("%d findings wait for the higher severity, expected 1", n)
	}
	at = at.Add(time.Hour)
	again := read(one, two)
	for range 2 { // the first time, nobody stored the inventory
		if n := record(low, again); n != 1 {
			t.Errorf("%d findings wait while the inventory in use has the lower severity, expected 1", n)
		}
	}
	if n := record(again, read(one, two)); n != 0 {
		t.Errorf("%d findings wait although the higher severity is in use again, expected none", n)
	}
}

// A CVE is in two packages of a host, and the one with the higher severity is repaired, or has a version of which nobody can tell
// whether it has the flaw. The other one is still reported there, so nothing is hidden: the higher severity ends, and the history
// says nothing.
func TestHigherSeverityEndsBesideAReportedPackage(t *testing.T) {
	for what, limit := range map[string]string{"repaired": "Package less than 5", "no version is known that repairs it": "Package default status"} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		at, s := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), config.Standard()
		read := func(records ...rec) *triage.Inventory {
			b := triage.NewBuilder()
			for _, r := range records {
				r.CVE, r.Version, r.Seen = "X", "4", at
				if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: "Ubuntu 22.04.5 LTS", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}, &r); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(at)
		}
		one, two := rec{Severity: "High", Package: "one", Condition: limit}, rec{Severity: "Low", Package: "two", Condition: "Package less than 5"}
		inv, last := read(one, two), Recorded{}
		for range 3 {
			at = at.Add(30 * time.Hour)
			next := read(two)
			if last, err = NewWorld(inv, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {"one": {"9"}, "two": {"4"}}}
			}); err != nil {
				t.Fatal(err)
			}
			inv = next
		}
		waits, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		pages := inv.Keep(waits)
		if severity := pages.Code[pages.Finding(pages.CVE("X"), pages.Host("001@pc"))] >> 7; len(waits) != 0 || severity != 1 {
			t.Errorf("%s: %d findings wait and the pages show severity %d, expected none and 1", what, len(waits), severity)
		}
		if last.Any() {
			t.Errorf("%s: a read after it has ended records %+v, expected nothing", what, last)
		}
		rows, err := db.ChangesOfCVE(t.Context(), "X", 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 0 {
			t.Errorf("%s: the history says %+v, expected nothing", what, rows)
		}
	}
}

// An earlier version has recorded a fix because the program was missing on Windows, which proves nothing. Another package
// with the CVE is missing too, and the list is not known for long enough. The fix is taken back at the first look all the
// same, and does not wait for the list.
func TestAWrongFixDoesNotWaitForAnotherPackage(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now, s := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), config.Standard()
	b := triage.NewBuilder()
	const server, client = "Microsoft Windows Server 2019 Standard 10.0.17763.6414", "Microsoft Windows 11 Enterprise 10.0.22631.4460"
	for _, x := range []struct {
		id, os string
		names  []string
	}{{"001", server, nil}, {"002", server, []string{"one"}}, {"003", client, []string{"two"}}} {
		h := &triage.Host{ID: x.id + "@pc", Name: "pc", OS: x.os, Agent: &triage.Agent{Status: "active"}}
		if err := b.Add(h, &rec{CVE: "OTHER", Package: "s", Version: "1", Condition: "Package less than 2"}); err != nil {
			t.Fatal(err)
		}
		for _, name := range x.names {
			if err := b.Add(h, &rec{CVE: "X", Package: name, Version: "4", Condition: "Package less than 5"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	inv := b.Finish(now)
	for _, c := range []struct {
		what string
		list map[string][]string
		back int
		wait int
	}{
		{"both are missing", map[string][]string{"s": {"1"}, triage.PartOfList: nil}, 1, 0},
		{"its own is repaired", map[string][]string{"one": {"9"}, triage.PartOfList: nil}, 0, 1}, // the other one can be in the part that is missing
		{"the other one has the flaw", map[string][]string{"two": {"4"}, triage.PartOfList: nil}, 1, 0},
	} {
		if err := db.AddChanges(t.Context(), store.Fixed, "2027-02-20", []triage.Change{{CVE: "X", Host: "001@pc", Name: "pc", Severity: 3}}); err != nil {
			t.Fatal(err)
		}
		got, err := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now }).Unproven(t.Context(), db, inv, now.AddDate(0, 0, -30), func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.list}
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Back) != c.back || got.Wait != c.wait {
			t.Errorf("%s: %d taken back and %d wait, expected %d and %d", c.what, len(got.Back), got.Wait, c.back, c.wait)
		}
	}
}

// The package of a waiting finding is repaired, and another package of the host has the CVE since the same read. The inventory
// with that one is not in use yet, for example because the program ends. Until it is, the pages have to go on with what waits.
func TestAnotherPackageOnlyInTheNextInventory(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	at, s := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), config.Standard()
	read := func(names ...string) *triage.Inventory {
		b := triage.NewBuilder()
		for _, name := range append(names, "s") {
			r := rec{CVE: map[bool]string{false: "X", true: "OTHER"}[name == "s"], Severity: map[string]triage.Level{"one": "Critical", "two": "Low", "s": "Low"}[name], Package: name, Version: "4", Condition: "Package less than 5", Seen: at}
			if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: "Ubuntu 22.04.5 LTS", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}, &r); err != nil {
				t.Fatal(err)
			}
		}
		return b.Finish(at)
	}
	version := "4"
	record := func(prev, next *triage.Inventory) (waits, fixes int) {
		if _, err := NewWorld(prev, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"one": {version}, "two": {"4"}, "s": {"4"}}}
		}); err != nil {
			t.Fatal(err)
		}
		pending, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rows, err := db.ChangesOfCVE(t.Context(), "X", 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(pending), len(rows)
	}
	inv := read("one")
	for range 2 { // Wazuh has lost the record, and the package is as old as before
		at = at.Add(30 * time.Hour)
		next := read()
		record(inv, next)
		inv = next
	}
	version, at = "9", at.Add(30*time.Hour)
	next := read("two")
	for range 3 { // nobody stored the inventory
		if waits, fixes := record(inv, next); waits != 1 || fixes != 0 {
			t.Errorf("%d findings wait and %d are fixed, while the inventory in use does not have the CVE at all; expected 1 and 0", waits, fixes)
		}
		at = at.Add(time.Hour)
	}
	at = at.Add(30 * time.Hour)
	if waits, fixes := record(next, read("two")); waits != 0 || fixes != 0 {
		t.Errorf("%d findings wait and %d are fixed, and the inventory in use has the other package; expected none", waits, fixes)
	}
}

// The program ends each time after it has written the history, and before the inventory is in use, on several days. No repair is
// written before that, and then it is there once.
func TestARepairIsWrittenOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		s := config.Standard()
		read := func(names ...string) *triage.Inventory {
			b, now := triage.NewBuilder(), time.Now()
			for _, name := range append(names, "s") {
				r := rec{CVE: map[bool]string{false: "X", true: "OTHER"}[name == "s"], Severity: "High", Package: name, Version: "4", Condition: "Package less than 5", Seen: now}
				if err := b.Add(&triage.Host{ID: "001@pc", Name: "pc", OS: "Ubuntu 22.04.5 LTS", Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}, &r); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(now)
		}
		version := "4"
		record := func(prev, next *triage.Inventory) (fixes, back int) {
			if _, err := NewWorld(prev, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, time.Now).Record(t.Context(), db, next, 24*time.Hour, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {"one": {version}, "s": {"4"}}}
			}); err != nil {
				t.Fatal(err)
			}
			rows, err := db.ChangesOfCVE(t.Context(), "X", 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				if r.Kind == store.Fixed {
					fixes++
				} else {
					back++
				}
			}
			return fixes, back
		}
		inv := read("one")
		time.Sleep(6 * time.Hour)
		version = "9"
		for day := range 5 { // it never gets into use
			if fixes, back := record(inv, read()); fixes != 0 || back != 0 {
				t.Errorf("day %d: %d repairs and %d returns", day, fixes, back)
			}
			time.Sleep(30 * time.Hour)
		}
		next := read()
		record(inv, next)
		time.Sleep(30 * time.Hour)
		if fixes, back := record(next, read()); fixes != 1 || back != 0 {
			t.Errorf("in use: %d repairs and %d returns", fixes, back)
		}
		// It comes back, and is repaired again. That is a second repair.
		time.Sleep(30 * time.Hour)
		again := read("one")
		record(next, again)
		for range 3 {
			time.Sleep(30 * time.Hour)
			gone := read()
			record(again, gone)
			again = gone
		}
		if fixes, back := record(again, read()); fixes != 2 || back != 1 {
			t.Errorf("repaired again: %d repairs and %d returns, expected 2 and 1", fixes, back)
		}
	})
}
