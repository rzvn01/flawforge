package app

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Somebody has checked a finding that nobody reports any more. That holds until it is reported again, however long it
// waits, and whatever the clock of the scanner says.
func TestWhatWasCheckedStaysChecked(t *testing.T) {
	checked := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	inv := triage.NewBuilder()
	h := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 22.04", Agent: &triage.Agent{Status: "active"}}
	inv.AddHost(h)
	score := 7.5
	inv.Add(h, &triage.Record{CVE: "CVE-2027-0001", Severity: "High", Score: &score, Package: "openssl", Condition: "Package default status", Seen: checked.AddDate(0, 0, -9)})
	now := inv.Finish(checked)
	events := []triage.Event{{ID: "a", CVE: "CVE-2027-0001", Scope: "host", Value: h.ID, MaxSeverity: "High", State: triage.Checked, Owner: "x", Hosts: []string{h.ID}, At: checked.Format(time.RFC3339), FixedAt: checked.Format(time.RFC3339)}}
	at := now.Finding(now.CVE("CVE-2027-0001"), now.Host(h.ID))
	holds := func(l *triage.Loss) bool {
		now.SetLost(map[int]*triage.Loss{at: l})
		applied := triage.Summarize(now, triage.HistoryOf(events), triage.Options{Now: checked.AddDate(0, 0, 60)}).Applied[now.CVE("CVE-2027-0001")]
		return len(applied) > 0 && applied[0] != nil
	}
	hour := time.Hour
	for what, c := range map[string]struct {
		loss *triage.Loss
		want bool
	}{
		"it was lost before":                           {&triage.Loss{Since: checked.Add(-hour), Noted: checked.Add(-hour)}, true},
		"its waiting time was moved":                   {&triage.Loss{Since: checked.AddDate(0, 0, 30), Noted: checked.Add(-hour)}, true},
		"lost again, by a scanner whose clock is late": {&triage.Loss{Since: checked.Add(-hour), Noted: checked.Add(hour)}, false},
		"lost again":                                   {&triage.Loss{Since: checked.Add(hour), Noted: checked.Add(hour)}, false},
		"noted by an earlier version":                  {&triage.Loss{Since: checked.Add(-hour)}, true},
		"it is reported":                               {nil, false},
	} {
		if got := holds(c.loss); got != c.want {
			t.Errorf("%s: %v", what, got)
		}
	}
	// A finding of Wazuh that waits for long gets a later Since, or the row would be deleted. When it was noted stays.
	p := triage.Pending{Change: triage.Change{CVE: "CVE-2027-0001", Host: h.ID}, Since: checked.Add(-hour), Kept: checked, Programs: []triage.Program{{Name: "openssl"}}}
	later := checked.AddDate(0, 0, 40)
	_, _, seen := confirm([]triage.Pending{p}, now, nil, later)
	if len(seen) != 1 || !seen[0].Since.After(checked) || !seen[0].Noted.Equal(checked.Add(-hour)) {
		t.Errorf("%+v", seen)
	}
}

// Rows that wait since before the update have the packages and limits of all systems in one list, and nobody noted whether
// the finding had a package at all.
func TestRowsOfAnEarlierVersion(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	red, other := &triage.Host{ID: "001@a", Name: "a", OS: "Red Hat Enterprise Linux 9.4 (Plow)", Agent: &triage.Agent{Status: "active"}}, &triage.Host{ID: "002@b", Name: "b", OS: "Red Hat Enterprise Linux 9.4 (Plow)", Agent: &triage.Agent{Status: "active"}}
	old := &triage.Host{ID: "003@c", Name: "c", OS: "Red Hat Enterprise Linux 8.10 (Ootpa)", Agent: &triage.Agent{Status: "active"}}
	b := triage.NewBuilder()
	for _, h := range []*triage.Host{red, other, old} {
		b.AddHost(h)
	}
	score := 7.5
	for h, limit := range map[*triage.Host]string{other: "Package less than 7.76.1-9.el9", old: "Package less than 7.61.1-3.el8"} {
		b.Add(h, &triage.Record{CVE: "CVE-2027-0001", Severity: "High", Score: &score, Package: "curl", Version: "7.76.1-1.el9", Condition: limit, Seen: at})
	}
	inv := b.Finish(at)
	row := func() triage.Pending { // as the earlier version stored it: without its family, and with a limit of another release
		return triage.Pending{Change: triage.Change{CVE: "CVE-2027-0001", Host: red.ID}, Since: at.AddDate(0, 0, -3), Programs: []triage.Program{{Name: "curl", Condition: "Package less than 7.61.1-3.el8", Versions: "7.61.1-1.el8\n7.76.1-1.el9"}}}
	}
	for what, c := range map[string]struct {
		there map[string][]string
		fixed bool
	}{
		"that of a neighbour, repaired":    {map[string][]string{"curl": {"7.76.1-9.el9"}}, false}, // perhaps the finding was not about it
		"only by the limit of another one": {map[string][]string{"curl": {"7.76.1-1.el9"}}, false},
		"it is not there":                  {map[string][]string{"bash": {"5"}}, false}, // perhaps it was never there
	} {
		rows := []triage.Pending{row()}
		Noted(inv, inv, rows)
		if p := rows[0].Programs; len(p) != 1 || !p[0].Guess || p[0].Condition != "Package less than 7.76.1-9.el9" {
			t.Fatalf("%s: %+v", what, p)
		}
		sure, updated, _ := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.there}
		}, at)
		if (len(sure) == 1) != c.fixed || len(updated) > 0 {
			t.Errorf("%s: %d fixed, %d new version", what, len(sure), len(updated))
		}
	}
	// The version of this host is only in what was noted. It stays there, whatever is reported today.
	mixed := []triage.Pending{row()}
	mixed[0].Programs[0].Versions = "7.76.1-20.el9"
	Noted(inv, inv, mixed)
	if sure, _, _ := confirm(mixed, inv, func([]string, []string) map[string]map[string][]string {
		return map[string]map[string][]string{"001": {"curl": {"7.76.1-20.el9"}}}
	}, at); len(sure) != 0 {
		t.Error("the version that had it is still installed:", mixed[0].Programs)
	}
	// One that this version has stored says which package it was here, and is taken as it is. Without that, the programs are those
	// of its neighbours, and it was one of them at most.
	for _, own := range [][]string{{"x"}, nil} {
		mine := []triage.Pending{{Change: triage.Change{CVE: "CVE-2027-0001", Host: red.ID}, Family: triage.OSFamily(red.OS), Packages: own, Programs: []triage.Program{{Name: "x"}}}}
		if Noted(inv, inv, mine); mine[0].Programs[0].Name != "x" || mine[0].Programs[0].Guess != (own == nil) {
			t.Errorf("%v: %+v", own, mine[0].Programs)
		}
	}
}

// What an earlier version has noted is not forgotten: since then others may have repaired one of the packages, and then the
// inventory does not name it any more.
func TestNotesOfAnEarlierVersionStay(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const system, limit, foreign = "Red Hat Enterprise Linux 9.4 (Plow)", "Package less than 7.76.1-9.el9", "Package less than 7.61.1-3.el8"
	const good, bad = "7.76.1-9.el9", "7.76.1-1.el9"
	both := []triage.Program{{Name: "curl", Condition: limit, Versions: bad}, {Name: "libcurl", Condition: limit, Versions: bad}}
	score := 7.5
	for _, c := range []struct {
		what      string
		others    map[string]string // system and limit of the hosts that still have it by curl
		programs  []triage.Program
		curl, lib string
		fixed     bool // when the host was seen with the flaw; otherwise nothing proves it
	}{
		{"others repaired libcurl, and this one did not", map[string]string{system: limit}, both, good, bad, false},
		{"both are repaired", map[string]string{system: limit}, both, good, good, true},
		{"only another system still has it, and libcurl is not repaired", map[string]string{"Red Hat Enterprise Linux 8.10 (Ootpa)": foreign}, both, good, bad, false},
		{"only another system still has it", map[string]string{"Red Hat Enterprise Linux 8.10 (Ootpa)": foreign}, both, good, good, true},
		{"nobody has it any more", nil, both, good, good, true},
		{"nobody has it any more, and libcurl is not repaired", nil, both, good, bad, false},
		{"the limit is that of another system", map[string]string{"Red Hat Enterprise Linux 8.10 (Ootpa)": foreign}, []triage.Program{{Name: "curl", Condition: foreign}}, bad, bad, false},
	} {
		b := triage.NewBuilder()
		red := &triage.Host{ID: "001@a", Name: "a", OS: system, Agent: &triage.Agent{Status: "active"}}
		b.AddHost(red)
		for os, limit := range c.others {
			b.Add(&triage.Host{ID: "002@b", Name: "b", OS: os, Agent: &triage.Agent{Status: "active"}}, &triage.Record{CVE: "CVE-2027-0001", Severity: "High", Score: &score, Package: "curl", Version: "7.76.1-1.el9", Condition: limit, Seen: at})
		}
		inv := b.Finish(at)
		for _, seen := range []bool{true, false} {
			rows := []triage.Pending{{Change: triage.Change{CVE: "CVE-2027-0001", Host: red.ID}, Since: at.AddDate(0, 0, -3), Programs: slices.Clone(c.programs), Shown: seen}}
			Noted(inv, inv, rows)
			sure, updated, _ := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {"curl": {c.curl}, "libcurl": {c.lib}}}
			}, at)
			if (len(sure) == 1) != (c.fixed && seen) || len(updated) > 0 {
				t.Errorf("%s, seen %v: %d fixed, %d new version, %+v", c.what, seen, len(sure), len(updated), rows[0].Programs)
			}
		}
	}
}

// A record without a package got the programs and limits of other systems from an earlier version. Such a limit proves
// nothing here, also when no part of the version tells the systems apart.
func TestALimitOfAnotherSystemInANote(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const limit = "Package less than 3.0.2-0ubuntu1.10"
	b := triage.NewBuilder()
	host := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
	b.AddHost(host)
	b.Add(&triage.Host{ID: "002@b", Name: "b", OS: "Ubuntu 22.04.5 LTS", Agent: &triage.Agent{Status: "active"}}, &triage.Record{CVE: "CVE-2027-0001", Severity: "High", Package: "openssl", Condition: limit, Seen: at})
	inv := b.Finish(at)
	rows := []triage.Pending{{Change: triage.Change{CVE: "CVE-2027-0001", Host: host.ID}, Since: at.AddDate(0, 0, -3), Programs: []triage.Program{{Name: "openssl", Condition: limit}}}}
	Noted(inv, inv, rows)
	sure, updated, _ := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
		return map[string]map[string][]string{"001": {"openssl": {"3.0.13-0ubuntu3"}}}
	}, at)
	if len(sure)+len(updated) > 0 {
		t.Errorf("%d fixed, %d new version, %+v", len(sure), len(updated), rows[0].Programs)
	}
}

// That a program is missing proves nothing about a finding that an earlier version stored, whatever the records of the site
// are like now: it did not note whether the finding had a package.
func TestOldFindingsAfterTheFirstRead(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const system = "Ubuntu 24.04.1 LTS"
	read := func(at time.Time, counted bool, records ...triage.Record) *triage.Inventory {
		b := triage.NewBuilder()
		for _, id := range []string{"001@a", "002@b"} {
			b.AddHost(&triage.Host{ID: id, Name: id[4:], OS: system, Agent: &triage.Agent{Status: "active"}})
		}
		b.Add(&triage.Host{ID: "002@b", Name: "b", OS: system}, &triage.Record{CVE: "CVE-2027-0009", Severity: "High", Package: "bash", Condition: "Package less than 6", Seen: at})
		for _, r := range records {
			b.Add(&triage.Host{ID: "002@b", Name: "b", OS: system}, &r)
		}
		inv := b.Finish(at)
		if !counted {
			inv.Unnamed = nil
		}
		return inv
	}
	bare := triage.Record{CVE: "CVE-2027-0001", Severity: "High", Seen: at}
	elsewhere := triage.Record{CVE: "CVE-2027-0008", Severity: "High", Seen: at}
	merged := func(prev, part *triage.Inventory) *triage.Inventory {
		next, _ := triage.Merge(prev, part, make([]triage.How, len(part.Hosts)), true)
		return next
	}
	for name, c := range map[string]struct {
		reads []*triage.Inventory
		fixed []int // after each of them
	}{
		"all records have a package": {[]*triage.Inventory{read(at, true), read(at.Add(time.Hour), true)}, []int{0, 0}},
		"one has none":               {[]*triage.Inventory{read(at, true, bare), read(at.Add(time.Hour), true, bare)}, []int{0, 0}},
		"the read broke off, and the next one is complete":    {[]*triage.Inventory{read(at, false), read(at.Add(time.Hour), false), read(at.Add(2*time.Hour), true)}, []int{0, 0, 0}},
		"one of another CVE has none, and later all have one": {[]*triage.Inventory{read(at, true, elsewhere), merged(read(at, true, elsewhere), read(at.Add(time.Hour), true))}, []int{0, 0}},
		"one without a package comes later":                   {[]*triage.Inventory{read(at, true), read(at.Add(time.Hour), true, bare), read(at.Add(2*time.Hour), true, bare)}, []int{0, 0, 0}},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		row := triage.Pending{Change: triage.Change{CVE: "CVE-2027-0001", Host: "001@a", Name: "a", Severity: 3}, Since: at.Add(-72 * time.Hour), Programs: []triage.Program{{Name: "openssl", Condition: "Package less than 3"}}}
		if err := db.AddPending(t.Context(), []triage.Pending{row}); err != nil {
			t.Fatal(err)
		}
		settings := config.Standard()
		prev, fixed := read(at.Add(-time.Hour), false), 0
		for i, next := range c.reads {
			w := NewWorld(prev, nil, &settings, nil, nil, 7, 7, func() time.Time { return next.Updated })
			got, err := w.RecordWazuh(t.Context(), db, prev, next, 0, func([]string, []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {"bash": {"6"}}, "002": {"bash": {"5"}}}
			}, nil, func(string, string) bool { return false })
			if err != nil {
				t.Fatal(err)
			}
			fixed += got.Fixed
			waiting, err := db.Pending(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			waits := slices.ContainsFunc(waiting, func(p triage.Pending) bool { return p.CVE == row.CVE && p.Host == row.Host })
			if fixed != c.fixed[i] || waits != (fixed == 0) || got.Reopened != 0 {
				t.Errorf("%s, read %d: %d fixed, %d wait, want %d fixed: %+v", name, i+1, fixed, len(waiting), c.fixed[i], got)
			}
			prev = next
		}
		db.Close()
	}
}

// A version in between noted the packages of a finding on its own host, and also that it had none.
func TestRowsWithTheirOwnPackages(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const limit = "Package less than 3"
	b := triage.NewBuilder()
	host := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
	other := &triage.Host{ID: "002@b", Name: "b", OS: host.OS, Agent: &triage.Agent{Status: "active"}}
	b.AddHost(host)
	b.Add(other, &triage.Record{CVE: "CVE-2027-0001", Severity: "High", Package: "openssl", Condition: limit, Seen: at})
	b.Add(other, &triage.Record{CVE: "CVE-2027-0009", Severity: "High", Seen: at}) // the site has records without a package
	inv := b.Finish(at)
	openssl, lib := triage.Program{Name: "openssl", Condition: limit}, triage.Program{Name: "libssl3", Condition: limit}
	for what, c := range map[string]struct {
		packages []string
		programs []triage.Program
		there    map[string][]string
		fixed    bool
	}{
		"it had none": {[]string{"Unknown package"}, nil, map[string][]string{"bash": {"5"}}, false},
		"it had none, and the one of others is new": {[]string{"Unknown package"}, nil, map[string][]string{"openssl": {"3"}}, false},
		"it had one, and that is updated":           {[]string{"openssl"}, []triage.Program{openssl}, map[string][]string{"openssl": {"3"}}, true},
		"it had one, and that is missing":           {[]string{"openssl"}, []triage.Program{openssl}, map[string][]string{"bash": {"5"}}, false},
		"it had two, and both are updated":          {[]string{"libssl3", "openssl"}, []triage.Program{openssl, lib}, map[string][]string{"openssl": {"3"}, "libssl3": {"3"}}, true},
		"it had two, and one is missing":            {[]string{"libssl3", "openssl"}, []triage.Program{openssl, lib}, map[string][]string{"openssl": {"3"}}, false},
		"it had two, and one is as it was":          {[]string{"libssl3", "openssl"}, []triage.Program{openssl, lib}, map[string][]string{"openssl": {"3"}, "libssl3": {"2"}}, false},
	} {
		rows := []triage.Pending{{Change: triage.Change{CVE: "CVE-2027-0001", Host: host.ID}, Since: at.AddDate(0, 0, -3), Packages: c.packages, Programs: c.programs}}
		Noted(inv, inv, rows)
		sure, updated, _ := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.there}
		}, at)
		if (len(sure) == 1) != c.fixed || len(updated) > 0 {
			t.Errorf("%s: %d fixed, %d new version, %+v", what, len(sure), len(updated), rows[0].Programs)
		}
	}
}

// Without rounds, each read makes a new inventory. What is known about records without a package goes on with it.
func TestTheCountOfRecordsWithoutAPackage(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	read := func(bare, named int, counted bool) *triage.Inventory {
		b := triage.NewBuilder()
		h := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS"}
		b.AddHost(h)
		for i := range bare + named {
			r := triage.Record{CVE: fmt.Sprint("CVE-2027-", 1000+i), Severity: "High", Seen: at}
			if i >= bare {
				r.Package = "curl"
			}
			b.Add(h, &r)
		}
		inv := b.Finish(at)
		if !counted {
			inv.Unnamed = nil
		}
		return inv
	}
	row := func(p triage.Pending) []triage.Pending {
		p.Change, p.Since = triage.Change{CVE: "CVE-2027-0001", Host: "001@a", Name: "a", Severity: 3}, at
		return []triage.Pending{p}
	}
	for what, c := range map[string]struct {
		prev, next *triage.Inventory
		waiting    []triage.Pending
		want       int // -1 when nobody knows
	}{
		"none ever": {read(0, 9, false), read(0, 9, true), row(triage.Pending{Programs: []triage.Program{{Name: "curl"}}}), 0},
		"the inventory of an earlier version has one":            {read(1, 9, false), read(0, 9, true), nil, 1},
		"one waits since an earlier version":                     {read(0, 9, false), read(0, 9, true), row(triage.Pending{Programs: []triage.Program{{Name: "Unknown package", System: true}}}), 1},
		"one waits, noted by the version in between":             {read(0, 9, false), read(0, 9, true), row(triage.Pending{Packages: []string{"Unknown package"}}), 1},
		"one waits, and there is no inventory from before":       {nil, read(0, 9, true), row(triage.Pending{Packages: []string{"Unknown package"}}), 1},
		"counted before, and none now":                           {read(3, 6, true), read(0, 9, true), nil, 3},
		"more than before":                                       {read(3, 6, true), read(4, 6, true), nil, 4},
		"nearly nothing was read":                                {read(0, 90, false), read(0, 9, true), nil, -1},
		"nearly nothing was read, but the old one shows a trace": {read(1, 90, false), read(0, 9, true), nil, 1},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddPending(t.Context(), c.waiting); err != nil {
			t.Fatal(err)
		}
		for range 2 { // a round that failed is made again
			if err := CountUnnamed(t.Context(), db, c.prev, c.next); err != nil {
				t.Fatal(err)
			}
			if got := c.next.Unnamed; (got == nil) != (c.want < 0) || got != nil && *got != c.want {
				t.Errorf("%s: %v, want %d", what, got, c.want)
			}
		}
		later := read(0, 90, true)
		if err := CountUnnamed(t.Context(), db, c.next, later); err != nil {
			t.Fatal(err)
		}
		if later.Unnamed == nil || *later.Unnamed != max(c.want, 0) {
			t.Errorf("%s, a read later: %v", what, later.Unnamed)
		}
		db.Close()
	}
}

// The first versions did not note which programs a waiting finding is about. Those of today are what other hosts have
// left, and a repaired one among them says nothing: this host can have had it from another one.
func TestRowsWithoutAnyProgram(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const cve = "CVE-2027-0001"
	b := triage.NewBuilder()
	mine := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
	b.AddHost(mine)
	b.Add(&triage.Host{ID: "002@b", Name: "b", OS: mine.OS, Agent: &triage.Agent{Status: "active"}}, &triage.Record{CVE: cve, Severity: "High", Package: "app two", Version: "1", Condition: "Package less than 2", Seen: at})
	inv := b.Finish(at)
	for what, c := range map[string]struct {
		there  map[string][]string
		sure   bool // that it still has the flaw
		reason string
	}{
		"only the one that others have is repaired": {map[string][]string{"app": {"1"}, "app two": {"2"}}, false, triage.WhyNotNoted},
		"that one is gone":                          {map[string][]string{"app": {"1"}}, false, triage.WhyNoPackage},
		"that one still has the flaw":               {map[string][]string{"app two": {"1"}}, true, ""},
	} {
		rows := []triage.Pending{{Change: triage.Change{CVE: cve, Host: mine.ID}, Since: at.AddDate(0, 0, -3)}}
		Noted(inv, inv, rows)
		sure, updated, seen := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.there}
		}, at)
		if len(sure)+len(updated) > 0 || len(seen) != 1 || seen[0].Sure != c.sure || seen[0].Why != c.reason {
			t.Errorf("%s: %d fixed, %d new version, %+v", what, len(sure), len(updated), seen)
		}
	}
}

// confirm is World.confirm for findings that are due.
func confirm(rows []triage.Pending, next *triage.Inventory, installed triage.Installed, now time.Time) (sure, updated, seen []triage.Pending) {
	return (&World{Now: func() time.Time { return now }, Inv: next, Sum: &triage.Summary{}}).confirm(rows, nil, next, installed, 0, nil, nil)
}

// Most findings of an earlier version wait because their program is still there, and it noted which one it saw. So the host
// had it, and when it is missing later, the page says so. That is no repair, an update is. About a host that never showed the
// program, nobody knows whether it had it.
func TestOldRowsWhoseProgramWasSeen(t *testing.T) {
	at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const limit = "Package less than 3"
	host := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
	b := triage.NewBuilder()
	b.AddHost(host)
	inv := b.Finish(at)
	openssl, lib := triage.Program{Name: "openssl", Condition: limit, Versions: "2"}, triage.Program{Name: "libssl3", Condition: limit, Versions: "2"}
	for what, c := range map[string]struct {
		row   triage.Pending
		looks []map[string][]string
		known bool // that its own program is missing
		fixed bool
	}{
		"never seen, and it is not there":          {triage.Pending{Programs: []triage.Program{openssl}}, []map[string][]string{{"bash": {"5"}}}, false, false},
		"seen by the earlier version, and gone":    {triage.Pending{Programs: []triage.Program{openssl}, Program: "openssl", Version: "2", Sure: true}, []map[string][]string{{"bash": {"5"}}}, true, false},
		"seen by the earlier version, and updated": {triage.Pending{Programs: []triage.Program{openssl}, Program: "openssl", Version: "2", Sure: true}, []map[string][]string{{"openssl": {"3"}}}, false, true},
		"another program was seen":                 {triage.Pending{Programs: []triage.Program{openssl}, Program: "curl", Version: "2", Sure: true}, []map[string][]string{{"bash": {"5"}}}, false, false},
		"nobody knew which version":                {triage.Pending{Programs: []triage.Program{openssl}, Program: "", Version: "unknown"}, []map[string][]string{{"bash": {"5"}}}, false, false},
		"seen by this version, and gone":           {triage.Pending{Programs: []triage.Program{openssl}}, []map[string][]string{{"openssl": {"2"}}, {triage.PartOfList: nil}, {"bash": {"5"}}}, true, false},
		"one of two was seen, and both are gone":   {triage.Pending{Programs: []triage.Program{openssl, lib}, Program: "libssl3", Version: "2", Sure: true}, []map[string][]string{{"bash": {"5"}}}, true, false},
		"one of two was seen, and one is left":     {triage.Pending{Programs: []triage.Program{openssl, lib}, Program: "libssl3", Version: "2", Sure: true}, []map[string][]string{{"openssl": {"2"}}}, false, false},
		"seen, but nobody knew if it had it":       {triage.Pending{Programs: []triage.Program{openssl}, Program: "openssl", Version: "2"}, []map[string][]string{{"bash": {"5"}}}, false, false},
	} {
		c.row.Change, c.row.Since, c.row.Kept = triage.Change{CVE: "CVE-2027-0001", Host: host.ID}, at.AddDate(0, 0, -9), at.AddDate(0, 0, -7)
		rows, fixed := []triage.Pending{c.row}, false
		for _, list := range c.looks {
			Noted(inv, inv, rows)
			sure, _, seen := confirm(rows, inv, func([]string, []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": list}
			}, at)
			if fixed = len(sure) == 1; len(seen) == 1 {
				rows = seen // what is stored
			}
		}
		if known := !fixed && rows[0].Why == triage.WhySignedIn; fixed != c.fixed || known != c.known {
			t.Errorf("%s: fixed %v, want %v; known to be missing %v: %+v", what, fixed, c.fixed, known, rows)
		}
	}
}
