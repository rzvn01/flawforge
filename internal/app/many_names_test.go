package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A program has another name on many Windows hosts, such as one for each language. A fix that an earlier version recorded does
// not say which one its host had, so all of them are looked for. That this host does not have those of the others is no reason
// to take a real fix back.
func TestFixesOfAProgramWithManyNames(t *testing.T) {
	const windows, german, british, own = "Microsoft Windows Server 2019 Standard 10.0.17763.6414", "Browser (x64 de)", "Browser (x64 en-GB)", "Browser (x64 en-US)"
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	add := func(b *triage.Builder, id, name, version string) {
		h := &triage.Host{ID: id + "@pc" + id, Name: "pc" + id, OS: windows, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		recs := []rec{{CVE: "OTHER", Package: "o", Condition: "Package less than 2", Version: "1", Seen: now}}
		if name != "" {
			recs = append(recs, rec{CVE: "X", Severity: "Critical", Package: name, Version: version, Condition: "Package less than 153.0.0", Seen: now})
		}
		for i := range recs {
			if err := b.Add(h, &recs[i]); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		what    string
		list    map[string][]string
		back    int // open again
		unknown int // keeps its word, and nobody can prove it
	}{
		{"its own one was updated, the others are missing", map[string][]string{own: {"162.0.2"}}, 0, 1},
		{"nothing of it is there", map[string][]string{"o": {"1"}}, 1, 0},
		{"its own one still has the flaw", map[string][]string{own: {"150.0"}}, 1, 0},
		{"one was updated, and another one has the flaw", map[string][]string{own: {"162.0.2"}, german: {"150.0"}}, 1, 0},
		{"nobody can compare its version", map[string][]string{own: {"build"}, german: {"162.0.2"}}, 1, 0},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		b := triage.NewBuilder()
		add(b, "001", "", "")
		add(b, "002", german, "150.0")
		add(b, "003", british, "151.0")
		add(b, "004", own, "150.0")
		inv, s := b.Finish(now), config.Standard()
		if err := db.AddChanges(t.Context(), store.Fixed, "2027-02-20", []triage.Change{{CVE: "X", Host: "001@pc001", Name: "pc001", Severity: 4}}); err != nil {
			t.Fatal(err)
		}
		got, err := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now }).Unproven(t.Context(), db, inv, now.AddDate(0, 0, -30), func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": c.list}
		})
		if err != nil || len(got.Back) != c.back || got.Unknown != c.unknown || got.Proven != 0 {
			t.Errorf("%s: %d open again, %d keep their word, %d proven, %v", c.what, len(got.Back), got.Unknown, got.Proven, err)
		}
		db.Close()
	}

	// A finding that waits has the name of its own host, and those of the others do not count.
	for list, closes := range map[string]bool{own: true, german: false} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		at, s := now, config.Standard()
		read := func(flawed bool) *triage.Inventory {
			b := triage.NewBuilder()
			add(b, "002", german, "150.0")
			add(b, "003", british, "151.0")
			if flawed {
				add(b, "001", own, "150.0")
			} else {
				add(b, "001", "", "")
			}
			return b.Finish(at)
		}
		inv := read(true)
		for range 4 {
			at = at.Add(30 * time.Hour)
			now = at
			next := read(false)
			if _, err := NewWorld(inv, nil, &s, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"001": {list: {"162.0.2"}}}
			}); err != nil {
				t.Fatal(err)
			}
			inv = next
		}
		waits, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(waits) == 1 != !closes || !closes && (fmt.Sprint(waits[0].Packages) != "["+own+"]" || waits[0].Why != triage.WhySignedIn) {
			t.Errorf("the host has %s: %+v", list, waits)
		}
		db.Close()
	}
}

// So many hosts had so many versions that the list of them was cut, and among them are some that no limit explains. So nobody
// can say of a finding that waits whether the version that is there now was one of them. A fix that was recorded before is not
// taken back because of that, only because of what is seen: a version below a limit, one that was reported, or one that cannot
// be compared.
func TestRecordedFixesAndCutLists(t *testing.T) {
	const windows, name = "Microsoft Windows Server 2019 Standard 10.0.17763.6414", "Browser (x64 en-US)"
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	add := func(id int, recs ...rec) {
		h := &triage.Host{ID: fmt.Sprintf("%03d@pc", id), Name: "pc", OS: windows, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		for _, r := range append(recs, rec{CVE: "OTHER", Package: "o", Condition: "Package less than 2", Version: "1", Seen: now}) {
			if err := b.Add(h, &r); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(1)
	for n := range 700 {
		version := fmt.Sprintf("150.%d.1", n)
		if n%2 == 1 {
			version = fmt.Sprintf("200.%d.1", n) // above the limit, and reported all the same
		}
		add(2+n, rec{CVE: "X", Severity: "High", Package: name, Version: version, Condition: "Package less than 153.0.0", Seen: now})
	}
	inv, s := b.Finish(now), config.Standard()
	asked := func(list map[string][]string) func(_, _ []string) map[string]map[string][]string {
		return func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{"001": list} }
	}
	for _, c := range []struct {
		what string
		list map[string][]string
		back int
	}{
		{"above the limit", map[string][]string{name: {"162.0.2"}}, 0},
		{"exactly the limit", map[string][]string{name: {"153.0.0"}}, 0},
		{"other capitals", map[string][]string{"BROWSER (x64 en-us)": {"162.0.2"}}, 0},
		{"below it", map[string][]string{name: {"152.9"}}, 1},
		{"two of them, one below it", map[string][]string{name: {"162.0.2", "152.9"}}, 1},
		{"above it, and Wazuh has reported it", map[string][]string{name: {"200.1.1"}}, 1},
		{"no version that can be compared", map[string][]string{name: {"build"}}, 1},
		{"nothing is there", map[string][]string{"o": {"1"}}, 1},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		if err := db.AddChanges(t.Context(), store.Fixed, "2027-02-20", []triage.Change{{CVE: "X", Host: "001@pc", Name: "pc", Severity: 3}}); err != nil {
			t.Fatal(err)
		}
		got, err := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now }).Unproven(t.Context(), db, inv, now.AddDate(0, 0, -30), asked(c.list))
		if err != nil || len(got.Back) != c.back || got.Unknown != 1-c.back || got.Proven != 0 {
			t.Errorf("%s: %d open again, %d keep their word, %d proven, %v", c.what, len(got.Back), got.Unknown, got.Proven, err)
		}
		db.Close()
	}
	// The same list keeps a finding open that waits.
	p := triage.Pending{Change: triage.Change{CVE: "X", Host: "001@pc"}, Family: triage.OSFamily(windows), Packages: []string{name}, Programs: inv.ProgramsOf("X", &inv.Hosts[inv.Host("001@pc")])}
	triage.StillThere(func(yield func(*triage.Pending) bool) { yield(&p) }, inv, asked(map[string][]string{name: {"162.0.2"}}), func(_ *triage.Pending, v triage.Verdict, left triage.Left) {
		if v != triage.Unsure {
			t.Errorf("a finding that waits: %d %+v", v, left)
		}
	})
}
