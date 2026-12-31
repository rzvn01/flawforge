package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

type truth struct {
	*testing.T
	db   *store.Store
	inv  *triage.Inventory
	at   time.Time
	host triage.Host
	list map[string]map[string][]string // nil: no lists of programs
}

type rec = triage.Record

func newTruth(t *testing.T, recs ...rec) *truth {
	t.Helper()
	return newTruthOn(t, "Microsoft Windows 10 10.0.19045.5131", recs...)
}

func newTruthOn(t *testing.T, os string, recs ...rec) *truth {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	x := &truth{T: t, db: db, at: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), host: triage.Host{ID: "001@pc", Name: "pc", OS: os, Agent: &triage.Agent{Status: "active"}}}
	x.inv = x.read(recs...)
	return x
}

func (x *truth) read(recs ...rec) *triage.Inventory {
	b := triage.NewBuilder()
	h := x.host
	if h.Agent != nil {
		a := *h.Agent
		if a.Status == "active" {
			a.LastSeen = x.at.Format(time.RFC3339)
		}
		h.Agent = &a
	}
	if err := b.AddHost(&h); err != nil {
		x.Fatal(err)
	}
	for i := range recs {
		recs[i].Severity, recs[i].Seen = "High", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := b.Add(&h, &recs[i]); err != nil {
			x.Fatal(err)
		}
	}
	// Another host, so that the read is not empty.
	if err := b.Add(&triage.Host{ID: "002@other", Name: "other", OS: h.OS}, &rec{CVE: "OTHER", Package: "o"}); err != nil {
		x.Fatal(err)
	}
	return b.Finish(x.at)
}

// round is a complete read some hours later. It tells whether CVE X is fixed in the history, and shown as open.
func (x *truth) round(hours int, recs ...rec) (fixed, open bool) {
	x.at = x.at.Add(time.Duration(hours) * time.Hour)
	next := x.read(recs...)
	s := config.Standard()
	installed := func(_, _ []string) map[string]map[string][]string { return x.list }
	triage.HoldRescans(x.inv, next, installed, x.at)
	if _, err := NewWorld(x.inv, nil, &s, map[string]Exploit{"another": {}}, nil, 7, 7, func() time.Time { return x.at }).Record(x.Context(), x.db, next, 24*time.Hour, installed); err != nil {
		x.Fatal(err)
	}
	if err := KeepPackages(x.Context(), x.db, x.inv, next); err != nil { // as the server does
		x.Fatal(err)
	}
	x.inv = next
	rows, err := x.db.HistoryOfCVE(x.Context(), "X", 10)
	if err != nil {
		x.Fatal(err)
	}
	all, err := x.db.Pending(x.Context())
	if err != nil {
		x.Fatal(err)
	}
	shown := next.Keep(all) // as the server does
	i, n := shown.CVE("X"), shown.Host("001@pc")
	for _, r := range rows {
		if r.Kind != store.Fixed {
			continue
		}
		if fixed = true; !strings.Contains(r.Proof.String(), " (Wazuh, 20") {
			x.Errorf("fixed without a proof: %q", r.Proof.String())
		}
	}
	return fixed, i >= 0 && shown.Finding(i, n) >= 0
}

var remains = rec{CVE: "STAYS", Package: "s", Condition: "Package less than 2"}

// The list of programs was there and showed the flawed version. Then nobody may read it for more than 30 days.
func TestTruthListTakenAway(t *testing.T) {
	x := newTruth(t, remains, rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"})
	x.list = map[string]map[string][]string{"001": {"Tool": {"4"}}}
	x.round(1, remains)
	if fixed, open := x.round(30, remains); fixed || !open {
		t.Fatal("setup", fixed, open)
	}
	x.list = nil
	if fixed, open := x.round(24*31, remains); fixed || !open {
		t.Errorf("WRONG: version 4 was surely flawed, nothing changed, and it is fixed=%v open=%v", fixed, open)
	}
}

// Two programs, no comparable version. The one with the lower version goes, the other one remains as it was.
func TestTruthVersionOfAnotherProgram(t *testing.T) {
	a, b := rec{CVE: "X", Package: "A", Version: "5.0", Condition: "Package default status"}, rec{CVE: "X", Package: "B", Version: "1.0", Condition: "Package default status"}
	x := newTruth(t, remains, a, b)
	// Versions seen by the read are left out, as when there were too many or the snapshot is older.
	x = newTruth(t, remains, rec{CVE: "X", Package: "A", Condition: a.Condition}, rec{CVE: "X", Package: "B", Condition: b.Condition})
	x.list = map[string]map[string][]string{"001": {"A": {"5.0"}, "B": {"1.0"}}}
	x.round(1, remains)
	if fixed, open := x.round(30, remains); fixed || !open {
		t.Fatal("setup", fixed, open)
	}
	x.list = map[string]map[string][]string{"001": {"A": {"5.0"}}}
	if fixed, open := x.round(7, remains); fixed || !open {
		t.Errorf("WRONG: A 5.0 never changed, fixed=%v open=%v", fixed, open)
	}
}

// The version is part of the name, and the new one has the flaw too.
func TestTruthRenamedProgram(t *testing.T) {
	x := newTruth(t, remains, rec{CVE: "X", Package: "Python 3.11.4 (64-bit)", Version: "3.11.4150.0", Condition: "Package less than 3.11.9"})
	x.list = map[string]map[string][]string{"001": {"Python 3.11.5 (64-bit)": {"3.11.5150.0"}}}
	x.round(1, remains)
	if fixed, open := x.round(30, remains); fixed || !open {
		t.Errorf("WRONG: Python 3.11.5 is there, fixed=%v open=%v", fixed, open)
	}
}

// An update that repairs is one, also when the version is part of the name. When only another main version is there, nobody
// knows whether it took the place of the one with the flaw.
func TestTruthRenamedAndRepaired(t *testing.T) {
	for name, list := range map[string]map[string][]string{
		"repaired":             {"Python 3.11.9 (64-bit)": {"3.11.9150.0"}},
		"another main version": {"Python 2.7.18 (64-bit)": {"2.7.18150"}},
		"removed":              {"Python Launcher": {"3.11.5"}},
	} {
		x := newTruth(t, remains, rec{CVE: "X", Package: "Python 3.11.4 (64-bit)", Version: "3.11.4150.0", Condition: "Package less than 3.11.9"})
		x.list = map[string]map[string][]string{"001": list}
		x.round(1, remains)
		if fixed, open := x.round(30, remains); fixed == open || fixed != (name == "repaired") {
			t.Errorf("%s: fixed=%v open=%v", name, fixed, open)
		}
	}
}

// Without the status of the agents, a host that lost everything is neither open nor fixed, ever.
func TestTruthNoStatus(t *testing.T) {
	for name, agent := range map[string]*triage.Agent{"no status": nil, "disconnected after the hold": {Status: "active"}} {
		x := newTruth(t)
		x.host.Agent = agent
		x.inv = x.read(rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"})
		x.list = map[string]map[string][]string{} // Wazuh has no programs of it at the moment
		if _, open := x.round(1); !open {
			t.Fatal("not held")
		}
		if agent != nil {
			x.list = map[string]map[string][]string{"001": {"Tool": {"5"}}}
			x.round(50) // the hold is over
			x.host.Agent = &triage.Agent{Status: "disconnected", LastSeen: "2027-03-03T12:00:00Z"}
			x.list = map[string]map[string][]string{}
		} else {
			x.list = map[string]map[string][]string{"001": {"other": {"1"}}}
			x.round(50)
			x.list = map[string]map[string][]string{"001": {"Tool": {"4"}}}
		}
		for range 10 {
			x.round(24)
		}
		if fixed, open := x.round(24 * 20); !fixed && !open {
			t.Errorf("WRONG, %s: a month later it is neither open nor fixed", name)
		}
	}
}

// How long is a lost finding shown nowhere, although its program is there unchanged?
func TestTruthGap(t *testing.T) {
	x := newTruth(t, remains, rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"})
	x.list = map[string]map[string][]string{"001": {"Tool": {"4"}}}
	for hour := 1; hour <= 24; hour += 6 {
		if fixed, open := x.round(6, remains); !fixed && !open {
			t.Errorf("WRONG: after %d hours it is not shown as open, and nobody says so", hour+5)
			return
		}
	}
}

// A fixed finding is back in Wazuh. The program stops after noting that and before storing the inventory, and Wazuh loses
// the finding again before the next read. It was seen, so it is open until something happens to its program.
func TestTruthSeenAgainAndLost(t *testing.T) {
	flaw := rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"}
	x := newTruthOn(t, "Ubuntu 22.04.5 LTS", remains, flaw)
	x.list = map[string]map[string][]string{"001": {"s": {"1"}, "Tool": {"5"}}}
	x.round(1, remains)
	if fixed, open := x.round(30, remains); !fixed || open {
		t.Fatal("setup", fixed, open)
	}
	x.list["001"]["Tool"] = []string{"4"}
	stored := x.inv
	x.round(24, remains, flaw)
	x.inv = stored // the program stopped
	for range 3 {
		if _, open := x.round(24, remains); !open {
			t.Fatal("it was seen, its program is there, and it is shown nowhere")
		}
	}
	x.list["001"]["Tool"] = []string{"5"}
	x.round(24, remains)
	rows, err := x.db.HistoryOfCVE(t.Context(), "X", 10)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	for _, r := range rows {
		kinds = append(kinds, r.Kind)
	}
	// Nobody knows any more which versions had the flaw, so the new one is no proof, and a reason to stop showing it.
	if fmt.Sprint(kinds) != "[unreported reopened fixed]" || rows[0].Why != triage.WhyNewVersion {
		t.Error("history, the newest first:", kinds)
	}
}

// The history says what was seen when a finding of Wazuh counted as fixed.
func TestTruthProofOfAFix(t *testing.T) {
	for want, list := range map[string]map[string][]string{
		"Tool 4 is now 5 (Wazuh, ": {"Tool": {"5"}},
		"Tool 4 is gone (Wazuh, ":  {"Other": {"1"}},
	} {
		triage.RemovalProves = strings.Contains(want, "is gone") // an earlier version has recorded that
		defer func() { triage.RemovalProves = false }()
		x := newTruthOn(t, "Ubuntu 22.04.5 LTS", remains, rec{CVE: "X", Package: "Tool", Version: "4", Condition: "Package less than 5"})
		x.list = map[string]map[string][]string{"001": list}
		x.round(1, remains)
		if fixed, open := x.round(30, remains); !fixed || open {
			t.Fatal("setup", fixed, open)
		}
		rows, err := x.db.HistoryOfCVE(t.Context(), "X", 10)
		if err != nil || len(rows) != 1 || !strings.HasPrefix(rows[0].Proof.String(), want) {
			t.Errorf("want %q, got %q, %v", want, rows[0].Proof.String(), err)
		}
	}
}

// A fix from before the proofs has no condition with it. When only hosts with another release still have the CVE, their
// limit says nothing about this one, neither that it is fixed nor that it is open.
func TestTruthLimitOfAnotherRelease(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	eight := &triage.Host{ID: "001@old", Name: "old", OS: "Red Hat Enterprise Linux 8.10 (Ootpa)", Agent: &triage.Agent{Status: "active"}}
	if err := b.Add(eight, &triage.Record{CVE: "X", Package: "kernel-core", Version: "4.18.0-553.182.1.el8_10", Condition: "Package less than 0:4.18.0-553.198.1.el8_10"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"002", "003"} {
		if err := b.Add(&triage.Host{ID: id + "@nine", Name: "nine", OS: "Red Hat Enterprise Linux 9.8 (Plow)", Agent: &triage.Agent{Status: "active"}}, &triage.Record{CVE: "other", Package: "s"}); err != nil {
			t.Fatal(err)
		}
		if err := db.AddChanges(t.Context(), store.Fixed, "2027-02-20", []triage.Change{{CVE: "X", Host: id + "@nine", Name: "nine", Severity: 3}}); err != nil {
			t.Fatal(err)
		}
	}
	inv, s := b.Finish(now), config.Standard()
	lists := map[string]map[string][]string{"002": {"kernel-core": {"5.14.0-687.65.1.el9_8"}}, "003": {"bash": {"5"}}}
	got, err := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now }).Unproven(t.Context(), db, inv, now.AddDate(0, 0, -30), func(_, _ []string) map[string]map[string][]string { return lists })
	if err != nil || len(got.Back)+len(got.Updated) != 0 || got.Unknown != 2 || got.Proven != 0 {
		t.Errorf("%+v, %v; neither can be checked, also not the one whose list does not have the package of the other host", got, err)
	}
}

// A later build of a kernel, and nobody says that it repairs the flaw. What is critical or exploited waits for a person,
// and so does everything while nobody knows what is exploited.
func TestTruthALaterBuild(t *testing.T) {
	const old, now = "5.14.0-687.54.1.el9_8", "5.14.0-687.65.1.el9_8"
	for _, c := range []struct {
		severity  triage.Level
		exploited map[string]Exploit
		open      bool
	}{
		{"High", map[string]Exploit{"CVE-2020-1": {}}, false}, {"Critical", map[string]Exploit{"CVE-2020-1": {}}, true}, {"High", map[string]Exploit{"X": {}}, true}, {"High", nil, true},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
		read := func(flawed bool) *triage.Inventory {
			b := triage.NewBuilder()
			h := triage.Host{ID: "001@pc", Name: "pc", OS: "AlmaLinux 9.8 (Olive Jaguar)", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}
			recs := []rec{{CVE: "STAYS", Severity: "Low", Package: "s", Condition: "Package less than 2", Seen: at}}
			if flawed {
				recs = append(recs, rec{CVE: "X", Severity: c.severity, Package: "kernel-core", Version: old, Condition: "Package default status", Seen: at})
			}
			for i := range recs {
				if err := b.Add(&h, &recs[i]); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(at)
		}
		installed := func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"kernel-core": {now}, "s": {"1"}}}
		}
		inv, s := read(true), config.Standard()
		for range 4 {
			at = at.Add(30 * time.Hour)
			next := read(false)
			if _, err := NewWorld(inv, nil, &s, c.exploited, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
				t.Fatal(err)
			}
			inv = next
		}
		all, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		rows, err := db.HistoryOfCVE(t.Context(), "X", 10)
		if err != nil {
			t.Fatal(err)
		}
		shown := inv.Keep(all)
		i := shown.CVE("X")
		if open := i >= 0 && shown.Finding(i, shown.Host("001@pc")) >= 0; open != c.open || open == (len(rows) > 0) {
			t.Errorf("%s, list of %d: open %v, history %+v", c.severity, len(c.exploited), open, rows)
		}
		for _, r := range rows {
			if r.Kind == store.Fixed {
				t.Error("fixed:", r.Proof)
			}
		}
		db.Close()
	}
}
