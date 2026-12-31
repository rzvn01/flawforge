package server

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// installers is a Wazuh with programs whose installers count for themselves, as some of Windows do.
type installers struct {
	findings map[string][][3]string // by host: CVE, program, version
	programs map[string]map[string][]string
	system   string // of all hosts, Windows 11 when it is empty
	asked    int
}

const (
	oldRuntime  = "Tool Runtime - 8.0.21 (x64)"
	oldNumber   = "64.84.40925"
	runtimeText = "Package less than 8.0.27"
)

func (l *installers) Detail(context.Context, string) (*scan.Detail, error) { return nil, nil }

func (l *installers) Read(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	b := triage.NewBuilder()
	for id, list := range l.findings {
		h := &triage.Host{ID: id + "@pc" + id, Name: "pc" + id, OS: cmp.Or(l.system, "Microsoft Windows 11 Pro 10.0.26100.1"), Agent: &triage.Agent{Status: "active", LastSeen: time.Now().Format(time.RFC3339)}}
		if err := b.AddHost(h); err != nil {
			return nil, err
		}
		for _, f := range list {
			if err := b.Add(h, &triage.Record{CVE: f[0], Severity: "High", Package: f[1], Version: f[2], Condition: runtimeText, Seen: time.Now().AddDate(0, 0, -40)}); err != nil {
				return nil, err
			}
		}
	}
	return b.Finish(time.Now()), nil
}

func (l *installers) Installed(_ context.Context, agents, names []string) (map[string]map[string][]string, error) {
	l.asked++
	out := map[string]map[string][]string{}
	for _, id := range agents {
		out[id] = map[string][]string{}
		// Those with nearly the same name are in the answer of the indexer as well.
		for name, has := range l.programs[id] {
			if has != nil && (name == triage.PartOfList || slices.ContainsFunc(names, func(asked string) bool { return triage.Alike(asked) == triage.Alike(name) })) {
				out[id][name] = has
			}
		}
	}
	return out, nil
}

// two starts two replicas on one database.
func (l *installers) two(t *testing.T) (on []*Server, read func()) {
	file := filepath.Join(t.TempDir(), "a.db")
	for range 2 {
		s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0"}), file, "a")
		s.scanner = l
		on = append(on, s)
	}
	n := 0
	return on, func() {
		t.Helper()
		s, other := on[n%2], on[(n+1)%2]
		n++
		s.programs = map[string]time.Time{}
		readNow(t, s, fmt.Sprint(n))
		// The other one takes the stored inventory.
		plain := s.inventory.Inventory.Base()
		ok(t, other.syncReports(t.Context()))
		ok(t, other.take(t.Context(), snapshotOf(plain, n), time.Now()))
	}
}

// Wazuh loses a finding on one host. The version of the installer is higher than the one with the fix, but it is still
// the same program, as another host shows.
func TestLostButStillInstalled(t *testing.T) {
	const cve = "CVE-2026-1"
	began := today()
	x := &installers{
		findings: map[string][][3]string{"1": {{cve, oldRuntime, oldNumber}, {"CVE-2026-2", "other", "1"}}, "2": {{cve, oldRuntime, oldNumber}}},
		programs: map[string]map[string][]string{"1": {oldRuntime: {oldNumber}}, "2": {oldRuntime: {oldNumber}}},
	}
	on, read := x.two(t)
	me := &person{t: t}
	is := func(what string, hosts, fixed int, lost bool) {
		t.Helper()
		for i, s := range on {
			page := me.v1(s, "GET /vulnerabilities/"+cve, nil, 200)
			list := page["hosts"].([]any)
			if len(list) != hosts || s.fixes(t, cve) != fixed || strings.Contains(fmt.Sprint(list), "lost:map[") != lost {
				t.Fatalf("%s, replica %d: %d hosts and %d fixes instead of %d and %d: %v", what, i, len(list), s.fixes(t, cve), hosts, fixed, list)
			}
			if inv := s.fresh().Inv; inv.Count() != hosts+1 || inv.Base().Waits(cve, "1@pc1") != nil {
				t.Fatal(what, inv.Count())
			}
		}
	}
	read()
	is("at first", 2, 0, false)
	first := on[0].fresh().Inv.Seen[0]
	x.findings["1"] = x.findings["1"][1:]
	for range 3 {
		read()
		is("lost", 2, 0, true)
	}
	inv := on[1].fresh().Inv
	if p := inv.Finding(inv.CVE(cve), inv.Host("1@pc1")); inv.Seen[p] != first || inv.Code[p]>>7 != 3 {
		t.Error("another first day or severity", inv.Seen[p], inv.Code[p])
	}
	// The same when no host in Wazuh has the CVE any more.
	x.findings["2"] = [][3]string{{"CVE-2026-2", "other", "1"}}
	read()
	if inv := on[0].fresh().Inv; inv.CVE(cve) < 0 || inv.Count() != 4 {
		t.Fatal("two hosts lost it:", inv.Count())
	}
	// One is updated, and Wazuh finds it on the other one again.
	x.programs["1"] = map[string][]string{"Tool Runtime - 8.0.27 (x64)": {"64.108.41000"}}
	x.findings["2"] = append(x.findings["2"], [3]string{cve, oldRuntime, oldNumber})
	read()
	read()
	for _, s := range on {
		inv := s.fresh().Inv
		if inv.Count() != 3 || inv.Waits(cve, "2@pc2") != nil || s.fixes(t, cve) != 1 {
			t.Error(inv.Count(), s.fixes(t, cve))
		}
	}
	rows, err := on[0].db.ChangesOfCVE(t.Context(), cve, 10)
	ok(t, err)
	// The test can go over midnight.
	if len(rows) != 1 || rows[0].Kind != "fixed" || rows[0].Day < began || rows[0].Day > today() || *rows[0].Days != 40 && (*rows[0].Days != 41 || rows[0].Day == began) || rows[0].Host != "1@pc1" {
		t.Errorf("%+v", rows)
	}
}

// Fixes that were recorded without a proof are looked at once, and those that are recorded later too.
func TestWrongFixesAreTakenBack(t *testing.T) {
	x := &installers{
		findings: map[string][][3]string{"1": {{"CVE-2026-9", "other", "1"}}, "2": {{"CVE-2026-1", oldRuntime, oldNumber}, {"CVE-2026-2", oldRuntime, oldNumber}, {"CVE-2026-3", oldRuntime, oldNumber}}, "3": {{"CVE-2026-9", "other", "1"}}},
		programs: map[string]map[string][]string{"1": {oldRuntime: {oldNumber}}, "2": {oldRuntime: {oldNumber}}, "3": {"other": {"1"}, "Tool Runtime - 8.0.27 (x64)": {"64.108.41000"}}},
	}
	on, read := x.two(t)
	now := time.Now().UTC() // the test can go over midnight
	day := func(ago int) string { return now.AddDate(0, 0, -ago).Format(time.DateOnly) }
	fixed := func(cve, host string, ago int) {
		ok(t, on[0].db.AddChanges(t.Context(), "fixed", day(ago), []triage.Change{{CVE: cve, Host: host, Name: "pc", Severity: 3, Days: 12, OnTime: 1}}))
	}
	fixed("CVE-2026-1", "1@pc1", 5)  // wrong: the program is there
	fixed("CVE-2026-2", "3@pc3", 5)  // right: it was updated
	fixed("CVE-2026-3", "1@pc1", 60) // too long ago
	fixed("CVE-2026-7", "1@pc1", 5)  // nobody has it any more
	fixed("CVE-2026-1", "9@gone", 5) // the host is gone
	fixed("CVE-2026-2", "1@pc1", 6)  // wrong as well, and somebody has decided about it before
	at := time.Now().AddDate(0, 0, -20).UTC().Format(time.RFC3339)
	ok(t, on[0].db.Append(t.Context(), []triage.Event{{ID: "d", CVE: "CVE-2026-2", Scope: "host", Value: "1@pc1", MaxSeverity: "Critical", State: "Risk accepted", Hosts: []string{"1@pc1"}, At: at}}, 0, ""))
	ok(t, on[1].db.Sync(t.Context()))

	left := func() (out []string) {
		all, err := on[0].db.RecentChanges(t.Context(), "2000-01-01", 100)
		ok(t, err)
		for _, c := range all {
			out = append(out, c.Kind+" "+c.CVE+" "+c.Host)
		}
		return out
	}
	const want = "[no-record CVE-2026-1 9@gone no-record CVE-2026-2 3@pc3 no-record CVE-2026-7 1@pc1 no-record CVE-2026-3 1@pc1]"
	read() // the inventory of before is needed
	read()
	for n := range 4 {
		equal(t, "after the check", left(), want)
		for _, s := range on {
			inv := s.fresh().Inv
			p := inv.Finding(inv.CVE("CVE-2026-1"), inv.Host("1@pc1"))
			if p < 0 || inv.Count() != 7 || int(inv.Seen[p]) != int(now.Unix()/86400)-17 {
				t.Fatal(n, inv.Count(), p)
			}
			me := &person{t: t}
			host := fmt.Sprint(me.v1(s, "GET /hosts/1@pc1", nil, 200))
			if !strings.Contains(host, "risk-accepted") {
				t.Error("the decision of before is gone")
			}
		}
		read()
	}
	// An earlier version records another one, which is wrong too. The one of 60 days ago stays.
	fixed("CVE-2026-3", "1@pc1", 2)
	read()
	equal(t, "recorded later", left(), want)
	// Wazuh finds one again. It was never fixed, so it is not reopened.
	x.findings["1"] = append(x.findings["1"], [3]string{"CVE-2026-1", oldRuntime, oldNumber})
	read()
	read()
	if text := fmt.Sprint(left()); strings.Contains(text, "reopened") {
		t.Error(text)
	}
	all, err := on[0].db.Pending(t.Context())
	ok(t, err)
	if len(all) != 2 || all[0].CVE != "CVE-2026-2" || all[1].CVE != "CVE-2026-3" {
		t.Errorf("%+v", all)
	}
}
