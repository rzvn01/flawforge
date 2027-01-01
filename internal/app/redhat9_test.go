package app

import (
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh loses the flaws of the kernel of Red Hat 9 on all hosts at once. A host that is updated gets them closed, one that
// is not keeps them and says which version it needs, and nothing changes that for a year.
func TestKernelsOfRedHat9AreClosedByAnUpdate(t *testing.T) {
	const nine, alma, old, below, newest = "Red Hat Enterprise Linux 9.8 (Plow)", "AlmaLinux 9.8 (Olive Jaguar)", "5.14.0-687.42.1.el9_8", "5.14.0-687.65.1.el9_8", "5.14.0-741.38.1.el9_9"
	const listed, limit, unlisted = "CVE-2026-74752", "5.14.0-741.22.1.el9_9", "CVE-2026-1"
	for _, c := range []struct {
		what, os    string
		kernels     []string // after the update
		fixed, open []string
		program     string // that the page names for the listed one
		sure        bool
	}{
		{"nothing is updated", nine, []string{old}, nil, []string{listed, unlisted}, "kernel-core " + old, true},
		{"only the new kernel is installed", nine, []string{newest}, []string{listed}, []string{unlisted}, "", false},
		{"the old one is still there", nine, []string{old, newest}, nil, []string{listed, unlisted}, "kernel-core " + old, true},
		{"updated, but not enough", nine, []string{below}, nil, []string{listed, unlisted}, "kernel-core " + below, true},
		{"longer support", nine, []string{"5.14.0-427.85.1.el9_4"}, nil, []string{listed, unlisted}, "kernel 5.14.0-427.85.1.el9_4.x86_64", false},
		{"AlmaLinux, updated, and no limit is known", alma, []string{newest}, nil, []string{listed, unlisted}, "kernel-core " + newest, false},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2027, 1, 4, 12, 0, 0, 0, time.UTC)
		runs := old
		read := func(all bool) *triage.Inventory {
			b := triage.NewBuilder()
			h := &triage.Host{ID: "001@el", Name: "el", OS: c.os, Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339), Kernel: &triage.Uname{Release: runs + ".x86_64"}}}
			add := func(cve, pkg, version string) {
				if err := b.Add(h, &triage.Record{CVE: cve, Severity: "High", Package: pkg, Version: version, Condition: "Package default status", Seen: at}); err != nil {
					t.Fatal(err)
				}
			}
			add("CVE-2027-1", "vim", "8.2-1.el9")
			if all {
				add(listed, "kernel-core", old)
				add(unlisted, "kernel-core", old)
			}
			return b.Finish(at)
		}
		kernels := []string{old}
		installed := func(agents, names []string) map[string]map[string][]string {
			return map[string]map[string][]string{"001": {"vim": {"8.2-1.el9"}, "kernel-core": kernels}}
		}
		inv := read(true)
		days := func(n int, step time.Duration) {
			for range n {
				at = at.Add(step)
				next, settings := read(false), config.Standard()
				w := NewWorld(inv, nil, &settings, nil, nil, 7, 7, func() time.Time { return at })
				if _, err := w.Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
					t.Fatal(err)
				}
				inv = next
			}
		}
		days(3, 24*time.Hour) // the flaws are gone from Wazuh, and nothing was updated yet
		kernels, runs = c.kernels, c.kernels[len(c.kernels)-1]
		days(3, 24*time.Hour)
		days(20, 20*24*time.Hour) // more than a year
		waiting, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		settings := config.Standard()
		shown, losses := inv.Keep(waiting), map[int]*triage.Loss{}
		for k := range waiting {
			if i, n := shown.CVE(waiting[k].CVE), shown.Host(waiting[k].Host); i >= 0 && n >= 0 && shown.Finding(i, n) >= 0 {
				losses[shown.Finding(i, n)] = &triage.Loss{Waiting: &waiting[k]}
			}
		}
		shown.SetLost(losses)
		w := NewWorld(shown, nil, &settings, nil, nil, 7, 7, func() time.Time { return at })
		lost := func(cve string) *lostView {
			i, n := w.Inv.CVE(cve), w.Inv.Host("001@el")
			if i < 0 || n < 0 {
				return nil
			}
			at := w.Inv.Finding(i, n)
			if at < 0 {
				return nil
			}
			return w.lost(at)
		}
		history, proofs := map[string][]string{}, map[string]string{}
		for _, cve := range []string{listed, unlisted} {
			rows, err := db.HistoryOfCVE(t.Context(), cve, 100)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				history[cve] = append(history[cve], r.Kind)
				proofs[cve] = r.Proof.String()
			}
		}
		for _, cve := range c.fixed {
			rows := history[cve]
			if len(rows) != 1 || rows[0] != store.Fixed || lost(cve) != nil {
				t.Errorf("%s: %s is not fixed: %+v", c.what, cve, rows)
			}
			if c.os == nine && !strings.Contains(proofs[cve], "Red Hat: repaired in "+limit) {
				t.Errorf("%s: the history does not name the proof: %s", c.what, proofs[cve])
			}
		}
		for _, cve := range c.open {
			rows := history[cve]
			l := lost(cve)
			if len(rows) != 0 || l == nil {
				t.Errorf("%s: %s does not stay open: %+v", c.what, cve, rows)
				continue
			}
			if cve == listed && ((l.Limit == limit) != (c.os == nine) || l.Program != c.program || l.Sure != c.sure) || cve == unlisted && l.Limit != "" {
				t.Errorf("%s: %s says %+v", c.what, cve, l)
			}
		}
		db.Close()
	}
}

// Wazuh can lack flaws of the kernel of version 9, and nobody has seen them. Every place with figures of these hosts says so.
func TestHostsThatCanLackKernelFlaws(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	want := map[string]bool{"Red Hat Enterprise Linux 9.8 (Plow)": true, "CentOS Stream 9": true, "Red Hat Enterprise Linux 8.10 (Ootpa)": false, "Red Hat Enterprise Linux 10.1 (Coughlan)": false, "AlmaLinux 9.9 (Olive Jaguar)": false, "Rocky Linux 9.6 (Blue Onyx)": false, "Ubuntu 24.04": false, "": false}
	for _, os := range slices.Sorted(maps.Keys(want)) {
		if err := b.AddHost(&triage.Host{ID: "1@" + os, Name: "host with " + os, OS: os, Agent: &triage.Agent{Status: "active"}}); err != nil {
			t.Fatal(err)
		}
	}
	inv := b.Finish(now)
	inv.Agents = new(len(inv.Hosts))
	w := NewWorld(inv, nil, &config.Settings{}, nil, nil, 7, 7, func() time.Time { return now })
	list, _ := w.List(url.Values{"kind": {"assets"}, "limit": {"500"}}, &User{}, false)
	rows := list.Items
	if len(rows) != len(want) {
		t.Fatal(len(rows))
	}
	for _, row := range rows {
		h := row.(HostRow)
		if h.KernelGap != want[h.OS] {
			t.Errorf("%q: %v", h.OS, h.KernelGap)
		}
	}
	if list, _ = w.List(url.Values{"kind": {"assets"}, "agent": {"kernel-gap"}, "limit": {"500"}}, &User{}, false); list.Total != 2 || w.Figures(&User{}).Agents.KernelGap != 2 {
		t.Errorf("%d in the list, %d on the overview", list.Total, w.Figures(&User{}).Agents.KernelGap)
	}
	x := &evidence{w: w, may: func(string) bool { return true }}
	if got := x.unchecked(); got != "2 hosts. "+kernelGapText {
		t.Error("package of evidence:", got)
	}
	if x.may = func(id string) bool { return id == "1@Ubuntu 24.04" }; x.unchecked() != "" {
		t.Error("somebody who does not see these hosts reads", x.unchecked())
	}
	table, err := w.Table(url.Values{"kind": {"assets"}}, &User{})
	if err != nil {
		t.Fatal(err)
	}
	column := slices.Index(table[0], "Kernel flaws can be missing")
	for _, row := range table[1:] {
		if column < 0 || (row[column] == "yes") != want[row[2]] {
			t.Error(row)
		}
	}
}
