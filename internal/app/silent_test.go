package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What becomes of the lost flaws of kernels when something else happens to the hosts.
func TestSilentKernelsAndTheirHosts(t *testing.T) {
	const nine, ten, alma = "Red Hat Enterprise Linux 9.4 (Plow)", "Red Hat Enterprise Linux 10.1 (Coughlan)", "AlmaLinux 9.8 (Olive Jaguar)"
	const flaws, hosts = 6, 4
	three := []string{"5.14.0-687.42.1.el9_8", "5.14.0-687.54.1.el9_8", "5.14.0-687.65.1.el9_8"}
	type state struct {
		os     string
		kernel []string
		gone   int // so many hosts are not in Wazuh
		days   int
	}
	for _, c := range []struct {
		what        string
		first       state
		then        []state
		fixed, open int // of the flaws on one host that is there
	}{
		{"nothing happens", state{nine, three, 0, 2}, []state{{nine, three, 0, 40}}, 0, flaws},
		{"the oldest of three is rotated away", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {nine, []string{three[1], three[2], "5.14.0-741.29.1.el9_9"}, 0, 40}}, 0, flaws},
		{"all three are rotated away", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {nine, []string{"5.14.0-741.29.1.el9_9", "5.14.0-741.31.1.el9_9", "5.14.0-741.33.1.el9_9"}, 0, 40}}, 0, flaws},
		{"the last one is removed", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {nine, nil, 0, 10}}, 0, 0}, // nobody says which kernel runs, so it leaves without being fixed
		{"upgraded to 10, and a kernel of 9 is still there", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {ten, []string{"5.14.0-741.33.1.el9_9", "6.12.0-124.8.1.el10_1"}, 0, 40}}, 0, flaws},
		{"upgraded to 10, with its own kernel only", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {ten, []string{"6.12.0-124.8.1.el10_1"}, 0, 40}}, 0, flaws},
		{"nobody knows the system for some days", state{nine, three, 0, 2}, []state{{nine, three, 0, 5}, {"", []string{"5.14.0-741.33.1.el9_9"}, 0, 3}, {nine, []string{"5.14.0-741.33.1.el9_9"}, 0, 20}}, 0, flaws},
		{"three of four hosts are missing in one list of agents", state{nine, three, 0, 2}, []state{{nine, three, 0, 20}, {nine, three, 3, 1}, {nine, three, 0, 5}}, 0, flaws},
		{"three of four hosts are deleted from Wazuh", state{nine, three, 0, 2}, []state{{nine, three, 0, 20}, {nine, three, 3, 40}}, 0, flaws}, // they wait unseen, as before
		{"AlmaLinux is not concerned: updated", state{alma, three, 0, 2}, []state{{alma, three, 0, 5}, {alma, []string{"5.14.0-741.33.1.el9_9"}, 0, 5}}, 0, 0},
		{"AlmaLinux is not concerned: taken back", state{alma, three, 0, 2}, []state{{alma, three, 0, 40}}, 0, 0},
	} {
		db, err := store.OpenSQLite(t.Context(), ":memory:")
		if err != nil {
			t.Fatal(err)
		}
		at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
		fleet := func(s state, all bool) *triage.Inventory {
			b := triage.NewBuilder()
			for i := range hosts {
				if i >= hosts-s.gone {
					continue
				}
				id := fmt.Sprintf("%03d", i+1)
				h := &triage.Host{ID: id + "@el", Name: "el", OS: s.os, Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}
				add := func(cve, pkg, version, text string) {
					if err := b.Add(h, &triage.Record{CVE: cve, Severity: "Medium", Package: pkg, Version: version, Condition: text, Seen: at}); err != nil {
						t.Fatal(err)
					}
				}
				add("CVE-2027-1", "vim", "8.2-1.el9", "Package default status")
				if all {
					for n := range flaws {
						add(fmt.Sprint("CVE-2027-", 1000+n), "kernel-core", three[n%3], "Package default status")
					}
				}
			}
			return b.Finish(at)
		}
		inv := fleet(c.first, true)
		go1 := func(s state, all bool) {
			settings := config.Standard()
			for range 2 * s.days {
				at = at.Add(12 * time.Hour)
				next := fleet(s, all)
				installed := func(agents, names []string) map[string]map[string][]string {
					out := map[string]map[string][]string{}
					for _, a := range agents {
						if out[a] = map[string][]string{"vim": {"8.2-1.el9"}}; s.kernel != nil {
							out[a]["kernel-core"] = s.kernel
						}
					}
					return out
				}
				triage.HoldRescans(inv, next, installed, at)
				w := NewWorld(inv, nil, &settings, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at })
				if _, err := w.Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
					t.Fatal(err)
				}
				inv = next
			}
		}
		go1(c.first, true)
		for _, s := range c.then {
			go1(s, false)
		}
		rows, err := db.RecentChanges(t.Context(), "2000-01-01", 10000)
		if err != nil {
			t.Fatal(err)
		}
		waiting, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		fixed, open := 0, 0
		for _, r := range rows {
			if r.Kind != store.Reopened {
				fixed++
			}
		}
		for _, p := range waiting {
			if !p.Kept.IsZero() {
				open++
			}
		}
		if fixed != c.fixed*hosts || open != c.open*hosts {
			t.Errorf("%s: %d fixed instead of %d, %d open instead of %d", c.what, fixed, c.fixed*hosts, open, c.open*hosts)
		}
		db.Close()
	}
}
