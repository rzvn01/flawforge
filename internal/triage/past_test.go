package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// A machine that is enrolled again has other IDs in Wazuh, and all of its findings are dated anew.
func TestEnrolledAgain(t *testing.T) {
	at := func(days int) time.Time { return now.Add(time.Duration(days) * day) }
	site := func(days int, hosts ...string) *Inventory {
		b := NewBuilder()
		for i := 0; i < len(hosts); i += 3 {
			id, status := hosts[i], AgentStatus(hosts[i+1])
			h := Host{ID: id, Name: id[4:], OS: "OS", Agent: &Agent{Status: status, LastSeen: at(days).Format(time.RFC3339)}}
			if err := b.AddHost(&h); err != nil {
				t.Fatal(err)
			}
			var n int
			fmt.Sscan(hosts[i+2], &n)
			for k := range n {
				add(t, b, h, Record{CVE: fmt.Sprint("CVE-", k), Severity: "High", Package: "p", Seen: at(days)})
			}
		}
		return b.Finish(at(days))
	}
	first := func(inv *Inventory, cve, host string) int {
		return int(inv.Seen[inv.Finding(inv.CVE(cve), inv.Host(host))]) - int(now.Unix()/86400)
	}
	const other = "009@other"
	begin := site(0, "001@web", "active", "20", other, "active", "1")
	for what, c := range map[string]struct {
		reads []*Inventory
		want  int
	}{
		"gone at once":                     {[]*Inventory{site(5, "012@web", "active", "0", other, "active", "1"), site(6, "012@web", "active", "20", other, "active", "1")}, 0},
		"the old one goes bit by bit":      {[]*Inventory{site(5, "001@web", "removed", "9", other, "active", "1"), site(6, "012@web", "active", "0", other, "active", "1"), site(7, "012@web", "active", "20", other, "active", "1")}, 0},
		"in capital letters":               {[]*Inventory{site(5, other, "active", "1"), site(6, "012@WEB", "active", "20", other, "active", "1")}, 0},
		"both are there for a while":       {[]*Inventory{site(5, "001@web", "active", "20", "012@web", "active", "20", other, "active", "1"), site(6, "001@web", "removed", "20", "012@web", "active", "20", other, "active", "1")}, 0},
		"twice":                            {[]*Inventory{site(5, "012@web", "active", "20", other, "active", "1"), site(6, other, "active", "1"), site(7, "013@web", "active", "20", other, "active", "1")}, 0},
		"two hosts have the name now":      {[]*Inventory{site(5, "012@web", "active", "0", "013@web", "active", "0", other, "active", "1"), site(6, "012@web", "active", "20", "013@web", "active", "20", other, "active", "1")}, 6},
		"another name":                     {[]*Inventory{site(5, "012@db", "active", "20", other, "active", "1")}, 5},
		"the old one is only disconnected": {[]*Inventory{site(5, "001@web", "disconnected", "20", "012@web", "active", "20", other, "active", "1")}, 5},
		"after a long time":                {[]*Inventory{site(1, other, "active", "1"), site(100, "012@web", "active", "20", other, "active", "1")}, 100},
	} {
		inv := begin
		days := slices.Clone(begin.Seen)
		for _, next := range c.reads {
			CarrySeen(inv, next, nil)
			// It survives the database.
			stored, err := Decode(encoded(next))
			if err != nil {
				t.Fatal(err)
			}
			inv = stored
		}
		for _, id := range []string{"012@web", "012@WEB", "012@db", "013@web"} {
			if inv.Host(id) >= 0 && inv.Reporting()[inv.Host(id)] {
				// The last finding was among those that went first.
				if got := first(inv, "CVE-19", id); got != c.want {
					t.Errorf("%s: first seen on day %d, expected %d", what, got, c.want)
				}
			}
		}
		if !slices.Equal(days, begin.Seen) {
			t.Fatalf("%s: the inventory in use was changed", what)
		}
	}

	// A read that shares its days with the inventory in use must not change that one.
	inv := site(5, "001@web", "active", "20", "012@web", "active", "20", other, "active", "1")
	shared := *inv
	shared.Hosts = slices.Clone(inv.Hosts)
	shared.Hosts[0].Agent = &Agent{Status: "removed"}
	inv.Seen[inv.Finding(inv.CVE("CVE-3"), 0)] -= 5
	days := slices.Clone(inv.Seen)
	if moved := CarrySeen(inv, &shared, nil); moved != 1 || !slices.Equal(days, inv.Seen) || first(&shared, "CVE-3", "012@web") != 0 {
		t.Errorf("%d moved, the one in use changed: %v", moved, !slices.Equal(days, inv.Seen))
	}
	if Same(inv, &shared) {
		t.Error("nobody would store that a host has left")
	}
}

// Wazuh had nothing about the machine any more when it left, but its findings were still open: nothing had proven a repair.
func TestEnrolledAgainWithOnlyWaitingFindings(t *testing.T) {
	const old, other = "001@web", "009@other"
	at := func(days int) time.Time { return now.Add(time.Duration(days) * day) }
	// Each host is its ID, its status and its findings.
	site := func(days int, hosts ...string) *Inventory {
		b := NewBuilder()
		for _, line := range append(hosts, other+" active CVE-9") {
			f := strings.Fields(line)
			h := Host{ID: f[0], Name: f[0][4:], OS: "OS", Agent: &Agent{Status: AgentStatus(f[1]), LastSeen: at(days).Format(time.RFC3339)}}
			if err := b.AddHost(&h); err != nil {
				t.Fatal(err)
			}
			for _, cve := range f[2:] {
				add(t, b, h, Record{CVE: cve, Severity: "High", Package: "p", Seen: at(days)})
			}
		}
		return b.Finish(at(days))
	}
	// It went on day 5, when it had been open for five days.
	waiting := []Pending{{Change: Change{CVE: "CVE-0", Host: old, Day: isoDate(at(5)), Days: 5}, Since: at(5)}}
	for what, c := range map[string]struct {
		pending    []Pending
		reads      []*Inventory
		want, past int
	}{
		"gone at once":                     {waiting, []*Inventory{site(9, "012@web active CVE-0 CVE-1")}, 0, 1},
		"the new one is empty at first":    {waiting, []*Inventory{site(8, "012@web active"), site(9, "012@web active CVE-0 CVE-1")}, 0, 1},
		"the old one is listed as removed": {waiting, []*Inventory{site(8, old+" removed", "012@web active"), site(9, "012@web active CVE-0 CVE-1")}, 0, 1},
		"the old one is only disconnected": {waiting, []*Inventory{site(8, old+" disconnected", "012@web active"), site(9, old+" disconnected", "012@web active CVE-0 CVE-1")}, 9, 0},
		"nothing waited":                   {nil, []*Inventory{site(8, "012@web active"), site(9, "012@web active CVE-0 CVE-1")}, 9, 0},
	} {
		inv := site(7, old+" active")
		for _, next := range c.reads {
			CarrySeen(inv, next, c.pending)
			stored, err := Decode(encoded(next))
			if err != nil {
				t.Fatal(err)
			}
			inv = stored
		}
		n := inv.Host("012@web")
		for cve, want := range map[string]int{"CVE-0": c.want, "CVE-1": 9} {
			if got := int(inv.Seen[inv.Finding(inv.CVE(cve), n)]) - int(now.Unix()/86400); got != want {
				t.Errorf("%s: %s first seen on day %d, expected %d", what, cve, got, want)
			}
		}
		if past := inv.Before()[n]; len(past) != c.past || c.past > 0 && (past[0].Host != old || past[0].Count != 1) {
			t.Errorf("%s: %d earlier IDs, expected %d", what, len(past), c.past)
		}
	}
}

// Many agents that are gone at once are a half-empty index, unless somebody removed them.
func TestLostMany(t *testing.T) {
	site := func(listed bool, status AgentStatus, with, all int) *Inventory {
		b := NewBuilder()
		for i := range all {
			h := Host{ID: fmt.Sprintf("%03d@h", i), Name: "h", OS: "OS", Agent: &Agent{Status: "active"}}
			if i >= with {
				h.Agent.Status = status
			}
			if err := b.AddHost(&h); err != nil {
				t.Fatal(err)
			}
			if i < with {
				add(t, b, h, Record{CVE: "X", Package: "p"})
			}
		}
		inv := b.Finish(now)
		if listed {
			inv.Agents = &all
		}
		return inv
	}
	before := site(true, "", 10, 10)
	for what, c := range map[string]struct {
		next *Inventory
		want bool
	}{
		"half is gone, but still listed":   {site(true, "active", 5, 10), true},
		"half was removed":                 {site(true, "", 5, 5), false},
		"half is listed as removed":        {site(true, "removed", 5, 10), false},
		"nobody knows what was removed":    {site(false, "", 5, 5), true},
		"few are gone":                     {site(true, "active", 8, 10), false},
		"half removed, and more are empty": {site(true, "active", 2, 6), true},
	} {
		if got := LostMany(before, c.next, 10); got != c.want {
			t.Errorf("%s: %v", what, got)
		}
	}
	if !LostMany(nil, site(true, "", 5, 5), 10) {
		t.Error("after a start nobody knows the earlier hosts")
	}
}
