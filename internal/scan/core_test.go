package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestNamesOfTheCore(t *testing.T) {
	for _, names := range [][]string{coreOfDebian, coreOfRedHat} {
		if len(names) > 64 || names[len(names)-1] != "wazuh-agent" || len(slices.Compact(slices.Sorted(slices.Values(names)))) != len(names) || slices.Contains(names, "login") || slices.Contains(names, "bsdutils") {
			t.Error(len(names), names)
		}
	}
	for family, want := range map[string]string{"Ubuntu 22.04": "base-files", "Debian GNU/Linux 12": "base-files", "Debian GNU/Linux 13": "base-files", "Red Hat Enterprise Linux 9": "audit-libs", "Rocky Linux 8": "audit-libs",
		"AlmaLinux 10": "audit-libs", "CentOS Stream 9": "audit-libs", "Red Hat Enterprise Linux 7": "wazuh-agent", "Ubuntu 18.04": "wazuh-agent", "Debian GNU/Linux 14": "wazuh-agent", "Amazon Linux 2023": "wazuh-agent", "Windows 11": "Wazuh Agent", "macOS 15": "", "Unknown": "", "": ""} {
		if got, _ := coreOf(family); (got == nil) != (want == "") || got != nil && got[0] != want {
			t.Errorf("%s: %v", family, got)
		}
	}
}

// A quarter of a list is lost for good, and the rest is read as before. However long that lasts, what is missing proves
// nothing, and only the packages that every system needs tell it.
func TestAListThatHasLostAPart(t *testing.T) {
	const day = 24 * 4 // rounds
	l, kept := listen(t, 1, Pace{Confirm: 24 * time.Hour}), &memory{}
	l.Memory = kept
	system := func(id, os string, core []string) {
		for i := range 20 {
			r := l.record(id, i)
			r.OS = os
			l.x.Write(r, false)
		}
		l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: os, Status: "active"})
		for i := range 300 {
			l.x.SetProgram(id, fmt.Sprintf("app-%03d", i), "1")
		}
		for _, name := range append([]string{"p"}, core...) {
			l.x.SetProgram(id, name, "1")
		}
	}
	system("001", "Ubuntu 22.04.4 LTS", coreOfDebian)
	system("002", "Red Hat Enterprise Linux 9.4 (Plow)", coreOfRedHat)
	system("003", "Amazon Linux 2023", nil)
	system("004", "Microsoft Windows 11 Pro 10.0.26100.4000", []string{"Wazuh Agent"})
	system("005", "Microsoft Windows 11 Pro 10.0.26100.4000", nil) // cut before anybody looked
	system("006", "Ubuntu 22.04.4 LTS", coreOfDebian[5:])          // this one too
	system("007", "Debian GNU/Linux 12 (bookworm)", nil)           // these are other names
	inv := l.round(t, nil)
	rounds := func(n int) {
		for range n {
			inv = l.round(t, inv)
		}
	}
	state := func(id string) string {
		got, err := l.Installed(t.Context(), []string{id}, []string{"p"})
		if err != nil {
			t.Fatal(err)
		}
		names, all := kept.sizes[id].Lost()
		return strings.TrimSpace(fmt.Sprintln(!isPart(got[id]), len(names), all))
	}
	check := func(what string, want ...string) {
		t.Helper()
		for i, id := range []string{"001", "002", "003"} {
			if got := state(id); got != want[i] {
				t.Errorf("%s, %s: %s, want %s", what, id, got, want[i])
			}
		}
	}
	rounds(2 * day)
	for id, want := range map[string]string{"004": "true 0 false", "005": "false 1 false", "006": "false 5 false", "007": "true 0 false"} {
		if got := state(id); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	check("whole", "true 0 false", "true 0 false", "true 0 false")

	// Packages of all kinds go, a few of the core among them.
	lose := func(id string, core ...string) {
		for i := range 80 {
			l.x.SetProgram(id, fmt.Sprintf("app-%03d", 3*i), "")
		}
		for _, name := range core {
			l.x.SetProgram(id, name, "")
		}
	}
	lose("001", "bash", "dpkg", "libc6")
	lose("002", "glibc", "systemd")
	lose("003")
	rounds(5)
	check("just lost", "false 3 false", "false 2 false", "false 0 false")
	rounds(30 * day)
	check("a month later", "false 3 false", "false 2 false", "true 0 false") // nobody can tell for the last one
	l.lists, l.counted = nil, time.Time{}                                    // as after a restart
	rounds(5)
	check("after a restart", "false 3 false", "false 2 false", "true 0 false")

	// The agent is started again, and the list is whole.
	system("001", "Ubuntu 22.04.4 LTS", coreOfDebian)
	rounds(5)
	check("whole again", "true 0 false", "false 2 false", "true 0 false")

	// The package database cannot be read: only packages of Python are left.
	for _, name := range coreOfRedHat {
		l.x.SetProgram("002", name, "")
	}
	rounds(5)
	check("without a database", "true 0 false", "false 49 true", "true 0 false")
	system("002", "Red Hat Enterprise Linux 9.4 (Plow)", coreOfRedHat)
	rounds(5)

	// The agent is installed from its source with another release, and nobody misses its package.
	l.x.SetProgram("001", "wazuh-agent", "")
	for i := range 20 {
		r := l.record("001", i)
		r.OS = "Ubuntu 24.04.1 LTS"
		l.x.Write(r, false)
	}
	l.x.SetAgent(wazuhtest.Agent{ID: "001", Name: "h001", OS: "Ubuntu 24.04.1 LTS", Status: "active"})
	rounds(3 * day)
	check("after an upgrade", "true 0 false", "true 0 false", "true 0 false")
}

// A package that most hosts of a system are without is one that an update has taken away.
func TestAPackageThatTheSystemDoesWithout(t *testing.T) {
	lists := map[string]ListSize{}
	for i := range 10 {
		s := ListSize{N: 600, OS: "Ubuntu 24.04", Core: 7}
		if i < 6 {
			s.Lacks = 2
		}
		if i == 0 {
			s.Lacks = 6
		}
		lists[fmt.Sprint(i)] = s
	}
	lists["other"] = ListSize{N: 600, OS: "Ubuntu 22.04", Core: 7, Lacks: 2}
	forgive(lists)
	if a, b, c := lists["0"], lists["1"], lists["other"]; a.Core != 5 || a.Lacks != 4 || b.Core != 5 || b.Lacks != 0 || c.Lacks != 2 {
		t.Errorf("%+v\n%+v\n%+v", a, b, c)
	}
}

// How many questions that takes on a large site.
func TestQuestionsForTheCore(t *testing.T) {
	l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
	l.Memory = &memory{}
	for a := range 1600 {
		id := fmt.Sprintf("%04d", a)
		r := l.record(id, a%50)
		r.OS = []string{"Ubuntu 22.04.4 LTS", "Red Hat Enterprise Linux 9.4 (Plow)"}[a%2]
		l.x.Write(r, false)
		l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: r.OS, Status: "active"})
		for _, name := range append([]string{"p", "app"}, [][]string{coreOfDebian, coreOfRedHat}[a%2]...) {
			l.x.SetProgram(id, name, "1")
		}
	}
	inv, asked := l.round(t, nil), map[string]int{}
	day := func() map[string]int {
		clear(asked)
		for range 24 * 4 {
			inv = l.round(t, inv)
			for _, kind := range []string{"count", "core", "programs", "page"} {
				asked[kind] += l.read(kind)
			}
		}
		return asked
	}
	first := fmt.Sprint(day())
	l.x.SetProgram("0010", "bash", "")
	later := fmt.Sprint(day())
	t.Log("the first day", first, "and a day on which one list loses a part", later)
	if asked["core"] > 2*25 || asked["programs"]+asked["page"] > 8 {
		t.Error("too many questions:", later)
	}
}

// On Linux, the Wazuh agent can be there without a package, when somebody built it from its source. So a list that never had
// it is whole when it has all that every installation has, and a part when one of these is missing.
func TestAnAgentWithoutAPackage(t *testing.T) {
	l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
	l.Memory = &memory{}
	const os = "Ubuntu 22.04.4 LTS"
	for a, id := range []string{"001", "002"} {
		l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: os, Status: "active"})
		for i := range 5 {
			r := l.record(id, i)
			r.OS = os
			l.x.Write(r, false)
		}
		for _, name := range coreOfDebian[a : len(coreOfDebian)-1] { // the second host is without the first one
			l.x.SetProgram(id, name, "1")
		}
	}
	var inv *triage.Inventory
	for range 2 * 24 * 4 {
		inv = l.round(t, inv)
	}
	lists, err := l.Installed(t.Context(), []string{"001", "002"}, []string{"bash"})
	if err != nil {
		t.Fatal(err)
	}
	for id, part := range map[string]bool{"001": false, "002": true} {
		if _, is := lists[id][triage.PartOfList]; is != part {
			t.Errorf("%s: a part %v, want %v: %v", id, is, part, lists[id])
		}
	}
}

// Between two reads, another inventory can be in use. The one of before must not stay in memory then.
func TestNoInventoryIsKeptBetweenReads(t *testing.T) {
	l := listen(t, 1, Pace{Full: 24 * time.Hour})
	for a := range 5 {
		l.host(fmt.Sprintf("%03d", a+1), 3)
	}
	inv, err := l.Read(t.Context(), nil)
	for range 2 {
		if err != nil {
			t.Fatal(err)
		}
		if l.round(t, inv); l.known != nil {
			t.Error("a round keeps the inventory of before")
		}
		l.clock = l.clock.Add(time.Hour)
		if inv, err = l.Read(t.Context(), inv); l.known != nil {
			t.Error("a complete read keeps the inventory of before")
		}
	}
}
