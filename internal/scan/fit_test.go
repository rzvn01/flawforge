package scan

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// has is a host with one program and, unless reported is empty, a finding for that version of it.
func (l *listener) has(id, os, name, installed, reported string) {
	l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: os, Status: "active"})
	l.x.SetProgram(id, name, installed)
	l.x.SetProgram(id, "other", "1")
	l.x.Write(wazuhtest.Record{Agent: id, Name: "h" + id, OS: os, Package: "other", CVE: "CVE-1-0", Severity: "Low", Score: 1, Detected: testNow, Type: "deb"}, false)
	if reported != "" {
		l.x.Write(wazuhtest.Record{Agent: id, Name: "h" + id, OS: os, Package: name, Version: reported, CVE: "CVE-1-1", Severity: "High", Score: 7.5, Detected: testNow, Type: "deb"}, false)
	}
}

func misfits(inv *triage.Inventory) (text string) {
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		if m := inv.ReportedOld(h); m.N > 0 {
			text += fmt.Sprintf("%s: %d, %s %s, now %s; ", h.Name, m.N, m.Name, m.Version, m.Now)
		}
		if m := inv.NotJudged(h); m.N > 0 {
			text += fmt.Sprintf("%s: %d without, %s %s, %d of %d; ", h.Name, m.N, m.Name, m.Version, m.With, m.Of)
		}
	}
	return text
}

// days goes on for some days, with a round every six hours.
func (l *listener) days(t *testing.T, inv *triage.Inventory, n int) *triage.Inventory {
	t.Helper()
	for range 4 * n {
		l.clock = l.clock.Add(6 * time.Hour)
		inv = l.round(t, inv)
	}
	return inv
}

const ubuntu = "Ubuntu 22.04.5 LTS"

func TestFindingsAndListsThatDoNotFit(t *testing.T) {
	l := listen(t, 1, Pace{})
	for n := range 6 {
		l.has(fmt.Sprint("10", n), ubuntu, "curl", "7.81.0-1", "7.81.0-1")
	}
	l.has("201", ubuntu, "curl", "7.81.0-1", "")                // it looks clean
	l.has("202", ubuntu, "curl", "7.81.0-9", "")                // it is updated
	l.has("203", ubuntu, "curl", "7.81.0-9", "7.81.0-1")        // its findings are old
	l.has("204", ubuntu, "curl", "0:7.81.0-1", "7.81.0-1")      // the same version in another form, which counts neither way
	l.has("205", "Debian GNU/Linux 12", "curl", "7.81.0-1", "") // another system, about which nobody can tell
	inv := l.round(t, nil)
	if got := misfits(inv); got != "" {
		t.Errorf("one look says already: %s", got)
	}
	inv = l.days(t, inv, 2)
	const want = "h201: 1 without, curl 7.81.0-1, 6 of 6; h203: 1, curl 7.81.0-1, now 7.81.0-9; "
	if got := misfits(inv); got != want {
		t.Errorf("%s\nexpected %s", got, want)
	}
	again, err := triage.Decode(encoded(inv))
	if err != nil || misfits(again) != want {
		t.Errorf("read back: %s, %v", misfits(again), err)
	}
	// Both are put right.
	l.x.Delete("203 curl CVE-1-1", false)
	l.x.Write(wazuhtest.Record{Agent: "201", Name: "h201", OS: ubuntu, Package: "curl", Version: "7.81.0-1", CVE: "CVE-1-1", Severity: "High", Score: 7.5, Detected: testNow, Type: "deb"}, false)
	if got := misfits(l.days(t, inv, 2)); got != "" {
		t.Errorf("it is right again: %s", got)
	}
}

// Each update leaves findings behind for some hours. When it is another program every day, nothing is wrong.
func TestFindingsThatAreLateForSomeHours(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.SetAgent(wazuhtest.Agent{ID: "001", Name: "h001", OS: ubuntu, Status: "active"})
	var inv *triage.Inventory
	for day := range 6 {
		for p := range 6 {
			name, installed := fmt.Sprint("p", p), "1"
			if p == day {
				installed = "2"
			}
			l.x.SetProgram("001", name, installed)
			l.x.Write(wazuhtest.Record{Agent: "001", Name: "h001", OS: ubuntu, Package: name, CVE: fmt.Sprint("CVE-1-", p), Severity: "High", Score: 7.5, Detected: testNow, Type: "deb"}, false)
		}
		inv = l.days(t, inv, 1)
		if got := misfits(inv); got != "" {
			t.Fatalf("day %d: %s", day, got)
		}
	}
}

// Five hosts report another version than their lists have, and nobody the same one: Wazuh writes it in two ways.
func TestAVersionThatIsWrittenInTwoWays(t *testing.T) {
	l := listen(t, 1, Pace{})
	for n := range 5 {
		l.has(fmt.Sprint("10", n), "Microsoft Windows 11 Pro 10.0.26100.1", "Office", "16.0.1", "2021")
	}
	if got := misfits(l.days(t, l.round(t, nil), 2)); got != "" {
		t.Error(got)
	}
}

// Too few hosts, or too many without a finding, say nothing.
func TestOnlyMostOfMany(t *testing.T) {
	for _, c := range []struct{ with, without, said int }{{4, 1, 0}, {5, 1, 1}, {8, 3, 3}, {7, 3, 0}} {
		l := listen(t, 1, Pace{})
		for n := range c.with + c.without {
			reported := ""
			if n < c.with {
				reported = "1"
			}
			l.has(fmt.Sprint(100+n), ubuntu, "curl", "1", reported)
		}
		inv, said := l.days(t, l.round(t, nil), 2), 0
		for n := range inv.Hosts {
			if inv.NotJudged(&inv.Hosts[n]).N > 0 {
				said++
			}
		}
		if said != c.said {
			t.Errorf("%d with and %d without: said of %d hosts, expected %d", c.with, c.without, said, c.said)
		}
	}
}

// When a look fails, the round goes on, what was known stays, and nothing is asked for some hours.
func TestALookThatFails(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.has("203", ubuntu, "curl", "2", "1")
	inv := l.days(t, l.round(t, nil), 2)
	want := misfits(inv)
	if want == "" {
		t.Fatal("nothing was found")
	}
	before := l.x.Before
	asked := 0
	l.x.Before = func(kind string) int {
		if kind == "fit" {
			asked++
			return http.StatusInternalServerError
		}
		return before(kind)
	}
	inv = l.days(t, inv, 3)
	if got := misfits(inv); got != want || asked < 10 || asked > 13 {
		t.Errorf("after three days of errors: %s, asked %d times", got, asked)
	}
	if got := misfits(l.days(t, inv, 7)); got != "" {
		t.Errorf("an old answer still says: %s", got)
	}
}

func TestVersionsInPages(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.SetAgent(wazuhtest.Agent{ID: "001", Name: "h001", OS: ubuntu, Status: "active"})
	for n := range 2*fitPage + 7 {
		l.x.SetProgram("001", fmt.Sprint("p", n), "1")
	}
	seen := map[string]bool{}
	if err := l.eachVersion(t.Context(), programIndex, object{}, l.clock.Add(time.Hour), func(x triage.Version) { seen[x.Name] = true }); err != nil || len(seen) != 2*fitPage+7 {
		t.Errorf("%d programs, %v", len(seen), err)
	}
}

// The versions with findings are known at once for each host, and again some hours after an update.
func TestVersionsWithFindingsOfEachHost(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.has("101", ubuntu, "curl", "7.81.0-1", "7.81.0-1")
	l.has("102", ubuntu, "curl", "7.81.0-2", "7.81.0-2")
	l.has("103", ubuntu, "curl", "7.81.0-9", "")
	versions := func(inv *triage.Inventory) (text string) {
		for n := range inv.Hosts {
			inv.EachAffected(n, func(p triage.ProgramVersion) {
				if p.Name == "curl" {
					text += inv.Hosts[n].Name + " " + p.Name + " " + p.Version + "; "
				}
			})
		}
		return text
	}
	inv := l.round(t, nil)
	const first = "h101 curl 7.81.0-1; h102 curl 7.81.0-2; "
	if got := versions(inv); got != first {
		t.Fatalf("%s, expected %s", got, first)
	}
	if again, err := triage.Decode(encoded(inv)); err != nil || versions(again) != first {
		t.Errorf("read back: %v, %v", versions(again), err)
	}
	l.has("102", ubuntu, "curl", "7.81.0-3", "7.81.0-3")
	l.clock = l.clock.Add(2 * time.Hour)
	if got := versions(l.round(t, inv)); got != first {
		t.Errorf("it is asked for more often than it has to be: %s", got)
	}
	l.clock = l.clock.Add(4 * time.Hour)
	if got := versions(l.round(t, inv)); !strings.Contains(got, "h102 curl 7.81.0-3") {
		t.Errorf("after some hours: %s", got)
	}
}

// An inventory without the versions asks for them in the first round, and not an hour later.
func TestVersionsAreAskedForAtOnce(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.has("101", ubuntu, "curl", "7.81.0-1", "7.81.0-1")
	inv := l.round(t, nil)
	if n := inv.Host("101@h101"); n < 0 || inv.AwaitsVersions(n) {
		t.Fatal("the first round did not ask:", n)
	}
}

// Programs with a known end of support are there without any finding, each in the version of its host, and nothing else is.
func TestInstalledProgramsWithDates(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.has("101", "Microsoft Windows 10 Pro 10.0.19045.1", "Adobe Flash Player 32 NPAPI", "32.0.0.371", "")
	l.has("102", "Microsoft Windows 10 Pro 10.0.19045.1", "Python 3.7.9 (64-bit)", "3.7.9150.0", "")
	l.has("103", ubuntu, "curl", "7.81.0-9", "7.81.0-9")
	inv, got := l.round(t, nil), ""
	for n := range inv.Hosts {
		if !inv.EachDated(n, func(p triage.ProgramVersion) { got += inv.Hosts[n].Name + " " + p.Name + " " + p.Version + "; " }) || inv.AwaitsPrograms(n) {
			t.Error("nobody has asked for the programs of", inv.Hosts[n].Name)
		}
	}
	if want := "h101 Adobe Flash Player 32 NPAPI 32.0.0.371; h102 Python 3.7.9 (64-bit) 3.7.9150.0; "; got != want {
		t.Errorf("%s, expected %s", got, want)
	}
}
