package scan

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// Long after the user lost the right to read the programs, the answer is still that something is wrong.
func TestTruthThirtyDays(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 2)
	l.x.SetProgram("001", "p", "1")
	lists, err := l.Installed(t.Context(), []string{"001"}, []string{"p"})
	if err != nil || lists["001"]["p"] == nil {
		t.Fatal(lists, err)
	}
	l.x.Before = func(kind string) int {
		if kind == "programs" {
			return 403
		}
		return 0
	}
	l.clock = l.clock.Add(29 * 24 * time.Hour)
	if _, err := l.Installed(t.Context(), []string{"001"}, []string{"p"}); err == nil {
		t.Fatal("no error after 29 days")
	}
	l.clock = l.clock.Add(400 * 24 * time.Hour)
	if lists, err := l.Installed(t.Context(), []string{"001"}, []string{"p"}); err == nil && lists == nil {
		t.Error("WRONG: still 403, and now it means that a fix needs no proof")
	}
}

// A name with a control character is asked for in another form than Wazuh has it.
func TestTruthControlCharacter(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 1)
	r := l.record("001", 7)
	r.Package = "Tool\tPro"
	l.x.Write(r, false)
	l.x.SetProgram("001", "Tool\tPro", "1")
	inv := l.round(t, nil)
	var names []string
	for _, p := range inv.ProgramsOf("CVE-7", &inv.Hosts[inv.Host("001@h001")]) {
		names = append(names, p.Name)
	}
	lists, err := l.Installed(t.Context(), []string{"001"}, names)
	if err != nil || len(lists["001"][names[0]]) == 0 {
		t.Errorf("WRONG: %q is installed, but looks removed: %v %v", names, lists, err)
	}
}

// A question finds the programs whose names differ only in numbers, and no others.
func TestTruthNamesWithNumbers(t *testing.T) {
	l := listen(t, 1, Pace{})
	for name, version := range map[string]string{"Python 3.11.5 (64-bit)": "3.11.5", "Python 3.11.5 pip (64-bit)": "3", "Tool* 2": "2", "Toolbox 2": "9", "other": "1"} {
		l.x.SetProgram("001", name, version)
	}
	lists, err := l.Installed(t.Context(), []string{"001"}, []string{"Python 3.11.4 (64-bit)", "Tool* 1", "nothing"})
	if err != nil || fmt.Sprint(lists) != "map[001:map[Python 3.11.5 (64-bit):[3.11.5] Tool* 2:[2]]]" {
		t.Error(lists, err)
	}
}

// The list of agents has only some of them, for example those of one of two clusters.
func TestTruthPartOfTheAgents(t *testing.T) {
	l := listen(t, 1, Pace{})
	for _, id := range []string{"001", "002", "003", "004", "005"} {
		l.host(id, 10)
	}
	inv := l.round(t, l.round(t, l.round(t, nil)))
	l.x.SetAgent(agentGone("001"))
	l.x.Wipe("001")
	for range 12 {
		inv = l.round(t, inv)
	}
	if inv.Hosts[inv.Host("001@h001")].Agent.Unlisted == "" {
		t.Error("nobody notes since when it is missing")
	}
	if n := inv.Host("001@h001"); n < 0 || inv.Finding(inv.CVE("CVE-1"), n) < 0 {
		t.Errorf("WRONG: 10 findings left at once without a word (host %d)", n)
	}
	// It is there again.
	l.host("001", 0)
	for range 4 { // the list is read once an hour
		inv = l.round(t, inv)
	}
	if a := inv.Hosts[inv.Host("001@h001")].Agent; a.Unlisted != "" || a.Status != "active" {
		t.Errorf("%+v", a)
	}
	// Really removed: after two days it is gone.
	l.x.SetAgent(agentGone("001"))
	for range 50 * 4 {
		inv = l.round(t, inv)
	}
	if n := inv.Host("001@h001"); n >= 0 && inv.Hosts[n].Agent.Status != "removed" {
		t.Errorf("it was removed long ago: %+v", inv.Hosts[n].Agent)
	}
}

func agentGone(id string) wazuhtest.Agent { return wazuhtest.Agent{ID: id} }

// On a site with four hosts, two are patched completely. The index is refused at first, as it could be half empty, but not
// for ever. One that is filled again is never taken over half empty.
func TestTruthFewerHostsHaveFindings(t *testing.T) {
	for name, back := range map[string]bool{"patched": false, "half empty for some hours": true} {
		l := listen(t, 1, Pace{})
		for _, id := range []string{"001", "002", "003", "004"} {
			l.host(id, 5)
		}
		inv := l.round(t, l.round(t, nil))
		l.x.Wipe("001")
		l.x.Wipe("002")
		refused, taken := 0, false
		for n := range 40 * 4 {
			if back && n == 20*4 {
				l.host("001", 5)
				l.host("002", 5)
			}
			l.clock = l.clock.Add(15 * time.Minute)
			next, err := l.Round(t.Context(), inv, nil, false)
			if err != nil {
				refused++
				continue
			}
			if next != nil {
				inv, taken = next, true
			}
			if inv.Count() != 20 {
				t.Fatalf("%s: %d findings after %d rounds; the hosts must be held", name, inv.Count(), n)
			}
		}
		if want := map[bool]int{false: 24 * 4, true: 20 * 4}[back]; refused < want-4 || refused > want+4 || !taken {
			t.Errorf("%s: refused %d times, expected about %d; taken over: %v", name, refused, want, taken)
		}
		if back {
			continue
		}
		if h := inv.Hosts[inv.Host("001@h001")]; h.HeldSince == "" {
			t.Error("a host that lost everything is not held")
		}
	}
}
