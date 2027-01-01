package scan

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// machine is a host with a list of programs, flaws of programs and flaws of the system.
func (l *listener) machine(id, os string, programs, system int, kind string) {
	l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: os, Status: "active"})
	l.x.SetProgram(id, "browser", "1")
	for i := range programs {
		l.x.Write(wazuhtest.Record{Agent: id, Name: "h" + id, OS: os, Package: "browser", CVE: fmt.Sprint("CVE-1-", i), Severity: "High", Score: 7.5, Detected: testNow, Type: "win"}, false)
	}
	for i := range system {
		l.x.Write(wazuhtest.Record{Agent: id, Name: "h" + id, OS: os, Package: os, CVE: fmt.Sprint("CVE-2-", i), Severity: "High", Score: 7.5, Detected: testNow, System: kind == "", Type: kind}, false)
	}
}

func unchecked(inv *triage.Inventory) string {
	text := ""
	for _, s := range inv.Unchecked() {
		few := ""
		if s.Few {
			few = " perhaps"
		}
		text += fmt.Sprintf("%s: %d%s; ", s.Name, len(s.Hosts), few)
	}
	return text
}

// Wazuh does not know "Windows Embedded Standard" and says so only in its debug log.
func TestSystemsThatWazuhDoesNotCheck(t *testing.T) {
	l := listen(t, 1, Pace{})
	for n := range 7 {
		l.machine(fmt.Sprint("10", n), "Microsoft Windows Embedded Standard 6.1.7601", min(n, 5), 0, "")  // one has no finding at all
		l.machine(fmt.Sprint("20", n), fmt.Sprint("Microsoft Windows 10 Pro 10.0.19045.", n), 2, n/6, "") // six have every update
		l.machine(fmt.Sprint("30", n), "Ubuntu 22.04.5", 1, 1, "deb")
		l.machine(fmt.Sprint("40", n), "Unheard Linux 3.1", 1, 1, "pypi")
	}
	for n := range 4 {
		l.machine(fmt.Sprint("50", n), "Microsoft Windows Server 2025 Standard 10.0.26100.1", 2, 0, "") // too few to say anything
	}
	inv := l.round(t, nil)
	if got := unchecked(inv); got != "Microsoft Windows Embedded Standard: 7; Unheard Linux 3: 7; " {
		t.Fatalf("not checked: %s", got)
	}
	// The hour after that, nothing is asked; then once.
	for range 3 {
		inv = l.round(t, inv)
		if l.read("systems") != 0 {
			t.Error("asked again within an hour")
		}
	}
	if inv = l.round(t, inv); l.read("systems") != 1 {
		t.Errorf("asked %v after an hour", l.kinds)
	}
	// One finding of the system is enough, and stays so when the host gets its updates.
	r := wazuhtest.Record{Agent: "101", Name: "h101", OS: "Microsoft Windows Embedded Standard 6.1.7601", Package: "Windows", CVE: "CVE-3-1", Severity: "High", Score: 7, Detected: testNow, System: true}
	l.x.Write(r, false)
	l.clock = l.clock.Add(time.Hour)
	inv = l.round(t, inv)
	l.x.Delete(r.Key(), false)
	l.clock = l.clock.Add(time.Hour)
	inv = l.round(t, inv)
	if got := unchecked(inv); got != "Unheard Linux 3: 7; " {
		t.Errorf("after a finding of the system: %s", got)
	}
	// What is known is kept with the inventory.
	again, err := triage.Decode(encoded(inv))
	if err != nil || unchecked(again) != unchecked(inv) {
		t.Errorf("read back: %s, %v", unchecked(again), err)
	}
}

// Hosts without any finding may only be waiting for their first scan.
func TestSystemsWithoutAnyFinding(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.machine("001", "Ubuntu 22.04", 1, 1, "deb")
	for n := range 6 {
		l.machine(fmt.Sprint("10", n), "Unheard Linux 3.1", 0, 0, "")
	}
	l.x.SetProgram("105", "browser", "")
	inv := l.round(t, nil)
	if got := unchecked(inv); got != "" {
		t.Errorf("at once: %s", got)
	}
	l.clock = l.clock.Add(25 * time.Hour)
	if inv = l.round(t, inv); unchecked(inv) != "Unheard Linux 3: 6; " {
		t.Errorf("a day later: %q", unchecked(inv))
	}
	for id, want := range map[string]bool{"104@h104": false, "105@h105": true} {
		if got := inv.WithoutPrograms(&inv.Hosts[inv.Host(id)]); got != want {
			t.Errorf("%s without a list of programs: %v", id, got)
		}
	}
}

func TestSystemsWithoutTheListsOfPrograms(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.ProgramsForbidden = true
	for n := range 5 {
		l.machine(fmt.Sprint("10", n), "Microsoft Windows Embedded Standard 6.1.7601", 1, 0, "")
	}
	inv := l.round(t, nil)
	if unchecked(inv) == "" || inv.WithoutPrograms(&inv.Hosts[0]) || l.read("systems") != 2 {
		t.Errorf("%q, asked %v", unchecked(inv), l.kinds)
	}
	l.clock = l.clock.Add(time.Hour)
	if l.round(t, inv); l.read("systems") != 1 {
		t.Errorf("asked %v in the next hour", l.kinds)
	}
}

// A failed question changes nothing and is not repeated at once.
func TestSystemsStayWhenTheQuestionFails(t *testing.T) {
	l := listen(t, 1, Pace{})
	for n := range 5 {
		l.machine(fmt.Sprint("10", n), "Microsoft Windows Embedded Standard 6.1.7601", 1, 0, "")
	}
	inv := l.round(t, nil)
	l.x.Absent = func(kind string) (int, int) {
		if kind == "systems" {
			return 0, 1
		}
		return 0, 0
	}
	l.clock = l.clock.Add(time.Hour)
	if inv = l.round(t, inv); unchecked(inv) == "" || l.read("systems") != 1 {
		t.Errorf("%q, asked %v", unchecked(inv), l.kinds)
	}
	if l.round(t, inv); l.read("systems") != 0 {
		t.Error("asked again at once")
	}
}

// Without the list of agents, a host without findings is only known from the lists of programs.
func TestHostsFromTheListsOfPrograms(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.NoAgents = true
	l.machine("001", "Ubuntu 22.04", 1, 1, "deb")
	l.machine("002", "Ubuntu 22.04", 0, 0, "")
	inv := l.round(t, nil)
	if n := inv.Host("002@h002"); n < 0 || inv.Hosts[n].OS != "Unknown" || inv.Count() != 2 {
		t.Fatalf("hosts: %+v", inv.Hosts)
	}
	l.clock = l.clock.Add(25 * time.Hour) // a full read
	if inv = l.round(t, inv); inv.Host("002@h002") < 0 || l.read("full") != 1 {
		t.Error("gone after the full read")
	}
	l.x.SetProgram("002", "browser", "")
	l.clock = l.clock.Add(25 * time.Hour)
	inv = l.round(t, inv)
	l.clock = l.clock.Add(25 * time.Hour)
	if inv = l.round(t, inv); inv.Host("002@h002") >= 0 {
		t.Error("stays although Wazuh does not know it any more")
	}
}

// A few hosts can have every update, so nothing is claimed. It is said after a day, when they were surely scanned, and only
// of those with findings of programs. One finding of the system ends it.
func TestFewHostsOfASystem(t *testing.T) {
	l := listen(t, 1, Pace{})
	const embedded = "Microsoft Windows Embedded Standard 6.1.7601"
	l.machine("001", embedded, 1, 0, "")
	l.machine("002", embedded, 0, 0, "")
	l.machine("003", "Microsoft Windows 11 Pro 10.0.26200.1", 1, 0, "")
	l.machine("004", "Microsoft Windows 11 Pro 10.0.26100.1", 1, 1, "")
	inv := l.round(t, nil)
	if got := unchecked(inv); got != "" {
		t.Errorf("at once: %s", got)
	}
	l.clock = l.clock.Add(25 * time.Hour)
	inv = l.round(t, inv)
	if got := unchecked(inv); got != "Microsoft Windows Embedded Standard: 1 perhaps; " {
		t.Errorf("a day later: %s", got)
	}
	l.machine("002", embedded, 1, 1, "")
	l.clock = l.clock.Add(time.Hour)
	if got := unchecked(l.round(t, inv)); got != "" {
		t.Errorf("after a finding of the system: %s", got)
	}
}

// Without rounds, the full read asks the same.
func TestSystemsWithFullReadsOnly(t *testing.T) {
	l := listen(t, 1, Pace{})
	for n := range 6 {
		l.machine(fmt.Sprint("10", n), "Microsoft Windows Embedded Standard 6.1.7601", 1, 0, "")
		l.machine(fmt.Sprint("20", n), "Microsoft Windows 10 Pro 10.0.19045.1", 1, n/5, "")
	}
	l.machine("300", "Microsoft Windows Server 2025 Standard 10.0.26100.1", 1, 0, "")
	read := func(before *triage.Inventory, later time.Duration) *triage.Inventory {
		t.Helper()
		l.clock, l.kinds = l.clock.Add(later), nil
		inv, err := l.Read(t.Context(), before)
		if err != nil {
			t.Fatal(err)
		}
		inv, err = triage.Decode(encoded(inv)) // as after a restart
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	inv := read(nil, 0)
	if got := unchecked(inv); got != "Microsoft Windows Embedded Standard: 6; " || !inv.KnowsSystems(l.clock) {
		t.Fatalf("not checked: %s", got)
	}
	if inv = read(inv, 10*time.Minute); l.read("systems") != 0 || unchecked(inv) != "Microsoft Windows Embedded Standard: 6; " {
		t.Errorf("ten minutes later: %s, asked %v", unchecked(inv), l.kinds)
	}
	if inv = read(inv, 25*time.Hour); l.read("systems") != 1 || unchecked(inv) != "Microsoft Windows Embedded Standard: 6; Microsoft Windows Server 2025 Standard: 1 perhaps; " {
		t.Errorf("a day later: %s, asked %v", unchecked(inv), l.kinds)
	}
	// When the question fails, the earlier answer counts for some days.
	l.x.Absent = func(kind string) (int, int) {
		if kind == "systems" {
			return 1, 0
		}
		return 0, 0
	}
	if inv = read(inv, 25*time.Hour); unchecked(inv) == "" || !inv.KnowsSystems(l.clock) {
		t.Errorf("after a failure: %q", unchecked(inv))
	}
	if inv = read(inv, 8*24*time.Hour); inv.KnowsSystems(l.clock) {
		t.Error("an answer from long ago still counts")
	}
	// Turning the rounds on keeps what is known.
	l.x.Absent = nil
	silent := inv.Asked().Silent["Microsoft Windows Embedded Standard"]
	l.clock = l.clock.Add(time.Hour)
	next, err := l.Round(t.Context(), inv, nil, false)
	if err != nil || next.Checks != nil || next.Asked() == nil || next.Asked().Silent["Microsoft Windows Embedded Standard"] != silent || unchecked(next) == "" {
		t.Errorf("with rounds: %v, %+v", err, next.Asked())
	}
}

// A Wazuh that never answers the question leaves it open whether it checks the systems.
func TestSystemsNeverAnswered(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 1)
	l.x.Absent = func(kind string) (int, int) {
		if kind == "systems" {
			return 1, 0
		}
		return 0, 0
	}
	inv, err := l.Read(t.Context(), nil)
	if err != nil || inv.KnowsSystems(l.clock) {
		t.Errorf("a full read: %v", err)
	}
	if inv = l.round(t, nil); inv.KnowsSystems(l.clock) {
		t.Error("a round")
	}
}

// encoded is triage.Encode for what can always be written.
func encoded(inv *triage.Inventory) []byte {
	data, err := triage.Encode(inv)
	if err != nil {
		panic(err)
	}
	return data
}
