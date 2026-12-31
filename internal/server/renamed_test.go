package server

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

const renameIP = "10.9.0.1"

// machine101 has two flaws on the agent 101, which is called "old".
func machine101(d *duo) {
	fill(d.x, "pc-")
	d.x.SetAgent(agentAt("101", "old", renameIP))
	d.x.SetProgram("101", "common", "1")
	for _, cve := range []string{"CVE-2026-900", "CVE-2026-901"} {
		d.x.Write(flaw("101", "old", cve, map[string]string{"CVE-2026-900": "common", "CVE-2026-901": "base-1"}[cve]), false)
	}
}

// rename has Wazuh write the records that it still has under the new name. The one of "common" is lost, when lost says so.
func rename(d *duo, a wazuhtest.Agent, lost bool) {
	d.x.SetAgent(a)
	for cve, pkg := range map[string]string{"CVE-2026-900": "common", "CVE-2026-901": "base-1"} {
		r := flaw("101", a.Name, cve, pkg)
		if lost && pkg == "common" {
			d.x.Delete(r.Key(), false)
			continue
		}
		d.x.Write(r, false)
	}
}

func readFor(d *duo, hours int) {
	d.Helper()
	for range hours {
		ok(d.T, d.readX())
		time.Sleep(time.Hour)
	}
}

func renamed(t *testing.T, test func(t *testing.T, d *duo)) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		machine101(d)
		readFor(d, 30)
		test(t, d)
	})
}

// waitsOn expects the lost finding to be open on a host with the first day that it had.
func waitsOn(d *duo, host string, day int) {
	d.Helper()
	if got, there := d.open()["CVE-2026-900 "+host]; !there || got != day {
		d.Fatalf("the finding is not on %s with the day %d: %v", host, day, d.open())
	}
	equal(d.T, "fixes", d.fixes(), []string(nil))
}

func TestARenamedHostKeepsWhatWazuhLost(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		day := d.open()["CVE-2026-900 101@old"]
		rename(d, agentAt("101", "new", renameIP), true)
		readFor(d, 100)
		waitsOn(d, "101@new", day)
		equal(t, "findings", len(d.open()), 6)
		// Wazuh has it again: it is the same finding.
		d.x.Write(flaw("101", "new", "CVE-2026-900", "common"), false)
		readFor(d, 30)
		waitsOn(d, "101@new", day)
		equal(t, "findings", len(d.open()), 6)
		waits, err := d.db.Pending(t.Context())
		ok(t, err)
		equal(t, "what waits", len(waits), 0)
	})
}

// What Wazuh wrote last under the earlier name goes on, also when it comes with the same read as the new name.
func TestARenamedHostKeepsWhatCameLast(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		worse := flaw("101", "old", "CVE-2026-900", "common")
		worse.Severity, worse.Score = "Critical", 9.8
		d.x.Write(worse, false)
		d.x.Write(flaw("101", "old", "CVE-2026-902", "common"), false)
		d.x.SetAgent(agentAt("101", "new", renameIP))
		readFor(d, 1)
		for cve, pkg := range map[string]string{"CVE-2026-900": "common", "CVE-2026-901": "base-1", "CVE-2026-902": "common"} {
			r := flaw("101", "old", cve, pkg)
			d.x.Delete(r.Key(), false)
		}
		readFor(d, 60)
		waits, err := d.db.Pending(t.Context())
		ok(t, err)
		inv := d.before().Keep(waits)
		for cve, severity := range map[string]int{"CVE-2026-900": 4, "CVE-2026-901": 3, "CVE-2026-902": 3} {
			if i := inv.CVE(cve); i < 0 || inv.Finding(i, inv.Host("101@new")) < 0 {
				t.Error(cve, "is not open on the host with the new name")
			} else if got := int(inv.Code[inv.Finding(i, inv.Host("101@new"))] >> 7); got != severity {
				t.Errorf("%s has the severity %d and not %d", cve, got, severity)
			}
		}
		equal(t, "findings", len(d.open()), 7)
		equal(t, "fixes", d.fixes(), []string(nil))
	})
}

func TestARenamedHostIsRepaired(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		d.x.SetProgram("101", "common", "9")
		rename(d, agentAt("101", "new", renameIP), true)
		readFor(d, 50)
		equal(t, "fixes", d.fixes(), []string{"CVE-2026-900 101@new"})
		if _, there := d.open()["CVE-2026-900 101@new"]; there {
			t.Error("it is still open")
		}
	})
}

// Another machine that has the ID now inherits nothing.
func TestAnotherMachineWithTheSameIDInheritsNothing(t *testing.T) {
	other := agentAt("101", "new", "10.9.0.2")
	windows := agentAt("101", "new", renameIP)
	windows.OS = "Microsoft Windows Server 2022"
	for name, a := range map[string]wazuhtest.Agent{"address": other, "system": windows} {
		t.Run(name, func(t *testing.T) {
			renamed(t, func(t *testing.T, d *duo) {
				d.x.SetAgent(a)
				for _, x := range []struct{ cve, pkg string }{{"CVE-2026-900", "common"}, {"CVE-2026-901", "base-1"}} {
					r := flaw("101", "old", x.cve, x.pkg)
					d.x.Delete(r.Key(), false)
				}
				r := flaw("101", "new", "CVE-2026-902", "common")
				r.OS = a.OS
				d.x.Write(r, false)
				readFor(d, 50)
				for _, f := range []string{"CVE-2026-900 101@new", "CVE-2026-901 101@new"} {
					if _, there := d.open()[f]; there {
						t.Error("another machine has", f)
					}
				}
				equal(t, "findings", len(d.open()), 5)
			})
		})
	}
}

func TestARenameBackAndForth(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		day := d.open()["CVE-2026-900 101@old"]
		for _, name := range []string{"new", "old", "new", "old"} {
			rename(d, agentAt("101", name, renameIP), true)
			readFor(d, 26)
			waitsOn(d, "101@"+name, day)
			equal(t, name+": findings", len(d.open()), 6)
		}
		readFor(d, 50)
		waitsOn(d, "101@old", day)
	})
}

// The program ends between recording the change of name and storing the inventory, and the name is the earlier one again.
func TestARenameThatWasNeverInUse(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		day := d.open()["CVE-2026-900 101@old"]
		rename(d, agentAt("101", "old", renameIP), true)
		readFor(d, 26) // it waits for its proof already
		rename(d, agentAt("101", "new", renameIP), true)
		next, err := d.scan(d.Context(), d.before())
		d.reading.Store(false)
		ok(t, err)
		if next == nil {
			t.Fatal("nothing was read")
		}
		time.Sleep(time.Hour)
		rename(d, agentAt("101", "old", renameIP), true)
		readFor(d, 26)
		waitsOn(d, "101@old", day)
		equal(t, "findings", len(d.open()), 6)
	})
}

// A second server knows the machine under its earlier name.
func TestARenameWithASecondServer(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		d.clock = time.Hour
		machine101(d)
		fill(d.y, "other-machine-")
		d.y.SetAgent(agentAt("007", "old", renameIP))
		d.y.SetProgram("007", "base-2", "1")
		d.y.Write(flaw("007", "old", "CVE-2026-907", "base-2"), false)
		d.rounds(30)
		day := d.open()["CVE-2026-900 101@old"]
		rename(d, agentAt("101", "new", renameIP), true)
		d.rounds(60)
		var on []string
		for f, got := range d.open() {
			if len(f) > 12 && f[:12] == "CVE-2026-900" && f[13:] != "101@pc-101" && got == day {
				on = append(on, f)
			}
		}
		if len(on) == 0 {
			t.Fatalf("the lost finding is nowhere: %v", d.open())
		}
		t.Log(on, d.open())
		equal(t, "fixes", d.fixes(), []string(nil))
	})
}

// The Wazuh server itself is in no list without records. With another name it stays too, so that what it had goes on there
// also when its records come much later.
func TestARenamedWazuhServerKeepsItsFindings(t *testing.T) {
	renamed(t, func(t *testing.T, d *duo) {
		d.x.SetAgent(agentAt("000", "manager", renameIP))
		d.x.SetProgram("000", "common", "1")
		r := flaw("000", "manager", "CVE-2026-903", "common")
		d.x.Write(r, false)
		readFor(d, 30)
		day := d.open()["CVE-2026-903 000@manager"]
		d.x.SetAgent(agentAt("000", "manager-new", renameIP))
		d.x.Delete(r.Key(), false)
		readFor(d, 30)
		if got, there := d.open()["CVE-2026-903 000@manager-new"]; !there || got != day {
			t.Fatalf("it is not open under the new name: %v", d.open())
		}
		equal(t, "fixes", d.fixes(), []string(nil))
	})
}
