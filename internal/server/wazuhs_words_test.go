package server

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/feeds"
)

// What one server says about a CVE counts for the hosts of all of them, as if they were at one server: see
// triage.Inventory.Hearing. Each test has the same thing at one server as its control.

// The findings of a version are lost on three hosts for longer than the quiet days. While another host is reported with this very
// version, Wazuh has not taken them back.
func TestALostFindingStaysWhileAnotherServerReportsTheVersion(t *testing.T) {
	for _, stillReported := range []string{"the same server", "the second server"} {
		t.Run(stillReported+" reports it on another host", func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				d.useFeeds([]*feeds.Part{{Kind: "kev", Date: "2030-01-01", At: "2030-01-01T00:00:00Z", From: "test", Exploited: map[string]app.Exploit{"CVE-2000-1": {}}}})
				d.clock = 6 * time.Hour
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				hosts := []string{"001", "002", "003"}
				for n, id := range hosts {
					d.x.SetAgent(agentAt(id, "lost-"+id, fmt.Sprintf("10.0.1.%d", n+1)))
					for i := range 40 {
						d.x.SetProgram(id, fmt.Sprintf("base-%d", i), "1")
					}
					d.x.SetProgram(id, "lib", "1")
					d.x.Write(flaw(id, "lost-"+id, early, "lib"), false)
					d.x.SetProgram(id, "stays", "1")
					d.x.Write(flaw(id, "lost-"+id, "CVE-2026-800", "stays"), false)
				}
				if stillReported == "the same server" { // the control: then nothing leaves
					d.x.SetAgent(agentAt("007", "elsewhere", "10.9.9.9"))
					d.x.SetProgram("007", "lib", "1")
					d.x.Write(flaw("007", "elsewhere", early, "lib"), false)
				} else {
					d.y.SetAgent(agentAt("007", "elsewhere", "10.9.9.9"))
					d.y.SetProgram("007", "lib", "1")
					d.y.Write(flaw("007", "elsewhere", early, "lib"), false)
				}
				d.rounds(8)
				for _, id := range hosts {
					loseRecord(d.x, id, early, "lib")
				}
				d.rounds(4 * 45)
				want := []string{"001@lost-001", "002@lost-002", "003@lost-003"}
				if stillReported == "the same server" {
					want = append(want, "007@elsewhere")
				} else {
					want = append(want, secondKey+".007@elsewhere")
				}
				slices.Sort(want)
				d.expect("after 45 days", early, want...)
			})
		})
	}
}

// A program goes up to a version with which another host still has the CVE.
func TestAVersionThatAnotherServerReportsIsNoRepair(t *testing.T) {
	for _, where := range []string{"nobody", "the same server", "the second server"} {
		t.Run(where+" reports the new version on another host", func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				w, id := d.x, "007"
				if where == "the second server" {
					w = d.y
				}
				twinAgent(d.x, "001", "pc", "lib 1")
				d.x.Write(flaw("001", "pc", early, "lib"), false)
				d.x.SetProgram("001", "other", "1")
				d.x.Write(flaw("001", "pc", "CVE-2026-800", "other"), false)
				w.SetAgent(agentAt(id, "elsewhere", "10.9.9.9"))
				w.SetProgram(id, "lib", "9")
				r := flaw(id, "elsewhere", early, "lib")
				r.Version = "9"
				if where != "nobody" {
					w.Write(r, false)
				}
				d.rounds(8)
				d.x.SetProgram("001", "lib", "9") // the version that the other host still has the CVE with
				loseRecord(d.x, "001", early, "lib")
				d.rounds(48)
				host := "007@elsewhere"
				if w == d.y {
					host = secondKey + "." + host
				}
				if where == "nobody" { // the control: an update like any other
					equal(t, "fixed", d.fixes(), []string{early + " 001@pc"})
					return
				}
				d.expect("after the update", early, "001@pc", host)
			})
		})
	}
}

// Another host has the CVE in a second package, and this one has that package too. A repair of the first one is not enough.
func TestAPackageThatOnlyAnotherServerReportsCanHaveTheFlawToo(t *testing.T) {
	for _, where := range []string{"the same server", "the second server"} {
		t.Run(where+" reports the other package", func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				w := d.x
				if where == "the second server" {
					w = d.y
				}
				twinAgent(d.x, "001", "pc", "first 1", "second 1", "other 1")
				d.x.Write(flaw("001", "pc", early, "first"), false)
				d.x.Write(flaw("001", "pc", "CVE-2026-800", "other"), false)
				w.SetAgent(agentAt("007", "elsewhere", "10.9.9.9"))
				w.SetProgram("007", "second", "1")
				w.Write(flaw("007", "elsewhere", early, "second"), false)
				d.rounds(8)
				d.x.SetProgram("001", "first", "9")
				loseRecord(d.x, "001", early, "first")
				d.rounds(24 * 5)
				host := "007@elsewhere"
				if w == d.y {
					host = secondKey + "." + host
				}
				d.expect("first repaired, second still 1", early, "001@pc", host)
			})
		})
	}
}
