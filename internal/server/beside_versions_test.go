package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// A program that is there in an old version with a flaw and in a newer one without it: when the old one is only missing
// afterwards, the newer one did not take its place.

// versions are a host with these programs, "name version", and a finding about the first of them.
func versions(d *duo, os string, programs ...[2]string) {
	fill(d.x, "pc-")
	fill(d.y, "other-machine-")
	agent := agentAt("001", "pc", "10.0.0.5")
	agent.OS = os
	d.x.SetAgent(agent)
	for i := range 40 {
		d.x.SetProgram("001", fmt.Sprintf("base-%d", i), "1")
	}
	for _, p := range programs {
		d.x.SetProgram("001", p[0], p[1])
	}
	name := programs[0][0]
	version, _, _ := strings.Cut(programs[0][1], "\n")
	d.x.Write(wazuhtest.Record{Agent: "001", Name: "pc", OS: os, Package: name, Version: version, CVE: late, Severity: "Critical", Score: 9.8, Detected: time.Now().AddDate(0, 0, -20)}, false)
	d.rounds(8)
	d.expect("at first", late, "001@pc")
}

func daysLater(d *duo, days int) {
	d.clock = 6 * time.Hour
	d.rounds(4 * days)
}

func TestAnUpdateOfTheOnlyVersionStillCloses(t *testing.T) {
	for _, x := range []struct{ os, old, new string }{
		{"Ubuntu 22.04", "requests", "requests"},
		{"Microsoft Windows 11 Pro 10.0.22631", "Example Tool 1.0.0", "Example Tool 9.0.0"},
		{"macOS 14.4", "openssl", "openssl"},
	} {
		t.Run(x.os, func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				versions(d, x.os, [2]string{x.old, "1"})
				d.x.SetProgram("001", x.old, "")
				d.x.SetProgram("001", x.new, "9")
				loseRecord(d.x, "001", late, x.old)
				daysLater(d, 10)
				equal(t, "fixed", d.fixes(), []string{late + " 001@pc"})
			})
		})
	}
}

// What was noted is forgotten after some weeks, and the finding stays open all the same. When the old version is back, it
// is judged as ever again.
func TestAMissingVersionStaysOpenForGood(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		versions(d, "macOS 14.4", [2]string{"openssl", "1\n9"})
		d.x.SetProgram("001", "openssl", "9")
		loseRecord(d.x, "001", late, "openssl")
		daysLater(d, 90)
		d.expect("after 90 days", late, "001@pc")
		// Another version comes: now there are two again. It is not the one that is missing.
		d.x.SetProgram("001", "openssl", "9\n10")
		daysLater(d, 10)
		d.expect("with another version beside", late, "001@pc")
	})
}

// Three were there, and the daily look sees two of them again and again.
func TestOneOfThreeVersionsMissing(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		versions(d, "macOS 14.4", [2]string{"openssl", "1\n5\n9"})
		d.x.SetProgram("001", "openssl", "5\n9")
		daysLater(d, 3)
		loseRecord(d.x, "001", late, "openssl")
		daysLater(d, 10)
		d.expect("after 10 days", late, "001@pc")
	})
}

func TestCutListBesideANewerOne(t *testing.T) {
	for _, x := range []struct{ name, os, old, oldVersion, new, newVersion string }{
		{"Python on Linux", "Ubuntu 22.04", "requests", "1", "requests", "9"},
		{"two versions on Windows", "Microsoft Windows 11 Pro 10.0.22631", "Example Tool 1.0.0", "1", "Example Tool 9.0.0", "9"},
		{"two versions on macOS", "macOS 14.4", "openssl", "1", "openssl", "9"},
	} {
		t.Run(x.name, func(t *testing.T) {
			onDuo(t, func(t *testing.T, d *duo) {
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				agent := agentAt("001", "pc", "10.0.0.5")
				agent.OS = x.os
				d.x.SetAgent(agent)
				for i := range 40 {
					d.x.SetProgram("001", fmt.Sprintf("base-%d", i), "1")
				}
				if x.old == x.new {
					d.x.Types = map[string]string{x.old: "pypi"}
					d.x.SetProgram("001", x.old, x.oldVersion+"\n"+x.newVersion)
				} else {
					d.x.SetProgram("001", x.old, x.oldVersion)
					d.x.SetProgram("001", x.new, x.newVersion)
				}
				r := wazuhtest.Record{Agent: "001", Name: "pc", OS: x.os, Package: x.old, Version: x.oldVersion, CVE: late, Severity: "Critical", Score: 9.8, Detected: time.Now().AddDate(0, 0, -20)}
				d.x.Write(r, false)
				d.rounds(8)
				d.expect("at first", late, "001@pc")
				d.x.SetProgram("001", x.old, "")
				d.x.SetProgram("001", x.new, x.newVersion)
				loseRecord(d.x, "001", late, x.old)
				d.clock = 6 * time.Hour
				d.rounds(4 * 10)
				d.expect("after 10 days", late, "001@pc")
			})
		})
	}
}

// The second server has IDs of its own, and its hosts are noted under them.
func TestCutListBesideANewerOneOnASecondServer(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		agent := agentAt("007", "elsewhere", "10.9.9.9")
		agent.OS = "macOS 14.4"
		d.y.SetAgent(agent)
		for i := range 40 {
			d.y.SetProgram("007", fmt.Sprintf("base-%d", i), "1")
		}
		d.y.SetProgram("007", "openssl", "1\n9")
		d.y.Write(wazuhtest.Record{Agent: "007", Name: "elsewhere", OS: agent.OS, Package: "openssl", Version: "1", CVE: late, Severity: "Critical", Score: 9.8, Detected: time.Now().AddDate(0, 0, -20)}, false)
		host := secondKey + ".007@elsewhere"
		d.rounds(8)
		d.expect("at first", late, host)
		d.y.SetProgram("007", "openssl", "9")
		loseRecord(d.y, "007", late, "openssl")
		daysLater(d, 10)
		d.expect("after 10 days", late, host)
	})
}
