package upgrade

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// The kernel that runs stays installed when a new one comes: dnf and apt keep it beside the new one. As long as it is there
// the flaw is there, although Wazuh does not report it any more. When it is removed, after the restart, the flaw is gone.
func TestKernelsSideBySide(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		for _, rounds := range []bool{false, true} {
			t.Run(map[bool]string{false: "full reads", true: "rounds"}[rounds], func(t *testing.T) {
				t.Parallel()
				kernels(t, version, rounds)
			})
		}
	})
}

func kernels(t *testing.T, version string, rounds bool) {
	type host struct {
		name, os, kind, cve, condition string
		pkg, old                       string // the kernel with the flaw
		newPkg, new                    string // the repaired one; its name can be another one
		runsOld, runsNew               string
	}
	red9 := host{os: "Red Hat Enterprise Linux 9.9", kind: "rpm", cve: "CVE-2026-46280", condition: "Package less than 5.14.0-741.29.1.el9_9", pkg: "kernel-core", old: "5.14.0-687.65.1.el9_8", newPkg: "kernel-core", new: "5.14.0-741.29.1.el9_9"}
	red8 := host{os: "Red Hat Enterprise Linux 8.10", kind: "rpm", cve: "CVE-2026-46281", condition: "Package less than 4.18.0-553.30.1.el8_10", pkg: "kernel-core", old: "4.18.0-553.27.1.el8_10", newPkg: "kernel-core", new: "4.18.0-553.30.1.el8_10"}
	ubuntu := host{os: "Ubuntu 24.04", kind: "deb", cve: "CVE-2026-46282", condition: "Package less than 6.8.0-50.51", pkg: "linux-image-6.8.0-49-generic", old: "6.8.0-49.49", newPkg: "linux-image-6.8.0-50-generic", new: "6.8.0-50.51", runsOld: "6.8.0-49-generic|#49-Ubuntu SMP PREEMPT_DYNAMIC", runsNew: "6.8.0-50-generic|#51-Ubuntu SMP PREEMPT_DYNAMIC"}
	var hosts []host
	for i, h := range []host{red9, red8, ubuntu} {
		if h.runsOld == "" {
			h.runsOld, h.runsNew = h.old+".x86_64|#1 SMP PREEMPT_DYNAMIC", h.new+".x86_64|#1 SMP PREEMPT_DYNAMIC"
		}
		h.name = []string{"red9", "red8", "ubuntu"}[i]
		waiting, gone := h, h
		waiting.name, gone.name = h.name+"-waits-at-the-update", h.name+"-gone-at-the-update"
		hosts = append(hosts, waiting, gone)
	}
	s := newSite(t)
	if rounds {
		if !quick(this) || !quick(version) {
			t.Skip("no build of both whose rounds wait for seconds")
		}
		s.rounds, s.env["LISTEN_MINUTES"] = true, "15"
	}
	id := func(i int) string { return fmt.Sprint(300 + i) }
	record := func(i int) wazuhtest.Record {
		h := hosts[i]
		return wazuhtest.Record{Agent: id(i), Name: h.name, OS: h.os, Package: h.pkg, CVE: h.cve, Condition: h.condition, Severity: "High", Score: 7.8, Type: h.kind, Detected: time.Now().AddDate(0, 0, -30)}
	}
	runs := func(i int, kernel string) {
		s.agent(wazuhtest.Agent{ID: id(i), Name: hosts[i].name, OS: hosts[i].os, Status: "active", Uname: "Linux |" + hosts[i].name + "|" + kernel + "|x86_64"})
	}
	for i, h := range hosts {
		runs(i, h.runsOld)
		for n := range 25 {
			more := record(i)
			more.CVE, more.Package, more.Condition = fmt.Sprint("CVE-2026-", 3000+n), fmt.Sprintf("part-%02d", n), ""
			s.wazuh.SetProgram(id(i), more.Package, "1")
			s.wazuh.Write(more, false)
		}
		s.wazuh.SetProgram(id(i), h.pkg, h.old)
		reported.Store(id(i)+" "+h.pkg, h.old)
		s.wazuh.Write(record(i), false)
	}
	reads := 2
	if rounds {
		reads = 4
	}
	read := func(v string, times int) {
		for range times {
			s.nextDay(v).stop()
		}
	}
	// The new kernel is there beside the old one, and nobody has restarted the host. Wazuh does not report the flaw any more.
	update := func(i int) {
		h := hosts[i]
		if h.newPkg == h.pkg {
			s.wazuh.SetProgram(id(i), h.pkg, h.old+"\n"+h.new)
		} else {
			s.wazuh.SetProgram(id(i), h.newPkg, h.new)
		}
		r := record(i)
		s.wazuh.Delete(r.Key(), false)
	}
	s.firstRead(version).stop()
	read(version, reads-1)
	for i := 0; i < len(hosts); i += 2 {
		update(i)
	}
	read(version, reads/2)
	t.Logf("%d wait at the update", len(s.stored()["triage_pending"]))
	for i := 1; i < len(hosts); i += 2 {
		update(i)
	}
	state := func(i int) string {
		r, has := record(i), s.stored()
		for _, c := range has["triage_changes"] {
			if c["cve"] == r.CVE && c["host"] == r.Agent+"@"+r.Name && c["kind"] != "reopened" {
				return "fixed"
			}
		}
		if has["triage_pending"][r.CVE+" "+r.Agent+"@"+r.Name] == nil {
			return "gone"
		}
		return "open"
	}
	for n := range 3 {
		read(this, reads)
		for i, h := range hosts {
			got := state(i)
			t.Logf("%d days after the update, both kernels are there and the old one runs, %s: %s", 2*reads*(n+1), h.name, got)
			if got != "open" {
				t.Errorf("%s is %s although the kernel with the flaw is installed and runs", h.name, got)
			}
		}
	}
	for i, h := range hosts {
		runs(i, h.runsNew)
		if h.newPkg == h.pkg {
			s.wazuh.SetProgram(id(i), h.pkg, h.new)
		} else {
			s.wazuh.SetProgram(id(i), h.pkg, "")
		}
	}
	read(this, 2*reads)
	for i, h := range hosts {
		got := state(i)
		t.Logf("restarted, and the old kernel is removed, %s: %s", h.name, got)
		if got != "fixed" {
			t.Errorf("%s is %s although only the repaired kernel is there and runs", h.name, got)
		}
	}
}
