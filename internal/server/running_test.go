package server

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// An update installs the repaired kernel, and Wazuh does not report the flaw any more. The host runs the old one until it
// is started again: only then it counts as fixed. An agent that does not say what runs gets a true word, and not "fixed".
func TestAKernelIsFixedAfterTheRestart(t *testing.T) {
	const old = "Linux |red |5.14.0-687.65.1.el9_8.x86_64 |#1 SMP |x86_64"
	const leaves = "unreported kernel-not-seen"
	for what, c := range map[string]struct {
		before, after, want, end string
		listed                   string // a CVE that is known to be exploited; empty: there is no list, so each could be
	}{
		"it says what runs": {old, strings.Replace(old, "687.65.1.el9_8", "741.29.1.el9_9", 1), "open", "fixed ", "CVE-2020-0001"},
		"it says nothing":   {"", "", leaves, leaves, "CVE-2020-0001"},
		"it says nothing, and nobody knows what is exploited": {"", "", "open", "open", ""},
		"it says nothing, and this one is exploited":          {"", "", "open", "open", "CVE-2026-500"},
		"not started for long":                                {old, old, "open", "open", "CVE-2020-0001"},
	} {
		t.Run(what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUpgraded(t)
				defer u.db.Close()
				if c.listed != "" {
					exploit(u.Server, c.listed)
				}
				u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
				admin := &person{t: t}
				agent := func(uname string) {
					u.x.SetAgent(wazuhtest.Agent{ID: "020", Name: "red", OS: "Red Hat Enterprise Linux 9.8 (Plow)", Status: "active", Uname: uname})
				}
				agent(c.before)
				r := wazuhtest.Record{Agent: "020", Name: "red", OS: "Red Hat Enterprise Linux 9.8 (Plow)", Package: "kernel-core", Condition: "Package less than 0:5.14.0-741.29.1.el9_9", CVE: "CVE-2026-500", Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}
				u.x.Write(r, false)
				u.x.Write(wazuhtest.Record{Agent: "020", Name: "red", OS: r.OS, Package: "other", CVE: "CVE-2026-501", Severity: "High", Score: 7, Detected: r.Detected}, false)
				u.x.SetProgram("020", "kernel-core", "5.14.0-687.65.1.el9_8")
				u.x.SetProgram("020", "other", "1")
				hours := func(n int) {
					for range 4 * n {
						ok(t, u.round())
					}
				}
				state := func() string {
					rows, err := u.db.HistoryOfHost(t.Context(), "020@red", 10)
					ok(t, err)
					for _, x := range rows {
						if x.CVE == r.CVE {
							return x.Kind + " " + x.Why
						}
					}
					for _, x := range admin.v1(u.Server, "GET /hosts/020@red", nil, 200)["cves"].([]any) {
						if x := x.(map[string]any); x["id"] == r.CVE {
							return "open"
						}
					}
					return "nowhere"
				}
				hours(3)
				u.x.Delete(r.Key(), false)
				u.x.SetProgram("020", "kernel-core", "5.14.0-741.29.1.el9_9")
				hours(24 * 5)
				equal(t, "installed", state(), c.want)
				if c.before == old && c.want == "open" {
					for _, x := range admin.v1(u.Server, "GET /hosts/020@red", nil, 200)["cves"].([]any) {
						if x := x.(map[string]any); x["id"] == r.CVE && fmt.Sprint(x["lost"].(map[string]any)["runs"]) != "true" {
							t.Error("the page does not say that the old one still runs:", x["lost"])
						}
					}
				}
				agent(c.after)
				hours(24 * 40)
				equal(t, "later", state(), c.end)
			})
		})
	}
}

// As measured on Ubuntu 24.04 with Wazuh 4.14.12: each installed kernel has findings of its own, more than 12,000 of an old
// one, and a CVE in two kernels is there twice. When somebody removes the old one, what only that one had is fixed, and
// what the kernel that runs has stays open with its first day.
func TestAnOldKernelIsRemoved(t *testing.T) {
	const old, now, all, both = "linux-image-6.8.0-31-generic", "linux-image-6.8.0-151-generic", 1214, 229
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		u.x.SetAgent(wazuhtest.Agent{ID: "020", Name: "ubu", OS: "Ubuntu 24.04.1 LTS", Status: "active", Uname: "Linux |ubu |6.8.0-151-generic |#151-Ubuntu SMP PREEMPT_DYNAMIC Wed Nov 11 01:28:36 UTC 2026 |x86_64"})
		record := func(i int, pkg string) wazuhtest.Record {
			limit := "6.8.0-100.100"
			if i < both {
				limit = "6.8.0-200.200"
			}
			return wazuhtest.Record{Agent: "020", Name: "ubu", OS: "Ubuntu 24.04.1 LTS", Package: pkg, Condition: "Package less than " + limit, CVE: fmt.Sprint("CVE-2027-", 10000+i), Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}
		}
		var gone []wazuhtest.Record
		for i := range all {
			r := record(i, old)
			u.x.Write(r, false)
			gone = append(gone, r)
			if i < both {
				u.x.Write(record(i, now), false)
			}
		}
		u.x.SetProgram("020", old, "6.8.0-31.31")
		u.x.SetProgram("020", now, "6.8.0-151.151")
		for i := range 40 {
			u.x.SetProgram("020", fmt.Sprint("tool", string(rune('a'+i%26)), string(rune('a'+i/26))), "1")
		}
		hours := func(n int) {
			for range 4 * n {
				ok(t, u.round())
			}
		}
		on := func() (n int) {
			inv := u.fresh().Inv
			for _, host := range inv.On {
				if inv.Hosts[host].ID == "020@ubu" {
					n++
				}
			}
			return n
		}
		hours(3)
		equal(t, "both are installed", []int{on(), u.fixed()}, fmt.Sprint([]int{all, 0}))
		seen := func() int {
			inv := u.fresh().Inv
			return int(inv.Seen[inv.Finding(inv.CVE("CVE-2027-10000"), inv.Host("020@ubu"))])
		}
		day := seen()

		for _, r := range gone {
			u.x.Delete(r.Key(), false)
		}
		u.x.SetProgram("020", old, "")
		hours(24 * 4)
		equal(t, "the old one is removed", []int{on(), u.fixed(), seen()}, fmt.Sprint([]int{both, all - both, day}))
	})
}
