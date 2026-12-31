package server

import (
	"cmp"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Fixes of kernels were recorded without a proof, on a host that does not say which kernel runs. When they are checked they lose the
// word, as new ones never get it.
func TestKernelsThatNobodySeesLoseTheWord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		exploit(u.Server, "CVE-2026-502")
		const os, old, repaired = "Red Hat Enterprise Linux 9.8 (Plow)", "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"
		says := func(id, runs string) {
			uname := ""
			if runs != "" {
				uname = "Linux |red |" + runs + ".x86_64 |#1 SMP |x86_64"
			}
			u.x.SetAgent(wazuhtest.Agent{ID: id, Name: "red", OS: os, Status: "active", Uname: uname})
		}
		record := func(id, cve, pkg, version, limit string) {
			u.x.SetProgram(id, pkg, version)
			u.x.Write(wazuhtest.Record{Agent: id, Name: "red", OS: os, Package: pkg, Version: version, Condition: "Package less than " + limit, CVE: cve, Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}, false)
		}
		says("020", "")
		says("022", repaired)
		says("021", old) // it still has the flaws, so their limit is known
		for _, id := range []string{"020", "022"} {
			record(id, "CVE-2026-1", "other", "1", "9")
			u.x.SetProgram(id, "kernel-core", repaired)
			u.x.SetProgram(id, "curl", "7.76.1-31.el9")
		}
		for i := range 3 {
			record("021", fmt.Sprint("CVE-2026-50", i), "kernel-core", old, repaired)
		}
		record("021", "CVE-2026-504", "curl", "7.76.1-29.el9", "7.76.1-31.el9")
		fixed := func(cve, id, pkg string, severity int) {
			ok(t, u.db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly), []triage.Change{{CVE: cve, Host: id + "@red", Name: "red", Severity: severity, Days: 12, OnTime: 1, Pkg: pkg}}))
		}
		for _, id := range []string{"020", "022"} {
			fixed("CVE-2026-500", id, "kernel-core", 3)
			fixed("CVE-2026-501", id, "kernel-core", 4) // critical
			fixed("CVE-2026-502", id, "", 3)            // exploited
			fixed("CVE-2026-504", id, "curl", 4)        // no kernel
			// No host has these any more, so only the name of the package is left.
			fixed("CVE-2026-505", id, "kernel-core", 3)
			fixed("CVE-2026-506", id, "kernel-core", 4)
			fixed("CVE-2026-507", id, "curl", 4)
		}
		admin := &person{t: t}
		state := func(id string) (out []string) {
			rows, err := u.db.HistoryOfHost(t.Context(), id+"@red", 50)
			ok(t, err)
			cves := admin.v1(u.Server, "GET /hosts/"+id+"@red", nil, 200)["cves"].([]any)
			for _, i := range []int{0, 1, 2, 4, 5, 6, 7} {
				cve, is := fmt.Sprint("CVE-2026-50", i), ""
				for _, x := range rows {
					if x.CVE == cve {
						is += x.Kind + x.Why
					}
				}
				for _, x := range cves {
					if x := x.(map[string]any); x["id"] == cve {
						lost := x["lost"].(map[string]any)
						is += "open:" + fmt.Sprint(cmp.Or(lost["why"], lost["program"]))
					}
				}
				out = append(out, is)
			}
			return out
		}
		hours := func(n int) {
			for range 4 * n {
				ok(t, u.round())
			}
		}
		hours(30)
		want := "[unreportedkernel-not-seen open:kernel-not-seen open:kernel-not-seen fixed unreportedbefore-proof open:kernel-core " + repaired + " fixed]"
		equal(t, "it does not say what runs", state("020"), want)
		equal(t, "it says that the repaired one runs", state("022"), "[fixed fixed fixed fixed fixed fixed fixed]")
		hours(24 * 5)
		equal(t, "days later", state("020"), want)
		says("020", repaired)
		hours(24 * 3)
		equal(t, "then it says so", state("020"), "[unreportedkernel-not-seen fixed fixed fixed unreportedbefore-proof open:kernel-core "+repaired+" fixed]")
	})
}
