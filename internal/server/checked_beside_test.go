package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// Two packages of one source have a CVE, and only one of them has a limit. On a host both are updated, but Wazuh had only the record of one
// of them. Another host still has the other package, so nobody can tell whether its new version has the flaw. A person who
// has looked closes the finding, and it stays closed after complete reads and later rounds.
func TestAPersonClosesWhatNobodyCanJudge(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		exploit(u.Server, "CVE-2020-0001")
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		me := &person{t: t}
		const os, cve, old, repaired = "Red Hat Enterprise Linux 9.8 (Plow)", "CVE-2026-500", "4.21.3-14.el9", "4.21.3-20.el9"
		record := func(agent, name, pkg, id string) wazuhtest.Record {
			limit := "Package default status"
			if pkg == "samba-common" {
				limit = "Package less than 4.21.3-18.el9"
			}
			return wazuhtest.Record{Agent: agent, Name: name, OS: os, Package: pkg, Version: old, Condition: limit, CVE: id, Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}
		}
		for _, h := range [][2]string{{"020", "red"}, {"021", "blue"}} {
			u.x.SetAgent(wazuhtest.Agent{ID: h[0], Name: h[1], OS: os, Status: "active"})
			for _, pkg := range []string{"samba-common", "samba-common-libs"} {
				u.x.SetProgram(h[0], pkg, old)
			}
			u.x.SetProgram(h[0], "other", "1")
			u.x.Write(record(h[0], h[1], "other", "CVE-2026-501"), false)
		}
		mine := record("020", "red", "samba-common", cve)
		u.x.Write(mine, false)
		u.x.Write(record("021", "blue", "samba-common", cve), false)
		u.x.Write(record("021", "blue", "samba-common-libs", cve), false)
		hours := func(n int) {
			t.Helper()
			for range 4 * n {
				ok(t, u.round())
			}
		}
		state := func() (out string) {
			t.Helper()
			for _, x := range me.v1(u.Server, "GET /vulnerabilities/"+cve, nil, 200)["hosts"].([]any) {
				if x := x.(map[string]any); x["id"] == "020@red" {
					return fmt.Sprint(x["state"])
				}
			}
			return "nowhere"
		}
		fixes := func() (n int) {
			rows, err := u.db.HistoryOfHost(t.Context(), "020@red", 20)
			ok(t, err)
			for _, x := range rows {
				if x.CVE == cve {
					t.Logf("history: %s %s", x.Kind, x.Why)
					n++
				}
			}
			return n
		}
		full := func() string { return fmt.Sprint(u.fresh().Inv.Watch.Full) }
		hours(3)
		u.x.Delete(mine.Key(), false)
		u.x.SetProgram("020", "samba-common", repaired)
		u.x.SetProgram("020", "samba-common-libs", repaired)
		for day := 1; day <= 5; day++ {
			hours(24)
			if got := state(); got == "nowhere" {
				waits, err := u.db.Pending(t.Context())
				ok(t, err)
				t.Fatalf("day %d: it is gone, %d rows of history, %+v", day, fixes(), waits)
			}
		}
		equal(t, "after 5 days", state(), "needs-review")
		for _, x := range me.v1(u.Server, "GET /hosts/020@red", nil, 200)["cves"].([]any) {
			if x := x.(map[string]any); x["id"] == cve {
				t.Logf("the page has: %v", x["lost"])
			}
		}
		equal(t, "waiting for a person", me.v1(u.Server, "GET /summary", nil, 200)["unreported"], 1)

		check := object{"list": "state=open", "owner": "g-ot", "reason": "Both packages are updated", "revision": len(u.db.Events())}
		seen := me.v1(u.Server, "POST /decisions/unreported/preview", check, 200)
		equal(t, "CVEs of the preview", seen["cves"], 1)
		check["fingerprint"] = seen["fingerprint"]
		me.v1(u.Server, "POST /decisions/unreported", check, 201)
		equal(t, "checked", state(), "no-longer-reported")
		before, reads := full(), 0
		for day := 1; day <= 14; day++ {
			hours(24)
			if now := full(); now != before {
				before = now
				reads++
			}
			if got := state(); got != "no-longer-reported" && got != "nowhere" {
				t.Fatalf("day %d after the check, %d complete reads: %s", day, reads, got)
			}
			if n := me.v1(u.Server, "GET /summary", nil, 200)["unreported"]; fmt.Sprint(n) != "0" {
				t.Fatalf("day %d after the check: %v are open and not reported", day, n)
			}
		}
		t.Logf("%d complete reads after the check, state %s, %d rows of history", reads, state(), fixes())
		if reads < 2 {
			t.Error("too few complete reads")
		}
		// Wazuh reports it again: then it has to be open.
		u.x.Write(mine, false)
		hours(3)
		equal(t, "reported again", state(), "needs-review")
	})
}
