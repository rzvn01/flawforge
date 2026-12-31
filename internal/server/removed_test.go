package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Most tests here run in the time that passes.
func init() { triage.AwayFor, scan.NewFor = 0, 0 }

// Fixes are confirmed at once on this site. An update counts at once then. That a program is missing never does, however long
// it lasts, because Wazuh can lose a part of a list. No page calls it fixed, and a person closes all of them in one step.
func TestARemovedProgramWaitsForAPerson(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.cfg.FixConfirm = 0
		u.scanner.(*scan.Wazuh).Pace.Confirm = 0
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		for a := range 10 {
			id := fmt.Sprintf("%03d", a+1)
			u.x.SetProgram(id, "p", "1")
			for i := range 20 {
				u.x.SetProgram(id, fmt.Sprintf("other-%02d", i), "1")
			}
		}
		hours := func(n int) {
			for range 4 * n {
				ok(t, u.round())
			}
		}
		fixed := func(what string, want ...string) {
			t.Helper()
			rows, err := u.db.ChangesOfCVE(t.Context(), "CVE-2026-1", 20)
			ok(t, err)
			got := []string{}
			for _, c := range rows {
				got = append(got, c.Host)
			}
			equal(t, what, fmt.Sprint(got), fmt.Sprint(want))
		}
		hours(30)
		for _, id := range []string{"001", "002"} {
			u.x.Delete((&wazuhtest.Record{Agent: id, Package: "p", CVE: "CVE-2026-1"}).Key(), false)
		}
		u.x.SetProgram("001", "p", "9")
		u.x.Delete((&wazuhtest.Record{Agent: "002", Package: "p", CVE: "CVE-2026-2"}).Key(), false) // one more in the same program
		u.x.SetProgram("002", "p", "")
		hours(8)
		fixed("the update", "001@pc-001")
		hours(20 * 24)
		fixed("weeks later", "001@pc-001")
		me := &person{t: t}
		const list = "GET /vulnerabilities?state=open&unreported=true&why=only-while-signed-in"
		equal(t, "fixed in the report", me.v1(u.Server, "GET /comparison", nil, 200)["fixes"].(map[string]any)["fixed"], 1)
		equal(t, "the list", me.v1(u.Server, list, nil, 200)["total"], 2)
		equal(t, "the number on the pages", me.v1(u.Server, "GET /summary", nil, 200)["unlisted"], 2)
		equal(t, "fixed on the pages", me.v1(u.Server, "GET /summary", nil, 200)["fixed30"], 1)
		check := object{"list": "state=open&unreported=true&why=only-while-signed-in", "owner": "g-ot", "reason": "They were removed", "revision": len(u.db.Events())}
		check["fingerprint"] = me.v1(u.Server, "POST /decisions/unreported/preview", check, 200)["fingerprint"]
		me.v1(u.Server, "POST /decisions/unreported", check, 201)
		for range 2 {
			equal(t, "left to do", me.v1(u.Server, "GET /summary", nil, 200)["unlisted"], 0)
			equal(t, "checked, and not fixed", []any{me.v1(u.Server, "GET /summary", nil, 200)["fixed30"], u.fixed()}, "[1 1]")
			hours(3 * 24)
		}
	})
}

// However seldom FlawForge looks at Wazuh, a list becomes certain, and a package that made room for the next one, with
// another version in its name, is a repair in the end.
func TestAReplacedPackageWithEveryInterval(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	for _, minutes := range []int{0, 15, 360, 480, 720, 1440} {
		synctest.Test(t, func(t *testing.T) {
			u := newUpgraded(t)
			defer u.db.Close()
			u.cfg.Listen = time.Duration(minutes) * time.Minute
			u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
			for a := range 10 {
				id := fmt.Sprintf("%03d", a+1)
				u.x.SetProgram(id, "p", "1")
				for i := range 20 {
					u.x.SetProgram(id, fmt.Sprintf("other-%02d", i), "1")
				}
			}
			look := func() {
				t.Helper()
				time.Sleep(u.pause() - 15*time.Minute) // the round takes the rest
				ok(t, u.round())
			}
			// The package of the second host has its version in its name.
			old := func(i int) wazuhtest.Record {
				r := u.record("002", 10+i)
				r.Package, r.Version, r.Condition = "linux-tools-6.8.0-31", "6.8.0-31.31", "Package less than 6.8.0-40.40"
				return r
			}
			u.x.SetProgram("002", "linux-tools-6.8.0-31", "6.8.0-31.31")
			for i := range 5 {
				u.x.Write(old(i), false)
			}
			for began := time.Now(); time.Since(began) < 5*24*time.Hour; {
				look()
			}
			for i := range 5 {
				r := old(i)
				u.x.Delete(r.Key(), false)
			}
			u.x.SetProgram("002", "linux-tools-6.8.0-31", "")
			u.x.SetProgram("002", "linux-tools-6.8.0-45", "6.8.0-45.45")
			began := time.Now()
			for u.fixed() < 5 && time.Since(began) < 30*24*time.Hour {
				look()
			}
			took := time.Since(began).Hours() / 24
			if t.Logf("LISTEN_MINUTES=%d: after %.1f days", minutes, took); took > 7 {
				t.Errorf("LISTEN_MINUTES=%d: %d are fixed after %.1f days", minutes, u.fixed(), took)
			}
		})
	}
}
