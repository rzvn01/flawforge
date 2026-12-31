package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A High finding whose package is still there goes away, and the same CVE is reported as Medium for another package.
func TestAHighThatWaitsBesideAMedium(t *testing.T) {
	const cve, host = "CVE-2026-77", "001@pc-001"
	for name, c := range map[string]func(u *upgraded, high, medium wazuhtest.Record){
		"the medium one is new, days later": func(u *upgraded, high, medium wazuhtest.Record) {
			u.x.Delete(high.Key(), false)
			for range 2 * 96 {
				ok(u.T, u.round())
			}
			u.x.Write(medium, false)
		},
		"the medium one is new at the same time": func(u *upgraded, high, medium wazuhtest.Record) {
			u.x.Delete(high.Key(), false)
			u.x.Write(medium, false)
		},
		"both were there, all goes, only the medium one comes back": func(u *upgraded, high, medium wazuhtest.Record) {
			u.x.Write(medium, false)
			for range 8 {
				ok(u.T, u.round())
			}
			u.x.Delete(high.Key(), false)
			u.x.Delete(medium.Key(), false)
			for range 2 * 96 {
				ok(u.T, u.round())
			}
			u.x.Write(medium, false)
		},
		"both were there, the high one goes": func(u *upgraded, high, medium wazuhtest.Record) {
			u.x.Write(medium, false)
			for range 8 {
				ok(u.T, u.round())
			}
			u.x.Delete(high.Key(), false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUpgraded(t)
				defer u.db.Close()
				high := u.record("001", 77)
				high.Package = "p-high"
				medium := high
				medium.Package, medium.Severity, medium.Score = "p-medium", "Medium", 5
				u.x.SetProgram("001", "p-high", "1")
				u.x.SetProgram("001", "p-medium", "1")
				u.x.Write(high, false)
				for range 8 {
					ok(t, u.round())
				}
				shown := func() string {
					inv := u.now.Load().Inv
					if i := inv.CVE(cve); i >= 0 {
						if at := inv.Finding(i, inv.Host(host)); at >= 0 {
							return string(triage.Levels[inv.Code[at]>>7])
						}
					}
					return "nothing"
				}
				equal(t, "at first", shown(), "High")
				c(u, high, medium)
				var lower []string
				for n := range 8 * 96 {
					ok(t, u.round())
					if s := shown(); s != "High" && len(lower) == 0 {
						lower = append(lower, fmt.Sprintf("%s after %v", s, time.Duration(n+1)*15*time.Minute))
					}
				}
				if len(lower) > 0 {
					t.Errorf("the package with the High one is unchanged, but the page shows %s; fixed: %d", lower[0], u.fixed())
					return
				}
				// Now it is repaired. The other one is what is left, and nothing counts as fixed while the CVE is there.
				u.x.SetProgram("001", "p-high", "9")
				for range 8 * 96 {
					ok(t, u.round())
				}
				equal(t, "after the repair", []any{shown(), u.fixed()}, "[Medium 0]")
			})
		})
	}
}

// Somebody accepted the CVE while it was Medium, up to that severity. The High one of another package is not covered, also
// not while it only waits for the proof that this package was repaired.
func TestADecisionDoesNotCoverWhatWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const cve, host = "CVE-2026-77", "001@pc-001"
		u := newUpgraded(t)
		defer u.db.Close()
		high := u.record("001", 77)
		high.Package = "p-high"
		medium := high
		medium.Package, medium.Severity, medium.Score = "p-medium", "Medium", 5
		u.x.SetProgram("001", "p-high", "1")
		u.x.SetProgram("001", "p-medium", "1")
		rounds := func(n int) {
			for range n {
				ok(t, u.round())
			}
		}
		covered := func() bool {
			u.T.Helper()
			now := u.fresh()
			i := now.Inv.CVE(cve)
			applied := now.Sum.Applied[i]
			return applied != nil && applied[now.Inv.Finding(i, now.Inv.Host(host))-int(now.Inv.First[i])] != nil
		}
		u.x.Write(medium, false)
		rounds(8)
		me := &person{t: t}
		in := object{"cve": cve, "scope": "host", "value": host, "severity": "all", "state": "risk-accepted", "owner": "g-ot", "reason": "not reachable from outside", "expires": time.Now().AddDate(0, 6, 0).Format(time.DateOnly)}
		in["fingerprint"] = me.v1(u.Server, "POST /decisions/preview", in, 200)["fingerprint"]
		me.v1(u.Server, "POST /decisions", in, 201)
		equal(t, "the Medium one", covered(), true)
		u.x.Write(high, false)
		rounds(8)
		equal(t, "with a High one", covered(), false)
		u.x.Delete(high.Key(), false)
		for day := range 20 {
			rounds(96)
			if covered() {
				t.Fatalf("day %d: the High one waits, and the decision covers it", day)
			}
		}
		u.x.SetProgram("001", "p-high", "9")
		rounds(8 * 96)
		equal(t, "after the repair", covered(), true)
	})
}

// The High one waits, and then Wazuh loses the Medium one of the other package too. Both have to be repaired.
func TestTwoPackagesGoOneAfterTheOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const cve, host = "CVE-2026-77", "001@pc-001"
		u := newUpgraded(t)
		defer u.db.Close()
		high := u.record("001", 77)
		high.Package = "p-high"
		medium := high
		medium.Package, medium.Severity, medium.Score = "p-medium", "Medium", 5
		u.x.SetProgram("001", "p-high", "1")
		u.x.SetProgram("001", "p-medium", "1")
		u.x.Write(high, false)
		u.x.Write(medium, false)
		steps := func(what, want string, fixed int) {
			t.Helper()
			for range 8 * 96 {
				ok(t, u.round())
			}
			inv, got := u.fresh().Inv, "nothing"
			if i := inv.CVE(cve); i >= 0 {
				if at := inv.Finding(i, inv.Host(host)); at >= 0 {
					got = string(triage.Levels[inv.Code[at]>>7])
				}
			}
			equal(t, what, []any{got, u.fixed()}, fmt.Sprint([]any{want, fixed}))
		}
		steps("both are there", "High", 0)
		u.x.Delete(high.Key(), false)
		steps("the High one waits", "High", 0)
		u.x.Delete(medium.Key(), false)
		steps("both wait", "High", 0)
		u.x.SetProgram("001", "p-medium", "9")
		steps("the package of the Medium one is repaired", "High", 0)
		u.x.SetProgram("001", "p-high", "9")
		steps("both are repaired", "nothing", 1)
	})
}
