package server

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// Wazuh writes the list of a new host for some hours. The new versions of a kernel and of a package of Python are there
// first, and the old ones that stay beside them come last. No setting may make a fix of that.
//
// This guards the whole way and does not prove the rule: Wazuh is asked about the loss only hours later here, so nothing
// closed before the rule either. TestANewListNeedsSomeHours in scan proves it.
func TestAListThatIsStillWritten(t *testing.T) {
	defer func(d time.Duration) { scan.NewFor = d }(scan.NewFor)
	scan.NewFor = 6 * time.Hour
	pauses := []int{5, 1, 1, 1}
	for _, hours := range []int{0, 1, 24} {
		t.Run(fmt.Sprint(hours), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUpgraded(t)
				defer u.db.Close()
				u.cfg.FixConfirm = time.Duration(hours) * time.Hour
				w := u.scanner.(*scan.Wazuh)
				w.Memory, w.Pace.Confirm = &programMemory{s: u.Server}, u.cfg.FixConfirm
				rounds := func(n int) {
					t.Helper()
					for range n {
						ok(t, u.round())
					}
				}
				u.x.Types = map[string]string{"requests": "pypi", "kernel": "rpm"}
				u.x.SetProgram("001", "p", "1")
				rounds(96)
				const release = "4.18.0-600.el8.x86_64"
				u.x.SetAgent(wazuhtest.Agent{ID: "011", Name: "pc-011", OS: "Rocky Linux 8.10 (Green Obsidian)", Status: "active", Uname: "Linux |pc-011 |" + release + " |#1 SMP |x86_64"})
				var found []wazuhtest.Record
				for i, name := range []string{"kernel", "requests"} {
					x := u.record("011", 50+i)
					x.OS, x.Package, x.Version, x.Condition = "Rocky Linux 8.10 (Green Obsidian)", name, "4.18.0-500.el8", "Package less than 4.18.0-600.el8"
					if name == "requests" {
						x.Type, x.Version, x.Condition = "pypi", "2.0.0", "Package less than 2.31.0"
					}
					u.x.Write(x, false)
					found = append(found, x)
				}
				for i := range 20 { // these stay: a host that loses all is held anyway
					x := u.record("011", 100+i)
					x.OS, x.Package = "Rocky Linux 8.10 (Green Obsidian)", "other-0-00"
					u.x.Write(x, false)
				}
				rounds(1)
				u.x.SetProgram("011", "kernel", "4.18.0-600.el8")
				u.x.SetProgram("011", "requests", "2.31.0")
				for quarter := range 4 {
					for i := range 50 {
						u.x.SetProgram("011", fmt.Sprintf("other-%d-%02d", quarter, i), "1")
					}
					rounds(pauses[quarter])
					if quarter == 0 {
						for _, x := range found {
							u.x.Delete(x.Key(), false)
						}
						rounds(14) // the first part stays as it is for some hours, and in that time Wazuh is asked
					}
				}
				u.x.SetProgram("011", "kernel", "4.18.0-600.el8\n4.18.0-500.el8")
				u.x.SetProgram("011", "requests", "2.31.0\n2.0.0")
				rounds(3 * 96)
				equal(t, "fixed", u.fixed(), 0)
				u.x.SetProgram("011", "kernel", "4.18.0-600.el8")
				u.x.SetProgram("011", "requests", "2.31.0")
				rounds(4 * 96)
				equal(t, "fixed when only the new ones are left", u.fixed(), 2)
			})
		})
	}
}
