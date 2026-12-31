package server

import (
	"testing"
	"testing/synctest"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// Wazuh writes a host anew: all of its findings are gone, then two are back, and hours later the others. They are open all
// the time, and nothing is fixed.
func TestAHostThatIsWrittenAnew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.x.SetProgram("001", "p", "1")
		rounds := func(n int, what string) {
			t.Helper()
			for range n {
				ok(t, u.round())
				inv, open := u.fresh().Inv, 0
				for i := range inv.CVEs {
					if inv.Finding(i, inv.Host("001@pc-001")) >= 0 {
						open++
					}
				}
				if open != 5 || u.fixed() != 0 {
					t.Fatalf("%s: %d of 5 are open, %d count as fixed", what, open, u.fixed())
				}
			}
		}
		rounds(8, "before")
		var all []wazuhtest.Record
		for i := range 5 {
			all = append(all, u.record("001", i))
			u.x.Delete(all[i].Key(), false)
		}
		rounds(3, "all are gone")
		u.x.Write(all[0], false)
		u.x.Write(all[1], false)
		rounds(6*4, "two are back")
		for _, r := range all[2:] {
			u.x.Write(r, false)
		}
		rounds(3*24*4, "all are back")
	})
}
