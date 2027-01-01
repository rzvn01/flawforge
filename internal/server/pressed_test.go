package server

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A host gets two updates, one some hours after the other. The second one comes sooner than six hours after the last read
// of the host and of its programs. With Sync, both count soon, at each of two servers. Without, the second has to wait.
func TestSyncReadsAHostThatWasJustRead(t *testing.T) {
	quietly(t)
	tools := map[string]string{"1": "editor", "2": "browser"} // a number in a name would be a version
	for _, c := range []struct {
		server        int
		pressed, want bool
	}{{0, false, false}, {0, true, true}, {1, false, false}, {1, true, true}} {
		t.Run(fmt.Sprintf("server %d, pressed %v", c.server+1, c.pressed), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := newDuo(t, 24*time.Hour)
				defer d.db.Close()
				fill(d.x, "pc-")
				fill(d.y, "other-machine-")
				w, host := d.x, "101@pc-101"
				if c.server == 1 {
					w, host = d.y, triage.OnServer(secondKey, "101@other-machine-101")
				}
				_, name, _ := strings.Cut(host, "@")
				for _, n := range []string{"1", "2"} {
					w.SetProgram("101", tools[n], "1")
					w.Write(flaw("101", name, "CVE-2026-80"+n, tools[n]), false)
				}
				update := func(n string) {
					w.SetProgram("101", tools[n], "9")
					r := flaw("101", name, "CVE-2026-80"+n, tools[n])
					w.Delete(r.Key(), false)
				}
				open := func(n string) bool { _, there := d.open()["CVE-2026-80"+n+" "+host]; return there }
				d.rounds(4 * 12) // the lists of programs count after some hours
				update("1")
				d.rounds(4)
				equal(t, "the first is open", open("1"), false)
				equal(t, "the second is open", open("2"), true)
				update("2")
				d.rounds(1) // seen, but the host is not at rest yet
				if c.pressed {
					d.pressed = true
					d.links.all[0].pressed.Store(true)
				}
				d.rounds(1)
				d.links.all[0].pressed.Store(false) // as fetchDue does
				equal(t, "the press is over", d.pressed, false)
				d.rounds(2)
				equal(t, "repaired after three looks", !open("2"), c.want)
				d.rounds(4 * 7)
				equal(t, "open after seven hours", open("2"), false)
			})
		})
	}
}

// A press is not lost when Wazuh does not answer.
func TestSyncCountsUntilWazuhAnswers(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		fill(d.x, "pc-")
		ok(t, d.readX())
		d.x.Before = func(string) int { return 500 }
		d.pressed = true
		if d.readX() == nil {
			t.Fatal("no error")
		}
		equal(t, "still pressed", d.pressed, true)
		d.x.Before = nil
		time.Sleep(time.Hour)
		ok(t, d.readX())
		equal(t, "pressed after an answer", d.pressed, false)
	})
}
