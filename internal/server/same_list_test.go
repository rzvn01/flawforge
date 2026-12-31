package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Every day, without an update: Wazuh loses a finding, its program is still there, so it is kept open. Somebody marks it as
// fixed or gone, and the list of programs shows the same at each of the next looks.
func TestMarkedAlthoughNothingHasChanged(t *testing.T) {
	const cve = "CVE-2026-1"
	for _, hours := range []string{"24", "720"} {
		for _, said := range []triage.State{"Fixed", triage.Checked} {
			t.Run(hours+" "+string(said), func(t *testing.T) {
				x := &installers{findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}, {cve, "Tool A", "7.0"}}}, programs: map[string]map[string][]string{"1": {"Tool A": {"7.0"}}}}
				s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": hours}), ":memory:", "a")
				s.scanner = x
				n := 0
				look := func() {
					t.Helper()
					n++
					s.programs = map[string]time.Time{}
					readNow(t, s, fmt.Sprint(n))
				}
				look()
				x.findings["1"] = x.findings["1"][:1]
				look()
				// Two days later.
				all, err := s.db.Pending(t.Context())
				ok(t, err)
				for i := range all {
					all[i].Since, all[i].Noted = time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)
				}
				ok(t, s.db.AddPending(t.Context(), all))
				look()
				look()

				me := &person{t: t}
				list := object{"list": "", "owner": "g-ot", "revision": len(s.db.Events())}
				what := me.v1(s, "POST /decisions/unreported/preview", list, 200)
				if what["stillThere"] != 1.0 || what["such"] != "Tool A 7.0" {
					t.Errorf("the preview: %v", what)
				}
				if said == triage.Checked {
					me.v1(s, "POST /decisions/unreported", list, 201)
				} else {
					me.v1(s, "POST /hosts/1@pc1/decisions", object{"revision": len(s.db.Events()), "cves": []string{cve}, "state": "fixed", "owner": "g-ot"}, 201)
				}
				state := func(later time.Duration) string {
					now := s.fresh()
					i := now.Inv.CVE(cve)
					sum := triage.Summarize(now.Inv, now.Events, triage.Options{Now: time.Now().Add(later), VerifyAfter: 7 * 24 * time.Hour})
					if e := sum.Applied[i][now.Inv.Finding(i, now.Inv.Host("1@pc1"))-int(now.Inv.First[i])]; e != nil {
						return string(e.State)
					}
					return "open"
				}
				if got := state(0); got != string(said) {
					t.Error("right after it:", got)
				}
				for k := range 3 {
					time.Sleep(5 * time.Millisecond) // the clock of a decision has milliseconds
					look()
					if got := state(8 * 24 * time.Hour); got != "open" {
						t.Errorf("look %d after it: %s", k+1, got)
					}
					if said == triage.Checked {
						if got := state(0); got != "open" {
							t.Errorf("look %d after it, at once: %s", k+1, got)
						}
					}
				}
			})
		}
	}
}
