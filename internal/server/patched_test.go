package server

import (
	"fmt"
	"testing"
	"time"
)

// Wazuh loses two findings although their programs are there. Then one is updated, and that is a proof at the next look,
// however long the time to confirm is. The package of the
// other one is replaced by the next one, with another version in its name, and that needs its time. No page says that a program is
// installed that is not.
func TestAnUpdateThatIsSeenNeedsNoTime(t *testing.T) {
	for hours, days := range map[string]int{"24": 1, "720": 30} {
		x := &installers{system: "Ubuntu 22.04.5 LTS", findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}, {"CVE-2026-1", "Tool A", "7.0"}, {"CVE-2026-2", "tool-b-7.0.0", "7.0"}}},
			programs: map[string]map[string][]string{"1": {"stays": {"1"}, "Tool A": {"7.0"}, "tool-b-7.0.0": {"7.0"}}}}
		s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": hours}), ":memory:", "a")
		s.scanner = x
		n := 0
		read := func() {
			n++
			s.programs = map[string]time.Time{} // six hours later
			readNow(t, s, fmt.Sprint(n))
		}
		later := func(d time.Duration) {
			all, err := s.db.Pending(t.Context())
			ok(t, err)
			for i := range all {
				p := &all[i]
				if p.Since = p.Since.Add(-d); !p.Kept.IsZero() {
					p.Kept = p.Kept.Add(-d)
				}
				if p.Away > 0 {
					p.Away, p.AwaySeen = p.Away-int64(d/time.Second), p.AwaySeen-int64(d/time.Second)
				}
			}
			ok(t, s.db.AddPending(t.Context(), all))
		}
		open := func(what, want string) {
			t.Helper()
			w, got := s.fresh(), ""
			for _, cve := range []string{"CVE-2026-1", "CVE-2026-2"} {
				if i := w.Inv.CVE(cve); i >= 0 && w.Inv.Finding(i, w.Inv.Host("1@pc1")) >= 0 {
					got += cve + " "
				}
				if p := w.Inv.Waits(cve, "1@pc1"); p != nil && p.Program != "" && len(x.programs["1"][p.Program]) == 0 {
					t.Errorf("%s hours, %s: the page says that %s %s is installed", hours, what, p.Program, p.Version)
				}
			}
			equal(t, hours+" hours, "+what, got, want)
		}
		read()
		x.findings["1"] = x.findings["1"][:1]
		read()
		read()
		open("lost", "CVE-2026-1 CVE-2026-2 ")
		x.programs["1"]["Tool A"] = []string{"9.0"}
		delete(x.programs["1"], "tool-b-7.0.0")
		x.programs["1"]["tool-b-9.0.0"] = []string{"9.0"} // the next one took its place
		read()
		open("the next look", "CVE-2026-2 ")
		for range 4*days - 2 {
			later(6 * time.Hour)
			read()
		}
		open("not long enough yet", "CVE-2026-2 ")
		for range 4 {
			later(6 * time.Hour)
			read()
		}
		open("long enough", "")
	}
}
