package server

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// later moves everything that waits into the past.
func later(t *testing.T, s *Server, d time.Duration) {
	t.Helper()
	all, err := s.db.Pending(t.Context())
	ok(t, err)
	for i := range all {
		p := &all[i]
		p.Since = p.Since.Add(-d)
		if !p.Kept.IsZero() {
			p.Kept = p.Kept.Add(-d)
		}
		if p.Away > 0 {
			p.Away, p.AwaySeen = p.Away-int64(d/time.Second), p.AwaySeen-int64(d/time.Second)
		}
	}
	ok(t, s.db.AddPending(t.Context(), all))
}

// During a long upgrade, the program of a finding is missing for some hours, for Wazuh and in the report of another scanner.
// That report is not a second proof, however late it was made.
func TestAReportDuringAnUpgrade(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	const cve = "CVE-2026-1"
	x := &installers{system: "Ubuntu 22.04.5 LTS", findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}, {cve, "openssl", "7.0"}}}, programs: map[string]map[string][]string{"1": {"openssl": {"7.0"}}}}
	s, n := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "24"}), ":memory:", "a"), 0
	s.scanner = x
	read := func() {
		t.Helper()
		n++
		s.programs = map[string]time.Time{}
		readNow(t, s, fmt.Sprint(n))
	}
	open := func(when string) {
		t.Helper()
		inv := s.fresh().Inv
		if k := inv.CVE(cve); k < 0 || inv.Finding(k, inv.Host("1@pc1")) < 0 || s.fixes(t, cve) > 0 {
			t.Fatalf("%s: not open any more", when)
		}
	}
	read()
	hand(t, s, "trivy", "host", "pc1", finding(cve, "High", "7.0", "9.0"))
	x.findings["1"], x.programs["1"] = x.findings["1"][:1], map[string][]string{}
	read()
	read()
	open("the upgrade has begun")
	for hours := range 5 {
		later(t, s, time.Hour)
		hand(t, s, "trivy", "host", "pc1")
		read()
		open(fmt.Sprint("a report after hours: ", hours+1))
		hand(t, s, "trivy", "host", "pc1", finding(cve, "High", "7.0", "9.0"))
	}
	hand(t, s, "trivy", "host", "pc1")
	x.programs["1"] = map[string][]string{"openssl": {"7.0"}}
	read()
	open("the upgrade was taken back")
	x.programs["1"] = map[string][]string{"openssl": {"9.0"}}
	read()
	equal(t, "repaired", s.fixes(t, cve), 1)
}

// A finding is open because its program is still installed, and its time to confirm is not over. An update that
// is seen closes it at the next look, a missing program only when that time is over. Until then no page says that the
// program is still installed.
func TestShownThenPatched(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	type list = map[string][]string
	const tool, kernel = "Tool A", "kernel-core"
	cases := []struct {
		name, pkg  string
		first, now list
		closes     bool   // at the next look
		says       string // afterwards, while it is open
		over       bool   // closes when the time is over
	}{
		{"updated", tool, list{tool: {"7.0"}}, list{tool: {"9.0"}}, true, "", true},
		{"updated, but not far enough", tool, list{tool: {"7.0"}}, list{tool: {"8.0.1"}}, false, "Tool A 8.0.1 true", false},
		{"both versions for a moment", tool, list{tool: {"7.0"}}, list{tool: {"7.0", "9.0"}}, false, "Tool A 7.0 true", false},
		{"a higher version that nobody can compare", tool, list{tool: {"7.0"}}, list{tool: {"build 900"}}, false, "", false},
		{"no version at all", tool, list{tool: {"7.0"}}, list{tool: {"n/a"}}, false, "Tool A n/a false", false},
		{"removed", tool, list{tool: {"7.0"}}, list{}, false, "  false", false},          // on Windows, where its user is perhaps not signed in
		{"removed on Linux", tool, list{tool: {"7.0"}}, list{}, false, "  false", false}, // or Wazuh has lost a part of the list,
		{"another name with the update", "Tool 8.0.21 (x64)", list{"Tool 8.0.21 (x64)": {"7.0"}}, list{"Tool 8.0.27 (x64)": {"9.0"}}, false, "  false", true},
		{"other capitals", tool, list{tool: {"7.0"}}, list{"TOOL A": {"7.0"}}, false, "Tool A 7.0 true", false},
		{"a part of the list, with the program", tool, list{tool: {"7.0"}}, list{tool: {"9.0"}, triage.PartOfList: {}}, true, "", true},
		{"a part of the list, without it", tool, list{tool: {"7.0"}}, list{triage.PartOfList: {}}, false, "  false", false},
		{"a new kernel beside the old one", kernel, list{kernel: {"7.0"}}, list{kernel: {"7.0", "9.0"}}, false, "kernel-core 7.0 true", false},
		{"only the new kernel", kernel, list{kernel: {"7.0", "9.0"}}, list{kernel: {"9.0"}}, false, " 7.0 false", true},
	}
	for _, hours := range []int{720, 24} {
		for _, c := range cases {
			t.Run(fmt.Sprint(hours, " ", c.name), func(t *testing.T) {
				const cve = "CVE-2026-1"
				x := &installers{findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}, {cve, c.pkg, "7.0"}}}, programs: map[string]map[string][]string{"1": c.first}}
				if strings.HasSuffix(c.name, "Linux") {
					x.system = "Ubuntu 22.04.5 LTS"
				}
				file := filepath.Join(t.TempDir(), "a.db")
				var on []*Server
				for range 2 {
					s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": fmt.Sprint(hours)}), file, "a")
					s.scanner = x
					on = append(on, s)
				}
				n := 0
				read := func() {
					t.Helper()
					s, other := on[n%2], on[(n+1)%2]
					n++
					s.programs = map[string]time.Time{}
					readNow(t, s, fmt.Sprint(n))
					plain := s.inventory.Inventory.Base()
					ok(t, other.syncReports(t.Context()))
					ok(t, other.take(t.Context(), snapshotOf(plain, n), time.Now()))
				}
				is := func(when string, open bool, says string) {
					t.Helper()
					for i, s := range on {
						inv := s.fresh().Inv
						k := inv.CVE(cve)
						if there := k >= 0 && inv.Finding(k, inv.Host("1@pc1")) >= 0; there != open || (s.fixes(t, cve) == 1) == open {
							t.Fatalf("%s, replica %d: open is %v, with %d fixes", when, i, there, s.fixes(t, cve))
						}
						if p := inv.Waits(cve, "1@pc1"); p != nil && says != "" && p.Program != "" && !strings.HasPrefix(says, p.Program) {
							if got := fmt.Sprint(p.Program, " ", p.Version, " ", p.Sure); got != says {
								t.Errorf("%s, replica %d says %q and not %q", when, i, got, says)
							}
						}
					}
				}
				read()
				x.findings["1"] = x.findings["1"][:1]
				read()
				read()
				is("lost", true, fmt.Sprint(c.pkg, " 7.0 true"))
				x.programs["1"] = c.now
				read()
				is("the next look", !c.closes, c.says)
				if c.closes {
					rows, err := on[0].db.ChangesOfCVE(t.Context(), cve, 10)
					ok(t, err)
					if len(rows) != 1 || rows[0].Kind != "fixed" || rows[0].Day != today() {
						t.Errorf("%+v", rows)
					}
					read()
					is("later", false, "")
					return
				}
				for range (hours - 12) / 12 {
					later(t, on[0], 12*time.Hour)
				}
				read()
				is("before the time is over", true, c.says)
				if c.over && len(c.now[c.pkg]) == 0 { // seen again as it was: the text comes back
					x.programs["1"] = c.first
					read()
					is("there again", true, fmt.Sprint(c.pkg, " 7.0 true"))
					x.programs["1"] = c.now
					read()
					is("missing again", true, c.says)
				}
				for range 6 {
					later(t, on[0], 12*time.Hour)
					read()
				}
				is("the time is over", !c.over, c.says)
			})
		}
	}
}
