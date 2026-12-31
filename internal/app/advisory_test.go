package app

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Red Hat publishes the repair of hundreds of flaws in the kernel of release 9. Wazuh loses them on all hosts at once, and
// nobody has updated anything. Later the update removes the oldest of several kernels, as always, and adds a newer one, of
// which nobody says whether it is new enough.
func TestAnAdvisoryForTheKernelOfRedHat9(t *testing.T) {
	const hosts = 4
	flaws := slices.Max(testrace.Some(1, 10, 150))
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	installed9 := []string{"5.14.0-687.42.1.el9_8", "5.14.0-687.54.1.el9_8", "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"}
	begin := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	fleet := func(at time.Time, all bool) *triage.Inventory {
		b := triage.NewBuilder()
		for i := range hosts {
			id := fmt.Sprintf("%03d", i+1)
			h := &triage.Host{ID: id + "@el", Name: "el", OS: "Red Hat Enterprise Linux 9.4 (Plow)", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}
			add := func(cve, pkg, version, text string) {
				if err := b.Add(h, &triage.Record{CVE: cve, Severity: "Medium", Package: pkg, Version: version, Condition: text, Seen: begin}); err != nil {
					t.Fatal(err)
				}
			}
			add("CVE-2027-1", "vim", "8.2-1.el9", "Package default status")
			if !all {
				continue
			}
			add("CVE-2027-2", "openssl", "3.0.7-6.el9", "Package less than 3.0.7-27.el9")
			for n := range flaws {
				add(fmt.Sprint("CVE-2027-", 1000+n), "kernel-core", installed9[n%2], "Package default status")
				if n%10 == 0 { // the tools are built from it
					add(fmt.Sprint("CVE-2027-", 1000+n), "bpftool", "7.5.0-687.42.1.el9_8", "Package default status")
				}
			}
		}
		return b.Finish(at)
	}
	programs := map[string][]string{"vim": {"8.2-1.el9"}, "openssl": {"3.0.7-6.el9"}, "kernel-core": installed9, "bpftool": {"7.5.0-687.42.1.el9_8"}}
	lists := map[string]map[string][]string{}
	for i := range hosts {
		lists[fmt.Sprintf("%03d", i+1)] = programs
	}
	installed := func(agents, names []string) map[string]map[string][]string { return lists }
	inv, at := fleet(begin, true), begin
	days := func(n int, all bool) {
		settings := config.Standard()
		for range 2 * n {
			at = at.Add(12 * time.Hour)
			next := fleet(at, all)
			// Something is known to be exploited, but none of these.
			w := NewWorld(inv, nil, &settings, map[string]Exploit{"CVE-2020-1": {}}, nil, 7, 7, func() time.Time { return at })
			if _, err := w.Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
				t.Fatal(err)
			}
			inv = next
		}
	}
	is := func(what string, fixed int) {
		t.Helper()
		rows, err := db.RecentChanges(t.Context(), "2000-01-01", 10000)
		if err != nil {
			t.Fatal(err)
		}
		silent, err := db.LeftIn(t.Context(), store.Span{First: "2000-01-01", Last: "2099-01-01"})
		if err != nil {
			t.Fatal(err)
		}
		if len(silent) > 0 {
			t.Errorf("%s: %+v left without a repair", what, silent)
		}
		waiting, err := db.Pending(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, p := range waiting {
			if !p.Kept.IsZero() {
				open++
			}
		}
		if len(rows) != fixed || len(waiting) != flaws*hosts+hosts-fixed || open != len(waiting) {
			t.Errorf("%s: %d left (instead of %d), %d wait, %d of these are open", what, len(rows), fixed, len(waiting), open)
		}
	}
	days(2, true)
	programs["openssl"] = []string{"3.0.7-28.el9_4"} // this one was updated, and has a limit
	days(40, false)
	is("nothing was updated", hosts)
	programs["kernel-core"], programs["bpftool"] = append(installed9[1:4:4], "5.14.0-741.31.1.el9_9"), []string{"7.5.0-741.31.1.el9_9"}
	days(40, false)
	is("the oldest is gone, and there is a new one", hosts)
	programs["kernel-core"] = []string{"5.14.0-741.31.1.el9_9", "5.14.0-741.33.1.el9_9"}
	days(40, false)
	is("no kernel is there any more with which it was reported", hosts)
	installed = nil
	days(3, false)
	is("no lists any more", hosts)
}
