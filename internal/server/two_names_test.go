package server

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
)

// One host has two names for as long as both tasks run: the task without sign-in knows that of the reverse DNS, and the
// other one its own. It is one asset, and what is repaired counts as fixed.
func TestOneHostWithTwoNames(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	on, of := withToys(t, "toy-hosts", 1, "Office")
	s, y := on[0], of["Office"]
	n := 0
	scan := func(task, id, name string, at int, cves ...string) {
		t.Helper()
		n++
		y.units[task] = &toyUnit{version: n, list: []parser.Report{scanOf(reused, id, name, start.Add(time.Duration(at)*day), cves...)}}
		equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	}
	alpha := func(want string) {
		t.Helper()
		for _, a := range s.reports.Load().All() {
			if a.Own == "id-alpha" {
				equal(t, "the host", fmt.Sprint(s.openAt(a), " ", a.Partial), want+" ")
				return
			}
		}
		t.Error("the host has lost its ID")
	}
	scan("plain", "", "dhcp-12.example.org", 0, "CVE-2026-2")
	scan("signed", "id-alpha", "ALPHA", 1, "CVE-2026-1") // for the first time: nobody can tell yet
	equal(t, "at first", len(s.reports.Load().All()), 2)
	scan("plain", "", "dhcp-12.example.org", 2, "CVE-2026-2")
	for i := range 3 {
		scan("signed", "id-alpha", "ALPHA", 3+2*i, "CVE-2026-1")
		alpha("[CVE-2026-1 CVE-2026-2]")
		scan("plain", "", "dhcp-12.example.org", 4+2*i, "CVE-2026-2")
		alpha("[CVE-2026-1 CVE-2026-2]")
	}
	equal(t, "fixed", s.fixes(t, "CVE-2026-1")+s.fixes(t, "CVE-2026-2"), 0)
	assets := len(s.reports.Load().All())
	equal(t, "assets", assets, 2)
	equal(t, "its name does not change", s.asset("ALPHA").Own, "id-alpha")
	scan("signed", "id-alpha", "ALPHA", 10)
	alpha("[CVE-2026-2]")
	equal(t, "a real fix", s.fixes(t, "CVE-2026-1"), 1)
	equal(t, "no more assets", len(s.reports.Load().All()), assets)

	// Now another machine has the address. The task without sign-in says another name than before.
	scan("plain", "", "beta", 11)
	equal(t, "nothing of the first one is fixed", s.fixes(t, "CVE-2026-2"), 0)
	alpha("[CVE-2026-2]")
	scan("signed", "id-beta", "beta", 12)
	scan("plain", "", "beta", 13)
	equal(t, "nor later", s.fixes(t, "CVE-2026-2"), 0)
	alpha("[CVE-2026-2]")
}

// openAt is what is open on the host of an asset, also when another asset has its name.
func (s *Server) openAt(a *assets.Asset) []string {
	out := []string{}
	inv := s.fresh().Inv
	n := inv.Host(a.Host)
	for i := range inv.CVEs {
		if n >= 0 && inv.Finding(i, n) >= 0 {
			out = append(out, inv.CVEs[i].ID)
		}
	}
	slices.Sort(out)
	return out
}

// A connection that reads two scans of an address for the first time shows what both have found, also when they saw two
// machines. Two machines that both stay at the address, behind two sensors, are both read whenever they are scanned.
func TestTwoMachinesAtFirst(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	on, of := withToys(t, "toy-hosts", 1, "Office")
	s, y := on[0], of["Office"]
	y.units["one"] = &toyUnit{version: 1, list: []parser.Report{card(scanOf(reused, "id-alpha", "alpha", start, "CVE-2026-1"), "aa")}}
	y.units["two"] = &toyUnit{version: 1, list: []parser.Report{card(scanOf(reused, "id-beta", "beta", start.Add(day), "CVE-2026-2"), "bb")}}
	equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	equal(t, "both", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1] beta(id-beta) [CVE-2026-2], 0 fixed")
	// Both are scanned again before the next round.
	y.units["one"] = &toyUnit{version: 2, list: []parser.Report{card(scanOf(reused, "id-alpha", "alpha", start.Add(7*day), "CVE-2026-1", "CVE-2026-3"), "aa")}}
	y.units["two"] = &toyUnit{version: 2, list: []parser.Report{card(scanOf(reused, "id-beta", "beta", start.Add(8*day), "CVE-2026-2"), "bb")}}
	equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	equal(t, "what is new", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-3] beta(id-beta) [CVE-2026-2], 0 fixed")
}

// A network card in common is one machine, whatever its two scans call it, also at the first scan.
func TestOneCardTwoNames(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	on, of := withToys(t, "toy-hosts", 1, "Office")
	s, y := on[0], of["Office"]
	y.units["signed"] = &toyUnit{version: 1, list: []parser.Report{card(scanOf(reused, "id-alpha", "alpha", start, "CVE-2026-1"), "aa", "cc")}}
	equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	y.units["plain"] = &toyUnit{version: 1, list: []parser.Report{card(scanOf(reused, "", "dhcp-12", start.Add(time.Hour), "CVE-2026-2"), "aa")}}
	equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	equal(t, "one host", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-2], 0 fixed")
	equal(t, "complete", s.partialOf("alpha"), "")
}

// The new machine and the scan of the first one can have nothing to compare: one says a name, the other an ID. A task that
// did not see the address for a while has nothing to compare either. The ID of the first one is not lent then.
func TestAnotherHostWithNothingToCompare(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, x := range map[string]struct {
		before string // the name that the task without sign-in gave the first machine
		first  string // the name that the task with sign-in gave it
		gap    bool   // the task without sign-in did not find anything at the address in between
	}{"no name before": {"", "", false}, "a name before": {"alpha", "", false}, "a gap": {"alpha", "alpha", true}} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			fetch := func(version int, list ...parser.Report) {
				t.Helper()
				y.units["plain"] = &toyUnit{version: version, list: list}
				equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			}
			y.units["signed"] = &toyUnit{version: 1, list: []parser.Report{scanOf(reused, "id-alpha", x.first, start, "CVE-2026-1")}}
			fetch(1, scanOf(reused, "", x.before, start.Add(time.Hour), "CVE-2026-2"))
			if x.gap {
				fetch(2, scanOf("10.0.0.77", "", "other", start.Add(5*day), "CVE-2026-9"))
			}
			for i := range 3 {
				fetch(3+i, scanOf(reused, "", "beta", start.Add(time.Duration(10+i)*day), "CVE-2026-3"))
				equal(t, "fixed", s.fixes(t, "CVE-2026-1")+s.fixes(t, "CVE-2026-2")+s.fixes(t, "CVE-2026-3"), 0)
				equal(t, "beta", fmt.Sprint(s.openOn("beta")), "[CVE-2026-3]")
			}
			y.units["signed"] = &toyUnit{version: 2, list: []parser.Report{scanOf(reused, "id-beta", "beta", start.Add(20*day), "CVE-2026-3")}}
			equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			equal(t, "fixed in the end", s.fixes(t, "CVE-2026-1")+s.fixes(t, "CVE-2026-2"), 0)
			if all := s.stand(t, threeCVEs...); !strings.Contains(all, "CVE-2026-1") || !strings.Contains(all, "CVE-2026-2") {
				t.Error("a finding of the first machine is lost: ", all)
			}
		})
	}
}

// Both tasks have scanned again before the next round, and between their scans another machine got the address. The scan
// that still saw the first machine is handed over alone. What only the other task had found there does not count as fixed.
func TestBothScannedAgainWhileTheAddressMoved(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	on, of := withToys(t, "toy-hosts", 1, "Office")
	s, y := on[0], of["Office"]
	fetch := func(version int, signed, plain parser.Report) {
		t.Helper()
		y.units["signed"] = &toyUnit{version: version, list: []parser.Report{signed}}
		y.units["plain"] = &toyUnit{version: version, list: []parser.Report{plain}}
		equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
	}
	fetch(1, scanOf(reused, "id-alpha", "alpha", start, "CVE-2026-1"), scanOf(reused, "", "alpha", start.Add(time.Hour), "CVE-2026-2"))
	equal(t, "before", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-2], 0 fixed")
	fetch(2, scanOf(reused, "id-alpha", "alpha", start.Add(7*day), "CVE-2026-1"), scanOf(reused, "", "beta", start.Add(8*day), "CVE-2026-3"))
	equal(t, "after", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-2] beta() [CVE-2026-3], 0 fixed")
	equal(t, "why", s.partialOf("alpha"), "A later scan of this address seems to have seen another machine")

	// The same again, and the task that still sees the first machine does not find its own any more. While the scans of the
	// address stay apart, that waits too.
	fetch(3, card(scanOf(reused, "id-alpha", "alpha", start.Add(14*day)), "aa"), card(scanOf(reused, "", "beta", start.Add(15*day), "CVE-2026-3"), "bb"))
	equal(t, "nothing is fixed", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-2] beta() [CVE-2026-3], 0 fixed")
}

// An installation is updated from a version whose book does not say what each task calls a host. It is read once from the
// reports that the source still has. A host with two names stays one, and another machine gets nothing lent. When the
// source has a newer report of one task already, nothing of the first machine counts as fixed either.
func TestTwoNamesAfterTheUpdate(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, x := range map[string]struct {
		id, name string // what the task with sign-in says next
		between  bool   // it was scanned between the last round of the old version and the first one of the new
	}{
		"the same host":               {"id-alpha", "ALPHA", false},
		"another machine":             {"id-beta", "beta", false},
		"another machine, in between": {"id-beta", "beta", true},
		"the same host, in between":   {"id-alpha", "ALPHA", true},
	} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			n := 0
			scan := func(task, id, name string, at int, cves ...string) {
				n++
				y.units[task] = &toyUnit{version: n, list: []parser.Report{scanOf(reused, id, name, start.Add(time.Duration(at)*day), cves...)}}
			}
			fetch := func() {
				t.Helper()
				equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			}
			for i := range 4 {
				scan("signed", "id-alpha", "ALPHA", 2*i, "CVE-2026-1")
				fetch()
				scan("plain", "", "dhcp-12", 2*i+1, "CVE-2026-2")
				fetch()
			}
			before := s.stand(t, threeCVEs...)
			var scanner string
			for _, a := range s.reports.Load().All() {
				scanner = strings.ToLower(a.Scanner)
			}
			book := &connect.Book{}
			_, err := s.db.LoadBlob(t.Context(), bookBlob(scanner), book)
			ok(t, err)
			if len(book.Units) != 2 {
				t.Fatal("there is no book of ", scanner)
			}
			for _, k := range book.Units {
				k.Past = nil
				for i := range k.Covers {
					c := &k.Covers[i]
					c.Said, c.Since, c.New, c.Both = "", time.Time{}, false, nil
				}
			}
			ok(t, s.db.SaveBlob(t.Context(), bookBlob(scanner), book))
			if !x.between {
				fetch()
				equal(t, "after the update", s.stand(t, threeCVEs...), before)
			}
			scan("signed", x.id, x.name, 10)
			fetch()
			if x.id == "id-alpha" && !x.between {
				equal(t, "a real fix", s.fixes(t, "CVE-2026-1"), 1)
			} else {
				equal(t, "fixed", s.fixes(t, "CVE-2026-1"), 0)
			}
			for i := range 3 {
				scan("plain", "", map[string]string{"ALPHA": "dhcp-12", "beta": "beta"}[x.name], 11+2*i, map[string][]string{"ALPHA": {"CVE-2026-2"}}[x.name]...)
				fetch()
				scan("signed", x.id, x.name, 12+2*i)
				fetch()
			}
			equal(t, "fixed on the first machine", s.fixes(t, "CVE-2026-2"), 0)
			equal(t, "and what signed in", s.fixes(t, "CVE-2026-1") > 0, x.id == "id-alpha")
		})
	}
}
