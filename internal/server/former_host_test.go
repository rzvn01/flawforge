package server

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// card gives a scan the network cards that it saw.
func card(r parser.Report, macs ...string) parser.Report {
	r.Look.Machine = nil
	for _, m := range macs {
		r.Look.Machine = append(r.Look.Machine, "mac:"+m)
	}
	return r
}

// stand is every stored asset with the ID of its scanner and what is open on its host, and how many of the findings count
// as fixed.
func (s *Server) stand(t *testing.T, cves ...string) string {
	t.Helper()
	var out []string
	for _, a := range s.reports.Load().All() {
		out = append(out, fmt.Sprintf("%s(%s) %v", a.Name, a.Own, s.openOn(a.Name)))
	}
	slices.Sort(out)
	fixed := 0
	for _, cve := range cves {
		fixed += s.fixes(t, cve)
	}
	return fmt.Sprintf("%s, %d fixed", strings.Join(out, " "), fixed)
}

// partialOf is why the report about an asset is not complete, or nothing.
func (s *Server) partialOf(name string) string {
	if a := s.asset(name); a != nil {
		return a.Partial
	}
	return "there is no such asset"
}

var threeCVEs = []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3"}

const leftOut = "Another scan of this address seems to have seen another machine, so it is left out: signed"

// Another machine gets the address of a host, by DHCP or because the first one was replaced. One task has scanned the
// first one with sign-in and has not run since, and another task scans the address again. When the two scans say
// themselves that they saw two machines, they are not put together: nothing of the first machine counts as fixed, it keeps
// its ID, its name and what is open, and the new one has only its own findings under its own name or its address.
//
// While the scan of the first machine is listed, nothing of the new one counts as fixed either. That waits until the task
// that knew the first one has looked at the address again.
func TestAnotherHostAtTheAddress(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	first := "alpha(id-alpha) [CVE-2026-1 CVE-2026-2]"
	for name, x := range map[string]struct {
		id, name, card string // what the task without sign-in says about the new machine
		stored         string // the new machine
	}{
		"it has another network card":   {"", "", "bb", "10.0.0.5() [CVE-2026-3] " + first},
		"it has another name":           {"", "beta", "", first + " beta() [CVE-2026-3]"},
		"it has another ID":             {"id-beta", "beta", "", first + " beta(id-beta) [CVE-2026-3]"},
		"it has another ID and no name": {"id-beta", "", "", "10.0.0.5(id-beta) [CVE-2026-3] " + first},
	} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			scan := func(task string, version int, r parser.Report, macs ...string) {
				t.Helper()
				if x.card != "" {
					r = card(r, macs...)
				}
				y.units[task] = &toyUnit{version: version, list: []parser.Report{r}}
				equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			}
			scan("signed", 1, scanOf(reused, "id-alpha", "alpha", start, "CVE-2026-1"), "aa")
			scan("plain", 1, scanOf(reused, "", "", start.Add(time.Hour), "CVE-2026-2"), "aa")
			equal(t, "before", s.stand(t, threeCVEs...), first+", 0 fixed")

			scan("plain", 2, scanOf(reused, x.id, x.name, start.Add(10*day), "CVE-2026-3"), x.card)
			equal(t, "the new machine", s.stand(t, threeCVEs...), x.stored+", 0 fixed")
			equal(t, "the first one", s.partialOf("alpha"), "")
			equal(t, "the new one", s.partialOf(cmp.Or(x.name, reused)), leftOut)

			// The new machine loses its finding. Nobody calls that fixed while the scan of the first one is listed.
			scan("plain", 3, scanOf(reused, x.id, x.name, start.Add(11*day)), x.card)
			equal(t, "scanned again", s.stand(t, threeCVEs...), x.stored+", 0 fixed")

			// The task that signs in sees the new machine. Now its fix counts, and the first one is as it was.
			scan("signed", 2, scanOf(reused, "id-beta", "beta", start.Add(12*day)), cmp.Or(x.card, "bb"))
			equal(t, "both tasks", s.stand(t, threeCVEs...), first+" beta(id-beta) [], 1 fixed")
			equal(t, "of the first one", s.fixes(t, "CVE-2026-1")+s.fixes(t, "CVE-2026-2"), 0)
			equal(t, "complete", s.partialOf("beta"), "")
		})
	}
}

// A scan that says nothing about its machine, no ID, no name and no network card, has only the address. It goes with the
// other scans of that address as before, so it is taken for the host that the task with sign-in knows, however old that
// scan is. What it does not find any more counts as fixed, and what it finds is shown under that host. That is right for
// the host that one task scans with sign-in and another one without, and wrong when another machine has taken the address:
// nothing in such a scan tells the two apart. A task alone at an address does the same.
func TestAScanThatSaysNothingIsItsAddress(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, before := range map[string]time.Time{"days later": start, "years later": start.Add(-900 * day)} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			y.units["signed"] = &toyUnit{version: 1, list: []parser.Report{scanOf(reused, "id-alpha", "alpha", before, "CVE-2026-1")}}
			y.units["plain"] = &toyUnit{version: 1, list: []parser.Report{scanOf(reused, "", "", before.Add(time.Hour), "CVE-2026-2")}}
			equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			equal(t, "before", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-2], 0 fixed")
			y.units["plain"] = &toyUnit{version: 2, list: []parser.Report{scanOf(reused, "", "", start.Add(10*day), "CVE-2026-3")}}
			equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			equal(t, "after", s.stand(t, threeCVEs...), "alpha(id-alpha) [CVE-2026-1 CVE-2026-3], 1 fixed")
			said := s.proofs(t, "CVE-2026-2")
			if len(said) != 1 || !strings.HasPrefix(said[0], "alpha: a new scan with the same settings did not find it") {
				t.Error(said)
			}
			equal(t, "complete", s.partialOf("alpha"), "")
		})
	}
}

// One host whose two tasks give its name with and without the domain is one machine for the connection: its scans are one
// report under its ID, with the findings of both, and nothing is left out.
//
// When the task without sign-in came first, the store has kept a second asset under the short name since then, as before
// this rule: it knows a host without an ID by its exact name only.
func TestOneHostWithAndWithoutItsDomain(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, x := range map[string]struct {
		order  []string
		assets int
	}{"signed in first": {[]string{"signed", "plain"}, 1}, "signed in later": {[]string{"plain", "signed"}, 2}} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			scan := func(task string, at time.Time, version int) {
				t.Helper()
				r := scanOf(reused, "", "ALPHA", at, "CVE-2026-2")
				if task == "signed" {
					r = scanOf(reused, "id-alpha", "alpha.example.org", at, "CVE-2026-1")
				}
				y.units[task] = &toyUnit{version: version, list: []parser.Report{r}}
				equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			}
			scan(x.order[0], start, 1)
			scan(x.order[1], start.Add(10*day), 1)
			for i, task := range []string{"plain", "signed", "plain", "signed"} {
				scan(task, start.Add(time.Duration(11+i)*day), 2+i)
				equal(t, "assets", len(s.reports.Load().All()), x.assets)
				for _, a := range s.reports.Load().All() {
					if a.Own == "id-alpha" && task == "signed" { // its name is that of the newest scan, and the other asset has the short one
						equal(t, "the host", []any{a.Partial, s.openOn(a.Name)}, "[ [CVE-2026-1 CVE-2026-2]]")
					}
				}
			}
			equal(t, "the name of the newest scan", s.asset("alpha.example.org").Own, "id-alpha")
			equal(t, "fixed", s.fixes(t, "CVE-2026-1")+s.fixes(t, "CVE-2026-2"), 0)
		})
	}
}

// An installation holds assets that were made from the scans of two machines, as every version before this rule made
// them. With the rule, the scans are split. Nothing counts as fixed because of that, and no finding disappears: what only
// the scan of the first machine found stays open where it was, as long as that scan is listed.
//
// The state of before is made here by scans that say less about their machines, which is how the earlier versions read
// them. The unit of the first machine keeps its version, so only what is read from it changes.
func TestScansOfTwoMachinesThatWereOneAsset(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, x := range map[string]struct {
		was, is       parser.Report // the scan of the new machine as the versions before took it, and what it says
		before, after string
	}{
		// The new machine had the findings of both under its own ID. It keeps them.
		"another ID": {
			scanOf(reused, "id-beta", "beta", start.Add(10*day), "CVE-2026-3"), scanOf(reused, "id-beta", "beta", start.Add(11*day), "CVE-2026-3"),
			"alpha(id-alpha) [CVE-2026-1 CVE-2026-2] beta(id-beta) [CVE-2026-1 CVE-2026-3], 0 fixed",
			"alpha(id-alpha) [CVE-2026-1 CVE-2026-2] beta(id-beta) [CVE-2026-1 CVE-2026-3], 0 fixed"},
		// The asset of the first machine had the network cards of both, and one of its findings counted as fixed already.
		// That asset keeps the ID, the name and what is open, and the new machine gets one of its own.
		"another network card": {
			card(scanOf(reused, "", "", start.Add(10*day), "CVE-2026-3"), "aa", "bb"), card(scanOf(reused, "", "", start.Add(11*day), "CVE-2026-3"), "bb"),
			"alpha(id-alpha) [CVE-2026-1 CVE-2026-3], 1 fixed",
			"10.0.0.5() [CVE-2026-3] alpha(id-alpha) [CVE-2026-1 CVE-2026-3], 1 fixed"},
	} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			fetch := func() {
				t.Helper()
				equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			}
			signed := card(scanOf(reused, "id-alpha", "alpha", start, "CVE-2026-1"), "aa")
			y.units["signed"] = &toyUnit{version: 1, list: []parser.Report{signed}}
			y.units["plain"] = &toyUnit{version: 1, list: []parser.Report{card(scanOf(reused, "", "", start.Add(time.Hour), "CVE-2026-2"), "aa")}}
			fetch()
			if x.was.Asset.ID != "" { // two IDs were one report under the newer one
				nothing := scanOf(reused, "", "", start, "CVE-2026-1")
				nothing.NoSignIn = ""
				y.units["signed"].list = []parser.Report{nothing}
			}
			y.units["plain"] = &toyUnit{version: 2, list: []parser.Report{x.was}}
			fetch()
			equal(t, "before the rule", s.stand(t, threeCVEs...), x.before)

			y.units["signed"].list = []parser.Report{signed}
			for i := range 3 { // the new machine is scanned again and again
				x.is.Scanned = start.Add(time.Duration(11+i) * day)
				y.units["plain"] = &toyUnit{version: 3 + i, list: []parser.Report{x.is}}
				fetch()
				equal(t, "with the rule", s.stand(t, threeCVEs...), x.after)
				equal(t, "why", s.partialOf(cmp.Or(x.is.Asset.Name, reused)), leftOut)
			}
		})
	}
}
