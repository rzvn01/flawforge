package server

import (
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// Three machines take turns at one address, and two tasks scan it in any order, each with its own words for a machine and
// its own checks. Every flaw belongs to one machine, so the truth is known: one that is still there never counts as fixed,
// and one that was found and is still there is open somewhere.
//
// Each scan says something of its machine alone. One that says nothing is known by its address, see
// TestAScanThatSaysNothingIsItsAddress.
func TestRandomMachinesAtOneAddress(t *testing.T) {
	swaps, repaired := 0, 0
	for n := range *seeds {
		seed := int64(*firstSeed + n)
		rnd := rand.New(rand.NewSource(seed))
		on, of := withToys(t, "toy-hosts", 1, "Office")
		s, y := on[0], of["Office"]
		at, here, version := time.Now().Add(-39*24*time.Hour), 0, 0
		cards, plainName := rnd.Intn(3) == 0, rnd.Intn(3)                                  // the plain task: 0 the own name, 1 that of the DNS, 2 with a new ID
		gone, found, listed := map[string]bool{}, map[string]bool{}, map[string][]string{} // listed: by the last scan of each task
		scan := func(task string) {
			version++
			at = at.Add(time.Duration(1+rnd.Intn(20)) * time.Hour)
			listed[task] = nil
			if rnd.Intn(8) == 0 { // the machine is off, and the task sees only another host
				y.units[task] = &toyUnit{version: version, list: []parser.Report{scanOf("10.0.0.99", "", "printer", at)}}
				return
			}
			var cves []string
			for i := range 4 { // 0 and 1 only with sign-in, 2 only without, 3 both
				if cve := fmt.Sprintf("CVE-2026-%d%d", here+1, i); !gone[cve] && (i == 3 || (task == "signed") == (i < 2)) {
					cves = append(cves, cve)
				}
			}
			listed[task] = cves
			r := scanOf(reused, fmt.Sprint("id-", here), fmt.Sprint("own-", here), at, cves...)
			if task == "plain" {
				r = scanOf(reused, "", fmt.Sprint([]string{"own-", "dhcp-", "own-"}[plainName], here), at, cves...)
				if plainName == 2 {
					r.Asset.ID = fmt.Sprint("asset-", here)
				}
			}
			if cards {
				r = card(r, fmt.Sprint("c", here))
			}
			y.units[task] = &toyUnit{version: version, list: []parser.Report{r}}
		}
		scan("signed")
		scan("plain")
		for round := range 14 {
			equal(t, "problem", fetchNow(t, s, "Office").Problem, "")
			for _, cve := range slices.Concat(listed["signed"], listed["plain"]) {
				found[cve] = true
			}
			open := map[string]bool{}
			for _, a := range s.reports.Load().All() {
				for _, cve := range s.openAt(a) {
					open[cve] = true
				}
			}
			for cve := range found {
				if n := s.fixes(t, cve); n > 0 && !gone[cve] {
					t.Errorf("seed %d, round %d: %s counts as fixed, and its machine still has it", seed, round, cve)
				} else if n > 0 {
					repaired++
				}
				if !gone[cve] && !open[cve] {
					t.Errorf("seed %d, round %d: %s is open nowhere, and its machine still has it", seed, round, cve)
				}
			}
			if n := len(s.reports.Load().All()); n > 7 { // each machine under its own name and that of the DNS, and the printer
				t.Errorf("seed %d, round %d: %d assets", seed, round, n)
			}
			for range 1 + rnd.Intn(2) {
				if rnd.Intn(4) == 0 {
					here = rnd.Intn(3)
					swaps++
				}
				if rnd.Intn(4) == 0 {
					if mine := slices.DeleteFunc([]int{0, 1, 2, 3}, func(i int) bool { return gone[fmt.Sprintf("CVE-2026-%d%d", here+1, i)] }); len(mine) > 0 {
						gone[fmt.Sprintf("CVE-2026-%d%d", here+1, mine[rnd.Intn(len(mine))])] = true
					}
				}
				scan([]string{"signed", "plain"}[rnd.Intn(2)])
			}
		}
	}
	if *seeds >= 100 && (swaps < 100 || repaired < 100) {
		t.Errorf("the histories show little: %d changes of the machine, %d fixes", swaps, repaired)
	}
	t.Logf("%d changes of the machine, %d times a fix that counts", swaps, repaired)
}
