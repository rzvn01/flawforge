package triage

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// What each finding remembers of its own records is the same whichever way the inventory was made: in one read, in several
// ones that were merged, stored and read again, or joined with findings that wait. Unknown is unknown, and never something
// that was said about another host.
func TestToldStaysWithItsHost(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for seed := range uint64(60) {
		r := rand.New(rand.NewPCG(seed, 5))
		says := map[[2]string][]Telling{} // by CVE and host
		read := func(hosts ...int) *Inventory {
			b := NewBuilder()
			for _, n := range hosts {
				h := &Host{ID: fmt.Sprintf("%d@h%d", n, n), Name: fmt.Sprint("h", n), OS: []string{"Ubuntu 22.04", "Microsoft Windows 11"}[n%2]}
				b.AddHost(h)
				clearHost(says, h.ID)
				for range r.IntN(12) {
					x := Record{CVE: fmt.Sprint("CVE-", r.IntN(5)), Severity: "High", Package: []string{"a", "b", ""}[r.IntN(3)], Version: fmt.Sprint(r.IntN(3)), Condition: fmt.Sprint("Package less than ", 1+r.IntN(4)), Seen: now}
					if err := b.Add(h, &x); err != nil {
						t.Fatal(err)
					}
					want := Telling{Pkg: x.Package, Text: x.Condition}
					if n%2 == 1 {
						want.Version = x.Version
					}
					if key := [2]string{x.CVE, h.ID}; !slices.Contains(says[key], want) {
						says[key] = append(says[key], want)
					}
				}
			}
			return b.Finish(now)
		}
		check := func(when string, inv *Inventory) {
			t.Helper()
			for i := range inv.CVEs {
				for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
					key := [2]string{inv.CVEs[i].ID, inv.Hosts[inv.On[p]].ID}
					var got []Telling
					for at := inv.toldAt(p); at > 0; at = inv.Tellings[at].Before {
						x := inv.Tellings[at]
						x.Before = 0
						got = append(got, x)
					}
					if len(got) != len(says[key]) || slices.ContainsFunc(got, func(x Telling) bool { return !slices.Contains(says[key], x) }) {
						t.Fatalf("seed %d, %s: %v has %v, and its records said %v", seed, when, key, got, says[key])
					}
				}
			}
		}
		inv := read(0, 1, 2, 3, 4, 5)
		check("one read", inv)
		for range 4 {
			part := read(r.IntN(3), 3+r.IntN(3))
			inv, _ = Merge(inv, part, make([]How, len(part.Hosts)), false)
			check("merged", inv)
			data, err := Encode(inv)
			if err != nil {
				t.Fatal(err)
			}
			if inv, err = Decode(data); err != nil {
				t.Fatal(err)
			}
			check("stored", inv)
		}
		joined := Join(inv, &Reports{Scanners: []string{Wazuh, "X"}, Flaws: []Flaw{{"CVE-1", "z", "1", "9", Unexplained}}, Places: []Place{{Host: Host{ID: "0@h0", Name: "h0", OS: "Ubuntu 22.04", By: 3}, Sheets: []Sheet{{Bit: 2, Family: "Ubuntu 22.04", Hits: []Hit{{Code: 400, Seen: 1}}}}}}})
		check("back from the reports", joined.Base())
	}
}

func clearHost(says map[[2]string][]Telling, host string) {
	for key := range says {
		if key[1] == host {
			delete(says, key)
		}
	}
}

// With too many of them nothing is noted, and a list that was tampered with is not used.
func TestTellingsHaveALimit(t *testing.T) {
	x := &tellings{list: make([]Telling, mostTellings), number: map[Telling]uint32{}}
	if n := x.add(0, "a", "", ""); n != 0 || !x.full {
		t.Errorf("%d", n)
	}
	inv := &Inventory{}
	if x.finish(inv, []uint32{1}); inv.Told != nil {
		t.Error("some are missing, and nobody hears it")
	}
	if goodTellings([]Telling{{}, {Before: 1}}) || !goodTellings([]Telling{{}, {}, {Before: 1}}) {
		t.Error("a circle is taken")
	}
}
