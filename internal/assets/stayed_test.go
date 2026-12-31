package assets

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// What stayed open is handed on from version to version. That gives the same as going back through all of them, whatever
// follows what: several versions can follow one, a later one can stand before an earlier one, and there can be circles.
func TestWhatStayedIsHandedOn(t *testing.T) {
	flaws := make([]triage.Flaw, 12)
	for i := range flaws {
		flaws[i] = triage.Flaw{CVE: fmt.Sprint("CVE-", i/2), Pkg: fmt.Sprint("p", i%2)}
	}
	found := 0
	for seed := range uint64(5000) {
		r := rand.New(rand.NewPCG(seed, 6))
		all, before := make([]*version, 2+r.IntN(9)), map[string]*Asset{}
		for i := range all {
			a := &Asset{ID: fmt.Sprint(i)}
			for f := range flaws {
				if r.IntN(3) == 0 {
					a.hits = append(a.hits, triage.Hit{Flaw: uint32(f), Seen: uint16(100 + r.IntN(50))})
				}
			}
			for f := range 6 {
				if i%3 != 0 && r.IntN(3) == 0 {
					if a.Stays == nil {
						a.Stays = map[string]string{}
					}
					a.Stays[fmt.Sprint("CVE-", f)] = "why"
				}
			}
			if r.IntN(4) == 0 {
				before[a.ID] = &Asset{ID: a.ID, Stays: map[string]string{"CVE-1": "why"}}
			}
			all[i] = &version{id: a.ID, assets: []*Asset{a}}
		}
		c := chains{map[*version]past{}, map[*version]int{}}
		for i, v := range all {
			if k := r.IntN(i + 1); k < i {
				v.before = all[k]
			} else if r.IntN(5) == 0 {
				v.before = all[r.IntN(len(all))]
			}
			c.after[v.before]++
		}
		for _, v := range all {
			got, want := c.stayed(v, flaws, before), v.stayed(flaws, before)
			if !maps.Equal(got, want) {
				t.Fatalf("seed %d, version %s: %v, one by one %v", seed, v.id, got, want)
			}
			found += len(want)
			for i := range v.assets[0].hits { // as inherit does in its turn
				v.assets[0].hits[i].Seen -= uint16(r.IntN(9))
			}
			c.done(v, flaws, before)
		}
	}
	if found < 10_000 {
		t.Error("too little stays for a test:", found)
	}
}
