package triage

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
)

// TestSharedWords builds random inventories next to an earlier one. What they say must be the same as without it, and the
// earlier one must not change, whatever is merged, joined or put together afterwards.
func TestSharedWords(t *testing.T) {
	shared := 0
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 5))
		records := func() (out []Record) {
			for range 80 {
				out = append(out, Record{CVE: fmt.Sprint("CVE-", r.IntN(12)), Severity: Levels[r.IntN(5)], Package: fmt.Sprint("p", r.IntN(4)), Version: fmt.Sprint("1.", r.IntN(4)), Condition: fmt.Sprint("Package less than ", 2+r.IntN(3)), Seen: now})
			}
			return out
		}
		build := func(list []Record, old *Inventory, most int) *Inventory {
			b := NewBuilder()
			b.After(old)
			b.texts.most = most
			for i := range list {
				n := i % 5
				if err := b.Add(&Host{ID: fmt.Sprintf("%03d@h", n), Name: "h", OS: []string{"Ubuntu 22.04", "Debian 12"}[n%2]}, &list[i]); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(now)
		}
		first := records()
		second := slices.Clone(first)
		copy(second[:r.IntN(len(second))], records())
		old := build(first, nil, 1<<16)
		was := encoded(old)
		alone := encoded(build(second, nil, 1<<16))
		next := build(second, old, 1+r.IntN(20)) // it is tidied up often
		if !bytes.Equal(encoded(next), alone) {
			t.Fatalf("seed %d: next to an earlier inventory it says something else", seed)
		}
		again, err := DecodeAfter(alone, old)
		if err != nil || !bytes.Equal(encoded(again), alone) {
			t.Fatalf("seed %d: decoded next to an earlier one it says something else: %v", seed, err)
		}
		for i, c := range again.CVEs {
			if at := old.CVE(c.ID); at >= 0 && len(c.Conditions) > 0 && &c.Conditions[0] == &old.CVEs[at].Conditions[0] {
				shared++
			}
			for k, x := range next.CVEs[i].Conditions {
				if fmt.Sprint(x) != fmt.Sprint(c.Conditions[k]) {
					t.Fatalf("seed %d: %v and %v", seed, x, c.Conditions[k])
				}
			}
		}
		Merge(old, next, make([]How, len(next.Hosts)), false)
		reports := &Reports{Scanners: []string{Wazuh, "trivy"}, Updated: now, Flaws: []Flaw{{"CVE-1", "p1", "1.0", "9", 0}, {"CVE-2", "p2", "1.0", "1.5", 0}}, Places: []Place{{Host: old.Hosts[0], Sheets: []Sheet{{Bit: 2, Family: "Ubuntu 22.04", Hits: []Hit{{0, 1, 1}, {1, 1, 1}}}}}}}
		Join(old, reports)
		if !bytes.Equal(encoded(old), was) {
			t.Fatalf("seed %d: the earlier inventory has changed", seed)
		}
	}
	if shared == 0 {
		t.Error("nothing is shared")
	}
}
