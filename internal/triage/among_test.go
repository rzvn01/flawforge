package triage

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// A CVE with many conditions has them sorted, and that changes no answer.
func TestSortedConditions(t *testing.T) {
	defer func(n int) { manyConditions = n }(manyConditions)
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 4))
		b := NewBuilder()
		for n := range 1 + r.IntN(6) {
			h := &Host{ID: fmt.Sprint(n), Name: fmt.Sprint(n), OS: fmt.Sprint([]string{"Debian ", "Ubuntu "}[r.IntN(2)], 20+r.IntN(2))}
			for range 1 + r.IntN(90) {
				if err := b.Add(h, &Record{CVE: fmt.Sprint("CVE-", r.IntN(2)), Severity: "High", Package: fmt.Sprint("p", r.IntN(60)), Condition: []string{"", "Package less than 2", "Package less than 3"}[r.IntN(3)]}); err != nil {
					t.Fatal(err)
				}
			}
		}
		inv := b.Finish(time.Now())
		answers := func(from int) (out []string) {
			manyConditions = from
			a := inv.Among()
			for i := range inv.CVEs {
				for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
					names := a.At(i, p)
					out = append(out, fmt.Sprint(names))
					for _, name := range append(slices.Clip(names), "p1", "none") {
						fixes := a.Fixes(i, name, slices.Values([]int{p}))
						for _, family := range a.of(int(inv.On[p])) {
							out = append(out, fmt.Sprint(len(fixes), fixes[family]))
						}
					}
				}
			}
			return
		}
		if few, many := answers(1<<20), answers(0); !slices.Equal(few, many) {
			t.Fatalf("seed %d: %v, sorted %v", seed, few, many)
		}
	}
}
