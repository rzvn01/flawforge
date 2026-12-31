package server

import (
	"fmt"
	"testing"
)

// What was ignored is remembered with the report, however long the list is: another version of the image can be scanned again
// in a later round.
func TestLongIgnoreList(t *testing.T) {
	for _, n := range []int{10, 5001} {
		w := newWays(t, "analyst", "Critical", false)
		by := handedBy{who: "FlawForge", from: []string{"one"}}
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", w.with()), 9))
		next := ago(w.image("shop/web:1.4.2", "sha256:b", w.without()), 5)
		for i := range n {
			next.Ignored = append(next.Ignored, fmt.Sprintf("CVE-2020-%05d", i))
		}
		next.Ignored = append(next.Ignored, "CVE-X")
		w.take(by, next)
		equal(t, fmt.Sprint(n, " others ignored"), w.gone(), "")
		w.take(by, ago(w.image("shop/web:1.4.1", "sha256:a", w.with()), 9)) // scanned again
		equal(t, fmt.Sprint(n, " others ignored, and the older tag is scanned again"), w.gone(), "")
	}
}
