package triage

import "testing"

// Without a list of exploited CVEs nobody knows which ones are, so nothing leaves by quiet days.
func TestQuietWithoutAList(t *testing.T) {
	looked := []int{100, 115, 131}
	for _, c := range []struct {
		what string
		list map[string]string
		over bool
	}{
		{"no list", nil, false}, {"an empty one", map[string]string{}, false}, {"it is on the list", map[string]string{"CVE-1": ""}, false}, {"it is not", map[string]string{"CVE-2": ""}, true},
	} {
		if got := (&Quiet{Days: 30, Exploited: KnownExploited(c.list)}).Over("CVE-1", 2, looked); got != c.over {
			t.Errorf("%s: %v", c.what, got)
		}
	}
}

// What is critical or not rated never leaves by quiet days, also when the list says that it is not exploited.
func TestQuietByRating(t *testing.T) {
	q := &Quiet{Days: 30, Exploited: KnownExploited(map[string]string{"CVE-2": ""})}
	for severity, over := range []bool{false, true, true, true, false} {
		if got := q.Over("CVE-1", severity, []int{100, 115, 131}); got != over {
			t.Errorf("%s: %v", Levels[severity], got)
		}
	}
}
