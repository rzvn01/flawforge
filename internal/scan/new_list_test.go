package scan

import (
	"testing"
	"time"
)

// Most tests here have a list that is believed at once.
func init() { NewFor = 0 }

// A new host, and one whose list becomes a lot longer, wait for six hours at every setting.
func TestANewListNeedsSomeHours(t *testing.T) {
	defer func(d time.Duration) { NewFor = d }(NewFor)
	NewFor = 6 * time.Hour
	for confirm, want := range map[time.Duration]time.Duration{0: NewFor, time.Hour: NewFor, 24 * time.Hour: 24 * time.Hour} {
		at := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
		s, lengths, first := ListSize{}, []int{50, 50, 100, 150, 200, 201}, time.Time{}
		for n := range 24 * 4 * 3 {
			ok := false
			length := lengths[min(n, len(lengths)-1)]
			if s, ok = s.judge(length, at, confirm); ok && first.IsZero() {
				first = at
				if length < 200 {
					t.Errorf("confirm after %v: %d of 201 programs are believed", confirm, length)
				}
			}
			at = at.Add(15 * time.Minute)
		}
		if took := first.Sub(time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)); first.IsZero() || took < want || took > want+3*time.Hour {
			t.Errorf("confirm after %v: believed after %v", confirm, took)
		}
	}
}
