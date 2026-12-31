package triage

import (
	"slices"
	"time"
)

// Quiet is when something that nobody finds any more may leave without a proof, for reports and for Wazuh. It never
// counts as fixed.
type Quiet struct {
	Days      int                   // 0: only people close it
	Exploited func(cve string) bool // nil without a list: nobody knows what is exploited, so nothing leaves
}

// KnownExploited looks in a list. An empty one is one that could not be loaded.
func KnownExploited[T any](list map[string]T) func(cve string) bool {
	if len(list) == 0 {
		return nil
	}
	return func(cve string) bool { _, yes := list[cve]; return yes }
}

const (
	quietScans = 3
	mostLooked = 60
)

// Never tells whether a finding is so important that only a proof or a person closes it: a critical one, one that nobody has
// rated and that can be critical, or one that is exploited as far as anybody knows.
func (q *Quiet) Never(cve string, severity int) bool {
	return severity <= 0 || severity >= len(Levels)-1 || q != nil && (q.Exploited == nil || q.Exploited(cve))
}

// Over tells whether complete scans have looked often enough for long enough. Looked are the days on which one did and
// did not find it; days without a scan do not count. What is critical, not rated or known to be exploited never leaves like this.
func (q *Quiet) Over(cve string, severity int, looked []int) bool {
	if q == nil || q.Days <= 0 || len(looked) < quietScans || q.Never(cve, severity) {
		return false
	}
	first, last := slices.Min(looked), slices.Max(looked)
	middle := slices.ContainsFunc(looked, func(day int) bool { return day >= first+q.Days/4 && day <= last-q.Days/4 })
	return last-first >= q.Days && middle
}

// Looked adds the day of a scan that looked for something and did not find it.
func Looked(days []int, at time.Time) []int {
	day := int(at.Unix() / 86400)
	if slices.Contains(days, day) {
		return days
	}
	days = append(slices.Clone(days), day)
	if len(days) > mostLooked {
		days = slices.Delete(days, 1, 2) // the first one tells since when
	}
	return days
}
