package report

import (
	"math/bits"
	"strings"
)

// Sorts are the kinds of findings that a scanner can be told to leave out, without a word about it in its report: each
// severity, and those without a fix.
type Sorts int

const (
	WithoutFix Sorts = 1 << 5
	Severities Sorts = 1<<5 - 1
)

// Severity is the sort of findings of a level, from 0 for unknown to 4 for critical.
func Severity(level int) Sorts { return 1 << level }

var sortNames = []string{"unknown", "low", "medium", "high", "critical", "without-fix"}

// Names are the words for programs, in the order of the bits.
func (s Sorts) Names() (out []string) {
	for ; s != 0; s &= s - 1 {
		out = append(out, sortNames[bits.TrailingZeros(uint(s))])
	}
	return out
}

// SortNamed is the sort with this name, or 0.
func SortNamed(name string) Sorts {
	for i, n := range sortNames {
		if n == name {
			return 1 << i
		}
	}
	return 0
}

// Say describes findings of these sorts.
func (s Sorts) Say() string {
	var parts []string
	if levels := (s & Severities).Names(); len(levels) > 0 {
		parts = append(parts, "of severity "+strings.Join(levels, ", "))
	}
	if s&WithoutFix != 0 {
		parts = append(parts, "without a fix")
	}
	return strings.Join(parts, " or ")
}

// SortsOf tells which sorts are among some findings.
func SortsOf(list []Finding) (s Sorts) {
	for i := range list {
		s |= Severity(max(0, rank(list[i].Severity)))
		if list[i].Fixed == "" {
			s |= WithoutFix
		}
	}
	return s
}
