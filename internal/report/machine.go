package report

import (
	"net"
	"slices"
	"strings"
)

// MachineKinds are the marks in Look.Machine that one machine has alone. Two scans that both have marks of one kind, and
// none of them in common, have seen two machines.
var MachineKinds = []string{"mac:", "bios:", "agent:", "ssh:"}

// MarksOf returns the marks of one kind.
func MarksOf(list []string, kind string) (out []string) {
	for _, s := range list {
		if strings.HasPrefix(s, kind) {
			out = append(out, s)
		}
	}
	return out
}

// OtherMarks tells whether both lists have marks of a kind and none of them in common.
func OtherMarks(a, b []string, kind string) bool {
	x, y := MarksOf(a, kind), MarksOf(b, kind)
	return len(x) > 0 && len(y) > 0 && !slices.ContainsFunc(x, func(m string) bool { return slices.Contains(y, m) })
}

// OneName tells whether two names are the same, when one of them can be without its domain.
func OneName(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	return a == b || net.ParseIP(a) == nil && net.ParseIP(b) == nil && a != "" && b != "" && (strings.HasPrefix(a, b+".") || strings.HasPrefix(b, a+"."))
}
