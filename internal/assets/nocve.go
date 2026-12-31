package assets

import (
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/report"
)

// noCVE adds what an entry without a CVE is called to the names that a report shows of them, at most
// report.MostNoCVE. A name comes from the scanner and goes to pages and scripts: only what identifiers are made of
// stays as it is.
func noCVE(names []string, name string) []string {
	name = strings.Map(func(r rune) rune {
		if r == ' ' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || strings.ContainsRune("-_.:", r) {
			return r
		}
		return '?'
	}, clean(name, 64))
	if name == "" || len(names) >= report.MostNoCVE || slices.Contains(names, name) {
		return names
	}
	return append(names, name)
}
