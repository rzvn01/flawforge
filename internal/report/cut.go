package report

import (
	"strings"
	"unicode/utf8"
)

// Cut is at the end of a name or version that did not fit. Something that was cut proves nothing: "1.2.34" could look like
// "1.2", and of several versions the one that counts can be missing.
const Cut = "…"

// WasCut tells whether something is missing in a name, a version or a list of versions.
func WasCut(s string) bool { return strings.HasSuffix(s, Cut) }

// Fit shortens a name, a version or a list of versions with ", " between them to so many bytes, and marks it.
func Fit(s string, most int) string {
	if len(s) <= most {
		return s
	}
	most = max(0, most-len(Cut))
	for most > 0 && !utf8.RuneStart(s[most]) {
		most--
	}
	if i := strings.LastIndex(s[:most], ", "); i > 0 {
		return s[:i+2] + Cut // only whole versions
	}
	return s[:most] + Cut
}
