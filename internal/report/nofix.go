package report

import "strings"

// reasons are what scanners say about a flaw without a fixed version, and the words of FlawForge for it (triage.NoFixes).
// Trivy and Harbor have a status, Grype the state of the fix, and Vuls passes on what the maker of the system writes.
var reasons = map[string]string{
	"affected":             "not-yet",
	"not-fixed":            "not-yet",
	"unfixed":              "not-yet",
	"under_investigation":  "under-investigation",
	"under investigation":  "under-investigation",
	"fix_deferred":         "deferred",
	"fix deferred":         "deferred",
	"end_of_life":          "end-of-support",
	"out of support scope": "end-of-support",
	"will_not_fix":         "will-not-fix",
	"will not fix":         "will-not-fix",
	"wont-fix":             "will-not-fix",
}

// reason translates the word of a scanner. What is not known says nothing.
func reason(word string) string { return reasons[strings.ToLower(strings.TrimSpace(clip(word, 100)))] }

// worse returns the word that leaves less hope, for a package that a report names twice.
func worse(a, b string) string {
	order := map[string]int{"not-yet": 1, "under-investigation": 2, "deferred": 3, "end-of-support": 4, "will-not-fix": 5}
	if order[b] > order[a] {
		return b
	}
	return a
}
