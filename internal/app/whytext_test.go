package app

import (
	"os"
	"regexp"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The files and the pages give the same reason in the same words.
func TestReasonsAreThoseOfThePages(t *testing.T) {
	text, err := os.ReadFile("../../ui/src/changes.ts")
	if err != nil {
		t.Fatal(err)
	}
	pages := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^  '?([a-z-]+)'?:\s+tr\('([^']+)'\),$`).FindAllStringSubmatch(string(text), -1) {
		pages[m[1]] = m[2]
	}
	for _, why := range append([]string{triage.WhyBefore}, triage.Whys...) {
		if whyTexts[why] == "" || whyTexts[why] != pages[why] {
			t.Errorf("%s: %q here, %q on the pages", why, whyTexts[why], pages[why])
		}
	}
}
