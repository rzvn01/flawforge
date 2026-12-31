package app

import (
	"slices"
	"testing"
	"time"
)

// The files call a rating as the pages do.
func TestCustomRatingInFiles(t *testing.T) {
	w := small("any", time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC))
	d, err := w.Detail("CVE-1")
	if err != nil {
		t.Fatal(err)
	}
	head := w.HostTable(d, nil, func(string) (string, string) { return "", "" })[0]
	if i := slices.Index(head, "Severity"); i < 0 || head[i+1] != "Custom rating" {
		t.Errorf("%q", head)
	}
}
