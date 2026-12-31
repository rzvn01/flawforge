package vex

import (
	"encoding/json"
	"strings"
	"testing"
)

// A status that is not one of the four of OpenVEX is no status: no text of the file reaches the page as one.
func TestUnknownStatusIsNone(t *testing.T) {
	for _, status := range []string{"__proto__", "constructor", "NOT_AFFECTED", "fixed\u0000", strings.Repeat("a", 3000)} {
		said, _ := json.Marshal(status)
		got, err := Parse(open(`{"vulnerability":{"name":"CVE-1"},"status":` + string(said) + `}`))
		if err != nil || got.Statements[0].Status != "" {
			t.Errorf("%.20q: %v %.40q", status, err, got)
		}
	}
	for _, status := range []string{NotAffected, Affected, Fixed, Unsure} {
		got, err := Parse(open(`{"vulnerability":{"name":"CVE-1"},"status":"` + status + `"}`))
		if err != nil || got.Statements[0].Status != status {
			t.Error(status, err)
		}
	}
}
