package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// CVE-1 is critical, CVE-2 is medium.
func TestClosingNeedsAReason(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann := &User{Name: "Ann", Actor: "ann", Edit: true}
	for _, c := range []struct {
		setting, cve string
		exploited    bool
		terms        Terms
		refused      bool
	}{
		{"", "CVE-1", true, Terms{State: text[triage.State]("Risk accepted")}, false},
		{"off", "CVE-1", true, Terms{State: text[triage.State]("Risk accepted")}, false},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("Risk accepted")}, true},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("Risk accepted"), Reason: text("  ")}, true},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("Risk accepted"), Reason: text("No way in from outside")}, false},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("False positive")}, true},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("Not affected"), Justification: text("component_not_present")}, false},
		{"critical", "CVE-1", false, Terms{State: text[triage.State]("Investigating")}, false},
		{"critical", "CVE-2", false, Terms{State: text[triage.State]("Risk accepted")}, false},
		{"critical", "CVE-2", true, Terms{State: text[triage.State]("Risk accepted")}, true},
		{"always", "CVE-2", false, Terms{State: text[triage.State]("Risk accepted")}, true},
		{"always", "CVE-2", false, Terms{State: text[triage.State]("Remediation required")}, false},
	} {
		w := small("off", now)
		w.Settings.Reason = c.setting
		if c.exploited {
			w.Exploited = map[string]Exploit{c.cve: {}}
		}
		c.terms.Owner = text("Web team")
		if *c.terms.State == "Risk accepted" {
			c.terms.Expires = text("2027-04-01")
		}
		_, err := w.Propose(&Request{Terms: c.terms, CVE: c.cve, Scope: "all", Value: "*", Severity: "all"}, ann)
		if refused := err == error(errReason); refused != c.refused || err != nil && !refused {
			t.Errorf("%q, %s, %s: %v", c.setting, c.cve, *c.terms.State, err)
		}
		if _, _, err = w.Bulk("1", false, []string{c.cve}, 0, c.terms, ann); (err == error(errReason)) != c.refused {
			t.Errorf("several at once, %q, %s, %s: %v", c.setting, c.cve, *c.terms.State, err)
		}
	}

	// A decision from before the setting stays as it is. Whoever changes it says why.
	old := triage.Event{ID: "a", CVE: "CVE-1", Scope: "host", Value: "1", Severity: "Critical", MaxSeverity: "Critical", State: "Risk accepted", Expires: "2027-04-01", Owner: "x", Actor: "bob", At: "2027-02-01T00:00:00.000Z", Hosts: []string{"1"}}
	w := small("off", now, old)
	w.Settings.Reason = "critical"
	if len(w.Sum.Active) != 1 {
		t.Error("the earlier decision is not in force any more")
	}
	if _, err := w.Edit("a", 1, Terms{Expires: text("2027-05-01")}, ann); err != error(errReason) {
		t.Errorf("extended without a reason: %v", err)
	}
	if _, err := w.Edit("a", 1, Terms{Expires: text("2027-05-01"), Reason: text("Waits for the window")}, ann); err != nil {
		t.Error(err)
	}
}
