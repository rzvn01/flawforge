package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// CVE-1 is critical on web-1 and db-1 and high on web-2.
func TestADecisionSaysWhatItLeavesOpen(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann := &User{Name: "Ann", Actor: "ann", Edit: true}
	n := func(n int) *int { return &n }
	event := func(id, scope, value string, future bool, level triage.Level, hosts ...string) triage.Event {
		return triage.Event{ID: id, CVE: "CVE-1", Scope: scope, Value: value, Severity: level, MaxSeverity: level, State: "Risk accepted", Expires: "2027-06-01", Owner: "x", Actor: "bob", At: "2027-02-01T00:00:00.000Z", Future: future, Hosts: hosts, Count: n(len(hosts))}
	}
	all := event("a", "all", "*", false, "Critical", "1", "2", "3")
	for _, c := range []struct {
		name            string
		approval        string
		events          []triage.Event
		scope, holds, x int
		says            string
	}{
		{"all of them", "off", []triage.Event{all}, 3, 3, 0, "All hosts"},
		{"one came later", "off", []triage.Event{event("a", "all", "*", false, "Critical", "1", "2")}, 3, 2, 1, "2 of 3 hosts, 1 awaits review"},
		{"a rule up to high", "off", []triage.Event{event("a", "all", "*", true, "High")}, 3, 1, 2, "1 of 3 hosts, 2 await review"},
		{"a group", "off", []triage.Event{event("a", "group", "Web", false, "Critical", "1")}, 2, 1, 1, "Web, 1 of 2 hosts, 1 awaits review"},
		{"a host has its own", "off", []triage.Event{all, event("b", "host", "3", false, "Critical", "3")}, 3, 2, 0, "2 of 3 hosts"},
	} {
		w := small(c.approval, now, c.events...)
		var d Decision
		for _, x := range w.decisions(url.Values{"audit": {"yes"}}, ann, "") {
			if x.ID == "a" {
				d = x
			}
		}
		if d.InScope == nil || *d.InScope != c.scope || *d.Holds != c.holds || *d.Unreviewed != c.x || *d.Covered != c.holds {
			t.Errorf("%s: %v in scope, holds for %v, %v await review", c.name, optional(d.InScope), optional(d.Holds), optional(d.Unreviewed))
		}
		table, err := w.Table(url.Values{"kind": {"events"}, "audit": {"yes"}}, ann)
		if text := CSV(table); err != nil || !strings.Contains(string(text), c.says) {
			t.Errorf("%s: the export does not say %q: %s", c.name, c.says, text)
		}
		for _, r := range w.history("CVE-1") {
			if r.ID == "a" && (r.InScope == nil || *r.InScope != c.scope || *r.Holds != c.holds || *r.Unreviewed != c.x) {
				t.Errorf("%s: the history has %+v", c.name, r.Reach)
			}
		}
	}

	// One that waits is counted as if it were in force; one that is over says for how many it was saved.
	asked := event("a", "all", "*", false, "Critical", "1", "2")
	asked.Waiting = true
	w := small("analyst", now, asked)
	if d := w.decision(w.Events.At(0), false); *d.InScope != 3 || *d.Holds != 2 || *d.Unreviewed != 1 {
		t.Errorf("waiting: %+v", d.Reach)
	}
	over := event("a", "all", "*", false, "Critical", "1", "2")
	w = small("off", now, over, triage.Event{ID: "b", Revokes: "a", CVE: "CVE-1", Scope: "all", Value: "*", State: "Revoked", Actor: "ann", At: "2027-02-02T00:00:00.000Z"})
	for _, row := range w.Audit(nil, nil)[1:] {
		if row[6] != "2 hosts" {
			t.Errorf("the audit trail says %q of what is over", row[6])
		}
	}
}

func TestDecisionsAreFoundByHost(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	event := func(id, cve, scope, value string, future bool, hosts ...string) triage.Event {
		return triage.Event{ID: id, CVE: cve, Scope: scope, Value: value, Severity: "Critical", MaxSeverity: "Critical", State: "Risk accepted", Expires: "2027-06-01", Owner: "x", Actor: "bob", At: "2027-02-01T00:00:00.000Z", Future: future, Hosts: hosts}
	}
	w := small("off", now, event("host", "CVE-1", "host", "1", false, "1"), event("chosen", "CVE-1", "selection", "Selected hosts", false, "2", "3"), event("all", "CVE-1", "all", "*", false, "1", "2"),
		event("rule", "CVE-2", "group", "Web", true))
	for search, want := range map[string]string{
		"web-1": "all host rule", // CVE-2 is on web-1 only
		"WEB-2": "all chosen",
		"db":    "chosen",
		"web":   "chosen host rule", // the group of the rule has this name
		"db-1":  "chosen",
		"mail":  "",
	} {
		var got []string
		for _, kind := range []string{"events", "rules"} {
			for _, d := range w.decisions(url.Values{"kind": {kind}}, &User{}, strings.ToLower(search)) {
				got = append(got, d.ID)
			}
		}
		slices.Sort(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%q finds %v, expected %q", search, got, want)
		}
	}
}
