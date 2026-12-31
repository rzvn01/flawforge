package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A colleague opens a finding again that was closed. When that newer decision ends, the old one does not close the finding
// without a second person, while decisions need approval.
func TestAnOldAcceptanceNeedsANewApproval(t *testing.T) {
	const host = "001@pc"
	at := func(minutes int) string {
		return time.Date(2027, 2, 1, 10, minutes, 0, 0, time.UTC).Format(timeText)
	}
	made := func(id, actor, scope, value, state string, minute int) triage.Event {
		return triage.Event{ID: id, CVE: "X", Scope: scope, Value: value, Severity: "High", MaxSeverity: "High", State: triage.State(state), Actor: actor, At: at(minute), Hosts: []string{host}}
	}
	ends := func(id, actor string, minute int) triage.Event {
		return triage.Event{ID: "end-" + id, CVE: "X", Revokes: id, State: "Revoked", Actor: actor, At: at(minute)}
	}
	with := func(e triage.Event, change func(*triage.Event)) triage.Event {
		change(&e)
		return e
	}
	old := made("old", "ana", "host", host, "Risk accepted", 0)
	rule := made("old", "ana", "all", "*", "Risk accepted", 0)
	rule.Future, rule.Value = true, "*"
	open := made("new", "root", "host", host, "Remediation required", 1)
	asked := with(open, func(e *triage.Event) { e.State, e.Waiting = "False positive", true })
	for _, c := range []struct {
		what   string
		events []triage.Event
		closed bool
	}{
		{"revoked by somebody else", []triage.Event{old, open, ends("new", "ana", 3)}, false},
		{"revoked by the same person much later", []triage.Event{old, open, ends("new", "root", 30)}, false},
		{"undone at once", []triage.Event{old, open, ends("new", "root", 3)}, true},
		{"undone, but something happened in between", []triage.Event{old, open, made("other", "ben", "all", "*", "Investigating", 2), ends("new", "root", 3)}, false},
		{"an edit of it was undone", []triage.Event{old, open, with(open, func(e *triage.Event) { e.ID, e.Replaces, e.Actor, e.At = "edit", "new", "ana", at(20) }), ends("edit", "ana", 21)}, false},
		{"it ran out", []triage.Event{old, with(open, func(e *triage.Event) { e.Expires = "2027-02-02" })}, false},
		{"a rule comes back", []triage.Event{rule, open, ends("new", "ana", 3)}, false},
		{"the newer one was for more hosts, so it never counted here", []triage.Event{old, made("new", "root", "all", "*", "Investigating", 1), ends("new", "ana", 30)}, true},
		{"the newer one was for a lower severity", []triage.Event{old, with(open, func(e *triage.Event) { e.MaxSeverity = "Low" }), ends("new", "ana", 30)}, true},
		{"the newer one was never approved", []triage.Event{old, asked, ends("new", "ana", 30)}, true},
		{"accepted again after that", []triage.Event{old, open, ends("new", "ana", 3), made("again", "ana", "host", host, "Risk accepted", 5)}, true},
		{"approved after the newer one", []triage.Event{with(old, func(e *triage.Event) { e.Waiting = true }), open, {ID: "yes", CVE: "X", Approves: "old", State: "Approved", Actor: "ben", At: at(2)}, ends("new", "ana", 30)}, true},
		{"edited and approved after it", []triage.Event{old, open, ends("new", "ana", 3), with(old, func(e *triage.Event) { e.ID, e.Replaces, e.Waiting, e.At = "edit", "old", true, at(4) }), {ID: "yes", CVE: "X", Approves: "edit", State: "Approved", Actor: "ben", At: at(5)}}, true},
	} {
		for _, approval := range []string{"analyst", "admin", "off"} {
			s := config.Standard()
			s.Approval = approval
			w := worldOf(site(3, 1), s, nil, c.events...)
			page, err := w.HostPage(host)
			if err != nil {
				t.Fatal(err)
			}
			row := page.CVEs[0]
			if closed := row.State != "Needs review"; closed != (c.closed || approval == "off") && !(c.what == "undone, but something happened in between" && row.State == "Investigating") {
				t.Errorf("%s, approval %s: %s", c.what, approval, row.State)
			}
		}
	}
}
