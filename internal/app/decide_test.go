package app

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

func small(approval string, now time.Time, events ...triage.Event) *World {
	var b struct{ config.Settings }
	b.SLA.Days, b.SLA.KEV, b.SLA.CriticalShare = map[triage.Level]int{"Critical": 15, "High": 30, "Medium": 90, "Low": 180, "Unknown": 180}, 15, 50
	b.Approval, b.MaxExpiryDays = approval, 365
	inv := triage.Make([]triage.Host{{ID: "1", Name: "web-1", Group: "Web"}, {ID: "2", Name: "web-2", Group: "Web"}, {ID: "3", Name: "db-1", Group: "Databases"}},
		map[string][]triage.Finding{"CVE-1": {{Host: 0, Level: 4, Score: 98}, {Host: 1, Level: 3, Score: 75}, {Host: 2, Level: 4, Score: 98}}, "CVE-2": {{Host: 0, Level: 2, Score: 50}}})
	return NewWorld(inv, events, &b.Settings, nil, nil, 7, 7, func() time.Time { return now })
}

func text[T ~string](s T) *T { return &s }

func TestDecisionLife(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann, bob, root := &User{Name: "Ann", Actor: "ann", Edit: true}, &User{Name: "Bob", Actor: "bob", Edit: true}, &User{Name: "Root", Actor: "root", Edit: true, Admin: true}
	var history []triage.Event
	approval := "off"
	open := func() *World { return small(approval, now, history...) }
	do := func(made []triage.Event, err error) []triage.Event {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, made...)
		return made
	}
	refuse := func(want string, _ []triage.Event, err error) {
		t.Helper()
		if err == nil || err.Error() != want {
			t.Fatalf("got %v, expected %q", err, want)
		}
	}
	state := func(cve string, host string) string {
		w := open()
		page, _ := w.HostPage(host)
		for _, c := range page.CVEs {
			if c.ID == cve {
				return string(c.State)
			}
		}
		return "gone"
	}
	is := func(want, cve, host string) {
		t.Helper()
		if got := state(cve, host); got != want {
			t.Fatalf("%s on host %s is %q, expected %q", cve, host, got, want)
		}
	}
	request := func(scope, value string, decision triage.State, future bool) *Request {
		r := &Request{CVE: "CVE-1", Scope: scope, Value: value, Severity: "all", Future: future, Terms: Terms{State: &decision, Owner: text("Web team")}}
		if decision == "Risk accepted" {
			r.Expires = text("2027-04-01")
		}
		p, err := open().Propose(r, ann)
		if err != nil {
			t.Fatal(err)
		}
		r.Fingerprint = p.Fingerprint
		return r
	}

	// A rule for the group, then a decision for one host that wins over it.
	do(open().Decide(request("group", "Web", "Risk accepted", true), ann))
	is("Risk accepted", "CVE-1", "1")
	is("Needs review", "CVE-1", "3")
	r := request("host", "1", "Investigating", false)
	one := do(open().Decide(r, ann))
	is("Investigating", "CVE-1", "1")
	refuse("The hosts or their decisions changed meanwhile. Preview again to see what saving does now.", nil, func() error { _, err := open().Decide(r, ann); return err }())

	// The preview counts the host with its own decision apart, although that one covers another severity.
	p, err := open().Propose(request("group", "Web", "Duplicate", false), ann)
	if err != nil {
		t.Fatal(err)
	}
	if v := open().Preview(p); v.Count != 2 || v.Protected != 1 || v.Previous != 1 {
		t.Fatalf("preview %+v", v)
	}

	// Undo within ten minutes, by the same person only.
	_, err = open().Undo([]string{one[0].ID}, bob)
	refuse("This can no longer be undone. Revoke the decision instead.", nil, err)
	do(open().Undo([]string{one[0].ID}, ann))
	is("Risk accepted", "CVE-1", "1")
	_, err = open().Undo([]string{history[0].ID}, ann)
	now = now.Add(11 * time.Minute)
	_, err = open().Undo([]string{history[0].ID}, ann)
	refuse("This can no longer be undone. Revoke the decision instead.", nil, err)

	// Several CVEs of one host in one step.
	made, replaced, err := open().Bulk("1", false, []string{"CVE-1", "CVE-2"}, len(history), Terms{State: text[triage.State]("Remediation required"), Owner: text("Web team")}, ann)
	do(made, err)
	if replaced != 1 || made[0].Batch == "" || made[0].Batch != made[1].Batch || made[1].Severity != "Medium" {
		t.Fatalf("bulk: %d replaced, %+v", replaced, made)
	}
	is("Remediation required", "CVE-2", "1")
	_, _, err = open().Bulk("1", false, []string{"CVE-1"}, 1, Terms{}, ann)
	refuse("Already changed. Refresh first.", nil, err)

	// With approval on, closing a finding without a fix waits for a second person; open work does not.
	approval = "analyst"
	asked := do(open().Decide(request("host", "3", "Risk accepted", false), ann))
	is("Needs review", "CVE-1", "3")
	_, err = open().Approve([]string{asked[0].ID}, ann)
	refuse("You cannot approve your own decision. Ask a colleague.", nil, err)
	approval = "admin"
	_, err = open().Approve([]string{asked[0].ID}, bob)
	refuse("Only an administrator can approve decisions", nil, err)
	do(open().Approve([]string{asked[0].ID}, root))
	is("Risk accepted", "CVE-1", "3")
	_, err = open().Approve([]string{asked[0].ID}, root)
	refuse("Already approved, rejected or expired. Refresh first.", nil, err)

	// Whoever says that something is fixed is believed until the scanner had the time to look. Saying it once more needs a
	// second person too.
	fixed := do(open().Decide(request("host", "2", "Fixed", false), ann))
	do(open().Revoke(history[0].ID, "", len(history), root)) // the rule for its group
	is("Fixed", "CVE-1", "2")
	do(open().Edit(fixed[0].ID, len(history), Terms{Reason: text("patched")}, ann))
	is("Fixed", "CVE-1", "2")
	now = now.Add(8 * 24 * time.Hour)
	is("Needs review", "CVE-1", "2")
	again := do(open().Decide(request("host", "2", "Fixed", false), ann))
	is("Needs review", "CVE-1", "2")
	do(open().Approve([]string{again[0].ID}, root))
	is("Fixed", "CVE-1", "2")

	// An edit that waits changes nothing yet, and cannot bring back what was revoked meanwhile.
	edit := do(open().Edit(asked[0].ID, len(history), Terms{State: text[triage.State]("False positive"), Expires: text("")}, ann))
	is("Risk accepted", "CVE-1", "3")
	_, err = open().Edit(asked[0].ID, len(history), Terms{Reason: text("again")}, bob)
	refuse("An edit of this decision is already awaiting approval.", nil, err)
	do(open().Revoke(asked[0].ID, " no longer true ", len(history), bob))
	is("Needs review", "CVE-1", "3")
	_, err = open().Approve([]string{edit[0].ID}, root)
	refuse("The decision this edit changes is no longer active. Reject the edit.", nil, err)
	if e := do(open().Revoke(edit[0].ID, "", len(history), root))[0]; e.State != "Rejected" || !e.Rejected {
		t.Fatalf("rejection: %+v", e)
	}
	is("Needs review", "CVE-1", "3")
}

func TestShown(t *testing.T) {
	made := func(level triage.Level) []triage.Event {
		return []triage.Event{{CVE: "CVE-1", MaxSeverity: level}, {CVE: "CVE-2", MaxSeverity: "Low"}}
	}
	if Shown(made("High")) != Shown(made("High")) || Shown(made("High")) == Shown(made("Critical")) {
		t.Error("the name says which severities were on screen")
	}
}

// A risk that is accepted up to a severity says nothing about a finding whose severity was taken back.
func TestWithoutASeverity(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	settings := config.Standard()
	world := func(events []triage.Event, levels ...int) *World {
		var hosts []triage.Host
		found := map[string][]triage.Finding{}
		for i, level := range levels {
			hosts = append(hosts, triage.Host{ID: fmt.Sprint(i, "@h"), Name: "h", Group: "g"})
			found["X"] = append(found["X"], triage.Finding{Host: i, Level: level, Day: 20000})
		}
		return NewWorld(triage.Make(hosts, found), events, &settings, nil, nil, 7, 7, func() time.Time { return now })
	}
	ends, state, owner := "2027-04-01", triage.State("Risk accepted"), "me"
	for _, c := range []struct {
		upTo       triage.Level
		then, now  int
		open, back bool
	}{
		{"Low", 1, 0, true, true}, {"High", 3, 0, true, true}, {"Critical", 4, 0, false, false}, {"all", 1, 0, false, false}, {"Unknown", 0, 0, false, false},
		{"Low", 1, 1, false, false}, {"Low", 1, 3, true, true}, {"all", 1, 3, true, true},
	} {
		w := world(nil, c.then, c.then)
		r := &Request{Terms: Terms{State: &state, Owner: &owner, Expires: &ends}, CVE: "X", Scope: "all", Value: "*", Severity: c.upTo, Future: true}
		p, err := w.Propose(r, &User{Actor: "a"})
		if err != nil {
			t.Fatal(c, err)
		}
		w = world([]triage.Event{p.Event}, c.now, c.then)
		if open := w.Sum.OpenBy[c.now] == 1; open != c.open || (len(w.Sum.Raised[0]) == 1) != c.back {
			t.Errorf("accepted up to %s, then %s: open %v, back %v", c.upTo, triage.Levels[c.now], open, w.Sum.Raised[0])
		}
	}
	// The preview counts what the decision will cover.
	w := world(nil, 0, 1)
	for upTo, want := range map[triage.Level]int{"Low": 1, "all": 2} {
		p, err := w.Propose(&Request{Terms: Terms{State: &state, Owner: &owner, Expires: &ends}, CVE: "X", Scope: "all", Value: "*", Severity: upTo}, &User{Actor: "a"})
		if err != nil || p.Count != want {
			t.Errorf("up to %s: %v, %v", upTo, p, err)
		}
		if w := world([]triage.Event{p.Event}, 0, 1); w.Sum.Totals[3] != want {
			t.Errorf("up to %s: %d are accepted, the preview said %d", upTo, w.Sum.Totals[3], want)
		}
	}
}

// Saying again that something is fixed does not begin the time for the scanner's check anew, however it is said.
func TestFixedIsSaidOnce(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	begin := now
	ann := &User{Name: "Ann", Actor: "ann", Edit: true}
	var history []triage.Event
	say := func(scope, value string, state triage.State) triage.Event {
		t.Helper()
		w := small("analyst", now, history...)
		r := &Request{CVE: "CVE-1", Scope: scope, Value: value, Severity: "all", Terms: Terms{State: &state, Owner: text("Web team")}}
		p, err := w.Propose(r, ann)
		if err != nil {
			t.Fatal(err)
		}
		r.Fingerprint = p.Fingerprint
		made, err := w.Decide(r, ann)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, made...)
		return made[len(made)-1]
	}
	is := func(what string, e triage.Event, at time.Time, waits bool) {
		t.Helper()
		if e.FixedAt != at.Format(timeText) || e.Waiting != waits {
			t.Errorf("%s: counts from %s and waits for approval: %v", what, e.FixedAt, e.Waiting)
		}
	}
	is("first", say("host", "1", "Fixed"), begin, false)
	now = begin.Add(6 * 24 * time.Hour)
	is("again", say("host", "1", "Fixed"), begin, false)
	say("host", "1", "Investigating")
	is("after another state", say("host", "1", "Fixed"), begin, false)
	is("with more hosts", say("group", "Web", "Fixed"), now, true)
	is("another host", say("host", "3", "Fixed"), now, false)
	now = begin.Add(8 * 24 * time.Hour)
	is("after the time", say("host", "1", "Fixed"), now, true)
}

// The list says who approved a decision and when, with the account.
func TestWhoApproved(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	history := []triage.Event{
		{ID: "a", CVE: "CVE-1", Scope: "host", Value: "1", Hosts: []string{"1"}, State: "Duplicate", Severity: "Critical", MaxSeverity: "Critical", Actor: "local:ann", Name: "Ann", At: "2027-02-01T10:00:00.000Z", Waiting: true},
		{ID: "b", CVE: "CVE-1", Approves: "a", Actor: "local:helper", Name: "Elena", At: "2027-02-02T10:00:00.000Z"},
	}
	w := small("analyst", now, history...)
	rows := w.decisions(url.Values{"kind": {"events"}}, &User{}, "")
	if len(rows) != 1 || rows[0].Approval == nil || *rows[0].Approval != (Approval{"local:helper", "Elena", "2027-02-02T10:00:00.000Z", false}) {
		t.Errorf("%+v", rows)
	}
	if one := w.Decision("a", &User{}); one == nil || one.Approval == nil {
		t.Errorf("%+v", one)
	}
}
