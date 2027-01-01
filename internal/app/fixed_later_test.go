package app

import (
	"fmt"
	"slices"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// fixSite has one CVE on hosts pc1, pc2, ..., each in a group and with a package of its own: a fix for a package is known for all
// hosts that have it. A fix is known where it says so.
func fixSite(fix ...bool) *triage.Inventory {
	b := triage.NewBuilder()
	for i, known := range fix {
		id := fmt.Sprintf("pc%d", i+1)
		r := &triage.Record{CVE: "X", Package: "of-" + id, Version: "1", Severity: "High", Seen: noon.AddDate(0, 0, -1)}
		if known {
			r.Condition = "Package less than 2"
		}
		b.Add(&triage.Host{ID: id, Name: id, OS: "Ubuntu 22.04", Group: id}, r)
	}
	return b.Finish(noon)
}

// Whoever accepted a risk while there was no fix did not decide against the fix. On such a host it awaits review again once a
// fix is known, and nowhere else.
func TestAcceptedBeforeThereWasAFix(t *testing.T) {
	type on = []bool
	all := Request{Scope: "all", Value: "*", Severity: "all"}
	rule := all
	rule.Future = true
	one := Request{Scope: "host", Value: "pc1", Severity: "High"}
	both := Request{Scope: "selection", Value: "Selected hosts", Severity: "High", Hosts: []string{"pc1", "pc2"}}
	for _, c := range []struct {
		what        string
		request     Request
		state       triage.State
		before, now on
		back        on
	}{
		{"still none", all, accepted, on{false, false}, on{false, false}, on{false, false}},
		{"a fix for one of them", all, accepted, on{false, false}, on{true, false}, on{true, false}},
		{"it was known on one", all, accepted, on{true, false}, on{true, true}, on{false, true}},
		{"it was known on both", all, accepted, on{true, true}, on{true, true}, on{false, false}},
		{"one host", one, accepted, on{false}, on{true}, on{true}},
		{"chosen hosts", both, accepted, on{false, true}, on{true, true}, on{true, false}},
		{"a rule, and a host that came later", rule, accepted, on{false}, on{true, true}, on{true, true}},
		{"a rule made with a fix in sight, and a host that came later", rule, accepted, on{true, false}, on{true, true, true}, on{false, true, false}},
		{"a fact does not change", all, "Not affected", on{false}, on{true}, on{false}},
	} {
		owner, ends := "me", isoDay(int(noon.Unix()/86400)+30)
		r := c.request
		r.CVE, r.Terms = "X", Terms{State: &c.state, Owner: &owner, Expires: &ends, Reason: &owner}
		if c.state != accepted {
			r.Terms.Expires = nil
		}
		user := &User{Actor: "a", Edit: true}
		p, err := worldOf(fixSite(c.before...), config.Standard(), nil).Propose(&r, user)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		closed := func(w *World, back on) {
			t.Helper()
			d, err := w.Detail("X")
			if err != nil {
				t.Fatal(err)
			}
			for i, h := range d.Hosts {
				page, err := w.HostPage(h.ID)
				if err != nil {
					t.Fatal(err)
				}
				row := page.CVEs[0]
				if open := h.State == "Needs review"; open != back[i] || h.Repairable != open || row.State != h.State || row.Repairable != open || h.Overtaken != nil || h.Raised {
					t.Errorf("%s: %s is %s, a fix came later %v, expected back %v", c.what, h.ID, h.State, h.Repairable, back[i])
				}
			}
		}
		closed(worldOf(fixSite(c.before...), config.Standard(), nil, p.Event), make(on, len(c.before)))
		w := worldOf(fixSite(c.now...), config.Standard(), nil, p.Event)
		closed(w, c.back)

		// The teams see the same, and nothing about the hosts of others.
		for i := range c.now {
			in := make([]bool, len(c.now))
			in[i] = true
			inv, from := w.Inv.Part(in)
			part, err := w.Part(nil, inv, from)
			if err != nil {
				t.Fatal(err)
			}
			closed(part, c.back[i:i+1])
			for _, e := range part.Events.All() {
				if slices.ContainsFunc(e.WithoutFix, func(id string) bool { return id != triage.NoFixAnywhere && id != inv.Hosts[0].ID }) {
					t.Errorf("%s: the history of %s names %v", c.what, inv.Hosts[0].ID, e.WithoutFix)
				}
			}
		}
		if !slices.Contains(c.back, true) {
			continue
		}
		// Accepted again with the fix in sight, by a new decision or an edit, it stays.
		again, err := w.Propose(&r, user)
		if err != nil {
			t.Fatal(err)
		}
		if same := w.same(&again.Event); same != nil {
			t.Errorf("%s: accepting it again counts as no change", c.what)
		}
		text := "with the fix in sight"
		edited, err := w.Edit(p.Event.ID, w.Events.Len(), Terms{Reason: &text}, user)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range []triage.Event{again.Event, edited[0]} {
			closed(worldOf(w.Inv, config.Standard(), nil, append(eventsOf(w), e)...), make(on, len(c.now)))
		}
	}
}

// A machine that is enrolled again has another ID, and the decision goes on for it.
func TestAcceptedBeforeThereWasAFixOnAnEnrolledAgainHost(t *testing.T) {
	e := triage.Event{ID: "e", CVE: "X", Scope: "selection", Value: "Selected hosts", Severity: "High", MaxSeverity: "High", State: accepted, Hosts: []string{"old", "pc2"}, WithoutFix: []string{"old"}, At: "2027-01-01T00:00:00.000Z"}
	inv := triage.Join(fixSite(true, true), &triage.Reports{Scanners: []string{triage.Wazuh}, Former: map[string]string{"old": "pc1"}})
	w := worldOf(inv, config.Standard(), nil, e)
	d, err := w.Detail("X")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range d.Hosts {
		if h.Repairable != (h.ID == "pc1") {
			t.Errorf("%s: %s, a fix came later %v", h.ID, h.State, h.Repairable)
		}
	}
	if e.WithoutFix[0] != "old" {
		t.Error("the saved decision was changed")
	}
}
