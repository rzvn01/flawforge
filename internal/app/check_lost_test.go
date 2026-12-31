package app

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func TestCheckLostNeedsApproval(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann, bob := &User{Name: "Ann", Actor: "ann", Edit: true}, &User{Name: "Bob", Actor: "bob", Edit: true}
	since := now.Add(-time.Hour)
	var history []triage.Event
	open := func() *World {
		w := small("analyst", now, history...)
		at := map[int]*triage.Loss{}
		for _, host := range []string{"1", "2"} {
			at[w.Inv.Finding(w.Inv.CVE("CVE-1"), w.Inv.Host(host))] = &triage.Loss{Since: since, By: "Trivy", Why: triage.WhyShrunk}
		}
		w.Inv.SetLost(at)
		return NewWorld(w.Inv, history, w.Settings, nil, nil, 7, 7, w.Now)
	}
	is := func(what string, unreported int, first triage.State) {
		t.Helper()
		w := open()
		page, _ := w.Detail("CVE-1")
		got := page.Hosts[slices.IndexFunc(page.Hosts, func(h CVEHost) bool { return h.ID == "1" })].State
		if n := w.Figures(ann).Unreported; n != unreported || got != first {
			t.Errorf("%s: %d not reported, %s", what, n, got)
		}
	}
	is("before", 2, "Needs review")
	made, what, err := open().CheckLost(&Check{List: url.Values{"why": {triage.WhyShrunk}}, Owner: "Web team"}, ann)
	if err != nil || len(made) != 1 || !made[0].Waiting || what.Findings != 2 || what.CVEs != 1 {
		t.Fatal(made, what, err)
	}
	history = append(history, made...)
	is("asked for", 2, "Needs review")
	if _, err := open().Approve([]string{made[0].ID}, ann); err == nil {
		t.Error("approved by the one who asked")
	}
	approved, err := open().Approve([]string{made[0].ID}, bob)
	if err != nil {
		t.Fatal(err)
	}
	history = append(history, approved...)
	is("approved", 0, triage.Checked)

	// It is about what was missing when somebody looked.
	since = now.Add(time.Hour)
	is("missing again later", 2, "Needs review")
	reason := "another note"
	later, err := open().Edit(made[0].ID, len(history), Terms{Reason: &reason}, ann)
	if err != nil || later[0].FixedAt != made[0].FixedAt {
		t.Error("an edit checks again:", later, err)
	}

	state := triage.Checked
	for name, r := range map[string]*Request{
		"what is reported": {CVE: "CVE-1", Scope: "host", Value: "3"},
		"hosts to come":    {CVE: "CVE-1", Scope: "group", Value: "Web", Future: true},
		"some of both":     {CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", Hosts: []string{"1", "3"}},
	} {
		r.Severity, r.Terms = "all", Terms{State: &state, Owner: text("Web team")}
		if _, err := open().Propose(r, ann); err == nil {
			t.Error("a decision for", name)
		}
	}
}
