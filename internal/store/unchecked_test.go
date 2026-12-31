package store

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A fix without a proof is checked once, also when the time is missing at which it was recorded.
func TestFixesWithoutAProofAreChecked(t *testing.T) {
	s := must(OpenSQLite(t.Context(), ":memory:"))(t)
	defer s.Close()
	unchecked := func(what string, want bool) {
		t.Helper()
		equal(t, what, must(s.Unchecked(t.Context(), "2027-01-01"))(t), want)
	}
	add := func(cve string, proof *triage.Proof, time bool) triage.Change {
		c := triage.Change{Day: "2027-01-05", CVE: cve, Host: "1@a", Name: "a", Severity: 3, Proof: proof}
		if err := s.AddChanges(t.Context(), Fixed, c.Day, []triage.Change{c}); err != nil {
			t.Fatal(err)
		}
		if !time {
			if err := s.exec(t.Context(), "UPDATE triage_changes SET at=NULL WHERE cve=$1", cve); err != nil {
				t.Fatal(err)
			}
		}
		return c
	}
	check := func(all ...triage.Change) {
		t.Helper()
		if err := s.TakeBack(t.Context(), CheckTime(), true, all, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	unchecked("nothing", false)
	add("proven", &triage.Proof{By: triage.Wazuh}, true)
	unchecked("with a proof", false)
	one := add("one", nil, false)
	unchecked("without a proof", true)
	at := CheckTime()
	two := add("two", nil, true)
	late := add("late", nil, false) // while the check runs
	if err := s.TakeBack(t.Context(), at, true, []triage.Change{one}, nil, nil); err != nil {
		t.Fatal(err)
	}
	unchecked("two came while it was checked", true)
	check(two, late)
	unchecked("all are checked", false)
	add("three", nil, false)
	unchecked("one more", true)
	if err := s.AddPending(t.Context(), []triage.Pending{{Change: triage.Change{CVE: "three", Host: "1@a", Name: "a"}, Since: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	unchecked("it is open again already", false)
}

// A fix counts with a proof and without one, until its finding is back. Only one without a proof is looked at again.
func TestFixesWithAndWithoutAProof(t *testing.T) {
	s := must(OpenSQLite(t.Context(), ":memory:"))(t)
	defer s.Close()
	const day = "2027-01-05"
	proof := &triage.Proof{By: triage.Wazuh}
	back := triage.Change{CVE: "back", Host: "1@a", Name: "a", Severity: 3, Proof: proof}
	ok(t, s.AddChanges(t.Context(), Fixed, day, []triage.Change{
		{CVE: "proven", Host: "1@a", Name: "a", Severity: 3, Proof: proof},
		{CVE: "unproven", Host: "1@a", Name: "a", Severity: 3},
		back,
	}))
	ok(t, s.AddChanges(t.Context(), Reopened, "2027-01-06", []triage.Change{back}))
	cves := func(rows []triage.Change) (out []string) {
		for _, c := range rows {
			out = append(out, c.CVE)
		}
		return out
	}
	equal(t, "still fixed", cves(must(s.FixesSince(t.Context(), day))(t)), []string{"proven", "unproven"})
	equal(t, "without a proof", cves(must(s.UnprovenSince(t.Context(), day))(t)), []string{"unproven"})
	equal(t, "fixed before the day", len(must(s.FixesSince(t.Context(), "2027-01-06"))(t)), 0)
}

// A fix waits for the list of its host for longer than fixes are looked back at. It is checked until TakeBack was about all.
func TestAFixIsNotForgottenWhileItWaits(t *testing.T) {
	s := must(OpenSQLite(t.Context(), ":memory:"))(t)
	defer s.Close()
	from := func(day string) string { t.Helper(); return must(s.CheckFrom(t.Context(), day))(t) }
	c := triage.Change{Day: "2027-01-05", CVE: "one", Host: "1@a", Name: "a", Severity: 3}
	if err := s.AddChanges(t.Context(), Fixed, c.Day, []triage.Change{c}); err != nil {
		t.Fatal(err)
	}
	equal(t, "before the first check", from("2027-01-01"), "2027-01-01")
	if err := s.KeepChecking(t.Context(), "2027-01-01"); err != nil {
		t.Fatal(err)
	}
	if err := s.TakeBack(t.Context(), CheckTime(), false, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	equal(t, "two months later", from("2027-03-01"), "2027-01-01")
	equal(t, "an earlier day counts too", from("2026-12-01"), "2026-12-01")
	equal(t, "it is still to be checked", must(s.Unchecked(t.Context(), from("2027-03-01")))(t), true)
	if err := s.TakeBack(t.Context(), CheckTime(), true, []triage.Change{c}, nil, nil); err != nil {
		t.Fatal(err)
	}
	equal(t, "nothing waits", from("2027-03-01"), "2027-03-01")
	equal(t, "nothing is left", must(s.Unchecked(t.Context(), "2027-01-01"))(t), false)
}
