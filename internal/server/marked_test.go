package server

import (
	"cmp"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// With 30 days to confirm a fix, the list of programs says long before that a version with the flaw is still installed.
// Then a finding that somebody marked as fixed is open again after 7 days, and after an update of the program it is not.
func TestMarkedFixedWhileItsTimeGoesOn(t *testing.T) {
	for _, hours := range []string{"24", "720"} {
		for state, back := range map[triage.State]string{"Fixed": "Needs review", triage.Checked: "Needs review"} {
			for _, system := range []string{"Ubuntu 22.04.5 LTS", ""} {
				t.Run(cmp.Or(system, "Windows")+" "+hours+" "+string(state), func(t *testing.T) { markedWhile(t, system, hours, state, back) })
			}
		}
	}
}

func markedWhile(t *testing.T, system, hours string, said triage.State, open string) {
	const cve = "CVE-2026-1"
	x := &installers{system: system, findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}, {cve, "Tool A", "7.0"}}}, programs: map[string]map[string][]string{"1": {"Tool A": {"7.0"}}}}
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": hours}), ":memory:", "a")
	s.scanner = x
	n := 0
	look := func(programs map[string][]string) {
		t.Helper()
		x.programs["1"] = programs
		n++
		time.Sleep(3 * time.Millisecond) // what is saved is told apart by the millisecond
		s.programs = map[string]time.Time{}
		readNow(t, s, fmt.Sprint(n))
	}
	is := func(what, flawed, state string) {
		t.Helper()
		all, err := s.db.Pending(t.Context())
		ok(t, err)
		if len(all) != 1 || all[0].Flawed != flawed {
			t.Fatalf("%s: %+v", what, all)
		}
		now := s.fresh()
		i := now.Inv.CVE(cve)
		p := now.Inv.Finding(i, now.Inv.Host("1@pc1")) - int(now.Inv.First[i])
		got := triage.States[0]
		if e := now.Sum.Applied[i][p]; e != nil {
			got = e.State
		}
		if string(got) != state {
			t.Errorf("%s: %s instead of %s", what, got, state)
		}
	}
	there := map[string][]string{"Tool A": {"7.0"}}
	look(there)
	x.findings["1"] = x.findings["1"][:1]
	look(there)
	// Wazuh lost it 9 days ago, and somebody has decided 8 days ago.
	all, err := s.db.Pending(t.Context())
	ok(t, err)
	for i := range all {
		all[i].Noted = time.Now().Add(-9 * 24 * time.Hour)
		all[i].Since = all[i].Noted // with 24 hours it is due, with 720 not
	}
	ok(t, s.db.AddPending(t.Context(), all))
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "e1", CVE: cve, Scope: "host", Value: "1@pc1", Hosts: []string{"1@pc1"}, State: said, MaxSeverity: "Critical", Actor: "ada", At: store.Stamp(time.Now().Add(-8 * 24 * time.Hour))}}, 0, ""))
	closed := string(said)
	look(map[string][]string{triage.PartOfList: {}})
	is("the list has not shown it since", "", closed)
	look(there)
	is("the old version is there", "Tool A 7.0", open)
	for n := range 3 { // the same list again and again, also when the finding is due
		look(there)
		is(fmt.Sprint("nothing has changed, look ", n+2), "Tool A 7.0", open)
	}
	look(map[string][]string{triage.PartOfList: {}})
	if system == "" {
		// The program can be one of a user who is not signed in, so what the list has shown after the decision still holds.
		is("missing in a list of Windows", "Tool A 7.0", open)
	} else {
		is("the list is not certain yet, and does not have it", "", closed)
	}
	look(map[string][]string{"Tool A": {"unknown build"}})
	is("a version that nobody can judge", "", closed)
	look(there)
	is("the old version again", "Tool A 7.0", open)
	look(map[string][]string{})
	// That it is missing proves nothing, so what the list has shown after the decision still holds.
	is("it is missing", "Tool A 7.0", open)
	if n := s.fixes(t, cve); n != 0 {
		t.Error("fixed, although the program is only missing in the list:", n)
	}
}
