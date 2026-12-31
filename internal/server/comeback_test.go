package server

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh loses findings although their programs are still installed. They stay open from the first moment, with their
// first day, decision and owner, and nothing says that they are new or have been opened again.
func TestWhatIsStillInstalledComesBack(t *testing.T) {
	const there, unsure, updated, gone, decided = "CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4", "CVE-2026-5"
	x := &installers{findings: map[string][][3]string{"1": {{"CVE-2026-9", "stays", "1"}}}, programs: map[string]map[string][]string{"1": {}}}
	for _, cve := range []string{there, unsure, updated, gone, decided} {
		x.findings["1"] = append(x.findings["1"], [3]string{cve, "of " + cve, "7.0"})
		x.programs["1"]["of "+cve] = []string{"7.0"}
	}
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "720"}), ":memory:", "a")
	s.scanner = x
	n := 0
	read := func() {
		n++
		s.programs = map[string]time.Time{} // six hours later
		readNow(t, s, fmt.Sprint(n))
	}
	read()
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "e1", CVE: decided, Scope: "all", Value: "*", Hosts: []string{"1@pc1"}, State: "Risk accepted", Owner: "Platform team", MaxSeverity: "Critical", At: store.Stamp(time.Now())}}, 0, ""))
	type view struct {
		seen  int
		state triage.State
		owner string
	}
	open := func() map[string]view {
		out := map[string]view{}
		now := s.fresh()
		for i := range now.Inv.CVEs {
			if p := now.Inv.Finding(i, now.Inv.Host("1@pc1")); p >= 0 {
				v := view{seen: int(now.Inv.Seen[p])}
				if applied := now.Sum.Applied[i]; applied != nil && applied[p-int(now.Inv.First[i])] != nil {
					e := applied[p-int(now.Inv.First[i])]
					v.state, v.owner = e.State, e.Owner
				}
				out[now.Inv.CVEs[i].ID] = v
			}
		}
		return out
	}
	before := open()
	if len(before) != 6 || before[decided].owner != "Platform team" {
		t.Fatal("setup", before)
	}
	digest := func() int {
		w := s.fresh().World
		a := w.Digest("all", 7, w.Attention(7, time.Now(), nil))
		return a.Late.Findings + a.Soon.Findings
	}
	messages := digest()

	x.findings["1"] = x.findings["1"][:1]
	x.programs["1"]["of "+unsure] = []string{"unknown build"}
	x.programs["1"]["of "+updated] = []string{"9.0"}
	delete(x.programs["1"], "of "+gone)
	read()
	if got := open(); len(got) != 6 || got[there] != before[there] || got[decided] != before[decided] {
		t.Error("lost, and nobody has looked yet:", got)
	}
	check := func(what string) {
		t.Helper()
		got := open()
		for _, cve := range []string{there, unsure, decided, "CVE-2026-9"} {
			if got[cve] != before[cve] {
				t.Errorf("%s: %s is %+v and was %+v", what, cve, got[cve], before[cve])
			}
		}
		if len(got) != 5 { // the removed one too, until its time is over; the updated one is fixed
			t.Errorf("%s: %+v", what, got)
		}
		rows, err := s.db.RecentChanges(t.Context(), "2000-01-01", 100)
		ok(t, err)
		if len(rows) != 1 || digest() != messages {
			t.Errorf("%s: %d changes, %d findings in the daily message, %d before", what, len(rows), digest(), messages)
		}
	}
	read()
	check("after one look")
	read()
	check("later")

	// Rows from the first days lack what was not noted then.
	all, err := s.db.Pending(t.Context())
	ok(t, err)
	if len(all) != 4 {
		t.Error("waiting:", len(all))
	}
	for i := range all {
		all[i].Away, all[i].AwaySeen, all[i].AwayOf, all[i].Shown = 0, 0, "", false
	}
	ok(t, s.db.AddPending(t.Context(), all))
	read()
	check("with less that is noted")

	// The figures of the report: no finding is new today or came back, there are only more.
	day := func(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	period, err := s.fresh().World.PeriodOf(url.Values{"period": {"dates"}, "from": {day(1)}, "to": {day(0)}})
	ok(t, err)
	m, err := s.fresh().World.Management(t.Context(), s.db, period, "", "", 400)
	ok(t, err)
	if m.Balance.All.New != 0 || m.Balance.All.Reopened != 0 || m.Balance.All.Fixed != 1 {
		t.Errorf("the report: %+v", m.Balance.All)
	}
}
