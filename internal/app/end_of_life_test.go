package app

import (
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A row of what has no support has the hosts of the list behind it, the figures of the page of the systems, and also programs
// without any finding, each in the version that the host has.
func TestEndOfLife(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	seen := now.AddDate(0, 0, -5)
	hosts := []*triage.Host{
		{ID: "001@pc-1", Name: "pc-1", Group: "Line", OS: "Microsoft Windows 7 Professional 6.1.7601"}, {ID: "002@pc-2", Name: "pc-2", Group: "Line", OS: "Microsoft Windows 7 Ultimate 6.1.7601"},
		{ID: "003@pc-3", Name: "pc-3", Group: "Office", OS: "Microsoft Windows 10 Pro 10.0.19045.1"}, {ID: "004@srv", Name: "srv", Group: "Office", OS: "Ubuntu 24.04.5 LTS"},
	}
	for i, h := range hosts {
		h.Agent = &triage.Agent{Status: "active"}
		b.AddHost(h)
		if i < 3 {
			b.Add(h, &triage.Record{CVE: "CVE-1", Severity: "Critical", Package: h.OS, Condition: "Package default status", Seen: seen})
		}
	}
	b.Add(hosts[0], &triage.Record{CVE: "CVE-2", Severity: "High", Package: "Adobe Flash Player 32 NPAPI", Condition: "Package less than 33.0", Seen: seen})
	b.Add(hosts[3], &triage.Record{CVE: "CVE-3", Severity: "High", Package: "python3.12", Condition: "Package less than 3.13", Seen: seen})
	inv := b.Finish(now)
	dated := triage.NewAffected(now)
	for _, x := range []triage.Version{{Agent: "001", Name: "Adobe Flash Player 32 NPAPI", Version: "32.0.0.371"}, {Agent: "002", Name: "Adobe Flash Player 32 NPAPI", Version: "32.0.0.100"}, {Agent: "003", Name: "Python 3.7.9 (64-bit)", Version: "3.7.9150.0"},
		{Agent: "003", Name: "Python 3.13.1 (64-bit)", Version: "3.13.1150.0"}, {Agent: "004", Name: "Python 3.7.9 (64-bit)", Version: "3.7.9"}} {
		dated.Add(x)
	}
	inv.Checks = &triage.Checks{At: now.Unix(), Affected: triage.NewAffected(now).Done(), Dated: dated.Done()}
	s := &config.Settings{SupportMonths: 6}
	s.SLA.Days = map[triage.Level]int{"Critical": 15, "High": 30, "Medium": 90, "Low": 180, "Unknown": 180}
	w := NewWorld(inv, nil, s, nil, nil, 7, 7, func() time.Time { return now })
	text := func(p *Plan) (out []string) {
		for _, r := range p.Ends {
			out = append(out, fmt.Sprint(r.System, "|", r.Edition, "|", r.Version, "|", r.State, "|", r.Hosts, "|", r.Findings, "|", r.Critical, "|", r.Versions))
		}
		return
	}
	plan := w.mustPlan("of=ends")
	want := []string{
		"Windows 7|Professional|Service Pack 1 (build 7601)|ended|1|1|1|[]", "Windows 7|Ultimate|Service Pack 1 (build 7601)|ended|1|1|1|[]", "Windows 10|Pro|22H2 (build 19045)|ended|1|1|1|[]",
		"Adobe Flash Player|||ended|2|1|0|[{32.0.0.371 1} {32.0.0.100 1}]", "Python 3.7|||ended|1|0|0|[{3.7.9150.0 1}]",
	}
	got := text(plan)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || len(plan.Steps) != 0 || plan.ProgramsUnsynced {
		t.Errorf("got\n%q\nexpected\n%q", got, want)
	}
	if got := text(w.mustPlan("of=ends&find=flash")); len(got) != 1 {
		t.Error("a search:", got)
	}
	if got := text(w.mustPlan("of=ends&risk=critical")); len(got) != 3 {
		t.Error("with critical findings:", got)
	}
	if got := text(w.mustPlan("of=ends&support=soon")); len(got) != 0 {
		t.Error("nothing ends soon:", got)
	}
	table, err := w.PlanTable(url.Values{"of": {"ends"}, "support": {"ended"}})
	if err != nil || len(table) != 6 || len(table[0]) != len(table[1]) {
		t.Errorf("the file: %q, %v", table, err)
	}
	if table, err = w.PlanTable(url.Values{"of": {"nofix"}, "take": {"50"}}); err != nil || len(table) < 2 || len(table[0]) != len(table[1]) {
		t.Errorf("the file of what has no fix: %q, %v", table, err)
	}
	rows := []string{}
	for _, r := range w.mustPlan("of=nofix&take=50").Unfixed {
		rows = append(rows, fmt.Sprint(r.Key, "|", r.Name, "|", r.Edition, "|", r.Version, "|", r.Hosts, "|", r.Findings, "|", r.Ended, "|", r.reason()))
	}
	slices.Sort(rows)
	if want := []string{"operating-system|Windows 10|Pro|22H2 (build 19045)|1|1|2025-10-14|end-of-support", "operating-system|Windows 7|Professional|Service Pack 1 (build 7601)|1|1|2020-01-14|end-of-support", "operating-system|Windows 7|Ultimate|Service Pack 1 (build 7601)|1|1|2020-01-14|end-of-support"}; !slices.Equal(rows, want) {
		t.Errorf("without a fix: %q", rows)
	}
	inv.Checks.Dated = nil
	w = NewWorld(inv, nil, s, nil, nil, 7, 7, func() time.Time { return now })
	if p := w.mustPlan("of=ends"); !p.ProgramsUnsynced || len(p.Ends) != 4 {
		t.Errorf("before the first answer only what has a finding is known: %q, %v", text(p), p.ProgramsUnsynced)
	}
}

// One row can have hosts with and without a rule: it says only what holds for all of them.
func TestARowSaysWhatHoldsForAllHosts(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for _, name := range []string{"a", "b"} {
		b.AddHost(&triage.Host{ID: name, Name: name, OS: "Microsoft Windows Server 2016 Standard 10.0.14393.1"})
	}
	inv := b.Finish(now)
	for match, until := range map[string]string{"a": "", "b": "", "*": "2030-01-01", "none": ""} {
		s := &config.Settings{SupportMonths: 6, Support: []triage.SupportRule{{Match: match, Until: "2030-01-01", Reason: "the machine needs it"}}}
		w := NewWorld(inv, nil, s, nil, nil, 7, 7, func() time.Time { return now })
		ends, systems := w.mustPlan("of=ends").Ends, w.mustPlan("of=systems").Systems
		if len(ends) != 1 || len(systems) != 1 || systems[0].Support == nil {
			t.Fatalf("%s: %+v, %+v", match, ends, systems)
		}
		for _, x := range []*Support{&ends[0].Support, systems[0].Support} {
			if x.State != supportSoon || x.Until != until || (x.Reason == "") != (until == "") || ends[0].Hosts != 2 {
				t.Errorf("%s: %+v", match, x)
			}
		}
	}
}

// Each row opens exactly its hosts, and a system has the same figures as on its own page.
func TestEndOfLifeAgreesWithTheOtherPages(t *testing.T) {
	now := time.Now()
	w := NewWorld(scan.DemoFleet(now), nil, &config.Settings{SupportMonths: 12}, nil, nil, 7, 7, func() time.Time { return now })
	systems := map[string]SystemRow{}
	for _, r := range w.mustPlan("of=systems&take=50").Systems {
		systems[systemID{r.Name, r.Edition, r.Version}.String()] = r
	}
	kinds := map[string]int{}
	for _, r := range w.mustPlan("of=ends").Ends {
		kinds[r.Kind]++
		q := url.Values{"product": {r.Name}, "support": {r.State}}
		if r.Kind == "system" {
			full := systemID{r.System, r.Edition, r.Version}.String()
			q.Set("system", full)
			if s := systems[full]; s.Hosts != r.Hosts || s.Findings != r.Findings || s.Critical != r.Critical || s.Unchecked != r.Unchecked {
				t.Errorf("%s: %+v, on its page %+v", full, r, s)
			}
		}
		if n := len(w.hosts(q, &User{}, "")); n != r.Hosts {
			t.Errorf("%s %s: %d hosts, the list has %d", r.Name, r.Version, r.Hosts, n)
		}
	}
	if kinds["system"] == 0 || kinds["program"] < 2 {
		t.Error("the demo shows too little:", kinds)
	}
}

// The rows of what no update removes are all of it, and each opens as many findings as it says.
func TestRowsWithoutAFix(t *testing.T) {
	rows := 0
	for seed := range uint64(60) {
		f, chance := newPatchFleet(seed)
		if seed%3 > 0 {
			f.addReports()
		}
		w := NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		plan, all := w.mustPlan("of=nofix&take=50"), Tally{}
		for _, r := range plan.Unfixed {
			all.add(r.Tally)
			list, err := w.List(url.Values{"unfixed": {r.Key}, "system": {r.System}, "state": {"open"}, "asset": {plan.Kind}, "take": {"50"}, "limit": {"500"}}, &User{}, false)
			if err != nil || *list.Findings != r.Findings || r.Hosts == 0 || r.Hosts > r.Findings {
				t.Fatalf("seed %d, %s: %+v, the list has %v, %v", seed, r.Key, r, list, err)
			}
			rows++
		}
		if all.Findings != plan.NoFix.Findings || all.Critical != plan.NoFix.Critical || plan.Updates != len(plan.Unfixed) || len(plan.Steps) != 0 {
			t.Fatalf("seed %d: %+v of %+v", seed, all, plan.NoFix)
		}
	}
	if rows < 100 {
		t.Error("nearly nothing was looked at:", rows)
	}
}
