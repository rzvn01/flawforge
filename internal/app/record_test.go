package app

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Wazuh does not report five findings any more. Only those count as fixed whose program is gone or new enough.
func TestAFixNeedsTheProgramGone(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	begin := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	fleet := func(at time.Time, cves ...string) *triage.Inventory {
		b := triage.NewBuilder()
		for _, id := range []string{"001", "002"} {
			h := &triage.Host{ID: id + "@pc", Name: "pc", OS: "Windows 10 10.0.19045.5131", Agent: &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}}
			if at.Sub(begin) > 24*time.Hour {
				h.OS = "Windows 10 10.0.19045.5608"
			}
			for _, cve := range append(cves, "stays", "old") {
				if id == "001" && cve == "old" || id == "002" && cve != "stays" && cve != "old" {
					continue
				}
				r := triage.Record{CVE: cve, Severity: "High", Package: cve, Condition: "Package less than 5", Version: "4", Seen: begin}
				if cve == "system" {
					r.Package, r.Condition = h.OS, "Package less than 10.0.19045.5608"
				} else if cve == "unclear" {
					r.Condition, r.Version = "Package default status", "1"
				}
				if err := b.Add(h, &r); err != nil {
					t.Fatal(err)
				}
			}
		}
		return b.Finish(at)
	}
	programs := map[string][]string{"there": {"4"}, "updated": {"5"}, "unclear": {"1"}, "old": {"4"}}
	var lists map[string]map[string][]string
	installed := func(agents, names []string) map[string]map[string][]string { return lists }
	inv := fleet(begin, "there", "updated", "removed", "unclear", "system")
	round := func(hours int, list map[string][]string) (r Recorded, fixed []string) {
		at := begin.Add(time.Duration(hours) * time.Hour)
		if lists = map[string]map[string][]string{}; list != nil {
			lists["001"] = list
		}
		next := fleet(at)
		settings := config.Standard()
		if r, err = NewWorld(inv, nil, &settings, map[string]Exploit{"another": {}}, nil, 7, 7, func() time.Time { return at }).Record(t.Context(), db, next, 24*time.Hour, installed); err != nil {
			t.Fatal(err)
		}
		inv = next
		rows, err := db.RecentChanges(t.Context(), "2000-01-01", 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range rows {
			fixed = append(fixed, c.CVE)
		}
		slices.Sort(fixed)
		return r, fixed
	}
	round(1, programs)
	// Two that an earlier version noted: the CVE of one is still on another host, that of the other is nowhere.
	for _, cve := range []string{"old", "nowhere"} {
		if err := db.AddPending(t.Context(), []triage.Pending{{Change: triage.Change{CVE: cve, Host: "001@pc", Day: "2027-03-01"}, Since: begin}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		hours   int
		list    map[string][]string
		waiting int
		fixed   string
	}{
		{26, nil, 6, "[system]"}, // nothing is known about the host
		{32, programs, 5, "[system updated]"},
		{38, programs, 5, "[system updated]"},
		{800, programs, 5, "[system updated]"},
		{806, map[string][]string{"there": {"6"}, "unclear": {"2"}, "old": {"4"}}, 3, "[system there updated]"}, // "removed" is only not in the list of a Windows host,
	} {
		if r, fixed := round(c.hours, c.list); r.Waiting != c.waiting || fmt.Sprint(fixed) != c.fixed {
			t.Errorf("after %d hours: %d wait, fixed %v", c.hours, r.Waiting, fixed)
		}
	}
	// Without lists of programs, time alone proves nothing.
	installed = nil
	if r, fixed := round(812, nil); r.Waiting != 3 || len(fixed) != 3 {
		t.Errorf("without lists: %d wait, fixed %v", r.Waiting, fixed)
	}
	// The build of the system has reached the limit of its line.
	if rows, err := db.HistoryOfCVE(t.Context(), "system", 10); err != nil || len(rows) != 1 || rows[0].Kind != store.Fixed || !strings.Contains(rows[0].Proof.String(), "10.0.19045.5131 is now 10.0.19045.5608") {
		t.Errorf("the system: %+v, %v", rows, err)
	}
}

// What Wazuh does not report on any host for long, although several had it, was no fix, but it is no finding either. The
// setting says how long, and what matters most never leaves like this.
func TestWazuhTakesSomethingBack(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	fleet := func(versions ...string) *triage.Inventory {
		b := triage.NewBuilder()
		if err := b.Add(&triage.Host{ID: "9@pc", Name: "pc", OS: "Windows 10 10.0.19045.1"}, &triage.Record{CVE: "other", Package: "other"}); err != nil {
			t.Fatal(err)
		}
		for _, v := range versions {
			if err := b.Add(&triage.Host{ID: "9@pc", Name: "pc", OS: "Windows 10 10.0.19045.1"}, &triage.Record{CVE: "X", Package: "Tool", Version: v}); err != nil {
				t.Fatal(err)
			}
		}
		return b.Finish(now)
	}
	waiting := func(hosts, days int) (out []triage.Pending) {
		for i := range hosts {
			out = append(out, triage.Pending{Change: triage.Change{CVE: "X", Host: string(rune('a' + i)), Severity: 3}, Program: "Tool", Version: "1.5", Kept: now.AddDate(0, 0, -days)})
			for ago := days; ago >= 0; ago -= 5 {
				out[i].Looked = triage.Looked(out[i].Looked, now.AddDate(0, 0, -ago))
			}
		}
		return out
	}
	for _, c := range []struct {
		what        string
		hosts, days int
		inv         *triage.Inventory
		want        int
		change      func(p *triage.Pending, q *triage.Quiet)
	}{
		{"on three hosts, for long", 3, 35, fleet(), 3, nil},
		{"another version has it", 3, 35, fleet("1.4"), 3, nil},
		{"one host has it still", 3, 35, fleet("1.5"), 0, nil},
		{"not long enough", 3, 29, fleet(), 0, nil},
		{"two hosts are not enough", 2, 100, fleet(), 0, nil},
		{"critical", 3, 200, fleet(), 0, func(p *triage.Pending, _ *triage.Quiet) { p.Severity = 4 }},
		{"nobody has rated it", 3, 200, fleet(), 0, func(p *triage.Pending, _ *triage.Quiet) { p.Severity = 0 }},
		{"known to be exploited", 3, 200, fleet(), 0, func(p *triage.Pending, _ *triage.Quiet) { p.CVE = "exploited" }},
		{"only people close it", 3, 200, fleet(), 0, func(_ *triage.Pending, q *triage.Quiet) { q.Days = 0 }},
		{"a shorter time was chosen", 3, 10, fleet(), 3, func(_ *triage.Pending, q *triage.Quiet) { q.Days = 10 }},
		{"its version surely has the flaw", 3, 200, fleet(), 0, func(p *triage.Pending, _ *triage.Quiet) { p.Sure = true }},
		{"nobody has looked in between", 3, 200, fleet(), 0, func(p *triage.Pending, _ *triage.Quiet) { p.Looked = []int{p.Looked[0], p.Looked[len(p.Looked)-1]} }},
	} {
		list := waiting(c.hosts, c.days)
		quiet := &triage.Quiet{Days: 30, Exploited: func(cve string) bool { return cve == "exploited" }}
		for i := range list {
			if c.change != nil {
				c.change(&list[i], quiet)
			}
		}
		seen, withdrawn := takenBack(slices.Clone(list), list, c.inv, quiet)
		for _, p := range withdrawn {
			if text := p.Proof.String(); p.Why != triage.WhyQuiet || !strings.HasPrefix(text, "not found by ") {
				t.Errorf("%s: %s, %q", c.what, p.Why, text)
			}
		}
		if len(withdrawn) != c.want || len(seen) != c.hosts-c.want {
			t.Errorf("%s: %d withdrawn, %d left", c.what, len(withdrawn), len(seen))
		}
	}
}

// allUpdated says that each program is installed in a version that is above every limit here.
func allUpdated(agents, names []string) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for _, id := range agents {
		out[id] = map[string][]string{}
		for _, name := range names {
			out[id][name] = []string{"9.9"}
		}
	}
	return out
}
