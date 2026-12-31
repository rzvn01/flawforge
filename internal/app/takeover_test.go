package app

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func said(t *testing.T, w *World) map[string]string {
	out := everything(t, w)
	keep := func(what string, x any, err error) {
		text, _ := json.Marshal(x)
		out[what] = fmt.Sprint(string(text), err)
	}
	for _, text := range []string{"team=a&take=50", "team=b&take=50", "group=web&take=50", "critical=yes&take=50", "window=Friday&take=50", "asset=host&take=80%25"} {
		q, _ := url.ParseQuery(text)
		plan, err := w.Plan(q)
		keep("plan "+text, plan, err)
		table, err := w.PlanTable(q)
		keep("plan file "+text, table, err)
	}
	for _, scope := range [][2]string{{"", ""}, {"a", ""}, {"b", ""}, {"", "web"}} {
		s, err := w.scopeOf(scope[0], scope[1])
		if err == nil {
			keep(fmt.Sprint("updates ", scope), w.updates(s, 50), nil)
		}
	}
	for n := range w.Inv.Hosts {
		page, err := w.HostPage(w.Inv.Hosts[n].ID)
		keep("host "+w.Inv.Hosts[n].ID, page, err)
	}
	keep("teams", w.TeamCounts(), nil)
	return out
}

func TestTakeoverAfterEveryChange(t *testing.T) {
	compared, changed := 0, map[string]int{}
	for seed := range uint64(12) {
		f, chance := newPatchFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		if len(f.inv.CVEs) == 0 {
			continue
		}
		s, exploited, events, now := f.settings, maps.Clone(f.exploited), []triage.Event{}, f.now
		world := func(verify int) *World {
			own := s // as after a save: other pointers
			own.Owners, own.HostOwners, own.HostContext = maps.Clone(s.Owners), slices.Clone(s.HostOwners), slices.Clone(s.HostContext)
			at := now
			return NewWorld(f.inv, slices.Clone(events), &own, maps.Clone(exploited), chance, verify, 7, func() time.Time { return at })
		}
		cve := func(k int) string { return f.inv.CVEs[k%len(f.inv.CVEs)].ID }
		host := &f.inv.Hosts[int(seed)%len(f.inv.Hosts)]
		add := func(e triage.Event) {
			e.ID, e.At, e.MaxSeverity, e.Owner, e.Actor = fmt.Sprint("e", len(events)), now.UTC().Format(time.RFC3339), "Critical", "a", "x"
			events = append(events, e)
		}
		before := world(7)
		before.Warm()
		old := said(t, before)
		for _, step := range []struct {
			what string
			do   func()
		}{
			{"decision for all", func() { add(triage.Event{CVE: cve(0), Scope: "all", Value: "*", State: "Not affected"}) }},
			{"two at one moment", func() {
				add(triage.Event{CVE: cve(1), Scope: "all", Value: "*", State: "Remediation required"})
				add(triage.Event{CVE: cve(1), Scope: "all", Value: "*", State: "False positive"})
			}},
			{"for a host", func() {
				add(triage.Event{CVE: cve(2), Scope: "host", Value: host.ID, Hosts: []string{host.ID}, State: "Not affected"})
			}},
			{"for a group", func() {
				add(triage.Event{CVE: cve(3), Scope: "group", Value: "web", State: "Not affected", Future: true})
			}},
			{"until a day", func() {
				add(triage.Event{CVE: cve(4), Scope: "all", Value: "*", State: "Risk accepted", Expires: now.AddDate(0, 0, 2).Format(time.DateOnly)})
			}},
			{"taken back", func() {
				events = append(events, triage.Event{ID: "r", Revokes: "e0", At: now.UTC().Format(time.RFC3339), Actor: "x"})
			}},
			{"it ran out", func() { now = now.AddDate(0, 0, 4) }},
			{"midnight", func() { now = now.Truncate(24 * time.Hour).Add(24*time.Hour + time.Second) }},
			{"due days", func() {
				s.SLA.Days = map[triage.Level]int{"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Unknown": 5}
			}},
			{"owners", func() { s.HostOwners = []triage.TeamRule{{Match: "db", Team: "a"}, {Match: "web", Team: "b"}} }},
			{"facts of hosts", func() {
				s.HostContext = []triage.FactRule{{Match: "db", Critical: true, Window: "Friday"}, {Match: "h-3", Window: "2nd Sunday"}}
			}},
			{"exploited", func() { exploited = map[string]Exploit{cve(5): {Added: "2027-01-01"}, cve(6): {Added: "2027-01-01"}} }},
			{"no list of exploited", func() { exploited = nil }},
		} {
			step.do()
			w, fresh := world(7), world(7)
			w.After(before)
			if w.repairs != before.repairs {
				t.Fatal("nothing was taken over")
			}
			got, want := said(t, w), said(t, fresh)
			for what, text := range want {
				if compared++; got[what] != text {
					t.Errorf("seed %d, %s, %s:\n%.300s\ninstead of\n%.300s", seed, step.what, what, got[what], text)
				}
			}
			if t.Failed() {
				return
			}
			if !maps.Equal(old, want) {
				changed[step.what]++
			}
			// The world before says what it said, while the new one has used what they share.
			if again := said(t, before); !maps.Equal(again, old) {
				t.Fatalf("%s changes the answers of the world before", step.what)
			}
			before, old = w, got
		}
	}
	t.Log(compared, "answers compared; seeds in which a change showed:", changed)
}

// The name of a scanner and the kind come from the address, and what is kept for them stays until the next inventory.
func TestTakeoverKeepsOnlyWhatThereIs(t *testing.T) {
	f, chance := newPatchFleet(1)
	f.addReports()
	world := func() *World {
		return NewWorld(f.inv, nil, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
	}
	ask := func(w *World, scanner, kind string) string {
		list, err := w.List(url.Values{"kind": {"packages"}, "source": {scanner}, "asset": {kind}}, &User{}, true)
		text, _ := json.Marshal(list)
		return fmt.Sprint(string(text), err)
	}
	w := world()
	w.Warm()
	for i := range 300 {
		for _, x := range [][2]string{{fmt.Sprint("nobody-", i), ""}, {"", fmt.Sprint("nothing-", i)}, {fmt.Sprint("nobody-", i), "host"}, {f.inv.Scanners[0], fmt.Sprint("nothing-", i)}} {
			if got := ask(w, x[0], x[1]); got != `{"total":0,"items":[]}<nil>` {
				t.Fatalf("%q: %.200s", x, got)
			}
		}
	}
	kept := func(w *World) (n int) {
		w.repairs.Range(func(any, any) bool { n++; return true })
		return
	}
	if n := kept(w); n > 1 {
		t.Errorf("%d are kept, and only that of all packages was asked for", n)
	}
	for range 3 {
		for _, scanner := range append([]string{""}, f.inv.Scanners...) {
			for _, kind := range append([]string{""}, assetKinds...) {
				if got, want := ask(w, scanner, kind), ask(world(), scanner, kind); got != want {
					t.Errorf("%q %q: %.200s instead of %.200s", scanner, kind, got, want)
				}
			}
		}
		next := world()
		next.After(w)
		w = next
	}
	if n, most := kept(w), (len(f.inv.Scanners)+1)*(len(assetKinds)+1); n > most {
		t.Errorf("%d are kept, and there are %d", n, most)
	}
}
