package app

import (
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Two ways to the same: what somebody sees who sees only some hosts, and what a filter for these teams gives to somebody
// who sees all. For each finding the same decision counts, so nothing is closed in one of them and open in the other one.
func TestPartIsLikeTheFilter(t *testing.T) {
	compared, closed, gaps := 0, 0, 0
	for seed := range uint64(400) {
		f := newFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		for range 40 {
			f.act()
		}
		all := f.world()
		for _, teams := range [][]string{{"a"}, {"b", "c"}, {}, {"gone"}} {
			in := all.HostsOf(teams)
			inv, from := all.Inv.Part(in)
			part, err := all.Part(teams, inv, from)
			if err != nil {
				t.Fatal(seed, teams, err)
			}
			want := 0
			for i := range all.Inv.CVEs {
				_, exploited := all.Exploited[all.Inv.CVEs[i].ID]
				for p := int(all.Inv.First[i]); p < int(all.Inv.First[i+1]); p++ {
					n := int(all.Inv.On[p])
					if !in[n] {
						continue
					}
					want++
					k, m := inv.CVE(all.Inv.CVEs[i].ID), inv.Host(all.Inv.Hosts[n].ID)
					at := inv.Finding(k, m)
					a, b := all.finding(i, p, all.today(), exploited), part.finding(k, at, part.today(), exploited)
					if a.state != b.state || a.level != b.level || a.due != b.due || a.late != b.late || all.Inv.Recorded(p) && all.packageAt(i, p) != part.packageAt(k, at) ||
						slices.Contains(all.Sum.Raised[i], uint32(n)) != slices.Contains(part.Sum.Raised[k], uint32(m)) || slices.Contains(all.Sum.Superseded[i], uint32(n)) != slices.Contains(part.Sum.Superseded[k], uint32(m)) || all.repairable(i, n) != part.repairable(k, m) ||
						slices.Contains(all.Sum.Unconfirmed[i], uint32(n)) != slices.Contains(part.Sum.Unconfirmed[k], uint32(m)) {
						t.Fatalf("seed %d, %v: %s on %s is %+v in %s for all and %+v in %s for the team", seed, teams, all.Inv.CVEs[i].ID, all.Inv.Hosts[n].ID, a, all.packageAt(i, p), b, part.packageAt(k, at))
					}
					if a.state > triage.LastOpen {
						closed++
					}
					if slices.Contains(all.Sum.Superseded[i], uint32(n)) || slices.Contains(all.Sum.Raised[i], uint32(n)) {
						gaps++
					}
				}
			}
			if compared += want; inv.Count() != want || len(inv.Hosts) != len(from.Hosts) {
				t.Fatalf("seed %d, %v: %d findings, want %d", seed, teams, inv.Count(), want)
			}
			for n := range inv.Hosts {
				if !slices.Contains(teams, part.teams[n]) {
					t.Fatalf("seed %d, %v: has %s", seed, teams, inv.Hosts[n].Name)
				}
			}
			for _, e := range part.Events.All() {
				for _, id := range e.Hosts {
					if inv.Host(id) < 0 {
						t.Fatalf("seed %d, %v: a decision names %s", seed, teams, id)
					}
				}
				if e.OwnerGroup != "" && !slices.Contains(teams, e.OwnerGroup) || e.Owner != "" && e.Owner != triage.AnotherTeam && !has(part.Settings.Owners, e.OwnerGroup) {
					t.Fatalf("seed %d, %v: a decision of %s", seed, teams, e.Owner)
				}
			}
			if len(teams) != 1 || teams[0] == "gone" {
				continue
			}
			// Not by fix: which version repairs something is another one when only the own hosts say it.
			me := &User{Groups: teams}
			for _, q := range []string{"", "state=Open", "severity=Critical", "overdue=yes", "kev=yes", "pkg=pkg-1", "q=pkg-2", "unconfirmed=yes", "unreported=yes", "group=web"} {
				if strings.Contains(q, "pkg") && seed%3 == 0 { // see newFleet
					continue // who sees all sees every package that it could be, and a part knows it from the records
				}
				asked, _ := url.ParseQuery(q)
				mine, err := part.List(asked, me, false)
				if err != nil {
					t.Fatal(err)
				}
				asked.Set("team", teams[0])
				filtered, err := all.List(asked, me, false)
				if err != nil {
					t.Fatal(err)
				}
				if mine.Total != filtered.Total || *mine.Findings != *filtered.Findings {
					t.Fatalf("seed %d, %q: %d CVEs and %d findings, and with the filter %d and %d", seed, q, mine.Total, *mine.Findings, filtered.Total, *filtered.Findings)
				}
			}
			if a, b := part.Standings()[allTeams], all.Standings()[teamScope+teams[0]]; b != nil && !reflect.DeepEqual(a, b) {
				t.Fatalf("seed %d: %+v, and for all %+v", seed, a, b)
			}
		}
	}
	if compared < 2000 || closed < 200 || gaps < 20 {
		t.Errorf("only %d findings, %d of them closed, %d with a decision that does not count", compared, closed, gaps)
	}
}

// The versions of an image can belong to several teams. Each sees only its own, and the fixes, which all versions share,
// belong to the team of the newest one.
func TestPartOfImages(t *testing.T) {
	image := func(tag string, day int, newest bool) triage.Host {
		return triage.Host{ID: "image:shop:" + tag, Name: "shop:" + tag, Kind: "image", OS: "Debian 12", Image: &triage.Image{Name: "shop", At: time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC), Newest: newest, Older: !newest, Unproven: 3}}
	}
	hosts := []triage.Host{image("1", 1, false), image("2", 2, false), image("3", 3, true)}
	hosts[1].Image.Before, hosts[2].Image.Before = hosts[0].ID, hosts[1].ID
	inv := triage.Make(hosts, map[string][]triage.Finding{"CVE-1": {{Host: 0, Level: 3}, {Host: 1, Level: 3}, {Host: 2, Level: 4}}, "CVE-2": {{Host: 2, Level: 4}}})
	inv.Lines = func(own func(string) bool) map[string]*triage.Image { // package assets does it
		if own(hosts[2].ID) {
			return map[string]*triage.Image{hosts[2].ID: {Name: "shop", At: hosts[2].Image.At, Newest: true}}
		}
		return map[string]*triage.Image{hosts[0].ID: {Name: "shop", At: hosts[0].Image.At, Older: true}, hosts[1].ID: {Name: "shop", At: hosts[1].Image.At, Newest: true, Before: hosts[0].ID}}
	}
	settings := config.Standard()
	settings.Owners, settings.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "shop:3", Team: "b"}, {Match: "*", Team: "a"}}
	w := NewWorld(inv, nil, &settings, nil, nil, 7, 7, time.Now)
	part := func(team string) *World {
		cut, from := inv.Part(w.HostsOf([]string{team}))
		p, err := w.Part([]string{team}, cut, from)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b := part("a"), part("b")
	if len(a.Inv.Hosts) != 2 || len(b.Inv.Hosts) != 1 || a.Inv.CVE("CVE-2") >= 0 || b.Inv.CVE("CVE-2") < 0 {
		t.Fatalf("%d and %d images", len(a.Inv.Hosts), len(b.Inv.Hosts))
	}
	if v := a.Inv.Hosts[1].Image; !v.Newest || v.Older || v.Unproven != 0 || v.Before != "image:shop:1" {
		t.Errorf("the newest one of the team: %+v", v)
	}
	if v := a.Inv.Hosts[0].Image; v.Newest || !v.Older {
		t.Errorf("the one before: %+v", v)
	}
	if v := b.Inv.Hosts[0].Image; v.Before != "" {
		t.Errorf("it names one of the others: %+v", v)
	}
	if !a.others["image:shop"] || b.others["image:shop"] {
		t.Errorf("the fixes belong to %v and %v", a.others, b.others)
	}
	page, err := a.HostPage("image:shop:2")
	if err != nil || len(page.Versions) != 2 {
		t.Errorf("%d versions, %v", len(page.Versions), err)
	}
	if w.Inv.Hosts[1].Image.Newest || w.Inv.Hosts[2].Image.Before == "" {
		t.Error("the whole inventory was changed")
	}
}

// That Wazuh does not check a system is known from all hosts with it. A team with a few of them hears it too: otherwise its
// hosts would look clean.
func TestPartKeepsTheWarnings(t *testing.T) {
	settings := config.Standard()
	settings.Owners, settings.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "h0", Team: "a"}, {Match: "*", Team: "b"}}
	var hosts []triage.Host
	for _, id := range strings.Split("0123456789", "") {
		hosts = append(hosts, triage.Host{ID: id + "@h" + id, Name: "h" + id, OS: "Windows Embedded 7"})
	}
	inv := triage.Make(hosts, map[string][]triage.Finding{"CVE-1": {{Host: 1, Level: 3}}})
	listed, now := map[string]string{}, time.Now()
	for _, h := range hosts {
		listed[triage.AgentID(h.ID)] = h.Name
	}
	inv.Checks = &triage.Checks{At: now.Unix(), Listed: listed, Silent: map[string]int64{triage.SystemOf("Windows Embedded 7"): now.Add(-1000 * time.Hour).Unix()}}
	w := NewWorld(inv, nil, &settings, nil, nil, 7, 7, time.Now)
	cut, from := inv.Part(w.HostsOf([]string{"a"}))
	p, err := w.Part([]string{"a"}, cut, from)
	if err != nil {
		t.Fatal(err)
	}
	if w.holes()[0] == "" || p.holes()[0] != w.holes()[0] {
		t.Errorf("%q for all, %q for the team", w.holes()[0], p.holes()[0])
	}
	if u := p.Figures(&User{}).Unchecked; u == nil || u.Hosts != 1 {
		t.Errorf("%+v", u)
	}
}

// Decisions about other hosts have a say in what counts here: a colleague decided on another host between a decision and its
// undo, so the undo is no undo any more, and what had closed the finding before does not come back by itself. Worked out
// from the own decisions alone, it would be closed for the team although it is open.
func TestPartIsNotClosedByItself(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(timeText) }
	inv := triage.Make([]triage.Host{{ID: "1@a", Name: "a"}, {ID: "2@b", Name: "b"}}, map[string][]triage.Finding{"CVE-1": {{Host: 0, Level: 3}, {Host: 1, Level: 3}}})
	settings := config.Standard()
	settings.Owners, settings.Approval = map[string]string{"a": "A", "b": "B"}, "analyst"
	settings.HostOwners = []triage.TeamRule{{Match: "a", Team: "a"}, {Match: "b", Team: "b"}}
	on := func(id, host, actor string, state triage.State, ago time.Duration) triage.Event {
		return triage.Event{ID: id, CVE: "CVE-1", Scope: "host", Value: host, Hosts: []string{host}, State: state, MaxSeverity: "Critical", Actor: actor, At: at(ago)}
	}
	events := []triage.Event{on("closed", "1@a", "ann", "Not affected", 5*time.Hour), on("opened", "1@a", "bob", "Investigating", time.Hour), on("other", "2@b", "eve", "Investigating", 59*time.Minute),
		{ID: "back", CVE: "CVE-1", Scope: "host", Value: "1@a", Revokes: "opened", State: "Revoked", Actor: "bob", At: at(58 * time.Minute)}}
	w := NewWorld(inv, events, &settings, nil, nil, 7, 7, func() time.Time { return now })
	cut, from := inv.Part(w.HostsOf([]string{"a"}))
	p, err := w.Part([]string{"a"}, cut, from)
	if err != nil {
		t.Fatal(err)
	}
	alone := triage.Summarize(cut, p.Events, p.rules)
	if w.Sum.Applied[0][0] != nil || alone.Applied[0][0] == nil {
		t.Fatal("this case does not show the difference any more")
	}
	if p.Sum.Applied[0][0] != nil || len(p.Sum.Superseded[0]) != 1 || p.Sum.Hosts[0].Open != 1 {
		t.Errorf("closed for the team by %+v", p.Sum.Applied[0][0])
	}
}

// What is said about a CVE is about packages and systems of the own hosts.
func TestPartHasOwnWordsOnly(t *testing.T) {
	dropped := 0
	for seed := range uint64(60) {
		f := newFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		all := f.world()
		inv, _ := f.inv.Part(all.HostsOf([]string{"a"}))
		among := inv.Among()
		for i := range inv.CVEs {
			c := &inv.CVEs[i]
			names, systems, sure := map[string]bool{}, map[string]bool{}, true
			for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
				own := inv.NamesAt(i, p)
				sure = sure && own != nil
				for _, name := range append(slices.Clone(own), among.At(i, p)...) {
					names[name] = true
				}
				h := &inv.Hosts[inv.On[p]]
				systems[triage.OSFamily(h.OS)] = true
				if h.SeenBy() != triage.ByWazuh {
					sure = false // reports have words of their own for the system
				}
			}
			if !names[c.Pkg] {
				t.Fatalf("seed %d: %s is called %s, and the hosts have %v", seed, c.ID, c.Pkg, names)
			}
			dropped += len(f.inv.CVEs[f.inv.CVE(c.ID)].Conditions) - len(c.Conditions)
			for _, k := range c.Conditions {
				if sure && (!names[k.Pkg] || !systems[k.Family]) {
					t.Fatalf("seed %d: %s says something about %s on %s, and the hosts have %v on %v", seed, c.ID, k.Pkg, k.Family, names, systems)
				}
			}
			for family := range c.Fixes {
				if sure && !systems[family] {
					t.Fatalf("seed %d: %s has a fix for %s", seed, c.ID, family)
				}
			}
		}
	}
	if dropped < 100 {
		t.Errorf("only %d words were left out", dropped)
	}
}
