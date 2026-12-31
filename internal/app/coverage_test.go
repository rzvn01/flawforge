package app

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestCoverageCountsNothingUnknownAsScanned(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for name, agent := range map[string]*triage.Agent{
		"today":    {Status: "active", LastSeen: "2026-12-24T10:00:00Z"},
		"edge":     {Status: "disconnected", LastSeen: "2026-12-11T10:00:00Z"},
		"old":      {Status: "disconnected", LastSeen: "2026-12-10T10:00:00Z"},
		"never":    {Status: "never_connected"},
		"nostatus": nil,
		"nodate":   {Status: "unknown"},
		"future":   {Status: "active", LastSeen: "2030-01-01T00:00:00Z"},
		"garbled":  {Status: "active", LastSeen: "2026-12-2"},
	} {
		h := &triage.Host{ID: name, Name: name, OS: "Debian 12", Agent: agent}
		b.AddHost(h)
		b.Add(h, &triage.Record{CVE: "CVE-1", Severity: triage.Levels[1], Package: "curl", Version: "1", Seen: now.AddDate(0, 0, -60)})
	}
	settings := config.Standard()
	settings.Owners = map[string]string{"a": "Team A"}
	settings.HostOwners = []triage.TeamRule{{Match: "today", Team: "a"}, {Match: "old", Team: "a"}}
	w := NewWorld(b.Finish(now), nil, &settings, map[string]Exploit{}, map[string]Probability{}, 7, 7, func() time.Time { return now })

	c := w.coverage(nil)
	if want := (Scans{Hosts: 8, Scanned: 2, Not: 2, Unknown: 4}); c.Scans != want {
		t.Errorf("%+v", c.Scans)
	}
	if len(c.Teams) != 2 {
		t.Fatalf("%+v", c.Teams)
	}
	own := w.coverage(w.HostsOf([]string{"a"}))
	if want := (Scans{Hosts: 2, Scanned: 1, Not: 1}); own.Scans != want || len(own.Teams) != 1 || own.Teams[0].ID != "a" {
		t.Errorf("%+v", own)
	}
	for scan, want := range map[string]int{"not": 2, "unknown": 4, "": 8} {
		if list, err := w.List(url.Values{"kind": {"assets"}, "scan": {scan}}, &User{}, false); err != nil || list.Total != want {
			t.Errorf("%q: %d hosts, %v", scan, list.Total, err)
		}
	}
	// Somebody who sees only the hosts of a team gets the numbers of these hosts, and the filter finds no other one.
	cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
	part, err := w.Part([]string{"a"}, cut, from)
	if err != nil {
		t.Fatal(err)
	}
	reader := &User{Groups: []string{"a"}}
	if got := part.Figures(reader).Coverage; got == nil || got.Scans != own.Scans || len(got.Teams) != 1 || got.Teams[0].ID != "a" {
		t.Errorf("part: %+v", got)
	}
	for scan, want := range map[string]int{"not": 1, "unknown": 0, "": 2} {
		if list, err := part.List(url.Values{"kind": {"assets"}, "scan": {scan}}, reader, false); err != nil || list.Total != want {
			t.Errorf("part %q: %d hosts, %v", scan, list.Total, err)
		}
	}
	if got, want := (&Coverage{Days: 14, Scans: Scans{Hosts: 200, Scanned: 199, Unknown: 1}}).text(), "199 of 200 hosts, images and apps were scanned in the last 14 days (>99%). Not known: 1"; got != want {
		t.Errorf("%q", got)
	}
}

// While the list of agents cannot be read, nobody knows when a host was last connected. It is not called absent then.
func TestAListOfAgentsThatCannotBeReadIsNoAbsence(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	const never, removed = "Never connected to Wazuh", "Removed from Wazuh; these findings are what it last reported"
	const unread = "The status of the agent has not been read from Wazuh since 2026-12-04; findings may be out of date"
	notSeen := func(days string) string { return "Not seen for " + days + " days; findings may be out of date" }
	for _, c := range []struct {
		read  time.Duration // how long ago the list was read; negative when that is not known
		notes map[string]string
		scans Scans
		says  []string
	}{
		{0, map[string]string{"alive": notSeen("20"), "off": notSeen("30"), "never": never, "removed": removed},
			Scans{Hosts: 4, Not: 4}, []string{"Wazuh: 3 of 3 hosts have old findings, because the agent has not been seen for 7 days or more (the longest: 40 days)."}},
		{-1, map[string]string{"alive": notSeen("20"), "off": notSeen("30"), "never": never, "removed": removed},
			Scans{Hosts: 4, Not: 4}, []string{"Wazuh: 3 of 3 hosts have old findings, because the agent has not been seen for 7 days or more (the longest: 40 days)."}},
		// It was never absent for longer than until the list was read.
		{36 * time.Hour, map[string]string{"alive": notSeen("18"), "off": notSeen("28"), "never": never, "removed": removed},
			Scans{Hosts: 4, Not: 4}, []string{"Wazuh: 3 of 3 hosts have old findings, because the agent has not been seen for 7 days or more (the longest: 38 days)."}},
		{20 * 24 * time.Hour, map[string]string{"alive": unread, "off": unread, "never": unread, "removed": removed},
			Scans{Hosts: 4, Not: 1, Unknown: 3}, []string{"Wazuh: 1 of 1 host has old findings, because the agent has not been seen for 7 days or more (the longest: 20 days).",
				"Wazuh: the status of the agents of 3 hosts has not been read since 2026-12-04, so it is not known whether their findings are old."}},
	} {
		b := triage.NewBuilder()
		for name, agent := range map[string]*triage.Agent{
			"alive":   {Status: "active", LastSeen: now.AddDate(0, 0, -20).Format(time.RFC3339)},
			"off":     {Status: "disconnected", LastSeen: now.AddDate(0, 0, -30).Format(time.RFC3339)},
			"never":   {Status: "never_connected"},
			"removed": {Status: "removed", LastSeen: now.AddDate(0, 0, -40).Format(time.RFC3339)},
		} {
			h := &triage.Host{ID: name, Name: name, OS: "Debian 12", Agent: agent}
			b.AddHost(h)
			b.Add(h, &triage.Record{CVE: "CVE-1", Severity: triage.Levels[1], Package: "curl", Version: "1", Seen: now.AddDate(0, 0, -60)})
		}
		inv := b.Finish(now)
		inv.Watch = &triage.Watch{Agents: map[string]*triage.Reading{}}
		if c.read >= 0 {
			inv.Watch.Listed = now.Add(-c.read).Unix()
		}
		settings := config.Standard()
		w := NewWorld(inv, nil, &settings, map[string]Exploit{}, map[string]Probability{}, 7, 7, func() time.Time { return now })
		for n := range inv.Hosts {
			if h := &inv.Hosts[n]; value(w.outOfDate(h)) != c.notes[h.Name] {
				t.Errorf("read %s ago, %s: %q", c.read, h.Name, value(w.outOfDate(h)))
			}
		}
		if got := w.coverage(nil); got.Scans != c.scans {
			t.Errorf("read %s ago: %+v", c.read, got.Scans)
		}
		if got := w.oldSources(&scope{Kind: allTeams}); !slices.Equal(got, c.says) {
			t.Errorf("read %s ago: %q", c.read, got)
		}
	}
}

// What another scanner says counts by the day of its report, and a report without a day proves nothing.
func TestCoverageOfOtherScanners(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for name, at := range map[string]time.Time{"fresh": now.AddDate(0, 0, -13), "late": now.AddDate(0, 0, -14), "undated": {}} {
		h := &triage.Host{ID: name, Name: name, OS: "Debian 12", By: 2, Also: &triage.Known{Reports: []triage.Sighting{{Scanner: "other", Scanned: at}}}}
		b.AddHost(h)
		b.Add(h, &triage.Record{CVE: "CVE-1", Severity: triage.Levels[1], Package: "curl", Version: "1", Seen: now.AddDate(0, 0, -60)})
	}
	settings := config.Standard()
	w := NewWorld(b.Finish(now), nil, &settings, map[string]Exploit{}, map[string]Probability{}, 7, 7, func() time.Time { return now })
	if c, want := w.coverage(nil), (Scans{Hosts: 3, Scanned: 1, Not: 1, Unknown: 1}); c.Scans != want || c.Teams != nil {
		t.Errorf("%+v", c)
	}
	settings.ScanDays = 15
	if c := w.coverage(nil); c.Scanned != 2 || c.Days != 15 {
		t.Errorf("with 15 days: %+v", c)
	}
}
