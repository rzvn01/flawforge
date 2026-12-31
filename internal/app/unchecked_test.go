package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Hosts whose system Wazuh does not check say so wherever their figures are.
func TestUncheckedSystems(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b, score := triage.NewBuilder(), 7.5
	checks := &triage.Checks{At: now.Unix(), Own: map[string]bool{"20": true}, Listed: map[string]string{}}
	watch := &triage.Watch{Agents: map[string]*triage.Reading{}, Checks: checks}
	add := func(id, os, group string, findings int) {
		h := &triage.Host{ID: id + "@pc" + id, Name: "pc" + id, OS: os, Group: group, Agent: &triage.Agent{Status: "active"}}
		if err := b.AddHost(h); err != nil {
			t.Fatal(err)
		}
		for i := range findings {
			b.Add(h, &triage.Record{CVE: fmt.Sprint("CVE-2026-", i), Severity: "High", Score: &score, Package: "browser", Seen: now})
		}
		watch.Agents[id] = &triage.Reading{Look: triage.Mark{N: findings}}
		checks.Listed[id] = "pc" + id
	}
	for n := range 6 {
		add(fmt.Sprint(10+n), "Microsoft Windows Embedded Standard 6.1.7601", []string{"Line 1", "Line 2"}[n%2], 1)
		add(fmt.Sprint(20+n), "Microsoft Windows 10 Pro 10.0.19045.1", "Office", 2)
	}
	add("30", "Ubuntu 24.04", "Office", 0)
	delete(checks.Listed, "30")
	add("40", "Microsoft Windows Server 2025 Standard 10.0.26100.1", "Office", 1)
	inv := b.Finish(now)
	inv.Agents, inv.Watch = new(len(inv.Hosts)), watch
	checks.Note(&triage.Checks{Silent: map[string]int64{"Microsoft Windows Server 2025 Standard": now.AddDate(0, 0, -3).Unix()}}, inv)
	w := NewWorld(inv, nil, &config.Settings{}, nil, nil, 7, 7, func() time.Time { return now })

	u := &User{}
	for may, want := range map[string]string{"": "6 hosts. Wazuh reports no flaw of the system itself on any host with Microsoft Windows Embedded Standard. It may not know this system, or all of them have every update", "10@pc10": "1 host. Wazuh reports no flaw of the system itself on any host with Microsoft Windows Embedded Standard. It may not know this system, or all of them have every update", "20@pc20": ""} {
		x := &evidence{w: w, may: func(host string) bool { return may == "" || host == may }}
		if got := x.unchecked(); got != want {
			t.Errorf("for %q: %s", may, got)
		}
	}
	f := w.Figures(u)
	if text, _ := json.Marshal(f.Unchecked); string(text) != `{"hosts":6,"systems":[{"name":"Microsoft Windows Embedded Standard","hosts":6}]}` {
		t.Errorf("figures: %s", text)
	}
	if f.Agents.NoData != 1 || f.Agents.NoPrograms != 1 {
		t.Errorf("agents: %+v", f.Agents)
	}
	list, _ := w.List(url.Values{"kind": {"assets"}, "agent": {"system-unchecked"}, "limit": {"500"}}, u, false)
	if list.Total != f.Unchecked.Hosts {
		t.Errorf("%d in the list, %d on the overview", list.Total, f.Unchecked.Hosts)
	}
	sheet, _ := w.Table(url.Values{"kind": {"assets"}}, u)
	yes, perhaps := map[string]int{}, 0
	for _, row := range sheet[1:] {
		for i, name := range sheet[0] {
			if row[i] == "yes" {
				yes[name]++
			} else if row[i] == "perhaps" && name == "System seems unchecked" {
				perhaps++
			}
		}
	}
	if yes["System seems unchecked"] != 6 || yes["No list of programs"] != 1 || perhaps != 1 {
		t.Errorf("export: %v, %d perhaps", yes, perhaps)
	}
	page, err := w.HostPage("10@pc10")
	if err != nil || page.Unchecked != "Microsoft Windows Embedded Standard" {
		t.Errorf("host: %q, %v", page.Unchecked, err)
	}
	// A single host is in no number, only its own page and row say it.
	if page, err = w.HostPage("40@pc40"); err != nil || page.Unchecked != "" || page.Unsure != "Microsoft Windows Server 2025 Standard" {
		t.Errorf("a single host: %q, %q, %v", page.Unchecked, page.Unsure, err)
	}
	s, err := w.scopeOf("", "Line 1")
	if err != nil {
		t.Fatal(err)
	}
	m := &Management{Period: &ReportPeriod{}, Scope: s, Unchecked: w.unchecked(s.has)}
	if m.Unchecked == nil || m.Unchecked.Hosts != 3 {
		t.Errorf("report about one group: %+v", m.Unchecked)
	}
	text := fmt.Sprint(m.Table())
	if !strings.Contains(text, "It may not know this system, or all of them have every update") {
		t.Error("the export of the report does not say it: " + text)
	}
	if s, _ := w.scopeOf("", "Office"); w.unchecked(s.has) != nil {
		t.Error("a group without such hosts has some")
	}
}
