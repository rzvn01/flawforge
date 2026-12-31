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

func supportWorld(change func(*config.Settings)) *World {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	host := func(name, os, group string, programs ...string) {
		h := &triage.Host{ID: name, Name: name, OS: os, Group: group, Agent: &triage.Agent{Status: "active", LastSeen: "2026-12-24T10:00:00Z"}}
		b.AddHost(h)
		for i, p := range programs {
			pkg, version, _ := strings.Cut(p, "=")
			b.Add(h, &triage.Record{CVE: "CVE-" + pkg, Severity: triage.Levels[1+i%4], Package: pkg, Version: version, Condition: "Package less than 99", Seen: now.AddDate(0, 0, -60)})
		}
	}
	host("w7", "Microsoft Windows 7 Professional 6.1.7601", "Line", "PostgreSQL 13=13.4-1")
	host("w10", "Microsoft Windows 10 Pro 10.0.19045.1", "Office", "Node.js=24.1.0", "curl=1")
	host("w10b", "Microsoft Windows 10 Pro 10.0.19045.1", "Contract", "Node.js=16.20.0")
	host("s16", "Microsoft Windows Server 2016 Standard 10.0.14393.1", "Servers", "Python 3.8.10 (64-bit)=3.8.10150.0")
	host("s12", "Microsoft Windows Server 2012 R2 Standard 6.3.9600", "Contract")
	host("s22", "Microsoft Windows Server 2022 Standard 10.0.20348.1", "Servers")
	host("l8", "Red Hat Enterprise Linux 8.10 (Ootpa)", "Linux", "PostgreSQL 13=13.4-1", "python3=3.6.8")
	host("x", "Some Appliance 3", "Other")
	host("bare", "Windows 10", "Other")
	settings := config.Standard()
	if change != nil {
		change(&settings)
	}
	return NewWorld(b.Finish(now), nil, &settings, map[string]Exploit{}, map[string]Probability{}, 7, 7, func() time.Time { return now })
}

func supportText(w *World, host string) string {
	p, err := w.HostPage(host)
	if err != nil {
		return err.Error()
	}
	var out []string
	for _, s := range p.Support {
		out = append(out, s.Name+" "+s.State)
	}
	return strings.Join(out, ", ")
}

func TestSupportOfHosts(t *testing.T) {
	w := supportWorld(func(s *config.Settings) {
		s.Support = []triage.SupportRule{{Match: "Contract", Until: "2028-01-01", Paid: true}, {Match: "w10", Until: "2027-02-01", Paid: true}, {Match: "Line", Until: "2030-01-01", Reason: "the machine needs it"}, {Match: "s22", Until: "2027-01-01", Reason: "too early"}}
	})
	for host, want := range map[string]string{
		"w7":  "Windows 7 stays, PostgreSQL 13 ended",
		"w10": "Windows 10 soon", "w10b": "Windows 10 paid", // Node.js has two versions on such hosts, so nobody knows which one is here
		"s12": "Windows Server 2012 R2 paid", "s16": "Windows Server 2016 soon, Python 3.8 ended", "s22": "Windows Server 2022 later", "l8": "Red Hat Enterprise Linux 8 later", "x": "Some Appliance 3 unknown", "bare": "Windows 10 depends",
	} {
		if got := supportText(w, host); got != want {
			t.Errorf("%s: %q, expected %q", host, got, want)
		}
	}
	for state, want := range map[string]int{"ended": 2, "soon": 2, "depends": 1, "paid": 2, "stays": 1, "unknown": 1} {
		if list, err := w.List(url.Values{"kind": {"assets"}, "support": {state}}, &User{}, false); err != nil || list.Total != want {
			t.Errorf("%s: %d hosts, %v", state, list.Total, err)
		}
	}
	plan, _ := w.Plan(url.Values{})
	if len(plan.Unsupported) != 0 || len(plan.Support) != 9 {
		t.Errorf("%+v, %+v", plan.Unsupported, plan.Support)
	}
	if last := plan.Support[8]; last.State != supportUnknown || last.Name != "Systems without a known date" || last.Hosts != 1 || last.Ends != "" {
		t.Errorf("%+v", last)
	}
	for host, want := range map[string]string{"x": "Some Appliance 3 (unknown)", "s22": "Windows Server 2022 2031-10-14 (later)"} {
		if got := w.supportCell(w.Inv.Host(host)); got != want {
			t.Errorf("%s: %q, expected %q", host, got, want)
		}
	}
	if got, want := w.supportLine(allTeams), "Support has ended: PostgreSQL 13 (1 host), Python 3.8 (1 host). Support ends soon: Windows Server 2016 (12 January 2027, 1 host), Windows 10 (1 February 2027, 1 host)"; got != want {
		t.Errorf("%q, expected %q", got, want)
	}

	// Without anything that an administrator said, with a contract that is over, and without the notice in advance.
	w = supportWorld(func(s *config.Settings) {
		s.SupportMonths = 0
		s.Support = []triage.SupportRule{{Match: "Contract", Until: "2025-01-01", Paid: true}, {Match: "x", Until: "2025-01-01", Paid: true}}
	})
	for host, want := range map[string]string{"w7": "Windows 7 ended, PostgreSQL 13 ended", "s12": "Windows Server 2012 R2 ended", "s16": "Windows Server 2016 later, Python 3.8 ended", "x": "Some Appliance 3 unknown"} {
		if got := supportText(w, host); got != want {
			t.Errorf("%s: %q, expected %q", host, got, want)
		}
	}
	if plan, _ := w.Plan(url.Values{}); fmt.Sprint(plan.Unsupported) != "[{Windows 10 2025-10-14 2} {Windows 7 2020-01-14 1} {Windows Server 2012 R2 2025-01-01 1}]" {
		t.Errorf("%+v", plan.Unsupported)
	}
}

// Until its last day a system is supported, also when an administrator has said that it stays longer than that.
func TestStaysOnlyAfterTheSupport(t *testing.T) {
	w := supportWorld(func(s *config.Settings) {
		s.Support = []triage.SupportRule{{Match: "s16", Until: "2030-01-01", Reason: "the machine needs it"}, {Match: "s22", Until: "2033-01-01", Reason: "replaced later"}, {Match: "s12", Until: "2030-01-01", Reason: "no other runs"}}
	})
	for host, want := range map[string]string{"s16": "Windows Server 2016 2027-01-12 (soon); Python 3.8 2024-10-07 (ended)", "s22": "Windows Server 2022 2031-10-14 (later)", "s12": "Windows Server 2012 R2 2023-10-10 (stays)"} {
		if got := w.supportCell(w.Inv.Host(host)); got != want {
			t.Errorf("%s: %q, expected %q", host, got, want)
		}
	}
	for state, want := range map[string]int{"soon": 1, "stays": 1} {
		if list, err := w.List(url.Values{"kind": {"assets"}, "support": {state}}, &User{}, false); err != nil || list.Total != want {
			t.Errorf("%s: %d hosts, %v", state, list.Total, err)
		}
	}
	p, err := w.HostPage("s16")
	if err != nil {
		t.Fatal(err)
	}
	if s := p.Support[0]; s.Paid || s.Until != "2030-01-01" || s.Reason != "the machine needs it" {
		t.Errorf("what comes after the support: %+v", s)
	}
	// Somebody has decided about it, so no message asks for work.
	if got := w.supportLine(allTeams); strings.Contains(got, "2016") {
		t.Errorf("%q", got)
	}
}

// Whatever is known about support, everything that counts findings stays the same.
func TestSupportCountsNothing(t *testing.T) {
	text := func(change func(*config.Settings)) string {
		w := supportWorld(change)
		out := []any{w.Figures(&User{}), w.Standings()}
		for _, q := range []string{"", "overdue=yes", "kind=packages"} {
			v, _ := url.ParseQuery(q)
			list, err := w.List(v, &User{}, false)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, list)
		}
		plan, _ := w.Plan(url.Values{})
		one := *plan
		one.Support, one.Unsupported = nil, nil
		data, err := json.Marshal(append(out, one))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	if text(nil) != text(func(s *config.Settings) {
		s.SupportMonths, s.Support = 60, []triage.SupportRule{{Match: "*", Until: "2030-01-01", Reason: "all of it stays"}}
	}) {
		t.Error("what is known about support changes a figure")
	}
}
