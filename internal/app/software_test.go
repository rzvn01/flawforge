package app

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The versions of an update, those of its hosts and the filter on the list of hosts say the same.
func TestInstalledVersionsAgree(t *testing.T) {
	now := time.Now()
	w := NewWorld(scan.DemoFleet(now), nil, &config.Settings{}, nil, nil, 7, 7, func() time.Time { return now })
	q := url.Values{"take": {"50"}, "of": {"programs"}}
	plan, err := w.Plan(q)
	if err != nil || len(plan.Steps) < 10 {
		t.Fatal(len(plan.Steps), err)
	}
	for _, s := range plan.Steps {
		q := url.Values{"take": {"50"}, "of": {"programs"}, "update": {s.Key}}
		hosts, err := w.PlanHosts(q)
		if err != nil || len(s.Versions) == 0 || s.Unversioned != 0 {
			t.Fatalf("%s: %+v, %v", s.Name, s.Versions, err)
		}
		for _, v := range s.Versions {
			var want, got []string
			for _, h := range hosts {
				if slices.Contains(h.Versions, v.Version) {
					want = append(want, h.ID)
				}
			}
			for _, h := range w.hosts(url.Values{"software": {s.Key}, "version": {v.Version}}, &User{}, "") {
				got = append(got, h.ID)
			}
			slices.Sort(want)
			slices.Sort(got)
			if len(want) != v.Hosts || !slices.Equal(got, want) {
				t.Errorf("%s %s: %d hosts, of the update %v, in the list %v", s.Name, v.Version, v.Hosts, want, got)
			}
		}
	}
	if list := w.hosts(url.Values{"software": {"nothing"}}, &User{}, ""); len(list) != 0 {
		t.Error("an unknown program has hosts:", len(list))
	}
	if systems, _ := w.Plan(url.Values{"of": {"systems"}, "take": {"50"}}); len(systems.Steps) == 0 || systems.Steps[0].Versions != nil || systems.Steps[0].Unversioned != 0 {
		t.Error("a system has versions of programs")
	}
	// What a scanner has not said stays open, and is not guessed.
	inv := scan.DemoFleet(now)
	inv.Checks = &triage.Checks{At: now.Unix()}
	plan, _ = NewWorld(inv, nil, &config.Settings{}, nil, nil, 7, 7, func() time.Time { return now }).Plan(q)
	if s := plan.Steps[0]; s.Versions != nil || s.Unversioned != s.Hosts || s.Unsynced != s.Hosts {
		t.Errorf("before the first answer: %+v", s)
	}
	inv = scan.DemoFleet(now)
	inv.Checks = &triage.Checks{At: now.Unix(), Affected: triage.NewAffected(now).Done()}
	plan, _ = NewWorld(inv, nil, &config.Settings{}, nil, nil, 7, 7, func() time.Time { return now }).Plan(q)
	if s := plan.Steps[0]; s.Versions != nil || s.Unversioned != s.Hosts || s.Unsynced != 0 {
		t.Errorf("Wazuh names no version: %+v", s)
	}
}

func TestVersionsAsPeopleKnowThem(t *testing.T) {
	for _, x := range [][3]string{
		{"Microsoft .NET Host - 8.0.21 (x64)", "64.84.40925", "8.0.21"}, {"Microsoft .NET Host FX Resolver - 6.0.14 (x64)", "48.59.55646", "6.0.14"}, {"Microsoft ASP.NET Core 2.1.28 Shared Framework (x64)", "2.1.28.63083", "2.1.28"},
		{"Microsoft Windows Desktop Runtime - 8.0.21 (x64)", "8.0.21.35325", "8.0.21"}, {"Microsoft .NET Framework 4.8", "4.8.03761", "4.8.03761"}, {"Mozilla Firefox 72.0.1 (x86 en-US)", "115.30.0", "115.30.0"}, {"PostgreSQL 9.1", "9.1.24", "9.1.24"}, {"curl", "8.5.0", "8.5.0"},
	} {
		if got := versionOf(triage.ProgramVersion{Name: x[0], Version: x[1]}); got != x[2] {
			t.Errorf("%s %s: %s, expected %s", x[0], x[1], got, x[2])
		}
	}
}
