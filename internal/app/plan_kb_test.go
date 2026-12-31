package app

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A step that is a Windows names the update of its build when the list has it, and says nothing for anything else.
func TestWindowsUpdateOfAStep(t *testing.T) {
	plan := func(list map[string]string) *Plan {
		b := triage.NewBuilder()
		ten := &triage.Host{ID: "1", Name: "a", OS: "Microsoft Windows 10 Pro 10.0.19045.9000"}
		eleven := &triage.Host{ID: "2", Name: "b", OS: "Microsoft Windows 11 Pro 10.0.22631.9000"}
		b.Add(ten, &triage.Record{CVE: "CVE-2031-1", Package: ten.OS, Condition: "Package less than 10.0.19045.9001"})
		b.Add(eleven, &triage.Record{CVE: "CVE-2031-2", Package: eleven.OS, Condition: "Package less than 10.0.22631.9007"})
		// A program can have a version that looks like a build, and even one that is a build.
		b.Add(ten, &triage.Record{CVE: "CVE-2031-3", Package: "Development Kit", Condition: "Package less than 10.0.19045.9001"})
		b.Add(ten, &triage.Record{CVE: "CVE-2031-4", Package: "editor", Condition: "Package less than 2.0"})
		s := config.Standard()
		w := NewWorld(b.Finish(time.Now()), nil, &s, nil, nil, 7, 7, time.Now)
		w.WindowsUpdates = list
		p, err := w.Plan(url.Values{})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Steps) != 4 {
			t.Fatalf("%d steps", len(p.Steps))
		}
		return p
	}
	without := plan(nil)
	if text, _ := json.Marshal(without); strings.Contains(string(text), "windowsUpdates") {
		t.Errorf("without the list, a plan names updates: %s", text)
	}
	with := plan(map[string]string{"10.0.19045.9001": "9000001", "10.0.19045.9002": "9000002", "10.0.22631.9006": "9000006", "10.0.22631.9008": "9000008"})
	for k, s := range with.Steps {
		got, _ := json.Marshal(s.Updates)
		want := "null"
		switch {
		case strings.Contains(s.Name, "Windows 10"):
			want = `{"Microsoft Windows 10":"9000001"}`
		case strings.Contains(s.Name, "Windows 11"):
			want = `{"Microsoft Windows 11":""}` // not the update of the build before or after
		}
		if len(s.Updates) > 0 && len(s.Updates) != len(s.FixVersions) {
			t.Errorf("%s: updates %v for versions %v", s.Name, s.Updates, s.FixVersions)
		}
		if string(got) != want {
			t.Errorf("%s: %s, expected %s (versions %v)", s.Name, got, want, s.FixVersions)
		}
		// Nothing else of the plan depends on the list.
		s.Updates = nil
		a, _ := json.Marshal(s)
		b, _ := json.Marshal(without.Steps[k])
		if string(a) != string(b) {
			t.Errorf("the list changed a step:\n%s\n%s", a, b)
		}
	}
}

// Somebody who sees only the hosts of some teams gets the same update for a step as everybody else.
func TestWindowsUpdateForOwnTeams(t *testing.T) {
	b := triage.NewBuilder()
	ten := &triage.Host{ID: "1", Name: "a", Group: "ga", OS: "Microsoft Windows 10 Pro 10.0.19045.9000"}
	other := &triage.Host{ID: "2", Name: "b", Group: "gb", OS: "Microsoft Windows 10 Pro 10.0.19045.9000"}
	b.Add(ten, &triage.Record{CVE: "CVE-2031-1", Package: ten.OS, Condition: "Package less than 10.0.19045.9001"})
	b.Add(other, &triage.Record{CVE: "CVE-2031-1", Package: other.OS, Condition: "Package less than 10.0.19045.9001"})
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "A"}, []triage.TeamRule{{Match: "ga", Team: "a"}}
	w := NewWorld(b.Finish(time.Now()), nil, &s, nil, nil, 7, 7, time.Now)
	w.WindowsUpdates = map[string]string{"10.0.19045.9001": "9000001"}
	cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
	part, err := w.PartWith([]string{"a"}, cut, from, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, world := range map[string]*World{"all hosts": w, "own teams": part} {
		p, err := world.Plan(url.Values{})
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(p.Steps[0].Updates); len(p.Steps) != 1 || string(got) != `{"Microsoft Windows 10":"9000001"}` {
			t.Errorf("%s: %s", name, got)
		}
	}
}
