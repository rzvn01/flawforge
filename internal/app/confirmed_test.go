package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A fix is confirmed only when the finding is gone from every host that was named. That a fix covers nothing any more says
// less: another decision can count instead of it, the finding can be rated higher since, or the host can be gone.
func TestConfirmedOnlyWhereNothingIsLeft(t *testing.T) {
	settings := config.Standard()
	at := func(h int) string {
		return time.Now().Add(-time.Duration(h) * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")
	}
	fix := func(hosts ...string) triage.Event {
		return triage.Event{ID: "fix", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", Hosts: hosts, State: "Fixed", MaxSeverity: "Medium", Actor: "x", At: at(3)}
	}
	look := triage.Event{ID: "look", CVE: "CVE-1", Scope: "host", Value: "1", Hosts: []string{"1"}, State: "Investigating", MaxSeverity: "High", Actor: "x", At: at(2)}
	hosts := []triage.Host{{ID: "1", Name: "a"}, {ID: "2", Name: "b"}}
	for _, c := range []struct {
		name   string
		on     []triage.Finding
		events []triage.Event
		want   bool
	}{
		{"gone from the named host", []triage.Finding{{Host: 1, Level: 2}}, []triage.Event{fix("1")}, true},
		{"gone everywhere", nil, []triage.Event{fix("1", "2")}, true},
		{"another decision counts", []triage.Finding{{Host: 0, Level: 2}}, []triage.Event{fix("1"), look}, false},
		{"rated higher since", []triage.Finding{{Host: 0, Level: 3}}, []triage.Event{fix("1")}, false},
		{"one of two has it, rated higher", []triage.Finding{{Host: 1, Level: 3}}, []triage.Event{fix("1", "2")}, false},
		{"a host is not there any more", nil, []triage.Event{fix("1", "3")}, false},
		{"no host named", nil, []triage.Event{fix()}, false},
	} {
		on := map[string][]triage.Finding{}
		if c.on != nil {
			on["CVE-1"] = c.on
		}
		w := NewWorld(triage.Make(hosts, on), c.events, &settings, nil, nil, 7, 7, time.Now)
		d := w.Decision("fix", &User{})
		if d == nil || d.Confirmed != c.want {
			t.Errorf("%s: %+v, want confirmed %v", c.name, d, c.want)
		}
	}
}
