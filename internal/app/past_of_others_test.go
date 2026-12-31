package app

import (
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A host was removed, and one with the same name is new. Somebody who sees only some hosts reads about the removed one only
// when it was noted for one of the own teams, and a fix that names it is not confirmed then.
func TestPastOfARemovedHost(t *testing.T) {
	settings := config.Standard()
	settings.Owners, settings.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "ga", Team: "a"}}
	inv := triage.Make([]triage.Host{{ID: "8@pc", Name: "pc", Group: "ga", Agent: &triage.Agent{Status: "active", LastSeen: time.Now().UTC().Format(time.RFC3339)}}}, nil)
	inv.Past = []triage.Past{{Host: "7@pc", Name: "pc", Left: int(time.Now().Unix() / 86400), Count: 37}}
	fix := triage.Event{ID: "fix", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", Hosts: []string{"8@pc", "7@pc"}, State: "Fixed", MaxSeverity: "High", Actor: "x", At: time.Now().Add(-time.Hour).UTC().Format("2006-01-02T15:04:05.000Z")}
	w := NewWorld(inv, []triage.Event{fix}, &settings, nil, nil, 7, 7, time.Now)
	for _, c := range []struct {
		noted     string
		confirmed bool
	}{{"", false}, {"a", false}, {"b", true}} {
		cut, from := inv.Part(w.HostsOf([]string{"a"}))
		p, err := w.PartWith([]string{"a"}, cut, from, map[string]string{"7@pc": c.noted})
		if err != nil {
			t.Fatal(err)
		}
		if told := len(p.again) > 0; told != (c.noted == "a") {
			t.Errorf("noted for %q: the past is told: %v", c.noted, told)
		}
		if got := !p.gap["fix"]; got != c.confirmed {
			t.Errorf("noted for %q: the fix can be confirmed: %v", c.noted, got)
		}
		if page, err := p.HostPage("8@pc"); err != nil {
			t.Fatal(err)
		} else if c.noted != "a" && page.Stale != nil && strings.Contains(*page.Stale, "37") {
			t.Errorf("noted for %q: %s", c.noted, *page.Stale)
		}
	}
}
