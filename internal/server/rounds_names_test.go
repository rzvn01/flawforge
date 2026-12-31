package server

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// renamedTwice is what a random history knows of the agent 006: it was "host-6", then "host-18", and is "host-20" now. The
// agent was seen under each name. Another machine has the agent 007.
func renamedTwice(recorded map[string]int) *history {
	hosts := []triage.Host{
		{ID: "006@host-6", Agent: &triage.Agent{Status: "removed"}},
		{ID: "006@host-18", Agent: &triage.Agent{Status: "removed"}},
		{ID: "006@host-20", Agent: &triage.Agent{Status: "active"}},
		{ID: "007@host-7", Agent: &triage.Agent{Status: "active"}},
	}
	return &history{
		agents: map[string]*machine{
			"006": {Agent: wazuhtest.Agent{ID: "006", Name: "host-20"}, names: []string{"006@host-6", "006@host-18"}},
			"007": {Agent: wazuhtest.Agent{ID: "007", Name: "host-7"}},
		},
		stored:   &store.Snapshot{Inventory: &triage.Inventory{Hosts: hosts}},
		lived:    map[string]bool{"006@host-6": true, "006@host-18": true},
		recorded: recorded,
	}
}

// shownAs is what the pages show: the code of each finding, as findings returns it.
func shownAs(codes map[string]int) map[string]int {
	out := map[string]int{}
	for f, code := range codes {
		out[f] = code << 8
	}
	return out
}

// A flaw was repaired, the agent got another name, and the proof came under the new name: the fix is recorded there. The
// earlier name shows the finding until its host goes. When the flaw comes back and Wazuh deletes the new record before
// anybody reads it, nothing that was known goes with the earlier name. That was seed 13363879 of TestRandomHistories.
func TestRandomHistoriesLeaveOutWhatWasFixedUnderALaterName(t *testing.T) {
	const f = "CVE-2026-98 006"
	for name, x := range map[string]struct {
		fixedOn string
		shown   map[string]int
		want    int
	}{
		"fixed under the next name":      {"@host-18", map[string]int{f + "@host-6": 0x24e}, 0},
		"fixed under the name of now":    {"@host-20", map[string]int{f + "@host-6": 0x24e, f + "@host-18": 0x181}, 0},
		"the next name shows it again":   {"@host-18", map[string]int{f + "@host-6": 0x24e, f + "@host-18": 0x181}, 0x181},
		"the name of now shows it again": {"@host-20", map[string]int{f + "@host-6": 0x24e, f + "@host-18": 0x181, f + "@host-20": 0x127}, 0x127},
	} {
		t.Run(name, func(t *testing.T) {
			h := renamedTwice(map[string]int{f + x.fixedOn: 1})
			x.shown["CVE-2026-10 006@host-6"], x.shown["CVE-2026-98 007@host-7"] = 0x181, 0x101
			got := h.byMachine(shownAs(x.shown))
			equal(t, "the one that was fixed since then", got[f], x.want)
			equal(t, "another one of the earlier name", got["CVE-2026-10 006"], 0x181)
			equal(t, "the same CVE of another machine", got["CVE-2026-98 007"], 0x101)
		})
	}
}

// Everything else that an earlier name shows is a finding of the machine, so that it is missed when it goes: one that
// nobody has fixed, one that came back after its fix, one whose fix is recorded only under a name before that one, and one
// that another machine has fixed. What the name of now shows always counts.
func TestRandomHistoriesCountWhatAnEarlierNameShows(t *testing.T) {
	const f = "CVE-2026-98 006"
	for name, x := range map[string]struct {
		recorded map[string]int
		shown    map[string]int
		want     int
	}{
		"nothing is recorded":                {nil, map[string]int{f + "@host-6": 0x24e}, 0x24e},
		"fixed and back under the next name": {map[string]int{f + "@host-18": 0}, map[string]int{f + "@host-6": 0x24e}, 0x24e},
		"fixed under the name before":        {map[string]int{f + "@host-6": 1}, map[string]int{f + "@host-18": 0x24e}, 0x24e},
		"fixed under the same name":          {map[string]int{f + "@host-6": 1}, map[string]int{f + "@host-6": 0x24e}, 0x24e},
		"fixed on another machine":           {map[string]int{"CVE-2026-98 007@host-7": 1}, map[string]int{f + "@host-6": 0x24e}, 0x24e},
		"another CVE is fixed":               {map[string]int{"CVE-2026-10 006@host-20": 1}, map[string]int{f + "@host-6": 0x24e}, 0x24e},
		"the name of now shows it":           {map[string]int{f + "@host-20": 1}, map[string]int{f + "@host-20": 0x127}, 0x127},
		"the highest of all names":           {nil, map[string]int{f + "@host-6": 0x24e, f + "@host-18": 0x181, f + "@host-20": 0x127}, 0x24e},
		"a name that it never had":           {nil, map[string]int{f + "@host-9": 0x24e}, 0},
		"nothing is shown under any of them": {nil, map[string]int{"CVE-2026-98 007@host-7": 0x24e}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			h := renamedTwice(x.recorded)
			equal(t, "the finding of the machine", h.byMachine(shownAs(x.shown))[f], x.want)
		})
	}
}
