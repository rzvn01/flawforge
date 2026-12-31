package app

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The other tests run in the time that passes.
func init() { triage.AwayFor = 0 }

// A finding waits for weeks, because its program is there. Then an update takes the program out of the list for one look:
// that is no repair, however long the finding has waited. A newer version that is seen is one at once.
func TestAProgramHasToStayAway(t *testing.T) {
	defer func(d time.Duration) { triage.AwayFor = d }(triage.AwayFor)
	triage.AwayFor = 24 * time.Hour
	start := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	const hour = time.Hour
	host := &triage.Host{ID: "001@a", Name: "a", OS: "Ubuntu 24.04.1 LTS", Agent: &triage.Agent{Status: "active"}}
	there, gone, updated := map[string][]string{"curl": {"1"}}, map[string][]string{"bash": {"5"}}, map[string][]string{"curl": {"3"}}
	part := map[string][]string{triage.PartOfList: nil, "bash": {"5"}}
	// A package of Python, of which the old version can stay beside the new one.
	beside := func(versions ...string) map[string][]string {
		return map[string][]string{triage.Several: {"curl"}, "curl": versions}
	}
	type look struct {
		after time.Duration
		list  map[string][]string // nil when nobody knows
	}
	every := func(d, long time.Duration, list map[string][]string) (out []look) {
		for ; long > 0; long -= d {
			out = append(out, look{d, list})
		}
		return
	}
	for what, c := range map[string]struct {
		looks []look
		fixed time.Duration // after the first look, or -1
	}{
		"one look without it":                   {append([]look{{hour, there}, {hour, gone}}, every(6*hour, 96*hour, there)...), -1},
		"missing for good":                      {append([]look{{hour, there}}, every(6*hour, 96*hour, gone)...), -1},
		"updated":                               {[]look{{hour, there}, {hour, updated}}, 2 * hour},
		"away for 20 hours, twice":              {append(append(append([]look{{hour, there}}, every(4*hour, 20*hour, beside("3"))...), look{hour, beside("1", "3")}), append(every(4*hour, 20*hour, beside("3")), look{hour, beside("1", "3")})...), -1},
		"another one goes later":                {append([]look{{hour, map[string][]string{"wget": {"1"}}}, {20 * hour, map[string][]string{"curl": {"3"}}}}, every(6*hour, 48*hour, map[string][]string{"curl": {"3"}})...), -1},
		"the old one beside it is missing once": {append([]look{{hour, beside("1", "3")}, {hour, beside("3")}}, every(6*hour, 96*hour, beside("1", "3"))...), -1},
		"only the new one is left":              {append([]look{{hour, beside("1", "3")}}, every(6*hour, 96*hour, beside("3"))...), 31 * hour},
		"nobody looks for four days":            {append([]look{{hour, beside("3")}, {96 * hour, beside("3")}}, every(6*hour, 48*hour, beside("3"))...), 109 * hour},
		"the list is a part for two days":       {append(append([]look{{hour, beside("3")}}, every(6*hour, 48*hour, part)...), every(6*hour, 48*hour, beside("3"))...), 67 * hour},
		"nobody knows the list for two days":    {append(append([]look{{hour, beside("3")}}, every(6*hour, 48*hour, nil)...), every(6*hour, 48*hour, beside("3"))...), 67 * hour},
	} {
		p := triage.Pending{Change: triage.Change{CVE: "CVE-2027-0001", Host: host.ID}, Family: "Ubuntu 24.04", Since: start.AddDate(0, 0, -30), Kept: start.AddDate(0, 0, -29),
			Programs: []triage.Program{{Name: "curl", Condition: "Package less than 2", Versions: "1", Noted: 1}}}
		if what == "another one goes later" { // curl is missing and wget has the flaw, then curl is updated and wget is missing
			p.Programs = append(p.Programs, triage.Program{Name: "wget", Condition: "Package less than 2", Versions: "1", Noted: 1})
		}
		at, fixed := start, time.Duration(-1)
		for _, l := range c.looks {
			at = at.Add(l.after)
			b := triage.NewBuilder()
			b.AddHost(host)
			sure, _, seen := confirm([]triage.Pending{p}, b.Finish(at), func([]string, []string) map[string]map[string][]string {
				if l.list == nil {
					return map[string]map[string][]string{}
				}
				return map[string]map[string][]string{"001": l.list}
			}, at)
			if len(sure) > 0 {
				fixed = at.Sub(start)
				break
			}
			if len(seen) > 0 {
				p = seen[0] // what is stored
			}
		}
		if fixed != c.fixed {
			t.Errorf("%s: fixed after %v, want %v; %+v", what, fixed, c.fixed, p)
		}
	}
}
