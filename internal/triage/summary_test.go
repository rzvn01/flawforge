package triage

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

var (
	noon  = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	today = int(noon.Unix() / 86400)
	usual = Options{Now: noon, Deadlines: Deadlines{Days: [5]int{180, 180, 90, 30, 15}, Exploited: 15, CriticalShare: 50}, VerifyAfter: week}
)

// in is the ID of the decision that is in force on a finding, or nothing.
func (s *Summary) in(inv *Inventory, cve, host string) string {
	i := inv.CVE(cve)
	if applied := s.Applied[i]; applied != nil {
		if e := applied[inv.Finding(i, inv.Host(host))-int(inv.First[i])]; e != nil {
			return e.ID
		}
	}
	return ""
}

func pair() *Inventory {
	return Make([]Host{{ID: "a", Name: "A", Group: "G"}, {ID: "b", Name: "B", Group: "G"}}, map[string][]Finding{"CVE-1": {{Host: 0, Level: 3, Day: today - 20}, {Host: 1, Level: 4, Day: today - 20}}})
}

func onHosts(id, state string, hosts ...string) Event {
	return Event{ID: id, CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", MaxSeverity: "Critical", State: State(state), Hosts: hosts, At: noon.Format(time.RFC3339)}
}

// The smaller scope wins, then a decision on hosts over a rule, then the newest. Checked against the plain order.
func TestPrecedence(t *testing.T) {
	seed := uint32(7)
	random := func(n int) int { seed = seed*1664525 + 1013904223; return int(seed % uint32(n)) }
	var hosts []Host
	findings := map[string][]Finding{}
	for i := range 40 {
		hosts = append(hosts, Host{ID: fmt.Sprint("h", i), Name: fmt.Sprint("H", i), Group: fmt.Sprint("g", i%3), OS: fmt.Sprint("os", i%2)})
		for _, cve := range []string{"CVE-1", "CVE-2"} {
			if random(4) > 0 {
				findings[cve] = append(findings[cve], Finding{Host: i, Level: 1 + 2*random(2), Score: 50, Day: 30})
			}
		}
	}
	inv := Make(hosts, findings)
	var events []Event
	for i := range 300 {
		scope := []string{"host", "selection", "group", "os", "all"}[random(5)]
		e := Event{ID: fmt.Sprint("e", i), CVE: fmt.Sprint("CVE-", 1+random(2)), Scope: scope, Severity: Levels[1+2*random(2)], State: "Investigating"}
		e.Future = scope != "host" && scope != "selection" && random(2) == 0
		for _, h := range hosts {
			if !e.Future && random(3) == 0 {
				e.Hosts = append(e.Hosts, h.ID)
			}
		}
		e.Value = map[string]string{"selection": "Selected hosts", "group": "g1", "os": "os0", "all": "*"}[scope]
		if scope == "host" {
			e.Value = append(e.Hosts, "h0")[0]
			e.Hosts = []string{e.Value}
		}
		events = append(events, e)
	}
	s := Summarize(inv, HistoryOf(events), usual)
	for i := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			h, level := &inv.Hosts[inv.On[p]], Levels[inv.Code[p]>>7]
			best, bestRank := "", 0
			for _, e := range events {
				rank := 2 * ScopeRank(e.Scope)
				if !e.Future {
					rank++
				}
				if e.CVE == inv.CVEs[i].ID && e.Severity == level && (e.Future && Matches(h, e.Scope, e.Value) || slices.Contains(e.Hosts, h.ID)) && rank >= bestRank {
					best, bestRank = e.ID, rank
				}
			}
			if got := s.in(inv, inv.CVEs[i].ID, h.ID); got != best {
				t.Fatalf("%s on %s: %s, expected %s", inv.CVEs[i].ID, h.ID, got, best)
			}
		}
	}
}

// An edit keeps the place of the decision it changes. An approved decision counts from its approval.
func TestEditsAndApprovals(t *testing.T) {
	older, newer := onHosts("older", "Risk accepted", "a", "b"), onHosts("newer", "False positive", "a")
	longer, waiting := onHosts("longer", "Risk accepted", "a", "b"), onHosts("waiting", "Risk accepted", "a")
	longer.Replaces, waiting.Waiting = "older", true
	asked := longer
	asked.Waiting = true
	yes := func(id string) Event { return Event{ID: "yes", CVE: "CVE-1", Approves: id, State: "Approved"} }
	for _, c := range []struct {
		name   string
		events []Event
		a, b   string
	}{
		{"the newer wins", []Event{older, newer}, "newer", "older"},
		{"an edit does not overtake", []Event{older, newer, longer}, "newer", "longer"},
		{"an edit that waits changes nothing", []Event{older, newer, asked}, "newer", "older"},
		{"an approved edit does not overtake", []Event{older, newer, asked, yes("longer")}, "newer", "longer"},
		{"a waiting decision is not in force", []Event{waiting}, "", ""},
		{"an approved one is the latest", []Event{waiting, newer, yes("waiting")}, "waiting", ""},
		{"revoked after the approval", []Event{waiting, yes("waiting"), {ID: "no", Revokes: "waiting"}}, "", ""},
	} {
		inv := pair()
		s := Summarize(inv, HistoryOf(c.events), usual)
		if a, b := s.in(inv, "CVE-1", "a"), s.in(inv, "CVE-1", "b"); a != c.a || b != c.b {
			t.Errorf("%s: %q and %q, expected %q and %q", c.name, a, b, c.a, c.b)
		}
	}
}

func TestDeadlines(t *testing.T) {
	late := func(o Options, events ...Event) [5]int { return Summarize(pair(), HistoryOf(events), o).OverdueBy }
	exploited, important := usual, usual
	exploited.Exploited, important.Important = map[string]bool{"CVE-1": true}, map[string]bool{"a": true}
	for _, c := range []struct {
		name      string
		got, want [5]int
	}{
		{"critical after 15 days", late(usual), [5]int{4: 1}},
		{"known exploited: high after 15 days too", late(exploited), [5]int{3: 1, 4: 1}},
		{"half the time on an important host", late(important), [5]int{3: 1, 4: 1}},
		{"a closed finding has no deadline", late(usual, onHosts("x", "Not affected", "b")), [5]int{}},
		{"an open one keeps it", late(usual, onHosts("x", "Remediation required", "b")), [5]int{4: 1}},
	} {
		if c.got != c.want {
			t.Errorf("%s: %v, expected %v", c.name, c.got, c.want)
		}
	}
	if d := usual.Deadlines; d.Allowed(4, false, true) != 8 || (Deadlines{Days: [5]int{4: 1}, Exploited: 1, CriticalShare: 10}).Allowed(4, false, true) != 1 {
		t.Error("the share is rounded up and never less than a day")
	}
}

// A marked fix stops the clock for a week. When the scanner still reports it then, the host returns to review.
func TestMarkedFix(t *testing.T) {
	fixed := onHosts("x", "Fixed", "a")
	for days, want := range map[int][2]int{0: {1, 0}, 6: {1, 0}, 10: {2, 1}} {
		o := usual
		o.Now = noon.AddDate(0, 0, days)
		if s := Summarize(pair(), HistoryOf([]Event{fixed}), o); s.Totals[0] != want[0] || s.ByEvent["x"].Unconfirmed != want[1] {
			t.Errorf("after %d days: %d await review, %d not confirmed", days, s.Totals[0], s.ByEvent["x"].Unconfirmed)
		}
	}
	// An edit does not start the week again.
	edited := fixed
	edited.ID, edited.Replaces, edited.At, edited.FixedAt = "y", "x", noon.AddDate(0, 0, 9).Format(time.RFC3339), fixed.At
	o := usual
	o.Now = noon.AddDate(0, 0, 10)
	if s := Summarize(pair(), HistoryOf([]Event{fixed, edited}), o); s.Totals[0] != 2 {
		t.Error("the edit started the week again")
	}
}

// A decision covers findings up to its severity. One that is rated higher later returns to review.
func TestRaisedSeverity(t *testing.T) {
	e := onHosts("x", "Not affected", "a", "b")
	e.MaxSeverity = "High"
	inv := pair()
	s := Summarize(inv, HistoryOf([]Event{e}), usual)
	if s.in(inv, "CVE-1", "a") != "x" || s.in(inv, "CVE-1", "b") != "" || !slices.Equal(s.Raised[0], []uint32{1}) {
		t.Errorf("covered %q and %q, raised %v", s.in(inv, "CVE-1", "a"), s.in(inv, "CVE-1", "b"), s.Raised)
	}
}

func TestEndDates(t *testing.T) {
	for expires, active := range map[string]int{"": 1, "2026-12-23": 1, "2026-12-22": 0, "2026-12-01": 0} {
		e := onHosts("x", "Risk accepted", "a")
		e.Expires = expires
		if s := Summarize(pair(), HistoryOf([]Event{e}), usual); len(s.Active) != active {
			t.Errorf("end %q: %d active", expires, len(s.Active))
		}
	}
}

// A rule of a smaller scope up to a severity counts instead of a decision on hosts. That one must not stay in force.
func TestARuleOverADecisionOnHosts(t *testing.T) {
	accepted := onHosts("accepted", "Investigating", "a")
	accepted.Scope, accepted.Value = "all", "*"
	rule := Event{ID: "rule", CVE: "CVE-1", Scope: "group", Value: "G", Future: true, MaxSeverity: "High", State: "Investigating", At: noon.Format(time.RFC3339)}
	inv := pair()
	s := Summarize(inv, HistoryOf([]Event{accepted, rule}), usual)
	if got := s.in(inv, "CVE-1", "a"); got != "rule" {
		t.Error(got)
	}
}
