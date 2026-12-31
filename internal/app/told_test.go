package app

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Every finding that is past due is named once: after its deadline, after days without a message, when it comes past due
// already, and again when a decision about it ends.
func TestPastDueIsNamedOnce(t *testing.T) {
	begin := time.Date(2027, 3, 1, 6, 0, 0, 0, time.UTC)
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "Team A"}, []triage.TeamRule{{Match: "web", Team: "a"}}
	days := s.SLA.Days["Critical"]
	due := map[string]int{"before": -100, "yesterday": -1, "today": 0, "later": 3} // compared with the first day
	var events []triage.Event
	var told *Told
	on := 0
	message := func(day int, failed ...string) (all, team, title string) {
		t.Helper()
		at := begin.AddDate(0, 0, day)
		found := map[string][]triage.Finding{}
		for cve, d := range due {
			found[cve] = []triage.Finding{{Host: on, Level: 4, Day: int(begin.Unix()/86400) + d - days}}
		}
		// The numbers of the hosts change from one read to the next.
		hosts := []triage.Host{{ID: "9@x", Name: "x"}, {ID: "1@web", Name: "web"}}
		if on = 1 - on; on == 0 {
			hosts[0], hosts[1] = hosts[1], hosts[0]
		}
		for cve := range found {
			found[cve][0].Host = on
		}
		w := NewWorld(triage.Make(hosts, found), events, &s, nil, nil, 7, 7, func() time.Time { return at })
		by := w.Attention(3, at, told)
		names := func(id string) string {
			d := w.Digest(id, 3, by)
			var out []string
			for _, c := range d.Late.Top {
				out = append(out, c.ID)
			}
			for _, c := range d.Missed.Top {
				out = append(out, "missed "+c.ID)
			}
			return strings.Join(out, ", ")
		}
		all, team, title = names(allTeams), names("a"), w.Digest(allTeams, 3, by).Message("").Title
		missing := map[string]bool{}
		for _, id := range failed {
			missing[id] = true
		}
		text, err := json.Marshal(w.TellAll(told, at, missing))
		if err != nil {
			t.Fatal(err)
		}
		told = &Told{}
		if err := json.Unmarshal(text, told); err != nil {
			t.Fatal(err)
		}
		return
	}
	check := func(what string, day int, all, team string, failed ...string) string {
		t.Helper()
		gotAll, gotTeam, title := message(day, failed...)
		if gotAll != all || gotTeam != team {
			t.Errorf("%s: %q and for the team %q, expected %q and %q", what, gotAll, gotTeam, all, team)
		}
		return title
	}
	first := "yesterday, missed before"
	check("the first message; that of the team does not get through", 0, first, first, "a")
	check("the next day", 1, "today", "today, missed before, missed yesterday")
	check("nothing new", 2, "", "")
	delete(due, "yesterday")
	due["came late"] = -50
	if title := check("no message for four days, and one that came past due", 7, "later, missed came late", "later, missed came late"); title != "All teams: 1 finding went past due since the last message on 3 Mar 2027" {
		t.Error(title)
	}
	events = []triage.Event{{ID: "e", CVE: "before", Scope: "all", Value: "*", Future: true, MaxSeverity: "Critical", State: "Risk accepted", Expires: "2027-03-10", At: "2027-03-08T07:00:00.000Z"}}
	check("a decision", 8, "", "")
	check("it has ended", 9, "missed before", "missed before")
	check("once is enough", 10, "", "")
	if text := fmt.Sprint(told.Day); text != "2027-03-11" {
		t.Error(text)
	}
}
