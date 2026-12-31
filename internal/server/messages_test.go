package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The report by mail has the numbers of the page and the file of the page, for everybody and for each team, and says
// nothing about the hosts of others.
func TestTheMonthlyMailIsThePage(t *testing.T) { atNoon(t, theMonthlyMailIsThePage) }

func theMonthlyMailIsThePage(t *testing.T) {
	s, me := demoServer(t), &person{t: t}
	now := s.now.Load()
	teams := append([]string{"all"}, now.HostTeams()...)
	if len(teams) < 3 {
		t.Fatalf("the demo has the teams %q", teams)
	}
	for _, team := range teams {
		m, err := s.monthly(t.Context(), now, team)
		ok(t, err)
		if m == nil {
			t.Fatalf("no mail for %s", team)
		}
		query := "period=month"
		if team != "all" {
			query += "&team=" + url.QueryEscape(team)
		}
		page := me.v1(s, "GET /comparison?"+query, nil, 200)
		table := func(head string) map[string][]string {
			out := map[string][]string{}
			for _, section := range m.Sections {
				if section.Head == head && section.Table != nil {
					for _, row := range section.Table.Rows {
						out[row[0]] = row[1:]
					}
				}
			}
			return out
		}
		plain := func(v any) string {
			if v == nil {
				return "–"
			}
			return strconv.Itoa(int(v.(float64)))
		}
		number := func(text string) string { return strings.ReplaceAll(text, ",", "") }
		figures := table("Figures")
		for name, key := range map[string]string{"Open findings": "open", "Critical, also closed by a decision": "critical", "Known exploited, open": "exploited", "Past due": "overdue"} {
			x := page[key].(map[string]any)
			if row := figures[name]; len(row) != 3 || number(row[0]) != plain(x["then"]) || number(row[1]) != plain(x["now"]) {
				t.Errorf("%s, %s: the mail has %q, the page %v", team, name, row, x)
			}
		}
		equal(t, team+": the sentence", m.Sections[0].Head, page["sentence"])
		file := me.send(s, http.MethodGet, v1+"/exports/comparison.csv?"+query, "", nil)
		if len(m.Files) != 1 || string(m.Files[0].Content) != file.Body.String() {
			t.Errorf("%s: the file of the mail is another one than that of the page:\n%s\n%s", team, m.Files[0].Content, file.Body)
		}

		// Support is in one line, if the page has something to say about it.
		support, _ := json.Marshal(page["next"].(map[string]any)["support"])
		some := strings.Contains(string(support), `"ended"`) || strings.Contains(string(support), `"soon"`)
		if lines := strings.Count(m.Text(), "Support has ended:") + strings.Count(m.Text(), "Support ends soon:"); (lines > 0) != some {
			t.Errorf("%s: support in %d places of the mail, the page has %s", team, lines, support)
		}
		if team == "all" {
			continue
		}
		text := m.Text() + m.HTML() + string(m.Files[0].Content)
		for n := range now.Inv.Hosts {
			h := &now.Inv.Hosts[n]
			if own := now.TeamOf(n); own != team && regexp.MustCompile(`(^|[^\w.-])`+regexp.QuoteMeta(h.Name)+`($|[^\w.-])`).MatchString(text) {
				t.Errorf("the mail of %s names %s of %s", team, h.Name, own)
			}
		}
	}
	if m, err := s.monthly(t.Context(), now, "nobody"); m != nil || err != nil {
		t.Error("a team without hosts gets a report", m, err)
	}
}

// What the history knows is not new, for the team that had it and for everybody together. What is recorded since the day
// that is asked for does not count: it can have been fixed while the message waited.
func TestTheHistoryKnowsWhatWasThere(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}, "db": {"CVE-1", "CVE-4"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	now := s.now.Load()
	day := func(ago int) string { return time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	id := func(name string) (id string, n int) {
		for n := range now.Inv.Hosts {
			if now.Inv.Hosts[n].Name == name {
				return now.Inv.Hosts[n].ID, n
			}
		}
		t.Fatal("no host " + name)
		return
	}
	web, n := id("web")
	db, _ := id("db")
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, day(200), []triage.Change{{CVE: "CVE-1", Host: web, Name: "web"}, {CVE: "CVE-9", Host: web, Name: "web"}}))
	ok(t, s.db.AddLeft(t.Context(), day(50), []triage.Change{{CVE: "CVE-2", Host: web, Name: "web", Why: triage.WhyShrunk}}))
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, day(0), []triage.Change{{CVE: "CVE-4", Host: db, Name: "db"}}))
	got, err := now.HadBefore(t.Context(), s.db, []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4"}, day(1))
	ok(t, err)
	team := now.TeamOf(n)
	equal(t, "known before", got, []string{"CVE-1", "CVE-1 " + team, "CVE-2", "CVE-2 " + team})
	// It is asked in parts.
	many := []string{"CVE-9"}
	for i := range 1200 {
		many = append(many, "CVE-2020-"+strconv.Itoa(i))
	}
	slices.Reverse(many)
	got, err = now.HadBefore(t.Context(), s.db, many, day(1))
	ok(t, err)
	equal(t, "of many", got, []string{"CVE-9", "CVE-9 " + team})
}
