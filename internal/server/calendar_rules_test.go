package server

import (
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
)

// The feed ends 400 days ahead, the token of a team shows the numbers of that team only, and a token or a team that is
// gone gives an error and not an empty calendar.
func TestCalendarRules(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin"})
	root := by["root"]
	hard := "Ops, night; shift " + strings.Repeat("long ", 20) // 118 characters; the settings take 120
	set := func(values object) {
		t.Helper()
		root.v1(s, "PATCH /settings", object{"revision": root.v1(s, "GET /settings", nil, 200)["revision"], "values": values}, 200)
	}
	set(object{"owners": object{"g-ot": "OT engineering", "g-empty": hard}, "maxExpiryDays": app.CalendarAhead + 50})
	token := func(name, team string) string {
		t.Helper()
		return root.v1(s, "POST /tokens", object{"name": name, "days": 5, "kind": "calendar", "team": team}, 201)["token"].(string)
	}
	all, empty := token("all", ""), token("empty", "g-empty")
	stranger := &person{t: t}
	get := func(secret string, status int) string {
		t.Helper()
		w := stranger.send(s, "GET", v1+"/calendar.ics?token="+secret, "", nil)
		if w.Code != status || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Header().Get("Location"), secret) {
			t.Fatal(w.Code, w.Body)
		}
		if status != 200 {
			return w.Body.String()
		}
		if kind := w.Header().Get("Content-Type"); !strings.HasPrefix(kind, "text/calendar") {
			t.Error("kind:", kind)
		}
		for line := range strings.SplitSeq(strings.TrimSuffix(w.Body.String(), "\r\n"), "\r\n") {
			if len(line) > 75 || line == "" || strings.ContainsAny(line, "\r\n") {
				t.Errorf("line: %q", line)
			}
		}
		return strings.ReplaceAll(w.Body.String(), "\r\n ", "")
	}
	decide := func(cve string, days int) {
		t.Helper()
		in := object{"cve": cve, "scope": "all", "value": "*", "severity": "all", "state": "risk-accepted", "owner": "g-ot", "reason": "x", "expires": inDays(days)}
		in["fingerprint"] = root.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
		root.v1(s, "POST /decisions", in, 201)
	}
	first, last := time.Now().UTC().Format("20060102"), time.Now().UTC().AddDate(0, 0, app.CalendarAhead).Format("20060102")
	inside := func(feed string) (events int) {
		t.Helper()
		for line := range strings.SplitSeq(feed, "\r\n") {
			if day, is := strings.CutPrefix(line, "DTSTART;VALUE=DATE:"); is {
				if events++; day < first || day > last {
					t.Error("a day outside the calendar:", day)
				}
			}
		}
		return events
	}

	// A decision that ends one day after the last day is not in it.
	decide("CVE-1", app.CalendarAhead+1)
	feed := get(all, 200)
	if n := inside(feed); n != 1 || strings.Contains(feed, "UID:ending-") || !strings.Contains(feed, "SUMMARY:1 finding") {
		t.Error("with a decision that ends later:", n, feed)
	}
	// The link is one that the page of findings understands.
	if strings.Contains(feed, "past due") != strings.Contains(feed, "/vulnerabilities?overdue=yes\r\n") || strings.Contains(feed, "finding due - all") != strings.Contains(feed, "/vulnerabilities?direction=asc&sort=due&state=open\r\n") {
		t.Error("links:", feed)
	}
	// One that ends on the last day is.
	decide("CVE-1", app.CalendarAhead)
	feed = get(all, 200)
	if n := inside(feed); n != 2 || !strings.Contains(feed, "DTSTART;VALUE=DATE:"+last+"\r\n") || !strings.Contains(feed, "SUMMARY:1 decision ends - all teams\r\n") {
		t.Error("with a decision that ends on the last day:", n, feed)
	}
	days, _ := s.now.Load().Calendar("")
	for _, d := range days {
		if d.Day < inDays(0) || d.Day > inDays(app.CalendarAhead) {
			t.Error("a day outside:", d.Day)
		}
	}

	// A team without hosts has no numbers, also not those of the others, and its name stays one text.
	feed = get(empty, 200)
	if strings.Contains(feed, "BEGIN:VEVENT") || !strings.Contains(feed, `X-WR-CALNAME:FlawForge deadlines - Ops\, night\; shift long`) || strings.Contains(feed, "OT engineering") {
		t.Error("the calendar of a team without hosts:", feed)
	}

	// No other token opens it, and this one does not open it from a header.
	get(by["token"].bearer, 401)
	(&person{t: t, bearer: all}).v1(s, "GET /calendar.ics", nil, 401)
	// A team that is gone is an error, and so is a token that is deleted.
	set(object{"owners": object{"g-ot": "OT engineering"}})
	get(empty, 404)
	for _, row := range root.v1(s, "GET /tokens", nil, 200)["items"].([]any) {
		if row := row.(map[string]any); row["name"] == "all" {
			root.v1(s, "DELETE /tokens/"+row["id"].(string), nil, 204)
		}
	}
	get(all, 401)
}
