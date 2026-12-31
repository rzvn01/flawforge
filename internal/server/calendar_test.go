package server

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"unicode/utf8"
)

// A team name is what somebody typed: it cannot start a line, end a value or make a line too long.
func TestCalendarTexts(t *testing.T) {
	name := "a,b;c\\d\r\nEND:VCALENDAR\x00\u2028" + strings.Repeat("ä€", 200)
	var out strings.Builder
	foldLine(&out, "SUMMARY:"+calendarText(name))
	for line := range strings.SplitSeq(strings.TrimSuffix(out.String(), "\r\n"), "\r\n") {
		if len(line) > 75 || !utf8.ValidString(line) || strings.ContainsAny(line, "\r\n\x00\u2028") {
			t.Errorf("line: %q", line)
		}
	}
	whole := strings.ReplaceAll(out.String(), "\r\n ", "")
	if !strings.HasPrefix(whole, `SUMMARY:a\,b\;c\\d \nEND:VCALENDAR ä€`) || strings.Count(whole, "\r\n") != 1 {
		t.Errorf("%.80q", whole)
	}
}

func TestCalendarFeed(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin", "ana": "analyst"})
	root := by["root"]
	by["ana"].v1(s, "POST /tokens", object{"name": "no", "days": 5, "kind": "calendar"}, 403)
	root.v1(s, "POST /tokens", object{"name": "no", "days": 5, "kind": "calendar", "team": "nobody"}, 400)
	root.v1(s, "POST /tokens", object{"name": "no", "days": 5, "kind": "read", "team": "g-ot"}, 400)
	secret := root.v1(s, "POST /tokens", object{"name": "cal", "days": 5, "kind": "calendar"}, 201)["token"].(string)
	ofTeam := root.v1(s, "POST /tokens", object{"name": "ot", "days": 5, "kind": "calendar", "team": "g-ot"}, 201)["token"].(string)

	var logged bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
	defer slog.SetDefault(before)
	s.cfg.Live = true

	stranger := &person{t: t}
	get := func(token string, status int) string {
		t.Helper()
		w := stranger.send(s, "GET", v1+"/calendar.ics?token="+token, "", nil)
		if w.Code != status || token != "" && strings.Contains(w.Body.String(), token) {
			t.Fatal(w.Code, w.Body)
		}
		return strings.ReplaceAll(w.Body.String(), "\r\n ", "")
	}
	all := get(secret, 200)
	for _, want := range []string{"BEGIN:VCALENDAR", " - all teams", "BEGIN:VEVENT", "END:VCALENDAR"} {
		if !strings.Contains(all, want) {
			t.Error("missing", want, all)
		}
	}
	now := s.now.Load()
	for _, h := range now.Inv.Hosts {
		if strings.Contains(all, h.Name) {
			t.Error("names a host", h.Name)
		}
	}
	if strings.Contains(all, "CVE-") {
		t.Error("names a CVE")
	}
	// The team stays with the token, also after it was used and saved again.
	if one := get(ofTeam, 200); strings.Contains(one, "all teams") {
		t.Error(one)
	}
	// The teams and the hosts without one add up to all.
	count := func(team string) (n int) {
		days, overdue := now.Calendar(team)
		for _, d := range days {
			for _, v := range d.Due {
				n += v
			}
		}
		for _, v := range overdue {
			n += v
		}
		return n
	}
	sum := count("none")
	for team := range now.Settings.Owners {
		sum += count(team)
	}
	if sum != count("") || sum == 0 {
		t.Error("teams", sum, count(""))
	}
	get("", 401)
	get(secret[:len(secret)-1]+"_", 401)
	// The token reads nothing else, and no other sign-in reads the calendar.
	(&person{t: t, bearer: secret}).v1(s, "GET /summary", nil, 401)
	root.v1(s, "GET /calendar.ics", nil, 401)
	if w := stranger.send(s, "GET", v1+"/summary?token="+secret, "", nil); w.Code != 401 {
		t.Error("summary", w.Code)
	}
	if text := logged.String(); !strings.Contains(text, "calendar.ics") || strings.Contains(text, "ffc_") {
		t.Error("log:", text)
	}
}
