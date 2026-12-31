package server

import (
	"crypto/sha256"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// calendar is the feed that calendar programs subscribe to. They cannot sign in, and many fetch it from servers of their
// makers, so it has numbers, the name of the team and links to FlawForge, and no name of a host and no CVE.
func (s *Server) calendar(c *call) (any, error) {
	team := c.user.Team
	name := "all teams"
	if team != "" {
		full, known := c.Settings.Owners[team]
		if !known {
			// An empty calendar would say that nothing is due.
			return nil, errorf(missing, "The team of this calendar does not exist any more")
		}
		name = full
		if runes := []rune(name); len(runes) > 80 {
			name = string(runes[:80]) + "…"
		}
	}
	days, overdue := c.Calendar(team)

	page := func(path string, more ...string) string {
		q := url.Values{}
		if team != "" {
			q.Set("team", team)
		}
		for i := 0; i+1 < len(more); i += 2 {
			q.Set(more[i], more[i+1])
		}
		if len(q) == 0 {
			return s.origin + path
		}
		return s.origin + path + "?" + q.Encode()
	}
	asOf := "Counted from the data of " + c.Inv.Updated.UTC().Format(time.DateOnly) + "."
	if s.stale.Load() {
		asOf += " This data is older than expected."
	}
	_, host, _ := strings.Cut(s.origin, "://")
	of := sha256.Sum256([]byte(team))
	stamp := c.Inv.Updated.UTC().Format("20060102T150405Z")

	var out strings.Builder
	line := func(text string) { foldLine(&out, text) }
	event := func(kind, day, title, about, link string) {
		from, err := time.Parse(time.DateOnly, day)
		if err != nil {
			return
		}
		line("BEGIN:VEVENT")
		line(fmt.Sprintf("UID:%s-%s-%x@%s", kind, from.Format("20060102"), of[:6], host))
		line("DTSTAMP:" + stamp)
		line("DTSTART;VALUE=DATE:" + from.Format("20060102"))
		line("DTEND;VALUE=DATE:" + from.AddDate(0, 0, 1).Format("20060102"))
		line("SUMMARY:" + calendarText(title+" - "+name))
		line("DESCRIPTION:" + calendarText(about+" "+asOf+"\n"+link))
		line("URL:" + link)
		line("TRANSP:TRANSPARENT")
		line("END:VEVENT")
	}

	line("BEGIN:VCALENDAR")
	line("VERSION:2.0")
	line("PRODID:-//FlawForge//Deadlines//EN")
	line("CALSCALE:GREGORIAN")
	line("X-WR-CALNAME:" + calendarText("FlawForge deadlines - "+name))
	line("X-WR-CALDESC:" + calendarText(fmt.Sprintf("Numbers of findings that become due and of decisions that end, up to %d days ahead. No hosts and no CVEs. %s", app.CalendarAhead, asOf)))
	if n, text := bySeverity(overdue); n > 0 {
		event("overdue", c.Made().UTC().Format(time.DateOnly), plural(n, "finding is", "findings are")+" past due", "By severity: "+text+".", page("/vulnerabilities", "overdue", "yes"))
	}
	for _, d := range days {
		if n, text := bySeverity(d.Due); n > 0 {
			event("due", d.Day, plural(n, "finding", "findings")+" due", "By severity: "+text+".", page("/vulnerabilities", "state", "open", "sort", "due", "direction", "asc"))
		}
		if d.Ending > 0 {
			event("ending", d.Day, plural(d.Ending, "decision ends", "decisions end"), "What they cover can need a new decision.", s.origin+"/decisions")
		}
	}
	line("END:VCALENDAR")
	return file{kind: "text/calendar; charset=utf-8", name: "flawforge-deadlines.ics", data: []byte(out.String())}, nil
}

func plural(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, more)
}

// bySeverity adds up numbers by severity and says them in words, the worst first.
func bySeverity(numbers [5]int) (total int, text string) {
	var parts []string
	for level := len(numbers) - 1; level >= 0; level-- {
		if n := numbers[level]; n > 0 {
			total += n
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(string(triage.Levels[level]))))
		}
	}
	return total, strings.Join(parts, ", ")
}

// calendarText is a text value of RFC 5545. Somebody else chose the names in it: no character of them can start a line.
func calendarText(text string) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case r == '\n':
			return r
		case r == '\t' || r == '\u2028' || r == '\u2029' || r == '\r':
			return ' '
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	return strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`).Replace(text)
}

// foldLine writes a content line in pieces of at most 75 bytes, without cutting a character.
func foldLine(out *strings.Builder, text string) {
	most := 75
	for len(text) > most {
		cut := most
		for cut > 0 && !utf8.RuneStart(text[cut]) {
			cut--
		}
		if cut == 0 { // bytes that are no text: no character is that long
			cut = most
		}
		out.WriteString(text[:cut] + "\r\n ")
		text, most = text[cut:], 74 // the space counts
	}
	out.WriteString(text + "\r\n")
}
