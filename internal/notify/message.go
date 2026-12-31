// Package notify tells people what is due: a daily digest, a weekly report, and an alert when a known exploited
// vulnerability appears. Messages go out by e-mail and to one chat channel.
package notify

import (
	"cmp"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/foreign"
)

// Message is a title, a link and sections. A section has a heading, sometimes a link of its own, and lines of text.
type Message struct {
	Title    string    `json:"title"`
	Link     string    `json:"link"`
	Sections []Section `json:"sections"`
	// A digest with no content. It is not sent.
	Nothing bool   `json:"-"`
	Files   []File `json:"-"` // only by mail
	Wide    bool   `json:"-"` // it has tables
}

type Section struct {
	Head  string   `json:"head"`
	Link  string   `json:"link,omitempty"`
	Lines []string `json:"lines"`
	Table *Table   `json:"-"` // before the lines
}

// A name from a scanner stands between these two in a line until it is known where the message goes. A name cannot have them.
const nameBegins, nameEnds = "\x02", "\x03"

func name(s string) string {
	if s = foreign.Short(s); s == "" {
		return ""
	}
	return nameBegins + strings.NewReplacer(nameBegins, " ", nameEnds, " ").Replace(s) + nameEnds
}

// fill writes a line with the words of FlawForge in one way and the names in another one.
func fill(line string, words, names func(string) string) string {
	var b strings.Builder
	for line != "" {
		before, rest, found := strings.Cut(line, nameBegins)
		b.WriteString(words(before))
		if !found {
			break
		}
		of, after, _ := strings.Cut(rest, nameEnds)
		b.WriteString(names(of))
		line = after
	}
	return b.String()
}

func asIs(s string) string { return s }

// CVE is a vulnerability with the number of hosts a message is about, images and apps among them. Places counts them in
// words when they are not only hosts. Due is a day, or empty.
type CVE struct {
	ID, Pkg string
	Hosts   int
	Places  string
	Due     string
}

func (c *CVE) places() string { return cmp.Or(c.Places, plural(c.Hosts, "host", "hosts")) }

// Batch are findings that need attention for the same reason, with the CVEs that have the most of them.
type Batch struct {
	Findings int
	Top      []CVE
}

// Ending is a decision that ends soon.
type Ending struct{ CVE, State, Expires string }

// Digest is what a team should hear about today. Team is an owner team, "all" or "none"; Name is for people.
type Digest struct {
	Team, Name           string
	DueDays              int
	Since                string // the day of the last message, when that was not yesterday
	Late, Missed, Soon   Batch
	Ending               []Ending
	Waiting, Unconfirmed int
	Unlisted             bool // nobody knows which CVEs are exploited, so their deadlines are the longer ones
	Lacking              bool // one of two lists is there
	Unreported           int  // open findings that nobody reports any more
	// CVEs that were closed as not affected or false positive before they were known to be exploited.
	Overtaken []string
	// What left decisions for many findings and is open again, one sentence for each reason, and how many findings that is.
	Back     []string
	CameBack int
}

const unlisted = "The list of known exploited vulnerabilities is not loaded, so their shorter deadlines do not count"

const lacking = "One of the lists of known exploited vulnerabilities is not loaded, so the shorter deadlines of what only it has do not count"

// Weekly are the figures of a team, open findings now and changes in the last 30 days.
type Weekly struct {
	Team, Name                       string
	Open, Overdue, Pending, Critical int
	Exploited                        *int // nil: the list is not loaded
	Fixed, OnTime, Reopened          int
	MedianDays                       *int   // nil: nothing was fixed
	NotFixed                         string // the fixes that do not count, in words, or empty
	Before                           *Standing
	// The sentence of the report about the week, and whose data is old. Both can be empty.
	Sentence string
	Sources  []string
	// Why the open findings moved, and which rules changed in the week. Both can be empty.
	Why      string
	Rules    []string
	Accepted *Accepted
	Support  string // systems and programs that nobody repairs any more, or not for long
}

// Accepted are the findings whose risk is accepted, and how many more they are than a week ago, nil when nobody knows.
type Accepted struct {
	Findings, Critical int
	Change             *int
}

// Standing is how a team stood a week ago.
type Standing struct{ Open, Overdue int }

func number(n int) string {
	text := strconv.Itoa(max(n, -n))
	for i := len(text) - 3; i > 0; i -= 3 {
		text = text[:i] + "," + text[i:]
	}
	if n < 0 {
		return "-" + text
	}
	return text
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return number(n) + " " + many
}

func day(date string) string {
	t, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return date
	}
	return t.Format("2 Jan 2006")
}

// teamPage is the address of a team. Its ID has no slash, see package config.
func teamPage(id string) string { return "/teams/" + url.PathEscape(id) }

// Message writes the digest. Origin is the address of the app.
func (d *Digest) Message(origin string) *Message {
	team, home := "", "/overview"
	if d.Team != "all" {
		team = "&team=" + config.EncodeComponent(d.Team)
		if d.Team != "none" {
			home = teamPage(d.Team)
		}
	}
	m := &Message{Link: origin + home, Sections: []Section{}}
	add := func(n int, head, link string, lines []string) {
		if n > 0 {
			m.Sections = append(m.Sections, Section{Head: head, Link: origin + link, Lines: append([]string{}, lines...)})
		}
	}
	top := func(b Batch) (lines []string) {
		for _, c := range b.Top {
			line := name(c.ID)
			if c.Pkg != "" {
				line += " (" + name(c.Pkg) + ")"
			}
			lines = append(lines, line+": "+c.places())
		}
		return
	}
	findings := func(b Batch) string { return plural(b.Findings, "finding", "findings") }
	since := "yesterday"
	if d.Since != "" {
		since = "the last message on " + day(d.Since)
	}
	add(d.Late.Findings, findings(d.Late)+" went past due since "+since, "/vulnerabilities?overdue=yes"+team, top(d.Late))
	add(d.Missed.Findings, findings(d.Missed)+" past due for longer, and in no message before", "/vulnerabilities?overdue=yes"+team, top(d.Missed))
	soon := top(d.Soon)
	for i := range soon {
		if due := d.Soon.Top[i].Due; due != "" {
			soon[i] += ", due " + day(due)
		}
	}
	add(d.Soon.Findings, findings(d.Soon)+" due in the next "+plural(d.DueDays, "day", "days"), "/vulnerabilities?sort=due&direction=asc"+team, soon)
	var later []string
	for _, id := range d.Overtaken[:min(5, len(d.Overtaken))] {
		later = append(later, name(id))
	}
	is, it := "that is", "it"
	if len(d.Overtaken) > 1 {
		is, it = "that are", "them"
	}
	add(len(d.Overtaken), "Known to be exploited: "+plural(len(d.Overtaken), "CVE", "CVEs")+" "+is+" closed as not affected or false positive, and nothing says that this was known then. Look at "+it+" again", "/vulnerabilities?kev=yes&state=not-affected,false-positive"+team, later)
	const mostBack = 10
	var back []string
	for _, text := range d.Back[:min(mostBack, len(d.Back))] {
		back = append(back, name(text))
	}
	if more := len(d.Back) - mostBack; more > 0 {
		back = append(back, "And "+plural(more, "more reason", "more reasons")+": the page has all of them")
	}
	add(len(d.Back), plural(d.CameBack, "accepted finding", "accepted findings")+" came back and await review", "/decisions/many", back)
	var ending []string
	for _, e := range d.Ending[:min(5, len(d.Ending))] {
		ending = append(ending, name(e.CVE)+", "+e.State+": ends "+day(e.Expires))
	}
	add(len(d.Ending), plural(len(d.Ending), "decision", "decisions")+" ending within 14 days", "/decisions/expiring", ending)
	add(d.Waiting, plural(d.Waiting, "decision waits", "decisions wait")+" for approval", "/decisions/approvals", nil)
	add(d.Unconfirmed, plural(d.Unconfirmed, "fix", "fixes")+" not confirmed by scans", "/vulnerabilities?unconfirmed=yes"+team, nil)
	m.Nothing = len(m.Sections) == 0 // what follows can stay the same for long, so it is no reason for a message
	if d.Unlisted && !m.Nothing {
		add(1, unlisted, "/about", nil)
	}
	if d.Lacking && !m.Nothing {
		add(1, lacking, "/about", nil)
	}
	add(d.Unreported, plural(d.Unreported, "finding", "findings")+" no longer reported, but not proven to be fixed", "/vulnerabilities?state=open&unreported=yes"+team, nil)
	m.Title = d.Name + ": nothing new"
	if !m.Nothing {
		m.Title = d.Name + ": " + m.Sections[0].Head
	}
	return m
}

// Percent writes a share, in every message and file like share() on the pages: a half is rounded up, and rounding never
// says none or all when some are left.
func Percent(part, whole int) string {
	switch {
	case whole == 0:
		return "–"
	case part > 0 && 100*part < whole:
		return "<1%"
	case part < whole && 100*part > 99*whole:
		return ">99%"
	}
	return strconv.Itoa((200*part+whole)/(2*whole)) + "%"
}

// Message writes the weekly report.
func (w *Weekly) Message(origin string) *Message {
	moved := func(d int) string {
		switch {
		case d > 0:
			return " (+" + number(d) + " in a week)"
		case d < 0:
			return " (" + number(d) + " in a week)"
		}
		return " (unchanged)"
	}
	change := func(now int, before func(*Standing) int) string {
		if w.Before == nil {
			return ""
		}
		return moved(now - before(w.Before))
	}
	link := origin + "/teams"
	if w.Team != "all" {
		link = origin + teamPage(w.Team)
	}
	exploited, fixed, median := "unknown, the list is not loaded and their shorter deadlines do not count", number(w.Fixed), "no fixes"
	if w.Exploited != nil {
		exploited = number(*w.Exploited)
	}
	if w.Fixed > 0 {
		fixed += ", " + Percent(w.OnTime, w.Fixed) + " within the deadline"
	}
	if w.MedianDays != nil {
		median = plural(*w.MedianDays, "day", "days")
	}
	// What moved a number without any work stands right under it.
	stands := []string{"Open findings: " + number(w.Open) + change(w.Open, func(s *Standing) int { return s.Open })}
	if w.Why != "" {
		stands = append(stands, "Why: "+strings.ReplaceAll(w.Why, "−", "-"))
	}
	stands = append(stands, "Past due: "+number(w.Overdue)+change(w.Overdue, func(s *Standing) int { return s.Overdue }))
	stands = append(stands, w.Rules...)
	if a := w.Accepted; a != nil && (a.Findings > 0 || a.Change != nil && *a.Change != 0) {
		line := "Accepted risks: " + number(a.Findings)
		if a.Change != nil {
			line += moved(*a.Change)
		}
		stands = append(stands, line+", of which critical: "+number(a.Critical))
	}
	if w.Support != "" {
		stands = append(stands, foreign.Line(w.Support))
	}
	var sections []Section
	if w.Sentence != "" {
		lines := []string{}
		for _, text := range w.Sources {
			lines = append(lines, foreign.Line(text))
		}
		sections = append(sections, Section{Head: foreign.Line(w.Sentence), Link: origin + "/reports/summary", Lines: lines})
	}
	month := []string{"Fixed: " + fixed}
	if w.NotFixed != "" {
		month = append(month, "Not counted as fixed: "+w.NotFixed)
	}
	return &Message{Title: w.Name + ": week in review", Link: link, Sections: append(sections, []Section{
		{Head: "Where it stands", Lines: append(stands,
			"Awaiting review: "+number(w.Pending)+", of which critical: "+number(w.Critical),
			"Known exploited, open: "+exploited,
		)},
		{Head: "Last 30 days", Lines: append(month,
			"Reopened: "+number(w.Reopened),
			"Median time to fix: "+median,
		)},
	}...)}
}

// Alert writes the message about vulnerabilities that are newly known to be exploited.
func Alert(cves []CVE, origin string) *Message {
	lines, on := []string{}, " on your hosts"
	if slices.ContainsFunc(cves, func(c CVE) bool { return c.Places != "" }) {
		on = " found"
	}
	for _, c := range cves[:min(15, len(cves))] {
		line := name(c.ID) + " (" + name(c.Pkg) + "): " + c.places()
		if c.Due != "" {
			line += ", due " + day(c.Due)
		}
		lines = append(lines, line)
	}
	return &Message{
		Title:    plural(len(cves), "known exploited vulnerability", "known exploited vulnerabilities") + on,
		Link:     origin + "/vulnerabilities?state=open&kev=yes",
		Sections: []Section{{Head: "Newly listed as known exploited, or newly found", Lines: lines}},
	}
}

// Text writes the message as plain text.
func (m *Message) Text() string {
	lines := []string{m.Title, ""}
	for _, s := range m.Sections {
		lines = append(lines, s.Head)
		for _, l := range s.all() {
			lines = append(lines, "  - "+fill(l, asIs, foreign.Name))
		}
		if s.Link != "" {
			lines = append(lines, "  "+s.Link)
		}
		lines = append(lines, "")
	}
	return strings.Join(append(lines, "Open FlawForge: "+m.Link), "\n")
}

var (
	forHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	// The last two are for Mattermost, which reads @names and Markdown links. Names from scanners are code there.
	forSlack = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "@", "@ ", "](", "] (")
	forCode  = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")
	forTeams = strings.NewReplacer("](", "] (")
)

// mailName lets a mail program see no domain in a name. The element is not copied with the text.
func mailName(s string) string {
	return dots.ReplaceAllString(forHTML.Replace(foreign.Name(s)), ".<wbr>$1")
}

var dots = regexp.MustCompile(`\.(\p{L}{2})`)

// HTML writes the message for mail programs, which only know styles on the elements themselves.
func (m *Message) HTML() string {
	var b strings.Builder
	put := func(parts ...string) {
		for _, p := range parts {
			b.WriteString(p)
		}
	}
	esc := forHTML.Replace
	put(`<div style="font:14px/1.5 Segoe UI,Arial,sans-serif;color:#1b1f24;background:#fff;padding:16px;max-width:`, map[bool]string{false: "640", true: "760"}[m.Wide], `px"><h2 style="font-size:18px;margin:0 0 12px">`, esc(m.Title), `</h2>`)
	for _, s := range m.Sections {
		put(`<h3 style="font-size:14px;margin:16px 0 4px">`)
		if s.Link != "" {
			put(`<a href="`, esc(s.Link), `" style="color:#1d5a99">`, esc(s.Head), `</a></h3>`)
		} else {
			put(esc(s.Head), `</h3>`)
		}
		if s.Table != nil && len(s.Table.Rows) > 0 {
			s.Table.html(put)
		}
		if len(s.Lines) > 0 {
			put(`<ul style="margin:0;padding-left:18px">`)
			for _, l := range s.Lines {
				put(`<li>`, fill(l, esc, mailName), `</li>`)
			}
			put(`</ul>`)
		}
	}
	put(`<p style="margin:20px 0 0"><a href="`, esc(m.Link), `" style="background:#1d5a99;color:#fff;padding:8px 14px;border-radius:6px;text-decoration:none">Open FlawForge</a></p></div>`)
	return b.String()
}

type textBlock struct {
	Type string `json:"type"`
	Wrap bool   `json:"wrap"`
	Text string `json:"text"`
}

type richBlock struct {
	Type    string    `json:"type"`
	Inlines []textRun `json:"inlines"`
}

type textRun struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type titleBlock struct {
	Type   string `json:"type"`
	Text   string `json:"text"`
	Weight string `json:"weight"`
	Size   string `json:"size"`
	Wrap   bool   `json:"wrap"`
}

type openURL struct {
	Type  string `json:"type"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

type card struct {
	Schema  string    `json:"$schema"`
	Type    string    `json:"type"`
	Version string    `json:"version"`
	Body    []any     `json:"body"`
	Actions []openURL `json:"actions"`
}

type attachment struct {
	ContentType string `json:"contentType"`
	Content     card   `json:"content"`
}

// Webhook writes the message for a chat: a Microsoft Teams card, Slack text, or plain JSON. Names from the scanner are
// no links and call nobody, in the way that each of them has for it: code in Slack, a text without Markdown in Teams.
func (m *Message) Webhook(format string) ([]byte, error) {
	switch format {
	case "slack":
		var sections []string
		for _, s := range m.Sections {
			text := forSlack.Replace(s.Head)
			for _, l := range s.all() {
				text += "\n• " + fill(l, forSlack.Replace, func(s string) string { return forCode.Replace(foreign.ChatCode(s)) })
			}
			sections = append(sections, text)
		}
		return config.EncodeJSON(struct {
			Text string `json:"text"`
		}{"*" + forSlack.Replace(m.Title) + "*\n" + strings.Join(sections, "\n") + "\n" + m.Link}, "")
	case "teams":
		body := []any{titleBlock{"TextBlock", forTeams.Replace(m.Title), "Bolder", "Medium", true}}
		for _, s := range m.Sections {
			body = append(body, textBlock{"TextBlock", true, "**" + forTeams.Replace(s.Head) + "**"})
			for _, l := range s.all() {
				// This kind of block has no Markdown at all, so a name is only a name.
				body = append(body, richBlock{"RichTextBlock", []textRun{{"TextRun", "• " + fill(l, asIs, foreign.Name)}}})
			}
		}
		content := card{"http://adaptivecards.io/schemas/adaptive-card.json", "AdaptiveCard", "1.4", body, []openURL{{"Action.OpenUrl", "Open FlawForge", m.Link}}}
		return config.EncodeJSON(struct {
			Type        string       `json:"type"`
			Attachments []attachment `json:"attachments"`
		}{"message", []attachment{{"application/vnd.microsoft.card.adaptive", content}}}, "")
	}
	plain := *m
	plain.Sections = slices.Clone(m.Sections)
	for i := range plain.Sections {
		lines := []string{}
		for _, l := range plain.Sections[i].all() {
			lines = append(lines, fill(l, asIs, foreign.Name))
		}
		plain.Sections[i].Lines = lines
	}
	return config.EncodeJSON(struct {
		Source string `json:"source"`
		*Message
	}{"flawforge", &plain}, "")
}
