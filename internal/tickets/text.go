package tickets

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/rzvn01/flawforge/internal/foreign"
)

// A document is a text whose parts say where they come from, so that each system can write them in a way in which nothing
// foreign becomes markup, a link, a mention or a command.

type sort uint8

const (
	ours    sort = iota // words of FlawForge
	name                // of a package, a version or a host: foreign, on one line
	words               // what a person wrote, on one line
	address             // a link of FlawForge
)

type part struct {
	sort sort
	text string
	to   string // of an address
}

type form uint8

const (
	paragraph form = iota
	item
	literal // foreign, with its own lines
)

type line struct {
	form  form
	parts []part
}

const (
	mostDetails = 4000 // characters of the description
	mostName    = 200
	wrapped     = 100 // characters of a line in a literal block, which has no line breaks of its own
)

func say(text string) part { return part{sort: ours, text: text} }
func called(text string) part {
	text = foreign.OneLine(text)
	if utf8.RuneCountInString(text) > mostName {
		text = string([]rune(text)[:mostName]) + "…"
	}
	return part{sort: name, text: text}
}
func link(text, to string) part { return part{address, text, to} }
func says(parts ...part) line   { return line{paragraph, parts} }

// document has the same content as Describe. Most hosts are named, and most characters of the description.
func (t *Ticket) document(most, details int) (d []line) {
	if s := t.Step; s != nil {
		on, verb := " on ", "Install"
		if s.Kind != "host" {
			on, verb = " in ", "Build again with"
		}
		d = append(d, says(say("Update "), called(s.Name), say(on+plural(len(t.Hosts), s.Kind, s.Kind+"s"))))
		same := !slices.ContainsFunc(s.Releases, func(r Release) bool { return r.Version != s.Releases[0].Version })
		switch {
		case len(s.Releases) == 0:
		case same:
			d = append(d, says(say(verb+" version "), called(s.Releases[0].Version), say(" or newer")))
		default:
			d = append(d, says(say(verb+" at least:")))
			for _, r := range s.Releases {
				parts := []part{called(r.Version)}
				if r.OS != "" && r.OS != "Unknown" {
					parts = append(parts, say(" on "), called(r.OS))
				}
				d = append(d, line{item, parts})
			}
		}
		if len(s.Packages) > 0 {
			parts := []part{say("Packages: ")}
			for i, p := range s.Packages {
				if i == 50 {
					parts = append(parts, say(" and "+strconv.Itoa(len(s.Packages)-i)+" more"))
					break
				}
				if i > 0 {
					parts = append(parts, say(", "))
				}
				parts = append(parts, called(p))
			}
			d = append(d, says(parts...))
		}
		d = append(d, says(say("This removes "+s.Removes)))
	} else {
		places := t.Places
		if places == "" {
			places = plural(len(t.Hosts), "host", "hosts")
		}
		in := []part{called(t.CVE), say(" in "), called(t.Pkg)}
		if others := t.others(t.Details.Packages); others > 0 {
			in = append(in, say(" and "+map[bool]string{true: "another package", false: strconv.Itoa(others) + " other packages"}[others == 1]))
		}
		d = append(d, says(append(in, say(" on "+places+"."))...))
		if t.KEV {
			d = append(d, says(say("This vulnerability is known to be exploited.")))
		}
		if t.Details.Fix != "" {
			d = append(d, says(say("Fixed in: "), called(t.Details.Fix)))
		}
		d = append(d, t.packages()...)
	}
	for l := range strings.Lines(foreign.Plain(t.Details.Note)) {
		if l = strings.TrimSpace(l); l != "" {
			d = append(d, says(part{sort: words, text: l}))
		}
	}
	if info := strings.TrimSpace(foreign.Plain(t.Details.Info)); info != "" && details > 0 {
		if all := []rune(info); len(all) > details {
			info = string(all[:details]) + "…"
		}
		d = append(d, says(say("Description from the scanner:")), line{literal, []part{{sort: name, text: info}}})
	}
	if t.Step != nil {
		d = append(d, says(say(map[string]string{"host": "Hosts:", "image": "Images:", "app": "Apps:"}[t.Step.Kind])))
		for _, h := range t.Hosts[:min(most, len(t.Hosts))] {
			parts := []part{called(h.Name)}
			if h.About != "" {
				about := called(h.About)
				about.sort = words
				parts = append(parts, about)
			}
			d = append(d, line{item, append(parts, say(waits(h.Waiting)))})
		}
	} else {
		head := "Hosts:"
		if t.Places != "" {
			head = "Where:"
		}
		d = append(d, says(say(head)))
		for _, h := range t.Hosts[:min(most, len(t.Hosts))] {
			parts := []part{called(h.Name)}
			if h.Group != "" {
				parts = append(parts, say(" ("), called(h.Group), say(")"))
			}
			due := h.Due
			if due == "" {
				due = "none"
			}
			d = append(d, line{item, append(parts, say(", "+h.Severity+", due "+due+waits(h.Waiting)))})
		}
	}
	if more := max(len(t.Hosts)-most, 0); more > 0 {
		d = append(d, line{item, []part{say("and " + strconv.Itoa(more) + " more, see the link below")}})
	}
	d = append(append(d, t.leftOut()...), says(say("Created by "), part{sort: words, text: foreign.OneLine(t.Details.By)}, say(" in FlawForge: "), link("", t.Link)))
	if t.ID != "" {
		d = append(d, says(say(mark(t.ID)+" "+t.Key)))
	}
	return d
}

// mark is what FlawForge finds a ticket by when it got no answer.
func mark(id string) string { return "FlawForge ticket " + id }

var marks = regexp.MustCompile(`FlawForge ticket ([0-9a-f-]{36}) `)

// idIn is the ID in the text of a ticket, or nothing.
func idIn(text string) string {
	if m := marks.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// KeyOf is a word that all tickets for the same work have, so that FlawForge finds one that it does not know: an older
// database was brought back, or a copy of the server stopped at the wrong moment. Origin keeps two installations apart.
func KeyOf(origin, work string) string {
	sum := sha256.Sum256([]byte(origin + "\n" + work))
	return "ff" + hex.EncodeToString(sum[:15])
}

// packages lists several of them, those on most hosts first.
func (t *Ticket) packages() (d []line) {
	all := t.Details.Packages
	if len(all) == 0 {
		return nil
	}
	d = append(d, says(say("Packages, those on most hosts first:")))
	for _, p := range all[:min(mostPackages, len(all))] {
		parts := []part{called(p.Name), say(", no fixing version known, ")}
		if p.Fix != "" {
			parts = []part{called(p.Name), say(", fixed in "), called(p.Fix), say(", ")}
		}
		on := plural(p.Hosts, "host", "hosts")
		if t.Places != "" {
			on = "on " + strconv.Itoa(p.Hosts)
		}
		if p.Perhaps {
			on = "perhaps " + on
		}
		d = append(d, line{item, append(parts, say(on))})
	}
	if more := len(all) - mostPackages; more > 0 {
		d = append(d, line{item, []part{say("and " + strconv.Itoa(more) + " more, see the link below")}})
	}
	return d
}

// leftOut says what is not in the ticket, and which tickets were there before.
func (t *Ticket) leftOut() (d []line) {
	if t.Accepted > 0 {
		d = append(d, says(say("Not in this ticket because of a decision, such as an accepted risk: "+plural(t.Accepted, "host", "hosts")+".")))
	}
	if t.Covered > 0 {
		d = append(d, says(say("Not in this ticket because another ticket has them: "+plural(t.Covered, "host", "hosts")+".")))
	}
	if len(t.Earlier) > 0 {
		parts := []part{say("Closed before, and still found: ")}
		for i := range t.Earlier {
			if i > 0 {
				parts = append(parts, say(", "))
			}
			if e := &t.Earlier[i]; e.URL != nil {
				parts = append(parts, link(e.name(), *e.URL))
			} else {
				parts = append(parts, called(e.name()))
			}
		}
		d = append(d, says(parts...))
	}
	return d
}

func (f *Fixed) document() []line {
	return []line{says(say("All " + plural(f.Findings, "finding", "findings") + " of this ticket on " + plural(f.Hosts, "host", "hosts") + " are proven to be fixed. FlawForge does not close the ticket.")), says(link("", f.Link))}
}

// fitting writes a ticket so that it has at most so many characters. Names of hosts go first, then the description.
func (t *Ticket) fitting(most int, write func([]line) string) string {
	hosts, details := listed, mostDetails
	for {
		text := write(t.document(hosts, details))
		if units(text) <= most || hosts == 0 && details == 0 {
			return text
		}
		if hosts /= 2; hosts == 0 {
			details /= 2
		}
	}
}

// lines cuts a literal text into lines that are not too long. None of them begins with a command.
func lines(text string) (out []string) {
	for l := range strings.Lines(text) {
		all := []rune(strings.TrimRightFunc(strings.ReplaceAll(l, "\t", "    "), unicode.IsSpace))
		for {
			n := len(all)
			if n > wrapped {
				n = wrapped
				for i := wrapped; i > wrapped/2; i-- {
					if all[i] == ' ' {
						n = i
						break
					}
				}
			}
			one := string(all[:n])
			if strings.HasPrefix(one, "/") {
				one = " " + one
			}
			out = append(out, one)
			if all = all[n:]; len(all) == 0 {
				break
			}
		}
	}
	return out
}

func plainText(d []line) string {
	var b strings.Builder
	for i, l := range d {
		switch {
		case i == 0:
		case l.form == item || d[i-1].form == item || l.form == literal:
			b.WriteString("\n")
		default:
			b.WriteString("\n\n")
		}
		if l.form == item {
			b.WriteString("- ")
		}
		for _, p := range l.parts {
			switch {
			case l.form == literal:
				b.WriteString("> " + strings.Join(lines(foreign.Text(p.text)), "\n> "))
			case p.sort == address:
				b.WriteString(strings.TrimSpace(p.text + " " + p.to))
			case p.sort == name:
				b.WriteString(foreign.Code(p.text))
			default:
				b.WriteString(p.text)
			}
		}
	}
	return b.String()
}

// Markdown

var (
	// What GitHub and GitLab make a reference or a mention of, wherever it stands.
	reference = regexp.MustCompile(`(?i)([@#!$%~&^*\[])([\p{L}\p{N}_"\[])|\b(GH-|GL-)(\d)`)
	marked    = regexp.MustCompile("[!-/:-@\\[-`{-~]")
	forLink   = strings.NewReplacer("<", "%3C", ">", "%3E", "@", "%40", " ", "%20", "\\", "%5C", "\"", "%22", "|", "%7C", "[", "%5B", "]", "%5D", "{", "%7B", "}", "%7D", "`", "%60", "(", "%28", ")", "%29", "\n", "", "\r", "")
)

// gap is a space that everybody sees. One without a width would come along when somebody copies the name.
const gap = " "

// quietly breaks references, for texts that a system does not take as code.
func quietly(s string) string {
	for range 2 { // of two marks next to each other, the first one hides the second
		s = reference.ReplaceAllString(s, "$1$3"+gap+"$2$4")
	}
	return strings.ReplaceAll(s, "`", "'")
}

func markdown(d []line) string {
	var b strings.Builder
	for i, l := range d {
		if i > 0 && !(l.form == item && d[i-1].form == item) {
			b.WriteString("\n")
		}
		if l.form == literal {
			// No line of the text can end the block: it has no backticks any more.
			b.WriteString("```text\n" + strings.ReplaceAll(strings.Join(lines(l.parts[0].text), "\n"), "`", "'") + "\n```\n")
			continue
		}
		if l.form == item {
			b.WriteString("- ")
		}
		for _, p := range l.parts {
			switch p.sort {
			case ours:
				b.WriteString(p.text)
			case name:
				if text := strings.TrimSpace(strings.ReplaceAll(p.text, "`", "'")); text != "" {
					b.WriteString("`" + text + "`")
				}
			case words:
				b.WriteString(marked.ReplaceAllString(quietly(strings.TrimSpace(p.text)), `\$0`))
			case address:
				if p.text == "" {
					b.WriteString("<" + forLink.Replace(p.to) + ">")
				} else {
					b.WriteString("[" + marked.ReplaceAllString(p.text, `\$0`) + "](<" + forLink.Replace(p.to) + ">)")
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Textile of Redmine

// Nothing ends code in Textile but its tag, and Redmine looks for no links, mentions and macros in it. So everything that is
// not ours is code.
var noTag = strings.NewReplacer("<", "‹", ">", "›")

func textile(d []line) string {
	var b strings.Builder
	for i, l := range d {
		if i > 0 && !(l.form == item && d[i-1].form == item) {
			b.WriteString("\n")
		}
		if l.form == literal {
			b.WriteString("<pre>\n" + noTag.Replace(strings.Join(lines(l.parts[0].text), "\n")) + "\n</pre>\n")
			continue
		}
		if l.form == item {
			b.WriteString("* ")
		}
		for _, p := range l.parts {
			switch p.sort {
			case ours:
				b.WriteString(p.text)
			case name, words:
				if text := strings.TrimSpace(noTag.Replace(foreign.OneLine(p.text))); text != "" {
					b.WriteString("<code>" + text + "</code>")
				}
			case address:
				if p.text != "" {
					b.WriteString("<code>" + noTag.Replace(p.text) + "</code> ")
				}
				b.WriteString(forLink.Replace(p.to))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// The wiki markup of Jira Data Center

var (
	// (x), (/) and (!) are pictures.
	wikiFace = regexp.MustCompile(`^(?i)\((y|n|i|/|x|!|\?|\*[rgby]?|on|off|flag|flagoff)\)`)
	// h1. and bq. begin a heading and a quotation, # a list.
	wikiBegin = regexp.MustCompile(`^\s*([a-zA-Z]\w\.|#)`)
	// Jira makes a link of the key of an issue. That of a CVE stays as it is, so that people can search for it.
	wikiKey     = regexp.MustCompile(`^[A-Z][A-Z0-9_]+-\d`)
	wikiAddress = strings.NewReplacer("://", ": //", "mailto:", "mailto: ")
)

// wikiWords puts a backslash before everything that Jira could read as markup. Jira does not show it. Only an address, and
// a backslash that would do something, get a space.
func wikiWords(s string) string {
	all := []rune(foreign.Name(wikiAddress.Replace(s)))
	word := func(i int) bool {
		return i >= 0 && i < len(all) && (unicode.IsLetter(all[i]) || unicode.IsDigit(all[i]))
	}
	var b strings.Builder
	begin, key := -1, -1
	if m := wikiBegin.FindStringIndex(string(all)); m != nil {
		begin = utf8.RuneCountInString(string(all)[:m[1]]) - 1
	}
	for i, r := range all {
		if r >= 'A' && r <= 'Z' && !word(i-1) {
			if rest := string(all[i:]); wikiKey.MatchString(rest) && !strings.HasPrefix(rest, "CVE-") {
				key = i + strings.IndexByte(rest, '-')
			}
		}
		next := rune(0)
		if i+1 < len(all) {
			next = all[i+1]
		}
		mark := i == begin || i == key
		switch r {
		case '{', '}', '[', ']', '|', '!':
			mark = true
		case '-', '_', '*', '+', '^', '~':
			mark = mark || !word(i-1) || !word(i+1)
		case '?':
			mark = next == '?' || i > 0 && all[i-1] == '?'
		case ':', ';':
			mark = next != 0 && strings.ContainsRune(")(DPp", next)
		case '(':
			mark = wikiFace.MatchString(string(all[i:min(len(all), i+12)]))
		}
		if mark {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
		if r == '\\' && !word(i+1) {
			b.WriteByte(' ')
		}
	}
	return b.String()
}

var noFormat = regexp.MustCompile(`(?i)\{(noformat)`)

func wiki(d []line) string {
	var b strings.Builder
	for i, l := range d {
		if i > 0 && !(l.form == item && d[i-1].form == item) {
			b.WriteString("\n")
		}
		if l.form == literal {
			b.WriteString("{noformat}\n" + noFormat.ReplaceAllString(strings.Join(lines(l.parts[0].text), "\n"), "{ $1") + "\n{noformat}\n")
			continue
		}
		if l.form == item {
			b.WriteString("* ")
		}
		for _, p := range l.parts {
			switch p.sort {
			case ours:
				b.WriteString(p.text)
			case name, words:
				b.WriteString(wikiWords(p.text))
			case address:
				if p.text == "" {
					b.WriteString("[" + forLink.Replace(p.to) + "]")
				} else {
					b.WriteString("[" + strings.ReplaceAll(wikiWords(p.text), `\|`, "") + "|" + forLink.Replace(p.to) + "]")
				}
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

// The Atlassian Document Format of Jira Cloud. Text in it is only text; nothing in it is read as markup.

type node struct {
	Type    string         `json:"type"`
	Version int            `json:"version,omitempty"`
	Attrs   map[string]any `json:"attrs,omitempty"`
	Text    string         `json:"text,omitempty"`
	Marks   []node         `json:"marks,omitempty"`
	Content []node         `json:"content,omitempty"`
}

func adf(d []line) *node {
	doc := &node{Type: "doc", Version: 1}
	for i, l := range d {
		var content []node
		for _, p := range l.parts {
			n := node{Type: "text", Text: p.text}
			switch p.sort {
			case name:
				if l.form != literal {
					n.Marks = []node{{Type: "code"}}
				}
			case address:
				if n.Text == "" {
					n.Text = p.to
				}
				n.Marks = []node{{Type: "link", Attrs: map[string]any{"href": forLink.Replace(p.to)}}}
			}
			if l.form == literal {
				n.Text = strings.Join(lines(p.text), "\n")
			}
			if n.Text != "" { // Jira refuses a text without one
				content = append(content, n)
			}
		}
		switch l.form {
		case literal:
			doc.Content = append(doc.Content, node{Type: "codeBlock", Content: content})
		case item:
			one := node{Type: "listItem", Content: []node{{Type: "paragraph", Content: content}}}
			if i > 0 && d[i-1].form == item {
				last := &doc.Content[len(doc.Content)-1]
				last.Content = append(last.Content, one)
			} else {
				doc.Content = append(doc.Content, node{Type: "bulletList", Content: []node{one}})
			}
		default:
			doc.Content = append(doc.Content, node{Type: "paragraph", Content: content})
		}
	}
	return doc
}

// size counts the characters of a document as its reader sees them, and something for each piece.
func (n *node) size() int {
	size := units(n.Text) + 2
	for i := range n.Content {
		size += n.Content[i].size()
	}
	return size
}

// heading is the title of a ticket for a system that would see references in it.
func heading(title string, most int, breaks bool) string {
	title = strings.TrimSpace(foreign.Title(title))
	if breaks {
		title = quietly(title)
	}
	if all := []rune(title); len(all) > most {
		title = string(all[:most-1]) + "…"
	}
	return title
}

// units counts characters as these systems do, which are written in languages that count in UTF-16.
func units(s string) (n int) {
	for _, r := range s {
		n += max(1, utf16.RuneLen(r))
	}
	return n
}
