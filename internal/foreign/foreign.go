// Package foreign prepares what scanners found for texts that leave FlawForge. Anybody who builds a package or sends a
// report chooses the names in it, and in a chat or a ticket they must not turn into links, mentions or lines of their own.
//
// Nothing here is invisible: people paste names into a shell or a search, where a character without width makes them fail
// without a visible reason. What a program would read as more than a name becomes code, or gets a space.
package foreign

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	// What a program can read as a mention, a link, a tag or the end of code.
	risky   = regexp.MustCompile("(?i)(^|[^\\p{L}\\p{N}_])@|\\]\\(|\\]\\[|\\]:|://|\\bwww\\.|<[\\p{L}/!?]|`")
	domain  = regexp.MustCompile(`\.\p{L}{2}`)
	address = regexp.MustCompile(`(?i)\bwww\.|://`)
	links   = strings.NewReplacer("](", "] (", "][", "] [", "]:", "] :")
	tag     = regexp.MustCompile(`<([\p{L}/!?])`)
	mention = regexp.MustCompile(`(^|[^\p{L}\p{N}_])(@[^\s@]\S*)`)
	quote   = strings.NewReplacer("`", "'")
)

// longest is how many characters of a name a message has. A chat refuses one that is too large as a whole.
const longest = 120

// breaks are all that a program can take for the end of a line.
var breaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\v", "\n", "\f", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// Text keeps the lines of a text in Markdown and stops links, HTML and mentions. Its addresses stay.
func Text(s string) string {
	s = links.Replace(quote.Replace(strings.Map(straight, breaks.Replace(s))))
	return mention.ReplaceAllString(stopTags(s), "$1`$2`")
}

// Plain keeps a text as it is, for programs that do not read anything in it. It has only one kind of line end, and nothing
// that turns the direction of writing.
func Plain(s string) string { return strings.Map(straight, breaks.Replace(s)) }

// OneLine is Plain on one line.
func OneLine(s string) string { return line(s) }

// Name writes the name of a package, a version or a host into one line, for programs that take text as it is. Only what
// is an address or a link of its own changes.
func Name(s string) string {
	return address.ReplaceAllStringFunc(links.Replace(line(s)), func(m string) string {
		if m == "://" {
			return ": //"
		}
		return m + " "
	})
}

// Title is Name for a heading that somebody could have typed. It has no HTML and calls nobody.
func Title(s string) string {
	return strings.NewReplacer("@all", "@ all", "@here", "@ here", "@channel", "@ channel", "@everyone", "@ everyone").Replace(stopTags(Name(s)))
}

// Code writes a name for Markdown. A usual one stays as it is, and one that would be more than a name becomes code.
func Code(s string) string { return code(line(s), risky.MatchString) }

// ChatCode is Code for chats, which make a link of everything that looks like a domain.
func ChatCode(s string) string {
	return code(line(s), func(s string) bool { return risky.MatchString(s) || domain.MatchString(s) })
}

func code(s string, is func(string) bool) string {
	if !is(s) {
		return s
	}
	return "`" + quote.Replace(stopTags(s)) + "`" // not every program knows that a tag in code is text
}

// Line is one line of our own words with names in it. Like Name, and longer.
func Line(s string) string {
	if all := []rune(s); len(all) > 5*longest {
		s = string(all[:5*longest]) + "…"
	}
	return Name(s)
}

// Short cuts a name to what a message has room for.
func Short(s string) string {
	if all := []rune(s); len(all) > longest {
		return string(all[:longest]) + "…"
	}
	return s
}

func line(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return straight(r)
	}, s)
}

// straight leaves out the characters that turn the direction of writing: with them a line shows something else than it says.
func straight(r rune) rune {
	if unicode.Is(unicode.Bidi_Control, r) {
		return -1
	}
	return r
}

func stopTags(s string) string { return tag.ReplaceAllString(s, "< $1") }
