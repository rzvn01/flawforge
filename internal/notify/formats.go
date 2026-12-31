package notify

import (
	"errors"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/foreign"
)

// markup is how one chat writes a message. Every name from a scanner goes through names, all other text through words.
type markup struct {
	words, names func(string) string
	bold         func(string) string // nil: the chat gets plain text
	// The most that the chat takes. It is counted in bytes, which is never less than how the chat counts.
	limit int
}

var (
	// Discord reads a backslash before a sign as the sign itself.
	forDiscord = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "~", `\~`, "`", "\\`", "|", `\|`, ">", `\>`, "<", `\<`, "#", `\#`, "[", `\[`, "]", `\]`, "@", "@ ")
	// Google Chat has no way to escape: what starts a link or a mention gets a space.
	forGoogle = strings.NewReplacer("<", "< ", "@", "@ ", "`", "'")
	// Telegram reads HTML. An @name outside of code would call that person.
	forTelegram = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "@", "@ ")
)

// Code is the one form in which these chats make no link, mention or command of a name.
var markups = map[string]markup{
	// In the code of Discord nothing is read, so only the end of code has to go.
	"discord":    {forDiscord.Replace, func(s string) string { return "`" + strings.ReplaceAll(foreign.Name(s), "`", "'") + "`" }, func(s string) string { return "**" + s + "**" }, 4096},
	"googlechat": {forGoogle.Replace, func(s string) string { return "`" + forGoogle.Replace(foreign.Name(s)) + "`" }, func(s string) string { return "*" + s + "*" }, 4096},
	"telegram":   {forTelegram.Replace, func(s string) string { return "<code>" + forCode.Replace(foreign.Name(s)) + "</code>" }, func(s string) string { return "<b>" + s + "</b>" }, 4096},
	"ntfy":       {asIs, foreign.Name, nil, 4096},
	// Gotify names no limit. This one keeps a message readable.
	"gotify": {asIs, foreign.Name, nil, 16000},
}

// cut shortens a title, before anything in it is escaped.
func cut(s string, most int) string {
	if utf8.RuneCountInString(s) <= most {
		return s
	}
	return string([]rune(s)[:most-1]) + "…"
}

// fit writes the top, the sections and the link into what the chat takes. Lines without room are counted in "and N more".
func (m *Message) fit(k markup, top, link string) string {
	var blocks []string // one for each line that counts; a heading goes with its first line
	for _, s := range m.Sections {
		head := fill(s.Head, k.words, k.names)
		if k.bold != nil {
			head = k.bold(head)
		}
		lines := s.all()
		if len(lines) == 0 {
			blocks = append(blocks, head+"\n")
		}
		for i, l := range lines {
			block := "• " + fill(l, k.words, k.names) + "\n"
			if i == 0 {
				block = head + "\n" + block
			}
			blocks = append(blocks, block)
		}
	}
	const room = len("and 1,000,000,000 more\n")
	text, left := top, k.limit-len(top)-len(link)
	for i, b := range blocks {
		need := len(b)
		if i < len(blocks)-1 {
			need += room
		}
		if need > left {
			return text + "and " + number(len(blocks)-i) + " more\n" + link
		}
		text, left = text+b, left-len(b)
	}
	return text + link
}

// Post writes the message for the chat at an address: where it goes and what is sent. The address is a secret, so no
// error repeats it.
func (m *Message) Post(format, address string) (string, []byte, error) {
	k, ok := markups[format]
	if !ok {
		body, err := m.Webhook(format)
		return address, body, err
	}
	u, err := url.Parse(address)
	if err != nil {
		return "", nil, errors.New("The webhook address is not a valid URL")
	}
	heading := func() string { return k.bold(k.words(cut(m.Title, 256))) + "\n" }
	var value any
	switch format {
	case "discord":
		type embed struct {
			Title       string `json:"title"`
			URL         string `json:"url"`
			Description string `json:"description"`
		}
		// A title has 256 characters at most, and escaping can double them.
		value = struct {
			Embeds   []embed             `json:"embeds"`
			Mentions map[string][]string `json:"allowed_mentions"`
		}{[]embed{{k.words(cut(m.Title, 128)), m.Link, m.fit(k, "", m.Link)}}, map[string][]string{"parse": {}}}
	case "googlechat":
		value = map[string]string{"text": m.fit(k, heading(), m.Link)}
	case "telegram":
		value = struct {
			Chat    string          `json:"chat_id"`
			Text    string          `json:"text"`
			Mode    string          `json:"parse_mode"`
			Preview map[string]bool `json:"link_preview_options"`
		}{u.Query().Get("chat_id"), m.fit(k, heading(), forCode.Replace(m.Link)), "HTML", map[string]bool{"is_disabled": true}}
	case "gotify":
		value = struct {
			Title   string `json:"title"`
			Message string `json:"message"`
			Extras  any    `json:"extras"`
		}{cut(m.Title, 256), m.fit(k, "", m.Link), map[string]any{"client::notification": map[string]any{"click": map[string]string{"url": m.Link}}}}
	case "ntfy":
		// JSON goes to the address of the server, with the topic inside.
		at := strings.TrimRight(u.Path, "/")
		if at == "" {
			return "", nil, errors.New("The webhook address has no ntfy topic")
		}
		topic := path.Base(at)
		u.Path, u.RawPath = strings.TrimSuffix(at, topic), ""
		address = u.String()
		value = struct {
			Topic   string `json:"topic"`
			Title   string `json:"title"`
			Message string `json:"message"`
			Click   string `json:"click"`
		}{topic, cut(m.Title, 250), m.fit(k, "", m.Link), m.Link}
	}
	body, err := config.EncodeJSON(value, "")
	return address, body, err
}
