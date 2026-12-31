package notify

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
)

// shown is what a chat would show of a body.
func shown(t *testing.T, format string, body []byte) string {
	t.Helper()
	var v struct {
		Text, Message string
		Embeds        []struct{ Title, Description string }
	}
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatal(err)
	}
	if format == "discord" {
		return v.Embeds[0].Description
	}
	return v.Text + v.Message
}

var chats = map[string]string{
	"discord": "https://d.example/api/webhooks/1/secret", "googlechat": "https://g.example/v1/spaces/a/messages?key=k&token=secret",
	"ntfy": "https://n.example/base/secret", "gotify": "https://o.example/message?token=secret",
	"telegram": "https://t.example/bot1:secret/sendMessage?chat_id=-100",
}

func TestHostileNamesInEveryChat(t *testing.T) {
	m := Alert([]CVE{{ID: "CVE-2026-1", Pkg: "@everyone <!channel> <users/all> <@1>"}, {ID: "CVE-2026-2", Pkg: "a` **b** [c](https://evil.example)\n</code><a href=x>\x02\x03"}}, origin)
	for format, address := range chats {
		_, body, err := m.Post(format, address)
		if err != nil {
			t.Fatal(err)
		}
		text := shown(t, format, body)
		want := map[string][]string{
			"discord":    {"(`@everyone <!channel> <users/all> <@1>`)", "(`a' **b** [c] (https: //evil.example) </code><a href=x>  `)"},
			"googlechat": {"(`@ everyone < !channel> < users/all> < @ 1>`)", "(`a' **b** [c] (https: //evil.example) < /code>< a href=x>  `)"},
			"telegram":   {"(<code>@everyone &lt;!channel&gt; &lt;users/all&gt; &lt;@1&gt;</code>)", "&lt;/code&gt;&lt;a href=x&gt;", "state=open&amp;kev=yes"},
			"ntfy":       {"https: //evil.example"}, "gotify": {"https: //evil.example"},
		}[format]
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: no %q in %q", format, w, text)
			}
		}
		if strings.Contains(text, "https://evil") || strings.ContainsAny(text, "\x02\x03") {
			t.Errorf("%s: %q", format, text)
		}
		if format == "discord" && !strings.Contains(string(body), `"allowed_mentions":{"parse":[]}`) {
			t.Error(string(body))
		}
	}
	// A title can have the name of a team.
	m.Title = "*a* <users/all> @here [x](y)"
	_, body, _ := m.Post("discord", chats["discord"])
	if !strings.Contains(string(body), `"title":"\\*a\\* \\<users/all\\> @ here \\[x\\](y)"`) {
		t.Error(string(body))
	}
	_, body, _ = m.Post("telegram", chats["telegram"])
	if text := shown(t, "telegram", body); !strings.HasPrefix(text, "<b>*a* &lt;users/all&gt; @ here [x](y)</b>\n") {
		t.Error(text)
	}
}

func TestLongMessagesInEveryChat(t *testing.T) {
	m := &Message{Title: strings.Repeat("ä", 1000), Link: origin + "/overview"}
	long := strings.Repeat("<ü", 200)
	for range 3 {
		s := Section{Head: "Head"}
		for range 200 {
			s.Lines = append(s.Lines, name(long))
		}
		m.Sections = append(m.Sections, s)
	}
	for format, address := range chats {
		_, body, err := m.Post(format, address)
		if err != nil {
			t.Fatal(err)
		}
		text := shown(t, format, body)
		if len(text) > markups[format].limit || !strings.HasSuffix(text, " more\n"+m.Link) {
			t.Fatalf("%s: %d bytes: …%q", format, len(text), text[max(0, len(text)-80):])
		}
		_, more, _ := strings.Cut(text[strings.LastIndex(text, "\nand "):], "and ")
		n, _ := strconv.Atoi(strings.Fields(more)[0])
		if n+strings.Count(text, "• ") != 600 {
			t.Errorf("%s: %d shown and %d more of 600", format, strings.Count(text, "• "), n)
		}
	}
}

func TestWhereEveryChatIsSent(t *testing.T) {
	m := Alert([]CVE{{ID: "CVE-2026-1", Pkg: "curl", Hosts: 1}}, origin)
	for _, c := range []struct{ format, address, to, has string }{
		{"ntfy", chats["ntfy"], "https://n.example/base/", `"topic":"secret"`},
		{"telegram", chats["telegram"], chats["telegram"], `"chat_id":"-100"`},
		{"gotify", chats["gotify"], chats["gotify"], `"title":`},
		{"slack", chats["gotify"], chats["gotify"], `"text":`},
	} {
		to, body, err := m.Post(c.format, c.address)
		if err != nil || to != c.to || !strings.Contains(string(body), c.has) {
			t.Errorf("%s: %q %s %v", c.format, to, body, err)
		}
	}
}

// Telegram and Gotify have the token in the address, ntfy the topic.
func TestNoErrorShowsTheAddress(t *testing.T) {
	answer := func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "moved") || r.Header.Get("X-Moved") != "" {
			w.Header().Set("Location", "https://x:secret%zz/")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}
	server := httptest.NewServer(http.HandlerFunc(answer))
	gone := httptest.NewServer(http.HandlerFunc(answer))
	gone.Close()
	defer server.Close()
	for _, base := range []string{server.URL, gone.URL} {
		for format, end := range map[string]string{"telegram": "/bot1:secret/sendMessage?chat_id=1", "gotify": "/message?token=secret", "ntfy": "/secret?a=1"} {
			for _, extra := range []string{"", "&moved"} {
				c := New(config.Mail{}, config.Webhook{URL: base + end + extra, Format: format}, server.Client(), nil)
				err := c.Webhook(t.Context(), Alert(nil, origin))
				if err == nil || strings.Contains(err.Error(), "secret") {
					t.Errorf("%s: %v", format, err)
				}
			}
		}
	}
}

// A site with one of the formats of before sends what it sent, to where it sent it. Its address is not even read.
func TestTheFormatsOfBeforeStay(t *testing.T) {
	m := Alert([]CVE{{ID: "CVE-2026-1", Pkg: "a` [c](https://evil.example) @here", Hosts: 2}}, origin)
	for _, format := range []string{"json", "teams", "slack"} {
		for _, address := range []string{chats["telegram"], chats["ntfy"], "https://s.example/%zz"} {
			want, _ := m.Webhook(format)
			to, body, err := m.Post(format, address)
			if err != nil || to != address || len(body) == 0 || string(body) != string(want) {
				t.Errorf("%s: %q %s %v", format, to, body, err)
			}
		}
	}
}

// What is no web server can send the request back, and the error would repeat it with the token.
func TestNoErrorShowsWhatComesBack(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b := make([]byte, 4096)
				n, _ := c.Read(b)
				c.Write(b[:n])
				c.SetReadDeadline(time.Now().Add(time.Second))
				io.Copy(io.Discard, c)
			}()
		}
	}()
	for format, end := range map[string]string{"telegram": "/bot1:secret/sendMessage?chat_id=1", "gotify": "/message?token=secret", "ntfy": "/topic?auth=secret", "slack": "/services/secret"} {
		c := New(config.Mail{}, config.Webhook{URL: "http://" + l.Addr().String() + end, Format: format}, &http.Client{Transport: &http.Transport{}}, nil)
		err := c.Webhook(t.Context(), Alert(nil, origin))
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: %v", format, err)
		}
	}
}

// A server that is not there, one with a name that nobody knows, one with a certificate of its own: the error names
// no server and no port, and repeats nothing of a certificate.
func TestNoErrorNamesTheServer(t *testing.T) {
	gone := httptest.NewServer(nil)
	gone.Close()
	own := httptest.NewTLSServer(nil)
	defer own.Close()
	for _, base := range []string{gone.URL, own.URL, "http://secret-host.invalid:8443", strings.Replace(gone.URL, "http:", "https:", 1)} {
		c := New(config.Mail{}, config.Webhook{URL: base + "/x", Format: "ntfy"}, &http.Client{Transport: &http.Transport{}}, nil)
		err := c.Webhook(t.Context(), Alert(nil, origin))
		if err == nil {
			t.Fatal(base, "no error")
		}
		_, port, _ := net.SplitHostPort(strings.SplitN(base, "//", 2)[1])
		for _, part := range []string{"127.0.0.1", port, "secret-host", "example.com", "x509", "dial"} {
			if strings.Contains(err.Error(), part) {
				t.Errorf("%s: %q is in: %v", base, part, err)
			}
		}
		t.Log(err)
	}
}
