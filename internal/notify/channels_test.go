package notify

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
)

// mailbox is a mail server that keeps what it was given. Answers replace the usual ones, by command.
type mailbox struct {
	answers map[string]string
	tls     *tls.Config
	mu      sync.Mutex
	lines   []string
}

func (b *mailbox) start(t *testing.T, secure bool) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if secure {
				c = tls.Server(c, b.tls)
			}
			go b.talk(c)
		}
	}()
	return l.Addr().String()
}

func (b *mailbox) talk(c net.Conn) {
	defer func() { c.Close() }()
	say := func(command, usual string) {
		text, ok := b.answers[command]
		if !ok {
			text = usual
		}
		io.WriteString(c, text+"\r\n")
	}
	say("", "220 test")
	r := bufio.NewReader(c)
	data := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		b.mu.Lock()
		b.lines = append(b.lines, line)
		b.mu.Unlock()
		command, _, _ := strings.Cut(line, " ")
		switch {
		case data && line == ".":
			data = false
			say("end", "250 ok")
		case data:
		case command == "DATA":
			data = b.answers["DATA"] == ""
			say("DATA", "354 go")
		case command == "QUIT":
			say("QUIT", "221 bye")
			return
		case command == "STARTTLS" && b.tls != nil:
			say("STARTTLS", "220 go")
			c = tls.Server(c, b.tls)
			r = bufio.NewReader(c)
		case strings.HasPrefix(line, "RCPT") && b.answers[line] != "":
			say(line, "")
		default:
			say(command, "250 ok")
		}
	}
}

func (b *mailbox) got(prefix string) (out []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, l := range b.lines {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return
}

func certificate(t *testing.T) (*tls.Config, *x509.CertPool) {
	server := httptest.NewUnstartedServer(nil)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return &tls.Config{Certificates: server.TLS.Certificates}, roots
}

var letterToTwo = &Message{Title: "Größe", Link: "https://x", Sections: []Section{{Head: "H", Lines: []string{"one"}}, {Head: ".", Lines: []string{}}}}

func send(t *testing.T, address string, roots *x509.CertPool) ([]string, error) {
	t.Helper()
	c := New(config.Mail{URL: address, From: "FlawForge <flawforge@example.org>"}, config.Webhook{}, http.DefaultClient, roots)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	return c.Mail(ctx, []string{"lead@example.org", "b@example.org"}, letterToTwo)
}

func TestMail(t *testing.T) {
	b := &mailbox{answers: map[string]string{"EHLO": "250-test\r\n250-8BITMIME\r\n250 SMTPUTF8"}}
	refused, err := send(t, "smtp://"+b.start(t, false), nil)
	if err != nil || len(refused) > 0 {
		t.Fatal(refused, err)
	}
	same(t, "envelope", append(b.got("MAIL"), b.got("RCPT")...), "MAIL FROM:<flawforge@example.org>", "RCPT TO:<lead@example.org>", "RCPT TO:<b@example.org>")
	same(t, "headers", append(b.got("From"), b.got("Subject")...), "From: FlawForge <flawforge@example.org>", "Subject: =?UTF-8?q?[FlawForge]_Gr=C3=B6=C3=9Fe?=")
	if len(b.got("..")) != 1 {
		t.Error("a line with only a dot ends the message")
	}
}

func TestMailRefused(t *testing.T) {
	credentials := "250-test\r\n250 AUTH LOGIN PLAIN"
	for _, c := range []struct {
		name, login  string
		answers      map[string]string
		code, text   string
		refusedCount int
	}{
		{"greeting", "", map[string]string{"": "554 no"}, "EPROTOCOL", "Invalid greeting: 554 no", 0},
		{"login", "u:hush@", map[string]string{"EHLO": credentials, "AUTH": "535 bad"}, "EAUTH", "Invalid login: 535 bad", 0},
		{"no password", "u@", map[string]string{"EHLO": credentials}, "EAUTH", `Missing credentials for "PLAIN"`, 0},
		{"sender", "", map[string]string{"MAIL": "550 no"}, "EENVELOPE", "Mail command failed: 550 no", 0},
		{"everybody", "", map[string]string{"RCPT": "550 no"}, "EENVELOPE", "Can't send mail - all recipients were rejected: 550 no", 2},
		{"data", "", map[string]string{"DATA": "550 no"}, "EENVELOPE", "Data command failed: 550 no", 0},
		{"message", "", map[string]string{"end": "552 too big"}, "EMESSAGE", "Message failed: 552 too big", 0},
		{"one of two", "", map[string]string{"RCPT TO:<b@example.org>": "550 no"}, "", "", 1},
		{"no login offered", "u:hush@", nil, "", "", 0},
		{"rude goodbye", "", map[string]string{"QUIT": "500 no"}, "", "", 0},
		{"endless answer", "", map[string]string{"MAIL": strings.Repeat("250-"+strings.Repeat("x", 996)+"\r\n", 1100)}, "ESOCKET", "the mail server says too much", 0},
	} {
		b := &mailbox{answers: c.answers}
		refused, err := send(t, "smtp://"+c.login+b.start(t, false)+"?ignoreTLS=true", nil)
		text := ""
		if err != nil {
			text = err.Error()
		}
		if Code(err) != c.code || text != c.text || len(refused) != c.refusedCount {
			t.Errorf("%s: got %q %q %v", c.name, Code(err), text, refused)
		}
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	address := l.Addr().String()
	l.Close()
	if _, err := send(t, "smtp://u:hush@"+address, nil); Code(err) != "ESOCKET" || strings.Contains(err.Error(), "hush") {
		t.Error("nobody listens:", err)
	}
	b := &mailbox{answers: map[string]string{"": ""}}
	c := New(config.Mail{URL: "smtp://" + b.start(t, false), From: "a@b.c"}, config.Webhook{}, http.DefaultClient, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Mail(ctx, []string{"a@b.c"}, letterToTwo); err == nil {
		t.Error("no greeting, but no error")
	}
}

func TestMailLogin(t *testing.T) {
	text := base64.StdEncoding.EncodeToString
	b := &mailbox{answers: map[string]string{"EHLO": "250-test\r\n250 AUTH LOGIN PLAIN", "AUTH": "235 ok"}}
	if _, err := send(t, "smtp://user%40x:p%3Ass@"+b.start(t, false)+"?ignoreTLS=true", nil); err != nil {
		t.Fatal(err)
	}
	same(t, "plain", b.got("AUTH"), "AUTH PLAIN "+text([]byte("\x00user@x\x00p:ss")))

	b = &mailbox{answers: map[string]string{"EHLO": "250-test\r\n250 AUTH LOGIN", "AUTH": "334 VXNlcm5hbWU6", text([]byte("user")): "334 UGFzc3dvcmQ6", text([]byte("pass")): "235 ok"}}
	if _, err := send(t, "smtp://user:pass@"+b.start(t, false)+"?ignoreTLS=true", nil); err != nil {
		t.Fatal(err)
	}
	if lines := b.got(""); !slices.Contains(lines, text([]byte("pass"))) {
		t.Error(lines)
	}
}

// A server without STARTTLS, or somebody in between who hides it, gets no password and no message.
func TestPasswordOnlyWithEncryption(t *testing.T) {
	plain := map[string]string{"EHLO": "250-test\r\n250 AUTH LOGIN PLAIN", "AUTH": "235 ok"}
	for _, c := range []struct {
		name, login, query string
		sent               bool
	}{
		{"a password", "u:hush@", "", false},
		{"a password, ignored on purpose", "u:hush@", "?ignoreTLS=true", true},
		{"a password, not ignored", "u:hush@", "?ignoreTLS=false", false},
		{"no password", "", "", true},
	} {
		b := &mailbox{answers: plain}
		_, err := send(t, "smtp://"+c.login+b.start(t, false)+c.query, nil)
		if (err == nil) != c.sent || !c.sent && (Code(err) != "ETLS" || !strings.Contains(err.Error(), "the password was not sent")) {
			t.Errorf("%s: %v", c.name, err)
		}
		if delivered := len(b.got("DATA")) > 0; delivered != c.sent {
			t.Errorf("%s: delivered is %v", c.name, delivered)
		}
		if asked := len(b.got("AUTH")) > 0; asked != (c.sent && c.login != "") {
			t.Errorf("%s: the password was sent: %v", c.name, asked)
		}
	}
}

func TestMailEncryption(t *testing.T) {
	certificate, roots := certificate(t)
	offer := map[string]string{"EHLO": "250-test\r\n250 STARTTLS"}
	// The test server has its certificate for 127.0.0.1 and example.com.
	for _, c := range []struct {
		name, scheme, query string
		b                   *mailbox
		roots               *x509.CertPool
		code                string
		encrypted           bool
	}{
		{"required", "smtp", "?requireTLS=true", &mailbox{answers: offer, tls: certificate}, roots, "", true},
		{"required, in other letters", "smtp", "?requiretls=1", &mailbox{}, roots, "ETLS", false},
		{"required, not offered", "smtp", "?requireTLS=true", &mailbox{answers: map[string]string{"STARTTLS": "502 no"}}, roots, "ETLS", false},
		{"required wins", "smtp", "?requireTLS=true&ignoreTLS=true", &mailbox{answers: map[string]string{"STARTTLS": "502 no"}}, roots, "ETLS", false},
		{"offered", "smtp", "", &mailbox{answers: offer, tls: certificate}, roots, "", true},
		{"offered, but it fails", "smtp", "", &mailbox{answers: map[string]string{"EHLO": offer["EHLO"], "STARTTLS": "454 later"}}, roots, "ETLS", false},
		{"ignored", "smtp", "?ignoreTLS=true", &mailbox{answers: offer, tls: certificate}, roots, "", false},
		{"unknown certificate", "smtp", "?requireTLS=true", &mailbox{answers: offer, tls: certificate}, x509.NewCertPool(), "ETLS", false},
		{"unknown certificate, accepted", "smtp", "?requireTLS=true&tls.rejectUnauthorized=false", &mailbox{answers: offer, tls: certificate}, x509.NewCertPool(), "", true},
		{"certificate of somebody else", "smtp", "?requireTLS=true&tls.servername=other.org", &mailbox{answers: offer, tls: certificate}, roots, "ETLS", false},
		{"from the start", "smtps", "", &mailbox{tls: certificate}, roots, "", false},
		{"from the start, unknown certificate", "smtps", "", &mailbox{tls: certificate}, x509.NewCertPool(), "ESOCKET", false},
	} {
		address := c.b.start(t, c.scheme == "smtps")
		_, err := send(t, c.scheme+"://u:hush@"+address+c.query, c.roots)
		if Code(err) != c.code || (err == nil) != (c.code == "") {
			t.Errorf("%s: %v", c.name, err)
		}
		if delivered := len(c.b.got("DATA")) > 0; delivered != (c.code == "") {
			t.Errorf("%s: delivered is %v", c.name, delivered)
		}
		if upgraded := len(c.b.got("EHLO")) > 1; upgraded != c.encrypted {
			t.Errorf("%s: encrypted is %v", c.name, upgraded)
		}
	}
}

func TestWebhook(t *testing.T) {
	var body, kind string
	answer := func(w http.ResponseWriter, r *http.Request) {}
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body, kind = string(raw), r.Header.Get("Content-Type")
		hits++
		answer(w, r)
	}))
	defer server.Close()
	c := New(config.Mail{}, config.Webhook{URL: server.URL + "/secret-token", Format: "slack"}, server.Client(), nil)
	if c.HasMail() || !c.HasWebhook() {
		t.Error("wrong channels")
	}
	m := &Message{Title: "T", Link: "L"}
	if err := c.Webhook(t.Context(), m); err != nil || body != `{"text":"*T*\n\nL"}` || kind != "application/json" {
		t.Error(err, body, kind)
	}
	fails := func(want string) {
		t.Helper()
		err := c.Webhook(t.Context(), m)
		if err == nil || !strings.HasPrefix(err.Error(), want) || strings.Contains(err.Error(), "secret") {
			t.Errorf("got %v, want %s", err, want)
		}
	}
	answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) }
	fails("The webhook answered HTTP 404")
	answer = func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other-secret", 307) }
	hits = 0
	if fails("The webhook answered HTTP 307"); hits != 1 {
		t.Error("the redirect was followed")
	}
	server.Close()
	fails("The webhook cannot be reached: ")
}

// A relay without a login still gets mail as it is, but the log says so: somebody could have taken STARTTLS away.
func TestMailWithoutEncryptionIsLogged(t *testing.T) {
	for query, want := range map[string]bool{"": true, "?ignoreTLS=true": false} {
		var log bytes.Buffer
		before := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
		b := &mailbox{}
		c := New(config.Mail{URL: "smtp://" + b.start(t, false) + query, From: "a@b.c"}, config.Webhook{}, &http.Client{}, nil)
		_, err := c.Mail(t.Context(), []string{"x@y.z"}, &Message{Title: "x"})
		slog.SetDefault(before)
		if err != nil || strings.Contains(log.String(), "without encryption") != want {
			t.Errorf("%q: %v %s", query, err, log.String())
		}
	}
}
