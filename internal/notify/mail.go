package notify

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/hostname"
)

const (
	connectTime = 15 * time.Second // to connect, and again for the greeting
	quietTime   = 30 * time.Second // without a word from the server
	mailTime    = 5 * time.Minute  // for everything
	mostAnswers = 1 << 20          // bytes from the server
)

// MailError says at which step a message failed. The codes are short enough to show: EDNS, ESOCKET, ETIMEDOUT,
// ECONNECTION, EPROTOCOL, ETLS, EAUTH, EENVELOPE and EMESSAGE.
type MailError struct {
	Code string
	Text string
}

func (e *MailError) Error() string { return e.Text }

// Code returns the code of a mail error, or nothing.
func Code(err error) string {
	if e := new(MailError); errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// failed describes an error. The code and the step are for a refusal by the server; trouble with the connection has
// codes of its own.
func failed(code, step string, err error) *MailError {
	var reply *textproto.Error
	var dns *net.DNSError
	switch {
	case errors.As(err, &reply):
		return &MailError{code, fmt.Sprintf("%s: %d %s", step, reply.Code, reply.Msg[:min(500, len(reply.Msg))])}
	case errors.As(err, &dns):
		return &MailError{"EDNS", err.Error()}
	case config.TimedOut(err):
		return &MailError{"ETIMEDOUT", "The mail server did not answer in time"}
	case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return &MailError{"ECONNECTION", "Connection closed unexpectedly"}
	}
	return &MailError{"ESOCKET", err.Error()}
}

// mailServer is what an address such as smtp://user:password@host:587?requireTLS=true says.
type mailServer struct {
	host, port string
	hello      string // how we introduce ourselves
	secure     bool   // encrypted from the start
	require    bool   // STARTTLS or nothing
	never      bool   // no STARTTLS even when offered
	user       *url.Userinfo
	tls        *tls.Config
}

func (c *Channels) server() (*mailServer, error) {
	u, err := config.ParseURL(c.mail.URL)
	if err != nil {
		return nil, &MailError{"ESOCKET", "SMTP_URL is not a valid URL"}
	}
	s := &mailServer{host: hostname.ASCII(cmp.Or(u.Hostname(), "localhost")), port: "587", secure: u.Scheme == "smtps", user: u.User}
	if s.secure {
		s.port = "465"
	}
	s.port = cmp.Or(u.Port(), s.port)
	s.tls = &tls.Config{ServerName: s.host, RootCAs: c.roots, MinVersion: tls.VersionTLS12}
	s.hello = "[127.0.0.1]"
	if name, err := os.Hostname(); err == nil && strings.Contains(name, ".") {
		s.hello = name
	}
	for key, values := range u.Query() {
		on := slices.ContainsFunc(values, func(v string) bool { return v != "" && v != "0" && v != "false" })
		switch strings.ToLower(key) {
		case "requiretls":
			s.require = on
		case "ignoretls":
			s.never = on
		case "name":
			s.hello = values[0]
		case "tls.servername":
			s.tls.ServerName = values[0]
		case "tls.rejectunauthorized":
			s.tls.InsecureSkipVerify = values[0] == "false"
		}
	}
	return s, nil
}

// patient gives up when the other side is quiet for too long, or says far more than a mail server has to say: net/smtp
// would keep an answer without an end in memory.
type patient struct {
	net.Conn
	wait time.Duration
	left int // bytes
}

func (p *patient) Read(b []byte) (int, error) {
	if p.left <= 0 {
		return 0, errors.New("the mail server says too much")
	}
	p.SetReadDeadline(time.Now().Add(p.wait))
	n, err := p.Conn.Read(b)
	p.left -= n
	return n, err
}

func (p *patient) Write(b []byte) (int, error) {
	p.SetWriteDeadline(time.Now().Add(p.wait))
	return p.Conn.Write(b)
}

// connect opens a connection that is ready to take messages, encrypted and signed in as the address says.
func (s *mailServer) connect(ctx context.Context) (*smtp.Client, error) {
	dialer := net.Dialer{Timeout: connectTime}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(s.host, s.port))
	if err != nil {
		return nil, failed("", "", err)
	}
	quiet := &patient{raw, connectTime, mostAnswers}
	var conn net.Conn = quiet
	// Ends a wait when the caller gives up or the time for everything is over.
	context.AfterFunc(ctx, func() { raw.Close() })
	if s.secure {
		t := tls.Client(quiet, s.tls)
		if err := t.HandshakeContext(ctx); err != nil {
			return nil, failed("", "", err)
		}
		conn = t
	}
	c, err := smtp.NewClient(conn, s.host)
	if err != nil {
		return nil, failed("EPROTOCOL", "Invalid greeting", err)
	}
	quiet.wait = quietTime
	if err := c.Hello(s.hello); err != nil {
		return nil, failed("EPROTOCOL", "Invalid HELO", err)
	}
	offered, _ := c.Extension("STARTTLS")
	if !s.secure && (s.require || offered && !s.never) {
		// When this fails the message is not sent: never go on without encryption.
		if err := c.StartTLS(s.tls); err != nil {
			e := failed("ETLS", "Error upgrading connection with STARTTLS", err)
			if e.Code == "ESOCKET" {
				e = &MailError{"ETLS", "Error initiating TLS - " + e.Text}
			}
			return nil, e
		}
	}
	if _, encrypted := c.TLSConnectionState(); s.user != nil && !encrypted && !s.never {
		// Somebody between here and the server can take STARTTLS out of its answer to get the password.
		return nil, &MailError{"ETLS", "The mail server offers no encryption, so the password was not sent. Use a server with STARTTLS or an smtps:// address, or add ignoreTLS=true to SMTP_URL to send it as it is"}
	}
	if _, encrypted := c.TLSConnectionState(); !encrypted && !s.never {
		slog.Warn("A mail goes out without encryption: the mail server offers none. Add ?requireTLS=true to SMTP_URL to send nothing then, or ?ignoreTLS=true if this is meant.")
	}
	if wanted, methods := c.Extension("AUTH"); wanted && s.user != nil {
		if err := s.signIn(c, strings.Fields(strings.ToUpper(methods))); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (s *mailServer) signIn(c *smtp.Client, methods []string) error {
	name := s.user.Username()
	password, _ := s.user.Password()
	method := "PLAIN"
	for _, m := range []string{"PLAIN", "LOGIN", "CRAM-MD5"} {
		if slices.Contains(methods, m) {
			method = m
			break
		}
	}
	if name == "" || password == "" {
		return &MailError{"EAUTH", `Missing credentials for "` + method + `"`}
	}
	auth := smtp.CRAMMD5Auth(name, password)
	switch method {
	case "PLAIN":
		auth = &steps{method, []string{"\x00" + name + "\x00" + password}, true}
	case "LOGIN":
		auth = &steps{method, []string{name, password}, false}
	}
	if err := c.Auth(auth); err != nil {
		return failed("EAUTH", "Invalid login", err)
	}
	return nil
}

// steps signs in with a fixed list of answers. smtp.PlainAuth would refuse a server without encryption; connect has
// decided about that already.
type steps struct {
	method  string
	answers []string
	atOnce  bool // the first answer goes with the command
}

func (s *steps) Start(*smtp.ServerInfo) (string, []byte, error) {
	if s.atOnce {
		first, _ := s.Next(nil, true)
		return s.method, first, nil
	}
	return s.method, nil, nil
}

func (s *steps) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	if len(s.answers) == 0 {
		return nil, errors.New("the server asks for more than a name and a password")
	}
	next := s.answers[0]
	s.answers = s.answers[1:]
	return []byte(next), nil
}

// Mail sends one message to all addresses together. The refused ones are returned; it is an error when none is left.
func (c *Channels) Mail(ctx context.Context, to []string, m *Message) (refused []string, err error) {
	s, err := c.server()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mailTime)
	defer cancel() // also closes the connection
	from, content, err := compose(c.mail.From, to, m, time.Now())
	if err != nil {
		return nil, err
	}
	client, err := s.connect(ctx)
	if err != nil {
		return nil, err
	}
	if err := mailFrom(client, from, to); err != nil {
		return nil, failed("EENVELOPE", "Mail command failed", err)
	}
	var last error
	for _, address := range to {
		err := client.Rcpt(asciiAddress(address))
		var reply *textproto.Error
		if err != nil && !errors.As(err, &reply) {
			return nil, failed("EENVELOPE", "Recipient command failed", err)
		}
		if err != nil {
			refused = append(refused, address)
			last = err
		}
	}
	if len(refused) == len(to) {
		return refused, failed("EENVELOPE", "Can't send mail - all recipients were rejected", last)
	}
	w, err := client.Data()
	if err != nil {
		return refused, failed("EENVELOPE", "Data command failed", err)
	}
	if _, err = w.Write(content); err == nil {
		err = w.Close()
	}
	if err != nil {
		return refused, failed("EMESSAGE", "Message failed", err)
	}
	client.Quit() // the message is delivered, whatever the answer
	return refused, nil
}

// mailFrom names the sender. The one of net/smtp asks for SMTPUTF8 whenever the server knows it, and a server behind
// that one may not.
func mailFrom(c *smtp.Client, from string, to []string) error {
	command := "MAIL FROM:<" + from + ">"
	if known, _ := c.Extension("SMTPUTF8"); known {
		for _, address := range append([]string{from}, to...) {
			if !isASCII(asciiAddress(address)) {
				command += " SMTPUTF8"
				break
			}
		}
	}
	id, err := c.Text.Cmd("%s", command)
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	_, _, err = c.Text.ReadResponse(25)
	return err
}

func isASCII(text string) bool {
	return !strings.ContainsFunc(text, func(r rune) bool { return r > 127 })
}

func asciiAddress(address string) string {
	at := strings.LastIndexByte(address, '@')
	return address[:at+1] + hostname.ASCII(address[at+1:])
}

var (
	named      = regexp.MustCompile(`^(.*)<([^<>]+)>$`)
	plainWords = regexp.MustCompile(`^[\w ]*$`)
	inQuotes   = strings.NewReplacer(`\`, `\\`, `"`, `\"`)
)

// compose writes the message with its headers, as text and as HTML, and returns the address of the sender with it.
func compose(from string, to []string, m *Message, now time.Time) (sender string, content []byte, err error) {
	sender = strings.TrimSpace(from)
	shown := asciiAddress(sender)
	if parts := named.FindStringSubmatch(sender); parts != nil {
		name := strings.TrimSpace(strings.ReplaceAll(parts[1], `"`, ""))
		sender = asciiAddress(parts[2])
		switch {
		case !isASCII(name):
			name = mime.BEncoding.Encode("UTF-8", name) // Q would leave commas and brackets as they are
		case !plainWords.MatchString(name):
			name = `"` + inQuotes.Replace(name) + `"`
		}
		shown = strings.TrimSpace(name + " <" + sender + ">")
	} else {
		sender = shown
	}
	for _, address := range append([]string{sender}, to...) {
		if strings.ContainsAny(address, "\r\n<>") || !strings.Contains(address, "@") {
			return "", nil, &MailError{"EENVELOPE", fmt.Sprintf("Invalid address %q", address)}
		}
	}
	recipients := make([]string, len(to))
	for i, address := range to {
		recipients[i] = asciiAddress(address)
	}
	var b bytes.Buffer
	outer, parts := multipart.NewWriter(&b), multipart.NewWriter(&b)
	kind, boundary := "multipart/alternative", parts.Boundary()
	if len(m.Files) > 0 {
		kind, boundary = "multipart/mixed", outer.Boundary()
	}
	_, domain, _ := strings.Cut(sender, "@")
	// A line of a header must stay short, so each encoded word gets its own.
	subject := strings.ReplaceAll(mime.QEncoding.Encode("UTF-8", "[FlawForge] "+m.Title), "?= =?", "?=\r\n =?")
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nMessage-ID: <%s@%s>\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: %s;\r\n boundary=\"%s\"\r\n\r\n",
		shown, strings.Join(recipients, ",\r\n "), subject, strings.ToLower(rand.Text()), domain, now.UTC().Format("Mon, 02 Jan 2006 15:04:05 +0000"), kind, boundary)
	if len(m.Files) > 0 {
		if _, err := outer.CreatePart(textproto.MIMEHeader{"Content-Type": {`multipart/alternative; boundary="` + parts.Boundary() + `"`}}); err != nil {
			return "", nil, err
		}
	}
	for _, part := range [][2]string{{"text/plain", m.Text()}, {"text/html", m.HTML()}} {
		w, err := parts.CreatePart(textproto.MIMEHeader{"Content-Type": {part[0] + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return "", nil, err
		}
		q := quotedprintable.NewWriter(w)
		if _, err = io.WriteString(q, part[1]); err == nil {
			err = q.Close()
		}
		if err != nil {
			return "", nil, err
		}
	}
	if err = parts.Close(); err != nil || len(m.Files) == 0 {
		return sender, b.Bytes(), err
	}
	for _, f := range m.Files {
		w, err := outer.CreatePart(textproto.MIMEHeader{"Content-Type": {f.Type + `; charset=utf-8; name="` + f.Name + `"`}, "Content-Disposition": {`attachment; filename="` + f.Name + `"`}, "Content-Transfer-Encoding": {"base64"}})
		if err != nil {
			return "", nil, err
		}
		for line := range slices.Chunk([]byte(base64.StdEncoding.EncodeToString(f.Content)), 76) {
			w.Write(append(line[:len(line):len(line)], '\r', '\n')) // to memory, which does not fail
		}
	}
	err = outer.Close()
	return sender, b.Bytes(), err
}
