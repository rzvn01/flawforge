package tickets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/foreign"
)

const (
	mostAnswer = 16 << 20
	longestRow = 200 // of names that a system gives, in a sentence for an administrator
)

func clientOf(c *connect.Config, t connect.Tools) (*http.Client, error) {
	base, err := url.Parse(c.Address)
	if err != nil {
		return nil, err
	}
	return t.Client(base)
}

// web speaks JSON with one system.
type web struct {
	title  string
	base   string // without a slash at the end
	client *http.Client
	sign   func(http.Header) error
	// explain puts an answer that says no into words, or returns nil for the usual ones.
	explain func(*refusal) *connect.Problem
	signIn  int // a status of success that says that the token was not accepted
}

// refusal is an answer that says no. It is inside of the Problem that ask returns.
type refusal struct {
	status int
	header http.Header
	body   []byte
	fields []string // that were refused
	// The request can have done something all the same.
	unsure bool
}

func (r *refusal) Error() string {
	if r.status == 0 {
		return "no answer"
	}
	return "status " + strconv.Itoa(r.status)
}

// openWeb prepares the way to a system. The token is read again for each request, because its file can change.
func openWeb(c *connect.Config, t connect.Tools, base string, sign func(http.Header, string)) (*web, error) {
	if !c.Password.Given() {
		return nil, &connect.Problem{Text: c.Kind.Title + " needs a token.", Do: "Type one."}
	}
	client, err := clientOf(c, t)
	if err != nil {
		return nil, err
	}
	w := &web{title: c.Kind.Title, base: strings.TrimSuffix(base, "/"), client: client}
	w.sign = func(h http.Header) error {
		token, err := c.Password.Read()
		if err != nil {
			return err
		}
		token = strings.TrimSpace(token)
		if strings.ContainsFunc(token, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
			return &connect.Problem{Text: "The token has characters that no token has."}
		}
		sign(h, token)
		return nil
	}
	return w, nil
}

// ask sends one request and reads the answer into out. Path is encoded already. A request that changes something is
// never sent twice.
func (w *web) ask(ctx context.Context, method, path string, query url.Values, body, out any) error {
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	connected := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }})
	address := w.base + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	var content io.Reader
	if body != nil {
		data, err := config.EncodeJSON(body, "")
		if err != nil {
			return err
		}
		content = bytes.NewReader(data)
	}
	r, err := http.NewRequestWithContext(ctx, method, address, content)
	if err != nil {
		return &connect.Problem{Text: "This is not an address."}
	}
	r.Header.Set("User-Agent", "FlawForge")
	r.Header.Set("Accept", "application/json")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	if own, is := body.(interface{ contentType() string }); is {
		r.Header.Set("Content-Type", own.contentType())
	}
	if err := w.sign(r.Header); err != nil {
		return err
	}
	changes := method != http.MethodGet
	res, err := w.client.Do(r)
	if err != nil {
		return w.silent(err, r.URL.Host, changes && connected)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, mostAnswer+1))
	if err != nil {
		return w.silent(err, r.URL.Host, changes)
	}
	no := &refusal{status: res.StatusCode, header: res.Header, body: text[:min(len(text), 64<<10)], unsure: changes && res.StatusCode >= 500}
	if res.StatusCode < 200 || res.StatusCode > 299 || res.StatusCode == w.signIn {
		return w.refused(no)
	}
	if out == nil {
		return nil
	}
	if len(text) > mostAnswer || json.Unmarshal(text, out) != nil {
		no.unsure = changes
		return &connect.Problem{Text: "The answer is not one of " + w.title + ".", Do: "Check the address. A login page or a proxy can be in between.", Err: no}
	}
	return nil
}

func (w *web) silent(err error, host string, unsure bool) error {
	if errors.Is(err, context.Canceled) && !unsure {
		return err
	}
	if errors.Is(err, context.Canceled) {
		err = context.DeadlineExceeded
	}
	err = connect.Explain(err, host)
	if p, ok := errors.AsType[*connect.Problem](err); ok && unsure {
		return &connect.Problem{Text: p.Text, Do: p.Do, Err: errors.Join(&refusal{unsure: true}, p.Err)}
	}
	return err
}

// wait is how long a system asks to wait, or 0.
func (r *refusal) wait() time.Duration {
	if seconds, err := strconv.Atoi(r.header.Get("Retry-After")); err == nil && seconds > 0 {
		return min(time.Duration(seconds)*time.Second, 24*time.Hour)
	}
	if at, err := http.ParseTime(r.header.Get("Retry-After")); err == nil {
		return min(max(time.Until(at), time.Second), 24*time.Hour)
	}
	return 0
}

func (w *web) refused(no *refusal) *connect.Problem {
	if w.explain != nil {
		if p := w.explain(no); p != nil {
			p.Err = errors.Join(no, p.Err)
			return p
		}
	}
	p := &connect.Problem{Err: no}
	switch code := no.status; {
	case code == http.StatusUnauthorized:
		p.Text, p.Do, p.Wait = w.title+" refused the token (401).", "Check it, and whether it has expired.", true
	case code == http.StatusForbidden:
		p.Text, p.Do = "The token may not do this (403).", "Give it the rights that the documentation names, for this project."
	case code == http.StatusNotFound:
		p.Text, p.Do = "There is nothing at this address, or the token may not see it (404).", "Check the address, the project and the rights of the token."
	case code == http.StatusProxyAuthRequired:
		p.Text, p.Do = "The proxy asks for a password (407).", "Check HTTPS_PROXY."
	case code == http.StatusTooManyRequests:
		return w.busy(no)
	case code >= 300 && code < 400:
		p.Text, p.Do = fmt.Sprintf("%s sends FlawForge to another address (%d), which it does not follow.", w.title, code), "Set the final address."
	case code >= 500:
		p.Text, p.Do = fmt.Sprintf("%s has a problem of its own (%d).", w.title, code), "Look there whether it works."
	default:
		p.Text = fmt.Sprintf("%s refused the request (%d).", w.title, code)
	}
	return p
}

func (w *web) busy(no *refusal) *connect.Problem {
	wait := max(no.wait(), time.Minute)
	return &connect.Problem{Text: fmt.Sprintf("%s gets too many requests (%d).", w.title, no.status), Do: "Try again in " + plural(int((wait+time.Minute-1)/time.Minute), "minute", "minutes") + ".", Err: errors.Join(no, &Later{wait})}
}

func statusOf(err error) int {
	if r, ok := errors.AsType[*refusal](err); ok {
		return r.status
	}
	return 0
}

// noTicket turns an error into the one that Create returns.
func noTicket(err error, title string) *Error {
	e := &Error{Text: "The ticket was not created.", Cause: err}
	if p, ok := errors.AsType[*connect.Problem](err); ok {
		e.Text = strings.TrimSpace(p.Text + " " + p.Do)
	}
	if r, ok := errors.AsType[*refusal](err); ok {
		e.Fields = r.fields
		if e.Unsure = r.unsure; e.Unsure {
			e.Text = "It is not known whether " + title + " created the ticket."
			if p, ok := errors.AsType[*connect.Problem](err); ok {
				e.Text = p.Text + " " + e.Text
			}
		}
	}
	return e
}

var plainName = regexp.MustCompile(`^[\p{L}\p{N} ._():/&+#-]{1,60}$`)

// someOf writes names that a system gave into a sentence. What does not look like a name is left out.
func someOf(names []string) string {
	var out []string
	size := 0
	for _, n := range names {
		if n = strings.TrimSpace(foreign.Name(n)); !plainName.MatchString(n) || slices.Contains(out, n) {
			continue
		}
		if size += len(n); size > longestRow {
			out = append(out, "…")
			break
		}
		out = append(out, n)
	}
	return strings.Join(out, ", ")
}

// word is the state of a ticket as the system calls it.
func word(s string) string {
	s = strings.TrimSpace(foreign.Name(s))
	if all := []rune(s); len(all) > 40 {
		s = string(all[:40]) + "…"
	}
	return s
}

func wrong(field, text string) []connect.Wrong { return []connect.Wrong{{Field: field, Text: text}} }

// Unsure tells whether a request that failed can have done something all the same.
func Unsure(err error) bool {
	r, ok := errors.AsType[*refusal](err)
	return ok && r.unsure
}
