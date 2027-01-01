package connect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rzvn01/flawforge/internal/scan"
)

// Limits for every connector.
const (
	MostReport = 256 << 20 // bytes of the reports of one unit, unpacked
	MostList   = 64 << 20  // bytes of one page of a list
	quiet      = 5 * time.Minute
	longest    = 30 * time.Minute // for one answer
)

// Tools are what a connector uses to reach its source.
type Tools struct {
	TLS *tls.Config // with the CA or the fingerprint of the connection
	// Dial connects to the source itself. It refuses addresses that this connection may not reach.
	Dial func(ctx context.Context, network, address string) (net.Conn, error)

	proxy func(*http.Request) (*url.URL, error)
	guard *Guard // nil for a target that the operator wrote

	Second *Tools // for the second part, when there is one that can be used
}

// NewTools prepares the network for a connection. Trusted are the CAs that all of FlawForge trusts.
func NewTools(c *Config, trusted *x509.CertPool, allow Allow) (Tools, error) {
	t := Tools{TLS: &tls.Config{RootCAs: trusted}, proxy: http.ProxyFromEnvironment}
	var err error
	switch {
	case c.fingerprint != "":
		t.TLS = scan.Pinned(c.fingerprint)
	case c.ca != "":
		t.TLS.RootCAs, err = roots([]byte(c.ca))
	case c.caFile != "":
		t.TLS.RootCAs, err = readRoots(c.caFile)
	}
	if err != nil {
		return t, err
	}
	if c.proxy == "none" || c.Address == "" {
		t.proxy = nil
	} else if c.proxy != "" {
		u, err := url.Parse(c.proxy)
		if err != nil {
			return t, err
		}
		t.proxy = http.ProxyURL(u)
	}
	dialer := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if c.typed {
		t.guard = &Guard{Allow: allow}
		dialer.ControlContext = t.guard.control
	}
	t.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		if t.guard != nil {
			ctx = context.WithValue(ctx, dialled{}, address)
		}
		return dialer.DialContext(ctx, network, address)
	}
	if c.Second != nil && c.Waits == nil {
		second, err := NewTools(c.Second, trusted, allow)
		if err != nil {
			return t, err
		}
		t.Second = &second
	}
	return t, nil
}

func readRoots(file string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	pool, err := roots(pem)
	if err != nil {
		return nil, errors.New("no certificate in " + file)
	}
	return pool, nil
}

func roots(pem []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("no certificate")
	}
	return pool, nil
}

// Web asks a source that speaks HTTP.
type Web struct {
	base   *url.URL
	client *http.Client
	// Sign puts the password into a request. It is called again for each one.
	Sign func(*http.Request) error
	// Explain can put an answer of the source into words before the usual ones are used. Body is its beginning. No text of
	// it may be shown: it could come from any server in the network that somebody typed the address of.
	Explain func(status int, body []byte) *Problem

	// Busy tells how long to wait when a source has its own way to say that it is asked too often. Optional; 0 is no wait.
	Busy func(status int, header http.Header) time.Duration

	// Answered sees the header of an answer that is read, for a source that says there where the next page is. Optional.
	Answered func(http.Header)

	// Created is for a source whose sign-in answers 201 instead of 200.
	Created bool

	pause func(context.Context, time.Duration) error
}

// Web makes a client for an address. What is asked has to be below it.
func (t Tools) Web(address string) (*Web, error) {
	base, err := url.Parse(address)
	if err != nil || base.Host == "" || base.Scheme != "https" && base.Scheme != "http" {
		return nil, errors.New("the address must begin with https://")
	}
	base.Path = strings.TrimSuffix(base.Path, "/")
	client, err := t.Client(base)
	return &Web{base: base, pause: sleep, client: client}, err
}

// Client reaches one address and follows no redirects.
func (t Tools) Client(base *url.URL) (*http.Client, error) {
	transport := &http.Transport{Proxy: t.proxy, TLSClientConfig: t.TLS, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 2 * time.Minute, IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 2, DialContext: t.Dial}
	if t.guard != nil && t.proxy != nil {
		via, err := t.proxy(&http.Request{URL: base})
		if err != nil {
			return nil, err
		}
		transport.Proxy = nil
		if via != nil {
			// The proxy is the operator's and may be anywhere. It is all that is dialled then, because no redirect is
			// followed. It makes the connection to the source, so the name has to be looked at before.
			transport.Proxy = func(r *http.Request) (*url.URL, error) {
				return via, t.guard.throughProxy(r.Context(), r.URL.Hostname())
			}
			transport.DialContext = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
	}
	// A redirect could take the password to another server.
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// StatusError is an answer that says no. It is inside of the *Problem that Get returns.
type StatusError struct {
	Status int
}

func (e *StatusError) Error() string { return fmt.Sprintf("status %d", e.Status) }

// StatusOf returns the HTTP status that an error comes from, or 0.
func StatusOf(err error) int {
	if e, ok := errors.AsType[*StatusError](err); ok {
		return e.Status
	}
	return 0
}

// Get asks for a path below the address and has read take the body, which is limited in size and in time. When the
// source is busy, it is asked again after a pause.
func (w *Web) Get(ctx context.Context, path string, query url.Values, header http.Header, most int64, read func(io.Reader) error) error {
	return w.ask(ctx, http.MethodGet, path, query, header, nil, most, read)
}

// Post is Get with a JSON body, for sources that prepare an export or search that way. It may never be used to change
// something there.
func (w *Web) Post(ctx context.Context, path string, query url.Values, body any, most int64, read func(io.Reader) error) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	return w.ask(ctx, http.MethodPost, path, query, http.Header{"Content-Type": {"application/json"}}, data, most, read)
}

// Form is Post with a form, which is how a token is asked for.
func (w *Web) Form(ctx context.Context, path string, form url.Values, most int64, read func(io.Reader) error) error {
	return w.ask(ctx, http.MethodPost, path, nil, http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, []byte(form.Encode()), most, read)
}

func (w *Web) ask(ctx context.Context, method, path string, query url.Values, header http.Header, body []byte, most int64, read func(io.Reader) error) error {
	u := *w.base
	u.Path += path
	u.RawQuery = query.Encode()
	for try := 1; ; try++ {
		wait, err := w.once(ctx, method, u.String(), header, body, most, read)
		if wait == 0 || try == 4 {
			return err
		}
		if err := w.pause(ctx, wait); err != nil {
			return err
		}
	}
}

func (w *Web) once(ctx context.Context, method, address string, header http.Header, body []byte, most int64, read func(io.Reader) error) (again time.Duration, err error) {
	outer := ctx
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	defer func() {
		if errors.Is(err, context.Canceled) && outer.Err() == nil { // patient has lost its patience
			err = Explain(context.DeadlineExceeded, w.base.Host)
		}
	}()
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for name, values := range header {
		r.Header[name] = values
	}
	r.Header.Set("User-Agent", "FlawForge")
	if w.Sign != nil {
		if err := w.Sign(r); err != nil {
			return 0, err
		}
	}
	answer, err := w.client.Do(r)
	if err != nil {
		return 0, Explain(err, w.base.Host)
	}
	defer answer.Body.Close()
	if answer.StatusCode != http.StatusOK && !(w.Created && answer.StatusCode == http.StatusCreated) {
		text, _ := io.ReadAll(io.LimitReader(answer.Body, 4<<10))
		if answer.StatusCode == http.StatusTooManyRequests || answer.StatusCode == http.StatusServiceUnavailable {
			seconds, _ := strconv.Atoi(answer.Header.Get("Retry-After"))
			again = min(max(time.Duration(seconds)*time.Second, 2*time.Second), time.Minute)
		}
		if w.Busy != nil {
			switch wait := w.Busy(answer.StatusCode, answer.Header); {
			case wait < 0:
				again = 0 // not to be asked again now
			case wait > 0 && (again == 0 || answer.Header.Get("Retry-After") == ""):
				again = wait // never instead of Retry-After
			}
		}
		return again, w.refused(answer.StatusCode, text)
	}
	if w.Answered != nil {
		w.Answered(answer.Header)
	}
	in := &patient{r: answer.Body, left: most, stop: cancel}
	in.timer = time.AfterFunc(quiet, cancel)
	defer in.timer.Stop()
	err = read(in)
	if in.err != nil { // what went wrong while reading comes before what a parser made of it
		return 0, Explain(in.err, w.base.Host)
	}
	return 0, err
}

func (w *Web) refused(status int, body []byte) *Problem {
	err, text := &StatusError{status}, bytes.TrimSpace(body)
	if w.Explain != nil {
		if p := w.Explain(status, body); p != nil {
			p.Err = cmp.Or(p.Err, error(err))
			return p
		}
	}
	p := &Problem{Err: err}
	switch {
	case status == http.StatusUnauthorized:
		p.Text, p.Do, p.Wait = "The user name, password or token was refused (401).", "Check them, and whether the account has expired.", true
	case status == http.StatusForbidden && len(text) == 0:
		p.Text, p.Do = "Something in front of "+w.base.Host+" blocks FlawForge (403 without a word).", "Look at the firewall or proxy in front of it. The password may be right."
	case status == http.StatusForbidden:
		p.Text, p.Do = "The account may not read this (403).", "Give it the right to read."
	case status == http.StatusNotFound:
		p.Text, p.Do = "There is nothing at this address (404).", "Check the address."
	case status == http.StatusProxyAuthRequired:
		p.Text, p.Do = "The proxy asks for a password (407).", "Check HTTPS_PROXY."
	case status == http.StatusTooManyRequests:
		p.Text, p.Do = "The source gets too many requests (429).", "Fetch less often."
	case status >= 300 && status < 400:
		p.Text, p.Do = fmt.Sprintf("The source sends FlawForge to another address (%d), which it does not follow.", status), "Set the final address."
	case status >= 500:
		p.Text, p.Do = fmt.Sprintf("The source has a problem of its own (%d).", status), "It is tried again by itself. Look at the log of the source if it stays."
	default:
		p.Text = fmt.Sprintf("The source answered with status %d.", status)
	}
	return p
}

// patient ends an answer that is too long or that stops in the middle.
type patient struct {
	r     io.Reader
	left  int64
	timer *time.Timer
	stop  func()
	err   error
}

func (p *patient) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.timer.Reset(quiet)
	if p.left -= int64(n); p.left < 0 {
		p.err = &Problem{Text: "An answer of the source is larger than FlawForge reads."}
		p.stop()
		return 0, p.err
	}
	if err != nil && err != io.EOF {
		p.err = err
	}
	return n, err
}

// Windows has numbers of its own for these.
func isErrno(err error, unix error, windows syscall.Errno) bool {
	return errors.Is(err, unix) || errors.Is(err, windows)
}

// Explain puts an error of the network into words. One that is a *Problem already stays, and so does the end of ctx.
func Explain(err error, host string) error {
	if _, ok := errors.AsType[*Problem](err); ok || errors.Is(err, context.Canceled) {
		return err
	}
	p := &Problem{Err: err}
	if e, ok := errors.AsType[*net.OpError](err); ok && e.Op == "proxyconnect" {
		p.Text, p.Do = "The proxy cannot be reached.", "Check the proxy, or "+noProxy+" when the source is in the own network."
		return p
	}
	if e, ok := errors.AsType[x509.HostnameError](err); ok {
		names := someNames(e.Certificate.DNSNames)
		if len(e.Certificate.DNSNames)+len(e.Certificate.IPAddresses) == 0 {
			p.Text, p.Do = "The certificate of "+host+" does not say which host it is for.", "Give its fingerprint: then exactly this certificate is accepted."
			return p
		}
		p.Text, p.Do = "The certificate of "+host+" is made for another name.", "Use the name in the certificate as the address, or give the fingerprint of the certificate."
		if names != "" {
			p.Text, p.Do = "The certificate of "+host+" is made for another name: "+names, "Use one of these names as the address, or give the fingerprint of the certificate."
		}
		return p
	}
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok && e.Reason == x509.Expired {
		p.Text, p.Do = "The certificate of "+host+" has expired or is not valid yet.", "Renew it, or check the clock."
		return p
	}
	if _, ok := errors.AsType[x509.UnknownAuthorityError](err); ok {
		p.Text, p.Do = "The certificate of "+host+" is not trusted.", trust
		return p
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok || strings.Contains(err.Error(), "does not match the fingerprint") {
		p.Text, p.Do = "The certificate of "+host+" is not the expected one.", trust
		return p
	}
	if _, ok := errors.AsType[tls.RecordHeaderError](err); ok || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client") {
		p.Text, p.Do = host+" does not speak TLS.", "Check the port."
		return p
	}
	if e, ok := errors.AsType[*net.DNSError](err); ok && e.IsNotFound {
		p.Text, p.Do = "The name "+e.Name+" is not known.", "Check the address, and the DNS of the place where FlawForge runs."
		return p
	}
	timeout, isNet := errors.AsType[net.Error](err)
	switch {
	case isErrno(err, syscall.ECONNREFUSED, 10061):
		p.Text, p.Do = host+" refuses the connection.", "The host is there, but nothing answers on this port. Check that the service runs and that the port is right."
	case isErrno(err, syscall.EPERM, 10013), errors.Is(err, syscall.EACCES):
		p.Text, p.Do = "The connection to "+host+" is not allowed.", "Something where FlawForge runs forbids it, in Kubernetes a network policy. Allow this address and port there."
	case isErrno(err, syscall.EHOSTUNREACH, 10065), isErrno(err, syscall.ENETUNREACH, 10051):
		p.Text, p.Do = "There is no way to "+host+".", "Check the network and its firewall."
	case errors.Is(err, context.DeadlineExceeded), isNet && timeout.Timeout():
		p.Text, p.Do = host+" does not answer in time.", "Check that it runs, that the address is right, and that no firewall is in between."
	case isErrno(err, syscall.ECONNRESET, 10054), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		p.Text, p.Do = "The connection to "+host+" broke off.", "It is tried again by itself."
	default:
		p.Text, p.Do = "The connection to "+host+" failed.", "Check that it runs, that the address and the port are right, and that no firewall is in between. The log of FlawForge has the error."
	}
	return p
}

// unreachable tells whether there was no connection at all, or none that can be trusted.
func unreachable(err error) bool {
	if e, ok := errors.AsType[*net.OpError](err); ok && (e.Op == "dial" || e.Op == "proxyconnect") {
		return true
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return true
	}
	_, ok := errors.AsType[tls.RecordHeaderError](err)
	return ok || strings.Contains(err.Error(), "does not match the fingerprint") || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client")
}

// Settings that errors name. The configuration of the server and the page call them differently.
const (
	trust   = "Give its CA with caFile, or its fingerprint."
	noProxy = `set "proxy": "none"`
)

// OnThePage puts the advice of an error into the words of the page, for a connection that was made there.
func OnThePage(advice string) string { return pageWords.Replace(advice) }

var pageWords = strings.NewReplacer(trust, `Under More, fill in "`+labelCA+`" or "`+labelFingerprint+`".`, noProxy, `switch on "`+labelDirect+`"`,
	"Give its fingerprint", `Fill in "`+labelFingerprint+`"`, "give the fingerprint of the certificate", `fill in "`+labelFingerprint+`"`)

var hostName = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63}){0,9}$`)

// someNames returns the first names of a certificate. The other side wrote them, so only what looks like a host counts.
func someNames(all []string) string {
	var names []string
	for _, name := range all {
		if len(names) < 3 && len(name) <= 100 && hostName.MatchString(name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
