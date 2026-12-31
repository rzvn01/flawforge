package assistant

import (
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
	"strconv"
	"strings"
	"time"
)

type settings struct {
	base  string // the address of FlawForge without a slash at the end
	local bool   // plain http to this computer
	token string
	names bool
}

// read takes the settings from the environment. No error repeats a value: a token can be in the wrong variable.
func read(getenv func(string) string) (settings, error) {
	var out settings
	address := strings.TrimSpace(getenv("FLAWFORGE_URL"))
	if address == "" {
		return out, errors.New("set FLAWFORGE_URL to the address of FlawForge")
	}
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return out, errors.New("FLAWFORGE_URL is an address such as https://flawforge.example.org, without a user, ? or #")
	}
	ip := net.ParseIP(u.Hostname())
	out.local = u.Scheme == "http" && (strings.EqualFold(u.Hostname(), "localhost") || ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !out.local {
		return out, errors.New("FLAWFORGE_URL must begin with https://. http:// is only for localhost, 127.0.0.1 and [::1]")
	}
	// The server compares the name it was called with, and browsers leave the usual port out.
	if port := u.Port(); u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
		u.Host = strings.TrimSuffix(u.Host, ":"+port)
	}
	out.base = strings.TrimRight(u.String(), "/")

	out.token = getenv("FLAWFORGE_TOKEN")
	if file := getenv("FLAWFORGE_TOKEN_FILE"); file != "" {
		if out.token != "" {
			return out, errors.New("set FLAWFORGE_TOKEN or FLAWFORGE_TOKEN_FILE, not both")
		}
		f, err := os.Open(file)
		if err != nil {
			return out, errors.New("the file of FLAWFORGE_TOKEN_FILE cannot be opened")
		}
		defer f.Close()
		text, err := io.ReadAll(io.LimitReader(f, 4096))
		if err != nil {
			return out, errors.New("the file of FLAWFORGE_TOKEN_FILE cannot be read")
		}
		out.token = string(text)
	}
	out.token = strings.TrimSpace(out.token)
	if out.token == "" {
		return out, errors.New("set FLAWFORGE_TOKEN or FLAWFORGE_TOKEN_FILE to an API token of the kind read")
	}
	if len(out.token) > 512 || strings.ContainsFunc(out.token, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return out, errors.New("this is not a token of FlawForge")
	}
	switch getenv("FLAWFORGE_NAMES") {
	case "", "false":
	case "true":
		out.names = true
	default:
		return out, errors.New("FLAWFORGE_NAMES is true or false")
	}
	return out, nil
}

const (
	patience      = 30 * time.Second
	longPatience  = 100 * time.Second // a comparison of two dates may take the server a minute
	mostFromThere = 32 << 20
)

type client struct {
	settings
	web *http.Client
}

func newClient(s settings) *client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if s.local {
		transport.Proxy = nil
	}
	// A redirect could take the token to another place.
	return &client{s, &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// notThere is the answer 404.
var notThere = errors.New("FlawForge answers that there is no such thing")

// get asks the API. Its errors are sentences of our own: nothing that the server or the network says is passed on.
func (c *client) get(ctx context.Context, path string, query url.Values, into any) error {
	wait := patience
	if path == "/comparison" {
		wait = longPatience
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	address := c.base + "/api/v1" + path
	if len(query) > 0 {
		address += "?" + query.Encode()
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return errors.New("FlawForge cannot be asked at this address")
	}
	r.Header.Set("Authorization", "Bearer "+c.token)
	r.Header.Set("Accept", "application/json")
	res, err := c.web.Do(r)
	if err != nil {
		return noAnswer(err)
	}
	defer res.Body.Close()
	switch code := res.StatusCode; {
	case code == http.StatusOK:
	case code == http.StatusUnauthorized:
		return errors.New("FlawForge does not accept the token (401): it is unknown, has ended, or was deleted. The person has to make a new one")
	case code == http.StatusForbidden:
		return errors.New("FlawForge refuses (403): the token is not of the kind read, or FLAWFORGE_URL is not the address that FlawForge has as its own")
	case code == http.StatusNotFound:
		return notThere
	case code == http.StatusTooManyRequests:
		seconds, _ := strconv.Atoi(res.Header.Get("Retry-After"))
		return fmt.Errorf("FlawForge has too many requests (429). Ask again in %d seconds", max(seconds, 1))
	case code >= 300 && code < 400:
		return errors.New("FlawForge answered with a redirect, which is not followed. Check FLAWFORGE_URL; a sign-in in front of FlawForge does not let a token through")
	case code == http.StatusServiceUnavailable:
		return errors.New("FlawForge cannot answer right now (503): it is starting, busy or without its database. Ask again in a minute. Nothing is known until then")
	default:
		return fmt.Errorf("FlawForge answered with error %d, so nothing is known", code)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, mostFromThere+1))
	switch {
	case err != nil:
		return noAnswer(err)
	case len(data) > mostFromThere:
		return errors.New("the answer of FlawForge is too large to read here. Look at the page")
	case json.Unmarshal(data, into) != nil:
		return errNotFlawForge
	}
	return nil
}

var errNotFlawForge = errors.New("what answers at FLAWFORGE_URL does not answer as FlawForge does, so nothing is known")

func noAnswer(err error) error {
	why := "no connection"
	var authority x509.UnknownAuthorityError
	var certificate *tls.CertificateVerificationError
	var name *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		why = "it took too long"
	case errors.As(err, &authority), errors.As(err, &certificate):
		why = "its certificate is not trusted here"
	case errors.As(err, &name):
		why = "its name is not found"
	}
	return errors.New("FlawForge does not answer: " + why + ". Nothing is known about the findings until it does")
}
