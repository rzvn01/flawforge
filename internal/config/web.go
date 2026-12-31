package config

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/hostname"
)

var errURL = errors.New("not a valid URL")

// ParseURL reads an address the way browsers do: spaces around it do not matter, and a password may hold characters
// that should have been encoded. Its error never repeats the address, which can carry a password.
func ParseURL(address string) (*url.URL, error) {
	u, err := url.Parse(encodeUser(strings.TrimFunc(address, func(r rune) bool { return r <= ' ' })))
	if err != nil || u.Scheme == "" {
		return nil, errURL
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return nil, errURL
		}
	}
	if (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() == "" {
		return nil, errURL
	}
	return u, nil
}

// IsLink tells whether an address that a scanner gave can be a link on a page: every browser has to be able to read it.
func IsLink(address string) bool {
	u, err := ParseURL(address)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.User == nil && hostname.Valid(hostname.ASCII(u.Hostname()))
}

// encodeUser encodes what does not belong in the user name and password of an address.
func encodeUser(address string) string {
	scheme, rest, ok := strings.Cut(address, "://")
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	at := strings.LastIndexByte(rest[:end], '@')
	if !ok || at < 0 {
		return address
	}
	var b strings.Builder
	for i := range at {
		c := rest[i]
		fine := c == ':' || c < 128 && url.PathEscape(string(c)) == string(c)
		if c == '%' {
			_, err := url.PathUnescape(rest[i:min(i+3, at)])
			fine = err == nil
		}
		if fine {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return scheme + "://" + b.String() + rest[at:]
}

func (l *loader) url(name string, schemes ...string) *url.URL {
	u, err := ParseURL(l.env(name))
	if err != nil {
		l.fail("%s is not a valid URL", name)
		return nil
	}
	if !slices.Contains(schemes, u.Scheme) {
		l.fail("%s must start with %s", name, strings.Join(schemes, ":// or ")+"://")
	}
	return u
}

// origin is an address as browsers name it in a request: lower case and without the default port.
func origin(u *url.URL) string {
	host, port := hostname.ASCII(u.Hostname()), u.Port()
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" && !(u.Scheme == "https" && port == "443") && !(u.Scheme == "http" && port == "80") {
		host += ":" + port
	}
	return u.Scheme + "://" + host
}

var component = strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*")

// EncodeComponent encodes text for a part of an address, the way browsers do.
func EncodeComponent(text string) string { return component.Replace(url.QueryEscape(text)) }

// EncodeJSON writes a value as other systems expect it: <, > and & stay as they are.
func EncodeJSON(value any, indent string) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", indent)
	err := e.Encode(value)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// Roots returns the certificate authorities of the system together with those in a PEM file, if one is given.
func Roots(file string) (*x509.CertPool, error) {
	pool, err := x509.SystemCertPool()
	if err != nil {
		pool = x509.NewCertPool()
	}
	if file == "" {
		return pool, nil
	}
	pem, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s holds no certificate", file)
	}
	return pool, nil
}

// Unreachable says why a request failed, without the address: that can hold a secret.
func Unreachable(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	if TimedOut(err) {
		return "no answer in time"
	}
	return err.Error()
}

// TimedOut tells whether a request failed because its time was over.
func TimedOut(err error) bool {
	var e net.Error
	return errors.As(err, &e) && e.Timeout()
}
