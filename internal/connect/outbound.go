package connect

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
)

// Guarded makes a client for an address that the operator wrote for something else than a scanner. It goes through the
// guard like a typed one: not to FlawForge itself or to a service of its host, and it follows no redirect.
func Guarded(address string, trusted *x509.CertPool) (*http.Client, error) {
	base, err := url.Parse(address)
	if err != nil {
		// What url.Parse says repeats the address or a part of it, and an address can carry a token.
		return nil, errors.New("the address is not a valid URL")
	}
	tools, err := NewTools(&Config{Address: address, typed: true}, trusted, Allow{})
	if err != nil {
		return nil, err
	}
	return tools.Client(base)
}
