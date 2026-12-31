package scan

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

// NewClient returns an HTTP client that also trusts the certificates in a PEM file. The file may be empty.
func NewClient(caFile string) (*http.Client, error) {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificate in " + caFile)
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{Transport: t}, nil
}

// NewPinnedClient returns an HTTP client that accepts exactly one certificate, given by its SHA-256 fingerprint in hex
// with or without colons. That is for servers with a certificate of their own making.
func NewPinnedClient(fingerprint string) *http.Client {
	return &http.Client{Transport: &http.Transport{TLSHandshakeTimeout: 10 * time.Second, TLSClientConfig: Pinned(fingerprint)}}
}

// Pinned accepts exactly one certificate.
func Pinned(fingerprint string) *tls.Config {
	pin := strings.ToLower(strings.ReplaceAll(fingerprint, ":", ""))
	return &tls.Config{
		// The usual checks cannot pass for such a certificate. VerifyConnection takes their place, before anything is sent.
		InsecureSkipVerify: true,
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) > 0 {
				if sum := sha256.Sum256(s.PeerCertificates[0].Raw); hex.EncodeToString(sum[:]) == pin {
					return nil
				}
			}
			return errors.New("the certificate does not match the fingerprint")
		},
	}
}

var alternativeNames = asn1.ObjectIdentifier{2, 5, 29, 17}

// acceptCommonName copies a client so that a certificate without any alternative names counts for the host in its common
// name. Go does not accept those any more, but the certificate tool of Wazuh for Kubernetes makes them. Everything else
// is checked as usual: the authority, the dates and the purpose.
func acceptCommonName(c *http.Client, host string) *http.Client {
	t, ok := c.Transport.(*http.Transport)
	if !ok || net.ParseIP(host) != nil || t.TLSClientConfig != nil && t.TLSClientConfig.VerifyConnection != nil { // such as Pinned
		return c
	}
	t = t.Clone()
	if t.TLSClientConfig == nil {
		t.TLSClientConfig = &tls.Config{}
	}
	roots := t.TLSClientConfig.RootCAs
	// VerifyConnection takes the place of the checks that this turns off, before anything is sent.
	t.TLSClientConfig.InsecureSkipVerify = true
	t.TLSClientConfig.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 {
			return errors.New("the server sent no certificate")
		}
		own := s.PeerCertificates[0]
		o := x509.VerifyOptions{Roots: roots, DNSName: host, Intermediates: x509.NewCertPool()}
		for _, c := range s.PeerCertificates[1:] {
			o.Intermediates.AddCert(c)
		}
		// The lists of names in the certificate leave out the kinds that Go does not know.
		named := slices.ContainsFunc(own.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(alternativeNames) })
		if named || !strings.EqualFold(own.Subject.CommonName, host) {
			_, err := own.Verify(o)
			return err
		}
		o.DNSName = ""
		chains, err := own.Verify(o)
		if err != nil {
			return err
		}
		// Go compares the limits of an authority with alternative names only, so a limited one must use those.
		limited := func(c *x509.Certificate) bool { return len(c.PermittedDNSDomains)+len(c.ExcludedDNSDomains) > 0 }
		if !slices.ContainsFunc(chains, func(chain []*x509.Certificate) bool { return !slices.ContainsFunc(chain, limited) }) {
			return errors.New("the certificate has no alternative name, and its authority is limited to some names")
		}
		return nil
	}
	out := *c
	out.Transport = t
	return &out
}

// strict copies a client so that it does not follow redirects, which could take the password to another server.
func strict(c *http.Client) *http.Client {
	out := *c
	// The answer comes back as it is, and its status is an error. An error from here would name the address that it leads to.
	out.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &out
}

func sleep(ctx context.Context, d time.Duration) error {
	// Of two channels that are ready, select takes any: after a very short time, a stop could go unnoticed.
	if err := ctx.Err(); err != nil {
		return err
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
