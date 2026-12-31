package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// issue makes a certificate signed by a parent, or by itself.
func issue(t *testing.T, c, parent *x509.Certificate, by *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, by = c, key
	}
	c.SerialNumber = big.NewInt(time.Now().UnixNano())
	raw, err := x509.CreateCertificate(rand.Reader, c, parent, &key.PublicKey, by)
	if err != nil {
		t.Fatal(err)
	}
	made, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return made, key
}

func TestIndexerCertificateWithOnlyACommonName(t *testing.T) {
	now := time.Now()
	authority := func() (*x509.Certificate, *ecdsa.PrivateKey) {
		return issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "root-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, nil, nil)
	}
	root, rootKey := authority()
	stranger, strangerKey := authority()
	file := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		common string
		names  []string
		ends   time.Duration
		parent *x509.Certificate
		key    *ecdsa.PrivateKey
		want   bool
	}{
		"only the common name":           {"indexer", nil, time.Hour, root, rootKey, true},
		"an alternative name":            {"other", []string{"indexer"}, time.Hour, root, rootKey, true},
		"another common name":            {"dashboard", nil, time.Hour, root, rootKey, false},
		"alternative names go first":     {"indexer", []string{"dashboard"}, time.Hour, root, rootKey, false},
		"expired":                        {"indexer", nil, -time.Minute, root, rootKey, false},
		"signed by an unknown authority": {"indexer", nil, time.Hour, stranger, strangerKey, false},
		"signed by itself":               {"indexer", nil, time.Hour, nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			own, key := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: c.common}, DNSNames: c.names, NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(c.ends)}, c.parent, c.key)
			host := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "{}") }))
			host.Config.ErrorLog = log.New(io.Discard, "", 0)
			host.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{own.Raw}, PrivateKey: key}}}
			host.StartTLS()
			defer host.Close()
			w, err := NewWazuh(WazuhConfig{URL: "https://indexer:9200", User: "u", Password: "p", CAFile: file}, Tools{})
			if err != nil {
				t.Fatal(err)
			}
			transport := w.Client.Transport.(*http.Transport)
			transport.Proxy = nil
			direct := (&net.Dialer{}).DialContext
			transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return direct(ctx, network, host.Listener.Addr().String())
			}
			res, err := w.Client.Get("https://indexer:9200/")
			if err == nil {
				res.Body.Close()
			}
			if (err == nil) != c.want {
				t.Errorf("accepted: %v (%v)", err == nil, err)
			}
		})
	}
}

// The exception for certificates without alternative names must not open what the authority has closed.
func TestCommonNameKeepsTheLimitsOfTheAuthority(t *testing.T) {
	now := time.Now()
	authority := func(name string, parent *x509.Certificate, key *ecdsa.PrivateKey, domains ...string) (*x509.Certificate, *ecdsa.PrivateKey) {
		return issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
			PermittedDNSDomains: domains, PermittedDNSDomainsCritical: len(domains) > 0}, parent, key)
	}
	root, rootKey := authority("root-ca", nil, nil)
	limited, limitedKey := authority("a department", root, rootKey, "department.example.org")
	roots := x509.NewCertPool()
	roots.AddCert(root)
	client := acceptCommonName(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}, "indexer.example.org")
	check := client.Transport.(*http.Transport).TLSClientConfig.VerifyConnection
	leaf := func(names []pkix.Extension, parent *x509.Certificate, key *ecdsa.PrivateKey) *x509.Certificate {
		own, _ := issue(t, &x509.Certificate{Subject: pkix.Name{CommonName: "indexer.example.org"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtraExtensions: names}, parent, key)
		return own
	}
	if err := check(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf(nil, root, rootKey)}}); err != nil {
		t.Errorf("only the common name: %v", err)
	}
	// A department may only make certificates for its own domain, and the name in question is another one.
	if check(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf(nil, limited, limitedKey), limited}}) == nil {
		t.Error("an authority that is limited to another domain can stand in for the indexer")
	}
	// A registered ID (or the account name of a person) is an alternative name too, although Go does not list it.
	other, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{0x2a, 0x03, 0x04}}})
	if err != nil {
		t.Fatal(err)
	}
	if check(tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf([]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: other}}, root, rootKey)}}) == nil {
		t.Error("a certificate with alternative names of another kind counts for its common name")
	}
}
