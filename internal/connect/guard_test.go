package connect

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func typedAt(address string) (*Config, []Wrong) {
	return build(plainKind, Values{fieldName: json.RawMessage(`"A"`), fieldAddress: json.RawMessage(fmt.Sprintf("%q", address))}, map[string]bool{fieldAddress: true})
}

// Every way to write an address of this server ends at the guard or before it, never at the server.
func TestGuardKnowsAllForms(t *testing.T) {
	reached, proxied := "", ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { reached = r.Host }))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied = r.Host; w.WriteHeader(502) }))
	defer proxy.Close()
	for _, host := range []string{"127.0.0.1", "127.0.0.1.", "１２７.0.0.1", "127。0。0。1", "127．0．0．1", "ＬＯＣＡＬＨＯＳＴ", "localhost", "localhost.", "a.localhost", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::1]", "0.0.0.0", "0", "127.1", "2130706433", "0x7f000001", "0x7f.1", "0177.0.0.1", "017700000001", "127.0.0.0x1", "169.254.169.254."} {
		for _, through := range []string{"", "none", proxy.URL} {
			reached, proxied = "", ""
			c, wrong := typedAt("https://" + host + ":" + u.Port())
			if len(wrong) > 0 {
				continue
			}
			c.ca, c.proxy = pemText(s), through
			tools, err := NewTools(c, nil, Allow{})
			ok(t, err)
			w, err := tools.Web(c.Address)
			ok(t, err)
			err = w.Get(t.Context(), "/", nil, nil, 10, func(io.Reader) error { return nil })
			if err == nil || reached != "" || proxied != "" {
				t.Errorf("%s through %q: %v, reached %q, the proxy was asked for %q", host, through, err, reached, proxied)
			}
		}
	}
}

func TestAddressHasOneForm(t *testing.T) {
	for address, want := range map[string]string{
		"https://Müller.example:8443/x": "https://xn--mller-kva.example:8443/x",
		"https://１０.1.2.3":              "https://10.1.2.3",
		"scanner.example.org":           "https://scanner.example.org",
		"https://[fd12::1]:8443":        "https://[fd12::1]:8443",
	} {
		if c, wrong := typedAt(address); len(wrong) > 0 || c.Address != want {
			t.Error(address, wrong, c.Address)
		}
	}
	for _, address := range []string{"https://127.1", "https://2130706433", "https://0x7f.1", "https://169.254.169.254.", "https://a.example／.b.example", "https://a.example＠b.example", "https://a.example：80"} {
		if c, wrong := typedAt(address); len(wrong) == 0 {
			t.Error("accepted:", address, c.Address)
		}
	}
	allow, err := ParseAllow("müller.example, *.größe.example")
	ok(t, err)
	for _, name := range []string{"xn--mller-kva.example", "a.xn--gre-6ka8i.example."} {
		if !allow.host(name) {
			t.Error("not allowed:", name)
		}
	}
}

// Only the proxy is dialled without a look at its address, also when the source has another name for the transport.
func TestProxyIsTheOnlyWayAround(t *testing.T) {
	s, ca := certificate(t)
	u, _ := url.Parse(s.URL)
	t.Setenv("NO_PROXY", "*")
	c := &Config{Address: "https://１２７.0.0.1:" + u.Port(), ca: ca, typed: true} // as if the address had not been brought into one form
	tools, err := NewTools(c, nil, Allow{})
	ok(t, err)
	w, err := tools.Web(c.Address)
	ok(t, err)
	if err := w.Get(t.Context(), "/", nil, nil, 10, func(io.Reader) error { return nil }); !errors.Is(err, errForbidden) {
		t.Error(err)
	}
	// The own proxy may be on this server.
	asked := ""
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked = r.Host; w.WriteHeader(502) }))
	defer proxy.Close()
	c = &Config{Address: "https://192.0.2.7", proxy: proxy.URL, typed: true}
	tools, err = NewTools(c, nil, Allow{})
	ok(t, err)
	w, err = tools.Web(c.Address)
	ok(t, err)
	if w.Get(t.Context(), "/", nil, nil, 10, func(io.Reader) error { return nil }); asked != "192.0.2.7:443" {
		t.Error("the proxy was asked for", asked)
	}
}

// A name with several addresses: the one that is dialled counts, and through a proxy all of them.
func TestGuardWithSeveralAddresses(t *testing.T) {
	g := &Guard{}
	bad := 0
	for _, ip := range []string{"10.1.2.3", "127.0.0.1", "169.254.169.254"} {
		if g.check("two.example.org", netip.MustParseAddr(ip)) != nil {
			bad++
		}
	}
	if bad != 2 {
		t.Error(bad)
	}
	if err := g.throughProxy(t.Context(), "localhost"); !errors.Is(err, errForbidden) {
		t.Error(err)
	}
}

func TestCertificateNamesAreHosts(t *testing.T) {
	names := []string{"a.example.org", "Call 555 now", strings.Repeat("x", 300), "*.b.example.org", "c.example.org", "d.example.org"}
	if got := someNames(names); got != "a.example.org, *.b.example.org, c.example.org" {
		t.Error(got)
	}
}

func TestAdviceForEveryError(t *testing.T) {
	for _, err := range []error{errors.New("strange"), &net.OpError{Op: "dial", Err: errors.New("x")}, syscall.ECONNREFUSED, syscall.EPERM, context.DeadlineExceeded, io.EOF, x509.UnknownAuthorityError{}} {
		p := new(Problem)
		if !errors.As(Explain(err, "scanner.example.org:9390"), &p) || p.Do == "" {
			t.Errorf("%v: %+v", err, p)
		}
		if page := OnThePage(p.Do); strings.Contains(page, "caFile") {
			t.Error(page)
		}
	}
	refused := new(Problem)
	if errors.As(Explain(&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EPERM)}, "x"), &refused); !strings.Contains(refused.Do, "network policy") {
		t.Error(refused)
	}
	p := new(Problem)
	errors.As(Explain(x509.UnknownAuthorityError{}, "x"), &p)
	if got := OnThePage(p.Do); got != `Under More, fill in "Own CA" or "Fingerprint of the certificate".` {
		t.Error(got)
	}
}
