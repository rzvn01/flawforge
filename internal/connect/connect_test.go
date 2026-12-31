package connect

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var plainKind = &Kind{ID: "plain", Title: "Plain", Scanner: "trivy", Every: time.Hour, Leaves: true, Schemes: []string{"https"}, OperatorSchemes: []string{"unix"},
	User: Field{Label: "User"}, Secret: Field{Label: "Password"}, Options: []Field{{ID: "projects", Label: "Projects", Type: "list"}, {ID: "size", Label: "Size", Type: "choice", Choices: []string{"small", "large"}}}}

func init() { Kinds = append(Kinds, plainKind) }

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newKey() string {
	raw := make([]byte, 32)
	rand.Read(raw)
	return base64.StdEncoding.EncodeToString(raw)
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "password")
	ok(t, os.WriteFile(file, []byte("from the file\r\n"), 0o600))
	env := func(name string) string {
		return map[string]string{"CONNECTION_A": "from the variable", "DATABASE_URL": "secret"}[name]
	}
	quoted, _ := json.Marshal(file)
	list, problems := Load([]byte(`[{"name":"A","kind":"plain","address":"a.example.org:8443","passwordEnv":"CONNECTION_A","projects":["x"],"minutes":30},
		{"name":"B","kind":"plain","address":"http://b.example.org","allowHTTP":true,"passwordFile":`+string(quoted)+`}]`), env)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	a, reason, _, _ := Use(list[0], nil, nil)
	b, _, _, _ := Use(list[1], nil, nil)
	if reason != nil || a.Address != "https://a.example.org:8443" || a.Every != 30*time.Minute || a.Items("projects")[0] != "x" {
		t.Errorf("%+v %v", a, reason)
	}
	for c, want := range map[*Config]string{a: "from the variable", b: "from the file"} {
		if got, err := c.Password.Read(); err != nil || got != want {
			t.Error(got, err)
		}
		if text := fmt.Sprintf("%v %+v %#v", c.Password, c.Password, c.Password); strings.Contains(text, "from") {
			t.Error("a password shows itself:", text)
		}
	}
	for text, want := range map[string]string{
		`{}`:                            "JSON list",
		`[{"name":"A","kind":"other"}]`: "kind must be one of",
		`[{"name":"A","kind":"plain"}]`: "address: is needed",
		`[{"name":"A","kind":"plain","address":"http://x"}]`:                                    "https://",
		`[{"name":"A","kind":"plain","address":"ftp://x"}]`:                                     "must begin with https://",
		`[{"name":"A","kind":"plain","address":"https://u:p@x"}]`:                               "must not contain a user name",
		`[{"name":"A","kind":"plain","address":"https://x?y=1"}]`:                               "must be a host",
		`[{"name":"A","kind":"plain","address":"x","password":"p"}]`:                            "cannot stand between",
		`[{"name":"A","kind":"plain","address":"x","passwordEnv":"DATABASE_URL"}]`:              "must begin with CONNECTION_",
		`[{"name":"A","kind":"plain","address":"x","passwordEnv":"CONNECTION_B"}]`:              "is empty",
		`[{"name":"A","kind":"plain","address":"x","minutes":1}]`:                               "from 5 to 1440",
		`[{"name":"A","kind":"plain","address":"x","adress":"y"}]`:                              "not known",
		`[{"name":"A","kind":"plain","address":"x","size":"huge"}]`:                             "must be one of: small, large",
		`[{"name":"A","kind":"plain","address":"x","projects":"y"}]`:                            "wrong type",
		`[{"name":"A","kind":"plain","address":"x"},{"name":"a","kind":"plain","address":"y"}]`: "used twice",
		`[{"name":"A","kind":"plain","address":"x","caFile":"/nothing"}]`:                       "caFile",
		`[{"name":"A","kind":"plain","address":"x","fingerprint":"12"}]`:                        "64 hex digits",
		`[{"name":"A","kind":"plain","address":"x","proxy":"socks5://y"}]`:                      "proxy",
		`[{"name":"A/B","kind":"plain","address":"x"}]`:                                         "name",
		`[{"name":"A","kind":"plain","address":"x"}] x`:                                         "after the end",
		`[{"name":"A","kind":"plain","address":"x","ca":"-----BEGIN CERTIFICATE-----"}]`:        "no certificate",
	} {
		if _, problems := Load([]byte(text), env); len(problems) == 0 || !strings.Contains(strings.Join(problems, "\n"), want) {
			t.Errorf("%s: %q", text, problems)
		}
	}
}

func TestKeys(t *testing.T) {
	for _, bad := range []string{"short", strings.Repeat("a", 64), strings.Repeat("ab", 32), base64.StdEncoding.EncodeToString([]byte("0123456789012345678901234567890123"))[:20]} {
		if _, err := NewKeys(bad, ""); err == nil {
			t.Error("accepted:", bad)
		}
	}
	first, second := newKey(), newKey()
	raw, _ := base64.StdEncoding.DecodeString(second)
	one, err := NewKeys(first, "")
	ok(t, err)
	two, err := NewKeys(hex.EncodeToString(raw), first)
	ok(t, err)
	last, err := NewKeys(second, "")
	ok(t, err)
	locked, err := one.Seal("the secret", "x")
	ok(t, err)
	if strings.Contains(locked, "secret") {
		t.Error(locked)
	}
	if text, old, err := two.Open(locked, "x"); text != "the secret" || !old || err != nil {
		t.Error(text, old, err)
	}
	for _, c := range []struct {
		keys        *Keys
		text, bound string
	}{{one, locked, "y"}, {last, locked, "x"}, {&Keys{}, locked, "x"}, {nil, locked, "x"}, {one, locked[:len(locked)-8] + "AAAAAAA=", "x"}, {one, "v1:", "x"}, {one, "", "x"}} {
		if text, _, err := c.keys.Open(c.text, c.bound); err == nil {
			t.Error("opened:", text)
		}
	}
	again, err := one.Seal("the secret", "x")
	if ok(t, err); again == locked {
		t.Error("the same twice")
	}
}

// The password of the configuration goes only where the configuration says, and one that was typed only where it was
// typed for, whatever changes afterwards on either side.
func TestWhereSecretsGo(t *testing.T) {
	keys, err := NewKeys(newKey(), "")
	ok(t, err)
	entryAt := func(address, more string) *Entry {
		list, problems := Load([]byte(`[{"name":"A","kind":"plain","passwordEnv":"CONNECTION_A","address":"`+address+`"`+more+`}]`), func(string) string { return "of the configuration" })
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		return list[0]
	}
	set := func(pairs ...string) *Saved {
		s := &Saved{ID: "A", Config: "A", Kind: "plain", Values: Values{}}
		for i := 0; i < len(pairs); i += 2 {
			s.Values[pairs[i]] = json.RawMessage(pairs[i+1])
		}
		return s
	}
	secret := func(e *Entry, s *Saved) string {
		c, reason, _, wrong := Use(e, s, keys)
		if len(wrong) > 0 {
			t.Fatal(wrong)
		}
		text, _ := c.Password.Read()
		if (reason != nil) != (text == "") {
			t.Errorf("reason %v with %q", reason, text)
		}
		return text
	}
	e := entryAt("https://a.example.org", "")
	want := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q instead of %q", what, got, want)
		}
	}
	want("nothing changed", secret(e, nil), "of the configuration")
	want("another interval", secret(e, set("minutes", "30", "username", `"other"`, "paused", "true")), "of the configuration")
	_, authority := certificate(t)
	quoted, _ := json.Marshal(authority)
	for _, change := range [][]string{{"address", `"https://evil.example.org"`}, {"address", `"https://a.example.org:444"`}, {"address", `"https://a.example.org/x"`}, {"ca", string(quoted)}, {"fingerprint", `"` + strings.Repeat("ab", 32) + `"`}, {"direct", "true"}} {
		want("changed "+change[0], secret(e, set(change...)), "")
		own := set(change...)
		ok(t, own.Seal(e, "typed", keys))
		want("own password for "+change[0], secret(e, own), "typed")
		moved := *own
		moved.Values = Values{"address": json.RawMessage(`"https://other.example.org"`)}
		want("moved after "+change[0], secret(e, &moved), "")
		moved.Target = Target(e, &moved) // as somebody with the database could write it
		want("moved in the database after "+change[0], secret(e, &moved), "")
		other := *own
		other.ID = "B"
		want("given to another connection", secret(e, &other), "")
	}
	typed := set("minutes", "30")
	ok(t, typed.Seal(e, "typed", keys))
	want("typed for the same address", secret(e, typed), "typed")
	want("the configuration moved", secret(entryAt("https://b.example.org", ""), typed), "")
	want("the configuration trusts another one", secret(entryAt("https://a.example.org", `,"fingerprint":"`+strings.Repeat("cd", 32)+`"`), typed), "")
	want("the configuration has another interval", secret(entryAt("https://a.example.org", `,"minutes":60`), typed), "typed")

	// What the page cannot set.
	for _, x := range [][]string{{"address", `"http://a.example.org"`}, {"address", `"unix:///run/x"`}} {
		if _, reason, _, wrong := Use(entryAt("http://c.example.org", `,"allowHTTP":true`), set(x...), keys); len(wrong) == 0 || reason == nil {
			t.Errorf("%v is accepted", x)
		}
	}
	c, _, _, _ := Use(e, set("passwordFile", `"/etc/passwd"`, "allowHTTP", "true", "proxy", `"http://evil"`), keys)
	if text, _ := c.Password.Read(); text != "of the configuration" || c.proxy != "" {
		t.Error("the page can set what only the operator may")
	}
}

func certificate(t *testing.T) (*httptest.Server, string) {
	s := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(s.Close)
	return s, pemText(s)
}

func pemText(s *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
}

func TestGuard(t *testing.T) {
	g := &Guard{}
	for _, ip := range []string{"127.0.0.1", "127.8.8.8", "::1", "::ffff:127.0.0.1", "0.0.0.0", "::", "169.254.169.254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "::127.0.0.1", "fe80::1", "fd00:ec2::254", "100.100.100.200", "168.63.129.16", "224.0.0.1", "ff02::1", "255.255.255.255", "192.0.0.192"} {
		if g.check("x", netip.MustParseAddr(ip)) == nil {
			t.Error("allowed:", ip)
		}
	}
	for _, ip := range []string{"10.1.2.3", "192.168.1.1", "172.16.0.9", "100.64.0.1", "fd12::1", "8.8.8.8", "2001:db8::1"} {
		if err := g.check("x", netip.MustParseAddr(ip)); err != nil {
			t.Error(ip, err)
		}
	}
	allow, err := ParseAllow("scanner.example.org, *.lab.example.org,10.20.0.0/16, 10.9.9.9")
	ok(t, err)
	g.Allow = allow
	for name, may := range map[string]bool{"scanner.example.org 10.0.0.1": true, "SCANNER.example.org. 10.0.0.1": true, "a.lab.example.org 10.0.0.1": true, "lab.example.org 10.0.0.1": false, "x 10.20.3.4": true, "x 10.21.3.4": false, "x 10.9.9.9": true,
		"scanner.example.org 127.0.0.1": false, "evilscanner.example.org 10.0.0.1": false} {
		host, ip, _ := strings.Cut(name, " ")
		if err := g.check(host, netip.MustParseAddr(ip)); (err == nil) != may {
			t.Error(name, err)
		}
	}
	for _, bad := range []string{"https://x", "a*b", "10.0.0.0/99"} {
		if _, err := ParseAllow(bad); err == nil {
			t.Error("accepted:", bad)
		}
	}
	// In real connections, by address, by a name that leads back here, and through a proxy.
	s, ca := certificate(t)
	u, _ := url.Parse(s.URL)
	proxied := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { proxied = true; w.WriteHeader(502) }))
	defer proxy.Close()
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]"} {
		for _, through := range []string{"none", proxy.URL} {
			c := &Config{Address: "https://" + host + ":" + u.Port(), ca: ca, proxy: through, typed: true}
			tools, err := NewTools(c, nil, Allow{})
			ok(t, err)
			w, err := tools.Web(c.Address)
			ok(t, err)
			err = w.Get(t.Context(), "/", nil, nil, 10, func(io.Reader) error { return nil })
			if !errors.Is(err, errForbidden) {
				t.Errorf("%s through %s: %v", host, through, err)
			}
		}
	}
	if proxied {
		t.Error("the proxy was asked")
	}
}

func TestWeb(t *testing.T) {
	var asked []string
	busy := 2
	mux := http.NewServeMux()
	s := httptest.NewTLSServer(mux)
	defer s.Close()
	mux.HandleFunc("/base/ok", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "fine "+r.Header.Get("Authorization")) })
	mux.HandleFunc("/base/busy", func(w http.ResponseWriter, r *http.Request) {
		if busy--; busy >= 0 {
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			return
		}
		io.WriteString(w, "fine")
	})
	mux.HandleFunc("/base/post", func(w http.ResponseWriter, r *http.Request) {
		if busy--; busy >= 0 {
			w.WriteHeader(503)
			return
		}
		body, _ := io.ReadAll(r.Body)
		fmt.Fprint(w, r.Method, " ", r.URL.RawQuery, " ", r.Header.Get("Content-Type"), " ", string(body), " ", r.Header.Get("Authorization"))
	})
	mux.HandleFunc("/base/away", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/base/other", 302) })
	mux.HandleFunc("/base/other", func(w http.ResponseWriter, r *http.Request) { asked = append(asked, "other") })
	mux.HandleFunc("/base/large", func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, 5000)) })
	mux.HandleFunc("/base/cut", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5000")
		w.Write(make([]byte, 100))
		panic(http.ErrAbortHandler)
	})
	for _, status := range []int{400, 401, 403, 404, 418, 500, 503} {
		mux.HandleFunc(fmt.Sprint("/base/", status), func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); io.WriteString(w, "INNER TEXT") })
	}
	mux.HandleFunc("/base/blocked", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) })

	pin := &Config{Address: s.URL + "/base/", proxy: "none", caFile: filepath.Join(t.TempDir(), "ca.pem")}
	ok(t, os.WriteFile(pin.caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600))
	client := func(c *Config) *Web {
		tools, err := NewTools(c, nil, Allow{})
		ok(t, err)
		w, err := tools.Web(c.Address)
		ok(t, err)
		w.Sign = func(r *http.Request) error { r.Header.Set("Authorization", "Bearer x"); return nil }
		w.pause = func(_ context.Context, d time.Duration) error { asked = append(asked, d.String()); return nil }
		return w
	}
	w := client(pin)
	get := func(path string) (string, error) {
		var out []byte
		err := w.Get(t.Context(), path, nil, nil, 1000, func(r io.Reader) (err error) { out, err = io.ReadAll(r); return err })
		return string(out), err
	}
	if text, err := get("/ok"); text != "fine Bearer x" || err != nil {
		t.Error(text, err)
	}
	busy = 1
	err := w.Post(t.Context(), "/post", url.Values{"q": {"1"}}, map[string]int{"a": 1}, 100, func(r io.Reader) error {
		text, err := io.ReadAll(r)
		if string(text) != `POST q=1 application/json {"a":1} Bearer x` {
			t.Errorf("%s", text)
		}
		return err
	})
	if err != nil || len(asked) != 1 {
		t.Error(err, asked)
	}
	busy, asked = 2, nil
	if text, err := get("/busy"); text != "fine" || err != nil || fmt.Sprint(asked) != "[7s 7s]" {
		t.Error(text, err, asked)
	}
	asked = nil
	for path, want := range map[string]string{"/away": "does not follow", "/large": "larger than", "/cut": "broke off", "/400": "status 400", "/401": "refused (401)", "/403": "may not read", "/404": "nothing at this address", "/418": "418", "/500": "problem of its own", "/503": "problem of its own", "/blocked": "in front of"} {
		_, err := get(path)
		p := new(Problem)
		if !errors.As(err, &p) || !strings.Contains(p.Text, want) || strings.Contains(err.Error()+p.Do, "INNER") {
			t.Errorf("%s: %v", path, err)
		}
	}
	if strings.Contains(fmt.Sprint(asked), "other") {
		t.Error("a redirect was followed")
	}
	// Certificates, and servers that are not there.
	other := &Config{Address: s.URL, proxy: "none"}
	w = client(other)
	if _, err := get("/"); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Error(err)
	}
	other.fingerprint = strings.Repeat("ab", 32)
	w = client(other)
	if _, err := get("/"); err == nil || !strings.Contains(err.Error(), "not the expected one") {
		t.Error(err)
	}
	wrongName := *pin
	wrongName.Address = strings.Replace(s.URL, "127.0.0.1", "localhost", 1)
	w = client(&wrongName)
	if _, err := get("/"); err == nil || !strings.Contains(err.Error(), "made for another name") {
		t.Error(err)
	}
	s.Close()
	w = client(pin)
	if _, err := get("/"); err == nil || !strings.Contains(err.Error(), "refuses the connection") {
		t.Error(err)
	}
}

// The times of a source end in the database, which has no year 10000.
func TestDatesOfASource(t *testing.T) {
	late := time.Date(9999, 12, 31, 23, 30, 0, 0, time.FixedZone("", -3600))
	good := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	p := &plan{parts: []piece{{&Known{Unit: Unit{Built: late, Pushed: good}}, &Cover{Build: "b"}}}}
	if built, pushed := p.dates("b"); !built.IsZero() || !pushed.Equal(good) {
		t.Error(built, pushed)
	}
	for _, text := range []string{"9223372036854775807", "300000000000000", `"9999-12-31T23:30:00-01:00"`} {
		var m moment
		if err := m.UnmarshalJSON([]byte(text)); err != nil || !m.IsZero() {
			t.Error(text, m, err)
		}
	}
}
