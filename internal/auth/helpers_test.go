package auth

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

const origin = "https://triage.example.org"

// memory is a store that keeps JSON text, like the database.
type memory struct {
	mu                       sync.Mutex
	sessions, users, tokens  map[string]string
	roles, signIns           map[string]string // by actor
	now                      func() time.Time
	sessionWrites, tokenUses int
	afterRead                func() // runs once, after the next account is read
}

func newMemory() *memory {
	return &memory{sessions: map[string]string{}, users: map[string]string{}, tokens: map[string]string{}, roles: map[string]string{}, signIns: map[string]string{}, now: time.Now}
}

func read[T any](m *memory, from map[string]string, key string, remove bool) (*T, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	text, ok := from[key]
	if !ok {
		return nil, nil
	}
	if remove {
		delete(from, key)
	}
	v := new(T)
	return v, json.Unmarshal([]byte(text), v)
}

func (m *memory) write(to map[string]string, key string, v any) error {
	text, err := json.Marshal(v)
	m.mu.Lock()
	defer m.mu.Unlock()
	to[key] = string(text)
	return err
}

func (m *memory) session(id string, remove bool) (json.RawMessage, error) {
	text, err := read[json.RawMessage](m, m.sessions, tokenHash(id), remove)
	if text == nil {
		return nil, err
	}
	return *text, err
}

func (m *memory) Session(_ context.Context, id string) (json.RawMessage, error) {
	return m.session(id, false)
}

func (m *memory) TakeSession(_ context.Context, id string) (json.RawMessage, error) {
	return m.session(id, true)
}

func (m *memory) SaveSession(_ context.Context, id string, s any, _ time.Duration) error {
	m.mu.Lock()
	m.sessionWrites++
	m.mu.Unlock()
	return m.write(m.sessions, tokenHash(id), s)
}

func (m *memory) ChangeSession(ctx context.Context, id string, s any, length time.Duration) (bool, error) {
	if old, _ := m.session(id, false); old == nil {
		return false, nil
	}
	return true, m.SaveSession(ctx, id, s, length)
}

func (m *memory) UseOnce(_ context.Context, what string, _ time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, used := m.sessions[tokenHash(what)]
	m.sessions[tokenHash(what)] = "{}"
	return !used, nil
}

func (m *memory) Users(context.Context) (all []Account, err error) {
	for name := range m.users {
		u, _ := read[Account](m, m.users, name, false)
		all = append(all, *u)
	}
	return
}

func (m *memory) User(_ context.Context, name string) (*Account, error) {
	u, err := read[Account](m, m.users, name, false)
	if then := m.afterRead; then != nil {
		m.afterRead = nil
		then()
	}
	return u, err
}

func (m *memory) SaveUser(_ context.Context, u Account) error {
	return m.write(m.users, u.Username, u)
}

func (m *memory) ChangeUser(_ context.Context, name string, change func(*Account) bool) (*Account, error) {
	for {
		m.mu.Lock()
		before, ok := m.users[name]
		m.mu.Unlock()
		u := &Account{}
		if json.Unmarshal([]byte(before), u); !ok || !change(u) {
			return nil, nil
		}
		text, _ := json.Marshal(u)
		m.mu.Lock()
		same := m.users[name] == before
		if same {
			m.users[name] = string(text)
		}
		m.mu.Unlock()
		if same {
			return u, nil
		}
	}
}

func (m *memory) Token(_ context.Context, hash string) (*Token, error) {
	t, err := read[Token](m, m.tokens, hash, false)
	if t != nil {
		t.Hash = hash
	}
	return t, err
}

func (m *memory) SignedInAs(_ context.Context, u *User, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.roles[u.Actor], m.signIns[u.Actor] = role, timestamp(m.now())
	return nil
}

func (m *memory) RoleOf(_ context.Context, actor string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.roles[actor], nil
}

func (m *memory) LastSignIn(_ context.Context, actor string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.signIns[actor], nil
}

func (m *memory) UseToken(ctx context.Context, hash, at string) error {
	m.tokenUses++
	t, err := m.Token(ctx, hash)
	if err != nil || t == nil {
		return err
	}
	t.Used = &at
	return m.write(m.tokens, hash, t)
}

func environment(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func with(values map[string]string, more ...string) map[string]string {
	out := maps.Clone(values)
	for i := 0; i < len(more); i += 2 {
		out[more[i]] = more[i+1]
	}
	return out
}

func start(t *testing.T, values map[string]string, db Store, client *http.Client) *Auth {
	t.Helper()
	c, err := ReadConfig(environment(values))
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(t.Context(), c, origin, db, client)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Cheap hashes keep the tests small; TestPasswords uses the real cost.
var realCost = costN

func TestMain(m *testing.M) {
	costN = 16
	m.Run()
}

func hashOf(t *testing.T, password string) string {
	t.Helper()
	hash, err := HashPassword(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func matches(password, stored string) bool {
	ok, err := VerifyPassword(context.Background(), password, stored)
	return ok && err == nil
}

var localOnly = map[string]string{"AUTH": "local", "ADMIN_USERNAME": "Admin", "ADMIN_PASSWORD": firstPassword}

const firstPassword = "first boss passphrase"

// browser keeps its cookie from one request to the next.
type browser struct {
	auth    *Auth
	cookie  string
	pending string // a sign-in on its way
	known   string // the cookie by which a browser is known
	address string
	header  map[string]string
	ctx     context.Context
}

type answer struct {
	*httptest.ResponseRecorder
	user *User
	err  error
}

// code is the status that the person gets.
func (a *answer) code() int {
	var e *Error
	if errors.As(a.err, &e) {
		return e.Status
	}
	return a.Code
}

func (a *answer) location() string { return a.Header().Get("Location") }

func (b *browser) do(method, path string, form url.Values) *answer {
	r := httptest.NewRequest(method, origin+path, strings.NewReader(form.Encode()))
	if b.ctx != nil {
		r = r.WithContext(b.ctx)
	}
	r.RemoteAddr = cmp.Or(b.address, "192.0.2.9") + ":1234"
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if b.cookie+b.known+b.pending != "" {
		r.Header.Set("Cookie", "other=1; "+cookieName+"="+b.cookie+"; "+browserCookie+"="+b.known+"; "+pendingCookie+"="+b.pending)
	}
	for k, v := range b.header {
		r.Header.Set(k, v)
	}
	out := &answer{ResponseRecorder: httptest.NewRecorder()}
	at, _, _ := strings.Cut(path, "?")
	data := strings.HasPrefix(at, "/api/")
	out.user, out.err = b.auth.Authenticate(out, r, Ask{Page: !data && !strings.HasPrefix(at, "//") && !slices.Contains([]string{"/login/sso", "/callback", "/logout"}, at), Data: data && method == "GET", Reports: method == "POST" && at == "/api/v1/reports"})
	for _, c := range out.Result().Cookies() {
		switch c.Name {
		case cookieName:
			b.cookie = c.Value
		case pendingCookie:
			b.pending = c.Value
		case browserCookie:
			b.known = c.Value
		}
	}
	return out
}

func (b *browser) get(path string) *answer { return b.do("GET", path, nil) }

func (b *browser) login(name, password string) *answer {
	return b.do("POST", "/login", url.Values{"username": {name}, "password": {password}})
}

// idp is a simulated OpenID provider. Codes work more than once here, so a test sees whether the app stops a second use.
type idp struct {
	t      *testing.T
	issuer string
	key    *rsa.PrivateKey
	client *http.Client // reaches only the simulated provider, whatever the name
	claims map[string]any
	sign   func(claims string) string
	extra  map[string]any // added to the description of the provider
	grants map[string]url.Values
	used   int // answered token requests
	mu     sync.Mutex
}

const secret = "s&cret +%"

func newIDP(t *testing.T, issuer string) *idp {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{t: t, issuer: issuer, key: key, claims: map[string]any{}, grants: map[string]url.Values{}}
	p.sign = func(claims string) string { return oidctest.SignIDToken(key, "k1", oidc.RS256, claims) }
	server := httptest.NewTLSServer(p)
	t.Cleanup(server.Close)
	p.client = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	return p
}

func (p *idp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock() // callbacks can come at the same time
	defer p.mu.Unlock()
	base := strings.TrimSuffix(p.issuer, "/")
	at := "https://" + r.Host + r.URL.Path
	switch at {
	case base + "/.well-known/openid-configuration":
		about := map[string]any{
			"issuer": p.issuer, "authorization_endpoint": base + "/auth", "token_endpoint": base + "/token", "jwks_uri": base + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256", "HS256", "none"},
		}
		maps.Copy(about, p.extra)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(about)
	case base + "/keys":
		keys := &oidctest.Server{PublicKeys: []oidctest.PublicKey{{PublicKey: p.key.Public(), KeyID: "k1", Algorithm: oidc.RS256}}}
		r.URL.Path = "/keys"
		keys.ServeHTTP(w, r)
	case base + "/token":
		p.token(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (p *idp) token(w http.ResponseWriter, r *http.Request) {
	asked := p.grants[r.PostFormValue("code")]
	sum := sha256.Sum256([]byte(r.PostFormValue("code_verifier")))
	if asked == nil || r.PostFormValue("client_id") != "flawforge" || r.PostFormValue("client_secret") != secret ||
		r.PostFormValue("redirect_uri") != asked.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != asked.Get("code_challenge") {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	p.used++
	now := time.Now().Unix()
	claims := map[string]any{"iss": p.issuer, "aud": "flawforge", "sub": "user-1", "iat": now, "exp": now + 1800, "nonce": asked.Get("nonce")}
	maps.Copy(claims, p.claims)
	maps.DeleteFunc(claims, func(_ string, v any) bool { return v == nil })
	text, _ := json.Marshal(claims)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": p.sign(string(text))})
}

// approve does what the provider does with the browser: it takes the address it was sent to and returns the callback.
func (p *idp) approve(location string) string {
	p.t.Helper()
	to, err := url.Parse(location)
	q := to.Query()
	if err != nil || !strings.HasPrefix(location, strings.TrimSuffix(p.issuer, "/")+"/auth?") || q.Get("code_challenge_method") != "S256" ||
		q.Get("response_type") != "code" || q.Get("client_id") != "flawforge" || q.Get("redirect_uri") != origin+"/callback" || len(q.Get("nonce")) != 43 || len(q.Get("state")) != 43 {
		p.t.Fatalf("not a sign-in request: %s", location)
	}
	code := random(8)
	p.grants[code] = q
	return "/callback?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

func (p *idp) env(more ...string) map[string]string {
	return with(map[string]string{"OIDC_ISSUER": p.issuer, "OIDC_CLIENT_ID": "flawforge", "OIDC_CLIENT_SECRET": secret}, more...)
}

// signIn goes through the whole flow and returns the answer to the callback.
func (p *idp) signIn(b *browser, claims map[string]any) *answer {
	p.t.Helper()
	p.claims = claims
	return b.get(p.approve(b.get("/").location()))
}

// unsigned is a token that says it needs no signature.
func unsigned(claims string) string {
	part := base64.RawURLEncoding.EncodeToString
	return part([]byte(`{"alg":"none"}`)) + "." + part([]byte(claims)) + "."
}
