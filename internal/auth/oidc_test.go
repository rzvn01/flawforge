package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/coreos/go-oidc/v3/oidc/oidctest"
)

const tenant = "6f2c1c1e-0000-4000-8000-000000000001"

type claims = map[string]any

func entra(t *testing.T) *idp {
	return newIDP(t, "https://login.microsoftonline.com/"+tenant+"/v2.0")
}

func entraEnv(more ...string) map[string]string {
	return with(map[string]string{"ENTRA_TENANT": tenant, "ENTRA_CLIENT": "flawforge", "ENTRA_SECRET": secret}, more...)
}

func TestRolesFromSharedRegistration(t *testing.T) {
	p := entra(t)
	sharedEnv := entraEnv("ROLES_READER", "Shared.App.Users", "ROLES_ANALYST", "Shared.App.Admins", "ROLES_ADMIN", "FlawForge.Admin")
	for _, c := range []struct {
		env         map[string]string
		role        string
		code        int
		edit, admin bool
	}{
		{sharedEnv, "Shared.App.Users", 302, false, false},
		{sharedEnv, "Shared.App.Admins", 302, true, false},
		{sharedEnv, "FlawForge.Admin", 302, true, true},
		{sharedEnv, "Triage.Analyst", 403, false, false},
		{sharedEnv, "", 403, false, false},
		{entraEnv(), "Triage.Analyst", 302, true, false},
	} {
		b := &browser{auth: start(t, c.env, newMemory(), p.client)}
		got := p.signIn(b, claims{"tid": tenant, "oid": "user-7", "name": "Kim", "roles": []string{c.role}})
		if got.code() != c.code {
			t.Fatalf("%q: %d", c.role, got.code())
		}
		if c.code != 302 {
			if !strings.Contains(got.Body.String(), "has no FlawForge role") || b.get("/api/summary").code() != 401 {
				t.Errorf("%q: signed in without a role", c.role)
			}
			continue
		}
		u := b.get("/api/summary").user
		if u.Edit != c.edit || u.Admin != c.admin || u.Actor != "user-7" || u.Name != "Kim" {
			t.Errorf("%q: %+v", c.role, u)
		}
	}
}

func TestEntraTenant(t *testing.T) {
	p := entra(t)
	b := &browser{auth: start(t, entraEnv("ENTRA_TENANT", strings.ToUpper(tenant)), newMemory(), p.client)}
	for _, tid := range []any{"6f2c1c1e-0000-4000-8000-000000000002", nil, 7} {
		if got := p.signIn(b, claims{"tid": tid, "oid": "x", "roles": []string{"Triage.Analyst"}}); got.code() != 403 {
			t.Errorf("tenant %v: %d", tid, got.code())
		}
	}
	if got := p.signIn(b, claims{"tid": tenant, "roles": []string{"Triage.Analyst"}}); got.code() != 403 {
		t.Error("signed in without an object ID")
	}
	if got := p.signIn(b, claims{"tid": tenant, "oid": "x", "roles": []string{"Triage.Analyst"}}); got.code() != 302 {
		t.Error("a tenant ID in capitals does not work")
	}
}

func TestGroups(t *testing.T) {
	p := entra(t)
	b := &browser{auth: start(t, entraEnv(), newMemory(), p.client)}
	groups := []any{"sg-security-team", strings.Repeat("x", 300), 7}
	for range 250 {
		groups = append(groups, "g"+random(4))
	}
	p.signIn(b, claims{"tid": tenant, "oid": "x", "roles": []string{"Triage.Reader"}, "groups": groups})
	u := b.get("/api/summary").user
	if u.Groups[0] != "sg-security-team" || len(u.Groups) != 200 || u.GroupsOverage || slices.ContainsFunc(u.Groups, func(g string) bool { return len(g) > 256 }) {
		t.Errorf("%d groups, overage %v", len(u.Groups), u.GroupsOverage)
	}
	b.cookie = ""
	p.signIn(b, claims{"tid": tenant, "oid": "x", "roles": []string{"Triage.Reader"},
		"_claim_names": claims{"groups": "src1"}, "_claim_sources": claims{"src1": claims{"endpoint": "https://graph.example/x"}}})
	if u := b.get("/api/summary").user; u.Groups == nil || len(u.Groups) != 0 || !u.GroupsOverage {
		t.Errorf("overage: %+v", u)
	}
}

func TestAnyProvider(t *testing.T) {
	p := newIDP(t, "https://sso.example.org/realms/sec")
	env := p.env("OIDC_ROLES_CLAIM", "realm_access.roles", "ROLES_ANALYST", "triage-analyst")
	b := &browser{auth: start(t, env, newMemory(), p.client)}
	p.signIn(b, claims{"sub": "kc-42", "name": "Kim", "realm_access": claims{"roles": []string{"triage-analyst"}}})
	if u := b.get("/api/summary").user; u == nil || u.Actor != "kc-42" || !u.Edit || u.Admin || u.Name != "Kim" {
		t.Errorf("%+v", u)
	}
	b.cookie = ""
	for _, access := range []any{claims{"roles": []string{}}, "triage-analyst", nil} {
		if got := p.signIn(b, claims{"realm_access": access}); got.code() != 403 {
			t.Errorf("roles %v: %d", access, got.code())
		}
	}
	b = &browser{auth: start(t, with(env, "OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	p.signIn(b, claims{"email": "kim@example.org"})
	if u := b.get("/api/summary").user; u == nil || u.Edit || u.Admin || u.Name != "kim" {
		t.Errorf("default role: %+v", u)
	}
}

// Everybody gets the name of a person, and only administrators the mail address. So an account without a name of its own is
// known by the part before the @, also when the provider or an administrator repeats the address as the name.
func TestAMailAddressIsNoName(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	for _, c := range []struct {
		claims claims
		name   string
	}{
		{claims{"preferred_username": "kim@example.org", "email": "kim.kay@example.org"}, "kim"},
		{claims{"email": "kim@example.org"}, "kim"},
		{claims{"upn": "kim@example.org"}, "kim"},
		{claims{"name": "kim@example.org", "email": "kim@example.org"}, "kim"},
		{claims{"name": " Kim@Example.org ", "preferred_username": "k7", "upn": "kim@example.org"}, "Kim"},
		{claims{"name": "Kim", "preferred_username": "kim@example.org"}, "Kim"},
		{claims{"name": "Kim Kay", "preferred_username": "kim"}, "Kim Kay"},
		{claims{"preferred_username": "kim"}, "kim"},
		{claims{"preferred_username": "@kim"}, "@kim"},
		{claims{}, "Analyst"},
	} {
		b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
		p.signIn(b, c.claims)
		if u := b.get("/api/summary").user; u == nil || u.Name != c.name {
			t.Errorf("%v: %+v", c.claims, u)
		}
	}
	// Administrators get the address with the username, so the server hears all of it.
	a := start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)
	var told *User
	a.SignedIn = func(_ context.Context, u *User, _ string) { told = u }
	p.signIn(&browser{auth: a}, claims{"preferred_username": "kim@example.org", "email": "kim.kay@example.org"})
	if told == nil || told.Name != "kim" || told.SignsInAs != "kim@example.org" || told.Mail != "kim.kay@example.org" {
		t.Errorf("the server hears %+v", told)
	}

	// An account of FlawForge can have a mail address as its username.
	db := newMemory()
	b := &browser{auth: start(t, with(localOnly, "ADMIN_USERNAME", "Root@Example.org"), db, nil)}
	if name := account(db, "root@example.org").Name; name != "root" {
		t.Errorf("the first administrator is called %q", name)
	}
	b.login("root@example.org", firstPassword)
	for _, c := range [][2]string{{"", "root"}, {"Root@Example.org", "Root"}, {"root@example.org", "root"}, {"Rita Root", "Rita Root"}} {
		change(db, "root@example.org", func(u *Account) { u.Name = c[0] })
		if u := b.get("/api/summary").user; u == nil || u.Name != c[1] || u.Username != "root@example.org" || u.Actor != "local:root@example.org" {
			t.Errorf("an account with the name %q: %+v", c[0], u)
		}
	}
}

func TestDiscovery(t *testing.T) {
	p := newIDP(t, "https://id.example.org/")
	for _, issuer := range []string{"https://id.example.org", "https://id.example.org/", "https://id.example.org/.well-known/openid-configuration"} {
		start(t, p.env("OIDC_ISSUER", issuer), newMemory(), p.client)
	}
	refused := func(why string) {
		t.Helper()
		c, _ := ReadConfig(environment(p.env()))
		if _, err := New(t.Context(), c, origin, newMemory(), p.client); err == nil {
			t.Error(why)
		}
	}
	p.extra = claims{"issuer": "https://other.example.org"}
	refused("another issuer in the description")
	p.extra = claims{"token_endpoint": "http://id.example.org/token"}
	refused("a token address without HTTPS")
	c, _ := ReadConfig(environment(p.env()))
	for _, bad := range []string{"http://triage.example.org", "https://triage.example.org/", "https://triage.example.org:443", "https://Triage.example.org", "https://", ""} {
		if _, err := New(t.Context(), c, bad, newMemory(), p.client); err == nil {
			t.Errorf("origin %q", bad)
		}
	}
}

// Every token here differs from a good one in one thing.
func TestTokenIsRefused(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	good := p.sign
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now().Unix()
	cases := map[string]struct {
		claims claims
		sign   func(string) string
	}{
		"wrong nonce":              {claims: claims{"nonce": "another"}},
		"no nonce":                 {claims: claims{"nonce": nil}},
		"wrong audience":           {claims: claims{"aud": "another-app"}},
		"more audiences":           {claims: claims{"aud": []string{"flawforge", "another-app"}}},
		"issued to another client": {claims: claims{"aud": []string{"flawforge", "another-app"}, "azp": "another-app"}},
		"wrong issuer":             {claims: claims{"iss": "https://evil.example"}},
		"expired":                  {claims: claims{"exp": now - 60}},
		"no expiry":                {claims: claims{"exp": nil}},
		"no time of issue":         {claims: claims{"iat": nil}},
		"no subject":               {claims: claims{"sub": nil}},
		"not valid yet":            {claims: claims{"nbf": now + 120}},
		"unsigned":                 {sign: unsigned},
		"signed by another key":    {sign: func(c string) string { return oidctest.SignIDToken(other, "k1", oidc.RS256, c) }},
		"signed by the secret":     {sign: func(c string) string { return hs256(c, secret) }},
		"changed after signing":    {sign: func(c string) string { return swapPayload(good(c), strings.Replace(c, "user-1", "user-2", 1)) }},
		"not a token":              {sign: func(string) string { return "" }},
	}
	for name, c := range cases {
		b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "admin"), newMemory(), p.client)}
		if p.sign = good; c.sign != nil {
			p.sign = c.sign
		}
		used := p.used
		got := p.signIn(b, c.claims)
		if got.code() != 401 || !strings.Contains(got.Body.String(), "Sign-in was cancelled or failed. Try again.") || b.cookie != "" {
			t.Errorf("%s: %d", name, got.code())
		}
		if p.used != used+1 {
			t.Errorf("%s: the provider gave no token, so nothing was tested", name)
		}
		if b.get("/api/summary").user != nil {
			t.Errorf("%s: signed in", name)
		}
	}
	p.sign = good
	b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "admin"), newMemory(), p.client)}
	if got := p.signIn(b, claims{"aud": []string{"flawforge", "api"}, "azp": "flawforge"}); got.code() != 302 {
		t.Errorf("a good token: %d", got.code())
	}
}

func TestCallbackIsRefused(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	for name, change := range map[string]func(string) string{
		"no state":         func(to string) string { return to[:strings.Index(to, "&state=")] },
		"wrong state":      func(to string) string { return to + "x" },
		"state twice":      func(to string) string { return to + "&state=x" },
		"code twice":       func(to string) string { return to + "&code=x" },
		"error":            func(to string) string { return to + "&error=access_denied" },
		"token in address": func(to string) string { return to + "&id_token=x" },
		"another provider": func(to string) string { return to + "&iss=https%3A%2F%2Fevil.example" },
		"unknown code":     func(to string) string { return strings.Replace(to, "code=", "code=x", 1) },
	} {
		used := p.used
		got := b.get(change(p.approve(b.get("/login/sso").location())))
		if got.code() != 401 || b.get("/api/summary").user != nil || p.used != used {
			t.Errorf("%s: %d", name, got.code())
		}
	}
	// A provider that promises to name itself must do it.
	p.extra = claims{"authorization_response_iss_parameter_supported": true}
	b = &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	if got := b.get(p.approve(b.get("/").location())); got.code() != 401 {
		t.Errorf("answer without issuer: %d", got.code())
	}
	if got := b.get(p.approve(b.get("/").location()) + "&iss=https%3A%2F%2Fid.example.org"); got.code() != 302 {
		t.Errorf("answer with issuer: %d", got.code())
	}
}

func TestReplicasShareSignIn(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	env := p.env("OIDC_DEFAULT_ROLE", "analyst")
	one, two := start(t, env, db, p.client), start(t, env, db, p.client)
	b := &browser{auth: one}
	callback := p.approve(b.get("/").location())
	state := b.pending
	if len(db.sessions) != 0 {
		t.Error("a sign-in that nobody finished is in the database")
	}
	b.auth = two
	if got := b.get(callback); got.code() != 302 || got.location() != "/" {
		t.Fatalf("callback on another replica: %d", got.code())
	}
	signedIn := b.cookie
	b.auth = one
	if u := b.get("/api/summary").user; u == nil || !u.Edit {
		t.Fatal("the session is not shared")
	}
	// The same callback again signs nobody in, although this provider would accept the code.
	for _, a := range []*Auth{one, two} {
		again := &browser{auth: a, pending: state}
		if got := again.get(callback); got.code() != 401 || again.cookie != "" {
			t.Errorf("a used callback: %d", got.code())
		}
	}
	// Nor does it end the session of somebody who goes back in the browser.
	if got := b.get(callback); got.location() != "/" || b.cookie != signedIn {
		t.Error("the back button ends the session")
	}
	b.auth = two
	got := b.do("POST", "/logout", nil)
	if got.code() != 303 || b.cookie != "" {
		t.Errorf("sign-out: %d", got.code())
	}
	if got = b.get(got.location()); got.code() != 200 || !strings.Contains(got.Body.String(), "/login/sso") {
		t.Errorf("after the sign-out: %d, not the sign-in page", got.code())
	}
	stolen := &browser{auth: one, cookie: signedIn}
	if stolen.get("/api/summary").code() != 401 {
		t.Error("the session works after the sign-out")
	}
}

func TestParallelCallbacks(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	env := p.env("OIDC_DEFAULT_ROLE", "reader")
	replicas := []*Auth{start(t, env, db, p.client), start(t, env, db, p.client)}
	b := &browser{auth: replicas[0]}
	callback := p.approve(b.get("/").location())
	var in atomic.Int32
	var all sync.WaitGroup
	for i := range 20 {
		all.Go(func() {
			same := &browser{auth: replicas[i%2], pending: b.pending}
			if same.get(callback).code() == 302 {
				in.Add(1)
			}
		})
	}
	if all.Wait(); in.Load() != 1 {
		t.Errorf("one callback signed in %d times", in.Load())
	}
}

func TestSessionFixation(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	a := start(t, with(p.env("OIDC_DEFAULT_ROLE", "reader"), "AUTH", "oidc,local", "ADMIN_USERNAME", "admin", "ADMIN_PASSWORD", firstPassword), db, p.client)
	planted := random(32)
	for name, signIn := range map[string]func(*browser) *answer{
		"provider": func(b *browser) *answer { return b.get(p.approve(b.get("/login/sso").location())) },
		"local":    func(b *browser) *answer { return b.login("admin", firstPassword) },
	} {
		b := &browser{auth: a, cookie: planted}
		if got := signIn(b); got.code() != 302 || b.cookie == planted || len(b.cookie) != 43 {
			t.Errorf("%s: the session ID stays the same", name)
		}
		if (&browser{auth: a, cookie: planted}).get("/api/summary").user != nil {
			t.Errorf("%s: the planted ID is signed in", name)
		}
	}
	// Somebody else's callback in this browser: the state does not belong to it.
	attacker, victim := &browser{auth: a}, &browser{auth: a}
	callback := p.approve(attacker.get("/login/sso").location())
	victim.get("/login/sso")
	for range 2 {
		if victim.get(callback).code() != 401 {
			t.Error("signed in with the callback of another browser")
		}
		victim.pending = ""
	}
	for id := range db.sessions {
		if id == attacker.cookie || len(id) != 64 {
			t.Error("a session ID is stored as it is")
		}
	}
}

func TestOpenRedirect(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	b := &browser{auth: start(t, with(p.env("OIDC_DEFAULT_ROLE", "reader"), "AUTH", "oidc,local"), newMemory(), p.client)}
	bad := "next=https%3A%2F%2Fevil.example%2Fhosts&redirect_uri=https%3A%2F%2Fevil.example&returnTo=%2F%2Fevil.example"
	callback := p.approve(b.get("/login/sso?" + bad).location()) // checks the address of the provider and redirect_uri
	if got := b.get(callback + "&" + bad); got.location() != "/" {
		t.Errorf("callback: %q", got.location())
	}
	for _, path := range []string{"/login/sso?" + bad, "/callback?" + bad} {
		if got := b.get(path); got.location() != "/" {
			t.Errorf("%s: %q", path, got.location())
		}
	}
	b.header = map[string]string{"Host": "evil.example", "X-Forwarded-Host": "evil.example", "Referer": "https://evil.example/"}
	if got := b.do("POST", "/logout?"+bad, nil); got.location() != signedOut {
		t.Errorf("sign-out: %q", got.location())
	}
	for _, path := range []string{"//evil.example", "//evil.example/callback"} {
		if got := b.get(path); got.location() != "" || got.code() != 401 {
			t.Errorf("%s: %d %q", path, got.code(), got.location())
		}
	}
}

func TestSessionLength(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	a := start(t, p.env("OIDC_DEFAULT_ROLE", "reader", "SESSION_HOURS", "2"), newMemory(), p.client)
	b := &browser{auth: a}
	first := b.get("/")
	c := first.Result().Cookies()[0]
	if c.Name != "__Host-flawforge-signin" || c.MaxAge != 600 || c.Path != "/" || c.Domain != "" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie of the sign-in: %s", c)
	}
	callback := p.approve(first.location())
	a.now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	if got := b.get(callback); got.code() != 401 || !strings.Contains(got.Body.String(), "took too long") {
		t.Errorf("a late callback: %d", got.code())
	}
	a.now = time.Now
	// The session ends with the ID token, but not in its first hour, and never later than SESSION_HOURS.
	for _, c := range []struct{ token, session int }{{300, 3600}, {5400, 5400}, {90000, 7200}} {
		b.cookie = ""
		age := p.signIn(b, claims{"exp": time.Now().Unix() + int64(c.token)}).Result().Cookies()[1].MaxAge
		if age > c.session || age < c.session-5 {
			t.Errorf("session with a token of %d s: %d s", c.token, age)
		}
	}
	a.now = func() time.Time { return time.Now().Add(121 * time.Minute) }
	if b.get("/api/summary").code() != 401 {
		t.Error("the session does not end")
	}
	if got := b.get("/"); got.code() != 302 || !strings.HasPrefix(got.location(), p.issuer+"/auth?") {
		t.Errorf("only a provider: %d", got.code())
	}
}

func TestLinkToSignInKeepsSession(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	p.signIn(b, nil)
	if got := b.get("/login/sso"); got.location() != "/" {
		t.Errorf("%q", got.location())
	}
	if b.get("/api/summary").user == nil {
		t.Error("a link from another site signs the user out")
	}
}

func TestProviderRedirectIsNotFollowed(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	asked := 0
	p.client.Transport = redirectTokens{p.client.Transport, &asked}
	b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	if got := p.signIn(b, nil); got.code() != 401 || asked != 1 {
		t.Errorf("%d after %d token requests", got.code(), asked)
	}
}

type redirectTokens struct {
	http.RoundTripper
	asked *int
}

func (r redirectTokens) RoundTrip(q *http.Request) (*http.Response, error) {
	if q.Method != "POST" {
		return r.RoundTripper.RoundTrip(q)
	}
	// An endless chain of redirects would fill the memory if the client followed it.
	if *r.asked++; *r.asked > 3 {
		return nil, errors.New("the redirect was followed")
	}
	return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://evil.example/token"}}, Body: http.NoBody, Request: q}, nil
}

// endless is a provider that never stops sending. It counts what is read.
type endless struct {
	http.RoundTripper
	path string
	read *atomic.Int64
}

func (e endless) RoundTrip(q *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(q.URL.Path, e.path) {
		return e.RoundTripper.RoundTrip(q)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(e), Request: q}, nil
}

func (e endless) Read(b []byte) (int, error) {
	if e.read.Add(int64(len(b))) > 8<<20 {
		return 0, errors.New("read far too much")
	}
	for i := range b {
		b[i] = ' '
	}
	return len(b), nil
}

func TestProviderAnswersAreLimited(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	usual := p.client.Transport
	for _, path := range []string{"/openid-configuration", "/token", "/keys"} {
		var read atomic.Int64
		p.client.Transport = endless{usual, path, &read}
		c, _ := ReadConfig(environment(p.env("OIDC_DEFAULT_ROLE", "reader")))
		a, err := New(t.Context(), c, origin, newMemory(), p.client)
		if path == "/openid-configuration" {
			if err == nil {
				t.Error("an endless description is accepted")
			}
		} else if got := p.signIn(&browser{auth: a}, nil); got.code() != 401 {
			t.Errorf("%s: %d", path, got.code())
		}
		if n := read.Load(); n == 0 || n > 3<<20 {
			t.Errorf("%s: %d bytes read", path, n)
		}
	}
}

// After the sign-in, people are where the link pointed. Nothing but an address of this app counts as one.
func TestBackToTheLink(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	const link = "/vulnerabilities/CVE-2027-1?state=needs-review&q=a%26b"
	alone := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), newMemory(), p.client)}
	if got := alone.get(p.approve(alone.get(link).location())); got.location() != link {
		t.Errorf("single sign-on: %q", got.location())
	}
	if got := alone.get("/login/sso?next=%2Fhosts"); got.location() != "/hosts" {
		t.Errorf("signed in already: %q", got.location())
	}

	both := func() *browser {
		return &browser{auth: start(t, with(p.env("OIDC_DEFAULT_ROLE", "reader"), "AUTH", "oidc,local", "ADMIN_USERNAME", "admin", "ADMIN_PASSWORD", firstPassword), newMemory(), p.client)}
	}
	b := both()
	form := url.QueryEscape(link)
	page := b.get(link).Body.String()
	if !strings.Contains(page, `action="/login?next=`+form+`"`) || !strings.Contains(page, `href="/login/sso?next=`+form+`"`) {
		t.Error("the form has lost the link: " + page)
	}
	wrong := b.do("POST", "/login?next="+form, url.Values{"username": {"admin"}, "password": {"nope"}})
	if !strings.Contains(wrong.Body.String(), `action="/login?next=`+form+`"`) {
		t.Error("lost after a wrong password")
	}
	if got := b.do("POST", "/login?next="+form, url.Values{"username": {"admin"}, "password": {firstPassword}}); got.location() != link {
		t.Errorf("a password: %q", got.location())
	}
	if got := b.get("/?signed-out"); got.user == nil {
		t.Error("not signed in")
	}
	b.do("POST", "/logout", nil)
	if page := b.get("/?signed-out").Body.String(); strings.Contains(page, "next=") {
		t.Error("after signing out, nothing is left of the page before")
	}

	for next, want := range map[string]string{
		"/hosts/image:shop~1web:3.4": "/hosts/image:shop~1web:3.4", "/hosts/a%2Fb": "/hosts/a%2Fb", "/#Hosts?q=a+b": "/", "/": "/", "": "/",
		"//evil.example": "/", "/\\evil.example": "/", "/%5Cevil.example": "/", "/hosts/%5C..%5C": "/", "\\\\evil.example": "/", "https:evil.example": "/", "https:///evil.example": "/", "javascript:alert(1)": "/", "evil.example": "/", "/\t/evil.example": "/", "/\r\nSet-Cookie: a=b": "/",
		" //evil.example": "/", "///evil.example": "/", "/./evil.example": "/", "/a/..//evil.example": "/", "http://triage.example.org/hosts": "/", "//user@triage.example.org/": "/", "/%zz": "/",
		"/login": "/", "/login/sso?next=%2Fhosts": "/", "/logout": "/", "/callback?code=x": "/", "/api/v1/summary": "/", "/hosts?q=" + strings.Repeat("a", maxNext): "/",
	} {
		b := both()
		got := b.do("POST", "/login?next="+url.QueryEscape(next), url.Values{"username": {"admin"}, "password": {firstPassword}})
		if got.location() != want {
			t.Errorf("%q leads to %q", next, got.location())
		}
		b = both()
		if got := b.get(p.approve(b.get("/login/sso?next=" + url.QueryEscape(next)).location())); got.location() != want {
			t.Errorf("%q leads to %q after single sign-on", next, got.location())
		}
	}
}

// The page tells a stranger little, so the log has to say what is wrong with the settings.
func TestLogSaysWhySignInFailed(t *testing.T) {
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(before)
	p := newIDP(t, "https://id.example.org")
	p.signIn(&browser{auth: start(t, p.env("OIDC_CLIENT_SECRET", "a-wrong-secret"), newMemory(), p.client)}, nil)
	if text := out.String(); !strings.Contains(text, "invalid_grant") || strings.Contains(text, "a-wrong-secret") {
		t.Errorf("wrong client secret: %s", text)
	}
	b := &browser{auth: start(t, p.env("OIDC_ROLES_CLAIM", "realm_access.roles"), newMemory(), p.client)}
	p.signIn(b, nil)
	if !strings.Contains(out.String(), `"claim":"realm_access.roles","rolesInToken":0`) {
		t.Errorf("no roles in the token: %s", out.String())
	}
}
