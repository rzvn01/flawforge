package auth

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// passes tells how many wrong sign-ins get through when each comes from another entry of X-Forwarded-For.
func passes(t *testing.T, entry func(i int) string) (n int) {
	t.Helper()
	b := &browser{auth: start(t, with(localOnly, "TRUST_PROXY", "1"), newMemory(), nil)}
	for i := range 3 * maxAttempts {
		b.header = map[string]string{"X-Forwarded-For": entry(i)}
		if b.login(fmt.Sprint("user", i), "wrong password").code() != 429 {
			n++
		}
	}
	return
}

// Some proxies write the port of the connection behind the address. It is another one each time.
func TestPortDoesNotResetTheLimit(t *testing.T) {
	if n := passes(t, func(i int) string { return fmt.Sprintf("203.0.113.7:%d", 40000+i) }); n != maxAttempts {
		t.Errorf("%d attempts from one IPv4 address", n)
	}
	if n := passes(t, func(i int) string { return fmt.Sprintf("[2001:db8::7]:%d", 40000+i) }); n != maxAttempts {
		t.Errorf("%d attempts from one IPv6 address", n)
	}
}

// Everybody with IPv6 has a whole /64 network and can take another address for each request.
func TestOneIPv6NetworkIsOneSender(t *testing.T) {
	if n := passes(t, func(i int) string { return fmt.Sprintf("2001:db8:1:2::%x", i+1) }); n != maxAttempts {
		t.Errorf("%d attempts from one network", n)
	}
	if n := passes(t, func(i int) string { return fmt.Sprintf("2001:db8:1:%x::1", i) }); n != 3*maxAttempts {
		t.Errorf("other networks are blocked: %d", n)
	}
	if n := passes(t, func(i int) string { return fmt.Sprintf("::ffff:198.51.100.%d", i) }); n != 3*maxAttempts {
		t.Errorf("IPv4 addresses in the form of IPv6 count as one: %d", n)
	}
}

// A way to sign in that is switched off also ends the sessions that came from it.
func TestSwitchedOffSignInEndsItsSessions(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	both := with(p.env("OIDC_DEFAULT_ROLE", "reader"), "AUTH", "oidc,local", "ADMIN_USERNAME", "admin", "ADMIN_PASSWORD", firstPassword)
	a := start(t, both, db, p.client)
	local, sso := &browser{auth: a}, &browser{auth: a}
	local.login("admin", firstPassword)
	sso.get(p.approve(sso.get("/login/sso").location()))
	if local.get("/api/summary").user == nil || sso.get("/api/summary").user == nil {
		t.Fatal("not signed in")
	}
	local.auth = start(t, with(both, "AUTH", "oidc"), db, p.client)
	if u := local.get("/api/summary").user; u != nil {
		t.Errorf("local accounts are off, but %s is still signed in", u.Actor)
	}
	sso.auth = start(t, with(both, "AUTH", "local"), db, nil)
	if u := sso.get("/api/summary").user; u != nil {
		t.Errorf("the provider is off, but %s is still signed in", u.Actor)
	}
}

// The provider decides what is in the claim, and with some claims the person does. It must not name a local account or
// an API token: the history, the views and the approval of decisions go by this name.
func TestProviderCannotNameLocalAccounts(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	for _, name := range []string{"local:admin", "token:grafana"} {
		b := &browser{auth: start(t, p.env("OIDC_DEFAULT_ROLE", "analyst", "OIDC_ID_CLAIM", "preferred_username"), newMemory(), p.client)}
		if got := p.signIn(b, claims{"preferred_username": name}); got.code() != 403 || b.get("/api/summary").user != nil {
			t.Errorf("signed in as %s", name)
		}
	}
}

// A session from the provider has the rights that its rules gave. With other rules it has to be made anew.
func TestOtherRulesEndSessionsOfTheProvider(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	env := p.env("OIDC_DEFAULT_ROLE", "admin")
	b := &browser{auth: start(t, env, db, p.client)}
	b.get(p.approve(b.get("/login/sso").location()))
	b.auth = start(t, env, db, p.client)
	if b.get("/api/summary").user == nil {
		t.Fatal("a restart ends the session")
	}
	b.auth = start(t, with(env, "OIDC_DEFAULT_ROLE", "reader"), db, p.client)
	if u := b.get("/api/summary").user; u != nil {
		t.Errorf("still an administrator: %+v", u)
	}

	// One that does not say by which rules it was made counts for nothing.
	b = &browser{auth: start(t, env, db, p.client)}
	b.get(p.approve(b.get("/login/sso").location()))
	id := tokenHash(b.cookie)
	marked := db.sessions[id]
	without := regexp.MustCompile(`"rules":"[0-9a-f]+",`).ReplaceAllString(marked, "")
	if marked == without || b.get("/api/summary").user == nil {
		t.Fatal("the session has no mark, or does not work:", marked)
	}
	db.sessions[id] = without
	if u := b.get("/api/summary").user; u != nil {
		t.Errorf("signed in without the mark: %+v", u)
	}
}

// Anybody can begin a sign-in, so that must not leave anything here, and nobody can change what the browser keeps.
func TestAPendingSignInIsInTheBrowser(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	a := start(t, p.env("OIDC_DEFAULT_ROLE", "reader"), db, p.client)
	for range 50 {
		(&browser{auth: a}).get("/login/sso?next=/" + strings.Repeat("x", 1900))
	}
	if len(db.sessions) != 0 {
		t.Errorf("%d rows for sign-ins that nobody finished", len(db.sessions))
	}
	b := &browser{auth: a}
	to := b.get("/login/sso?next=/hosts?q=" + strings.Repeat("&", 1900)).location()
	if len(b.pending) == 0 || len(b.pending) > mostPending || strings.Contains(b.pending, "hosts") {
		t.Errorf("%d bytes", len(b.pending))
	}
	callback, whole := p.approve(to), b.pending
	for name, kept := range map[string]string{"none": "", "changed": whole[:len(whole)-4] + "AAAA", "nonsense": "%%", "short": "AAAA"} {
		if got := (&browser{auth: a, pending: kept}).get(callback); got.code() != 401 {
			t.Errorf("%s: %d", name, got.code())
		}
	}
	other := start(t, p.env("OIDC_DEFAULT_ROLE", "reader", "OIDC_CLIENT_SECRET", "another"), db, p.client)
	if got := (&browser{auth: other, pending: whole}).get(callback); got.code() != 401 {
		t.Error("sealed with another secret:", got.code())
	}
	if got := b.get(callback); got.code() != 302 || b.pending != "" || b.get("/api/summary").user == nil {
		t.Errorf("the sign-in: %d", got.code())
	}
}
