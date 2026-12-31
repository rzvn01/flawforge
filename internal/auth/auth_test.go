package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func hs256(claims, key string) string {
	part := base64.RawURLEncoding.EncodeToString
	text := part([]byte(`{"alg":"HS256"}`)) + "." + part([]byte(claims))
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(text))
	return text + "." + part(mac.Sum(nil))
}

func swapPayload(token, claims string) string {
	parts := strings.Split(token, ".")
	return parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + "." + parts[2]
}

// The sign-in form of accounts, and the link to a provider.
const (
	localForm = `<form method="post" action="/login"><label>User name<input name="username" autocomplete="username" required maxlength="64"%s></label><label>Password<input name="password" type="password" autocomplete="current-password" required maxlength="200"></label><button class="%s" type="submit">Sign in</button></form>`
	ssoLink   = `<a class="btn primary wide" href="/login/sso">Continue with Ana &amp; &quot;Co&quot; &lt;&#39;sso&#39;&gt;</a>`
)

func TestSignInPage(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	sso := p.env("OIDC_NAME", `Ana & "Co" <'sso'>`)
	local := &browser{auth: start(t, localOnly, newMemory(), nil)}
	both := &browser{auth: start(t, with(sso, "AUTH", "oidc,local"), newMemory(), p.client)}
	only := &browser{auth: start(t, sso, newMemory(), p.client)}
	alone := fmt.Sprintf(localForm, " autofocus", "btn primary wide")
	beside := ssoLink + `<div class="divider"><span>or with a FlawForge account</span></div>` + fmt.Sprintf(localForm, "", "btn wide")
	alert := func(text string) string { return `<div class="signin-error" role="alert">` + text + "</div>" }
	wrong := alert("User name or password is wrong. After many wrong ones, wait 15 minutes or use a browser that you signed in with before.")
	for _, c := range []struct {
		name string
		got  *answer
		want string
	}{
		{"local", local.get("/"), alone},
		{"local, wrong password", local.login("admin", "nope"), wrong + alone},
		{"both", both.get("/"), beside},
		{"both, wrong password", both.login("admin", "nope"), wrong + beside},
		{"only the provider, too late", only.get("/callback"), alert("The sign-in took too long. Try again.") + ssoLink},
	} {
		// All around the form is signin.html.
		if page, want := c.got.Body.String(), strings.Replace(signinPage, "<!-- form -->", "<h1>Sign in</h1>"+c.want, 1); page != want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, page, want)
		}
		if c.got.Header().Get("Cache-Control") != "no-store" || c.got.Header().Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("%s: %v", c.name, c.got.Header())
		}
	}
}

// What is stored outlives a version, so its form is written out here.
func TestStoredForms(t *testing.T) {
	const (
		admin = `{"username":"admin","name":"admin","role":"admin","groups":[],"hash":"scrypt$32768$8$1$57dXJEdu3BMi4iRvDHHUmg==$I4lWuW00Ixyk8ueJaSa8zZagLafdn0D96SCz9gNFGDA=","mustChange":true,"created":"2026-12-22T12:16:57.783Z","changed":"2026-12-22T12:16:57.783Z","lastLogin":"2026-12-22T12:16:57.978Z"}`
		local = `{"user":{"name":"admin","username":"admin","actor":"local:admin","local":true,"edit":true,"admin":true,"groups":[],"mustChange":true,"changed":"2026-12-22T12:16:57.783Z"},"until":1797970617978}`
		sso   = `{"user":{"name":"Kim","actor":"user-1","edit":true,"admin":false,"groups":["g-1","g-2"]},"rules":"0123456789abcdef","until":1797943617979}`
	)
	same := func(text string, v any) {
		t.Helper()
		if err := json.Unmarshal([]byte(text), v); err != nil {
			t.Fatal(err)
		}
		if again, err := json.Marshal(v); err != nil || string(again) != text {
			t.Errorf("%s, %v\nwant\n%s", again, err, text)
		}
	}
	same(admin, &Account{})
	same(local, &Session{})
	same(sso, &Session{})
	db := newMemory()
	db.users["admin"], db.sessions[tokenHash("sid")] = admin, local
	a := start(t, localOnly, db, nil)
	a.now = func() time.Time { return time.UnixMilli(1000) }
	b := &browser{auth: a, cookie: "sid"}
	if u := b.get("/api/summary").user; u == nil || u.Actor != "local:admin" || !u.Admin || db.sessionWrites != 0 {
		t.Errorf("%+v, %d writes", u, db.sessionWrites)
	}
	if got := b.login("admin", firstPassword); got.code() != 302 {
		t.Errorf("the password does not work: %d", got.code())
	}
	db.sessions[tokenHash("sid")] = `{"user":{"name":"Kim","actor":7},"until":4102444800000}`
	if b.cookie = "sid"; b.get("/api/summary").code() != 401 {
		t.Error("a session that cannot be read must count as none")
	}
	// What a person saves has the name of the session, so it has no mail address either.
	if s, err := readSession(json.RawMessage(`{"user":{"name":"kim@example.org","actor":"oid-1"},"until":4102444800000}`), nil); err != nil || s.User.Name != "kim" {
		t.Errorf("the session has %+v, %v", s, err)
	}
}

func TestPasswords(t *testing.T) {
	defer func(cheap int) { costN = cheap }(costN)
	costN = realCost
	for _, h := range [][2]string{
		{"correct horse battery", "scrypt$32768$8$1$xLtgFIfvRqL++K3sYzGHTA==$2K1JQGUrxOl8W7jhz9T1Mq+IyW5LY5FN1gw7nyM9Sm4="},
		{"pâine cu unt și 🧀 brânză", "scrypt$32768$8$1$C/kcwtuaFjbIgkprrlannw==$WBL6wv4q7VYY1SAzkshRK3ZwLiowCLNCwIh5H5+4jnE="},
	} {
		if !matches(h[0], h[1]) || matches(h[0]+"x", h[1]) {
			t.Errorf("the stored hash of %q does not work", h[0])
		}
	}
	h := hashOf(t, "correct horse battery")
	if !regexp.MustCompile(`^scrypt\$32768\$8\$1\$[A-Za-z0-9+/]{22}==\$[A-Za-z0-9+/]{43}=$`).MatchString(h) || h == hashOf(t, "correct horse battery") {
		t.Errorf("hash %s", h)
	}
	if !matches("correct horse battery", h) || matches("correct horse batterz", h) {
		t.Error("verify")
	}
	for _, bad := range []string{"", "reset", "scrypt", "scrypt$32768$8$1$AAAA$", "scrypt$32768$8$1$AAAA$AAAA", "scrypt$65536$65536$1$AAAA$" + strings.Repeat("A", 44), "scrypt$-1$8$1$AAAA$AAAA", "scrypt$3$8$1$AAAA$" + strings.Repeat("A", 44)} {
		if matches("", bad) {
			t.Errorf("%q accepts an empty password", bad)
		}
	}
	for password, want := range map[string]string{
		"short": "Use at least 12 characters", "": "Use at least 12 characters", strings.Repeat("ab", 101): "Use at most 200 characters",
		"ANNA-is-great-2026": "Do not use your user name in the password", "aaaaaaaaaaaaaa": "Do not repeat one character",
		"a long passphrase here": "", "🧀🧀🧀🧀🧀": "Use at least 12 characters", "ăîșțâăîșțâăî": "",
	} {
		if got := PasswordProblem(password, "anna"); got != want {
			t.Errorf("%q: %q, want %q", password, got, want)
		}
	}
	if p := TemporaryPassword(); len(p) != 16 || p == TemporaryPassword() || PasswordProblem(p, "") != "" {
		t.Errorf("temporary password %q", p)
	}
}

func TestConfig(t *testing.T) {
	for want, env := range map[string]map[string]string{
		"OIDC_ISSUER":         {"AUTH": "oidc"},
		"HTTPS":               {"OIDC_ISSUER": "http://plain.example", "OIDC_CLIENT_ID": "a", "OIDC_CLIENT_SECRET": "b"},
		"oidc, local":         {"AUTH": "ldap"},
		"oidc,local":          {"AUTH": " , "},
		"client ID":           {"OIDC_ISSUER": "https://id.example"},
		"ENTRA_TENANT must":   {"ENTRA_TENANT": "common", "ENTRA_CLIENT": "a", "ENTRA_SECRET": "b"},
		"OIDC_DEFAULT_ROLE":   {"OIDC_DEFAULT_ROLE": "root"},
		"SESSION_HOURS must":  {"SESSION_HOURS": "long"},
		"SESSION_HOURS must ": {"SESSION_HOURS": "NaN"},
		"TRUST_PROXY":         {"TRUST_PROXY": "yes"},
		"OIDC_SCOPES must":    {"OIDC_ISSUER": "https://id.example", "OIDC_CLIENT_ID": "a", "OIDC_CLIENT_SECRET": "b", "OIDC_SCOPES": "profile email"},
		"OIDC_SCOPES must ":   {"ENTRA_TENANT": "00000000-0000-0000-0000-000000000000", "ENTRA_CLIENT": "a", "ENTRA_SECRET": "b", "OIDC_SCOPES": "openid,profile"},
	} {
		if _, err := ReadConfig(environment(env)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", env, err)
		}
	}
	if c, err := ReadConfig(environment(nil)); err != nil || !c.Local || c.SSO || c.length != 8*time.Hour {
		t.Errorf("no provider means local accounts: %+v %v", c, err)
	}
	c, err := ReadConfig(environment(map[string]string{"AUTH": "oidc,local", "OIDC_ISSUER": "https://id.example", "OIDC_CLIENT_ID": "a", "OIDC_CLIENT_SECRET": "b", "SESSION_HOURS": "48"}))
	if err != nil || !c.SSO || !c.Local || c.length != 24*time.Hour {
		t.Errorf("both: %+v %v", c, err)
	}
}

func change(db *memory, name string, with func(*Account)) {
	db.ChangeUser(nil, name, func(u *Account) bool { with(u); return true })
}

func account(db *memory, name string) *Account {
	u, _ := read[Account](db, db.users, name, false)
	return u
}

func TestLocalAccounts(t *testing.T) {
	db := newMemory()
	b := &browser{auth: start(t, localOnly, db, nil)}
	if !account(db, "admin").MustChange {
		t.Error("the first administrator keeps the password from the settings")
	}
	if page := b.get("/").Body.String(); !strings.Contains(page, `name="password"`) || strings.Contains(page, "Continue with") {
		t.Error("sign-in page")
	}
	wrong, unknown := b.login("admin", "nope nope nope"), b.login("ghost", "nope nope nope")
	if wrong.code() != 401 || unknown.code() != 401 || wrong.Body.String() != unknown.Body.String() {
		t.Error("the answer tells whether a user exists")
	}
	if got := b.login(" ADMIN ", firstPassword); got.code() != 302 || got.location() != "/" || got.Result().Cookies()[0].MaxAge != 8*3600 {
		t.Fatalf("sign-in: %d", got.code())
	}
	if me := b.get("/api/summary").user; me.Actor != "local:admin" || !me.Admin || !me.MustChange {
		t.Errorf("%+v", me)
	}
	if u := account(db, "admin"); u.Failed != 0 || u.LastLogin == "" {
		t.Errorf("after the sign-in: %+v", u)
	}
	// A changed role or name arrives with the next request, and is written once.
	change(db, "admin", func(u *Account) { u.MustChange, u.Role, u.Groups = false, "reader", []string{"g-1"} })
	writes := db.sessionWrites
	for range 3 {
		if me := b.get("/api/summary").user; me.Admin || me.Edit || me.MustChange || len(me.Groups) != 1 {
			t.Errorf("%+v", me)
		}
	}
	if db.sessionWrites != writes+1 {
		t.Errorf("%d writes of the session", db.sessionWrites-writes)
	}
	// A disabled account, or one with a new password, loses its session.
	for name, end := range map[string]func(*Account){"disabled": func(u *Account) { u.Disabled = true }, "new password": func(u *Account) { u.Changed = "later" }} {
		b.login("admin", firstPassword)
		change(db, "admin", end)
		id := b.cookie
		if b.get("/api/summary").code() != 401 {
			t.Errorf("%s: the session goes on", name)
		}
		change(db, "admin", func(u *Account) { u.Disabled = false })
		if b.cookie = id; b.get("/api/summary").code() != 401 {
			t.Errorf("%s: the session comes back", name)
		}
	}
	b.login("admin", firstPassword)
	delete(db.users, "admin")
	if got := b.get("/"); got.code() != 200 || !strings.Contains(got.Body.String(), "Your session ended") {
		t.Errorf("deleted account: %d", got.code())
	}
}

func mustParse(t *testing.T, text string) time.Time {
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestFirstAdmin(t *testing.T) {
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&out, nil)))
	defer slog.SetDefault(before)
	start(t, map[string]string{"AUTH": "local"}, newMemory(), nil)
	if !strings.Contains(out.String(), "No local accounts yet") {
		t.Error("no warning without accounts")
	}
	c, _ := ReadConfig(environment(with(localOnly, "ADMIN_PASSWORD", "short")))
	if _, err := New(t.Context(), c, origin, newMemory(), nil); err == nil || strings.Contains(err.Error(), "short") {
		t.Errorf("weak first password: %v", err)
	}
	db := newMemory()
	start(t, localOnly, db, nil)
	first := account(db, "admin").Hash
	start(t, with(localOnly, "ADMIN_PASSWORD", "another good passphrase"), db, nil)
	if account(db, "admin").Hash != first {
		t.Error("a restart replaces the administrator")
	}
}

// An administrator's change lands right after the sign-in has read the account.
func TestAccountChangedDuringSignIn(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	ana := Account{Username: "ana", Name: "Ana", Role: "admin", Groups: []string{}, Hash: hashOf(t, "correct horse battery"), Changed: "x"}
	during := func(password string, then func()) int {
		db.SaveUser(nil, ana)
		db.afterRead = then
		return (&browser{auth: a}).login("ana", password).code()
	}
	remove := func() { delete(db.users, "ana") }
	if during("correct horse battery", func() { change(db, "ana", func(u *Account) { u.Disabled = true }) }) != 401 || !account(db, "ana").Disabled {
		t.Error("disabled")
	}
	if during("correct horse battery", remove) != 401 || account(db, "ana") != nil {
		t.Error("deleted")
	}
	if during("wrong wrong wrong", remove) != 401 || account(db, "ana") != nil {
		t.Error("a wrong password brings the account back")
	}
	if during("correct horse battery", func() { change(db, "ana", func(u *Account) { u.Hash = "reset" }) }) != 401 || account(db, "ana").Hash != "reset" {
		t.Error("reset")
	}
	if during("correct horse battery", func() { change(db, "ana", func(u *Account) { u.Role = "reader" }) }) != 302 || account(db, "ana").Role != "reader" {
		t.Error("new role")
	}
}

func TestSameOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, site string
		want         bool
	}{
		{origin, "", true}, {"null", "same-origin", true}, {"", "same-origin", true},
		{"https://evil.example", "", false}, {"https://evil.example", "same-origin", false}, {"null", "cross-site", false},
		{"null", "same-site", false}, {"null", "", false}, {"", "", false}, {origin + ".evil.example", "", false},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Origin", c.origin)
		r.Header.Set("Sec-Fetch-Site", c.site)
		if SameOrigin(r, origin) != c.want {
			t.Errorf("%+v", c)
		}
	}
	b := &browser{auth: start(t, localOnly, newMemory(), nil)}
	b.login("admin", firstPassword)
	b.header = map[string]string{"Origin": "https://evil.example"}
	if b.do("POST", "/logout", nil).code() != 403 || b.login("admin", firstPassword).code() != 403 {
		t.Error("another site can sign out or in")
	}
	b.header = nil
	if b.get("/logout").user == nil || b.get("/api/summary").user == nil {
		t.Error("a link signs the user out")
	}
}

func TestForms(t *testing.T) {
	b := &browser{auth: start(t, localOnly, newMemory(), nil)}
	if got := b.login("admin", strings.Repeat("x", 5000)); got.code() != 413 {
		t.Errorf("a large form: %d", got.code())
	}
	b.header = map[string]string{"Content-Type": "text/plain"}
	if got := b.login("admin", firstPassword); got.code() != 400 {
		t.Errorf("not a form: %d", got.code())
	}
	b.header = nil
	if got := b.get("/login?next=%2Fhosts"); got.code() != 200 || !strings.Contains(got.Body.String(), `action="/login?next=%2Fhosts"`) {
		t.Errorf("the address after a wrong password: %d %s", got.code(), got.Body)
	}
	if got := b.get("/login/sso"); got.code() != 401 || b.get("/callback").code() != 401 {
		t.Errorf("no provider: %d", got.code())
	}
}

func TestAddressBehindProxy(t *testing.T) {
	b := &browser{auth: start(t, with(localOnly, "TRUST_PROXY", "1"), newMemory(), nil)}
	from := func(chain string) int {
		b.header = map[string]string{"X-Forwarded-For": chain, "Content-Type": "text/plain"} // refused, but counted
		return b.login("nobody", "x").code()
	}
	for i := range 20 {
		if code := from(fmt.Sprintf("198.51.100.%d, 203.0.113.7", i)); code != 400 {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if from("198.51.100.99, 203.0.113.7") != 429 {
		t.Error("a made-up first entry resets the count")
	}
	if from("203.0.113.8") != 400 {
		t.Error("other browsers behind the same proxy are blocked")
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8::1]:99"
	r.Header.Add("X-Forwarded-For", "a, b")
	r.Header.Add("X-Forwarded-For", "c")
	for proxies, want := range []string{"2001:db8::1", "c", "b", "a", "2001:db8::1"} {
		if got := (&Config{proxies: proxies}).clientAddress(r); got != want {
			t.Errorf("%d proxies: %s", proxies, got)
		}
	}
}

// An entry without a host names nobody, so it is no sender that wrong passwords could be counted for.
func TestAddressWithoutAHost(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.7:99"
	for _, text := range []string{":80", "[]:80"} {
		r.Header.Set("X-Forwarded-For", text)
		if got := ClientAddress(r, 1); got != "192.0.2.7" {
			t.Errorf("%s: %q", text, got)
		}
	}
	db := newMemory()
	a := start(t, localOnly, db, nil)
	(&browser{auth: a, address: ":80"}).login("admin", "wrong password")
	if err := a.ChangePassword(t.Context(), &User{Username: "admin", session: "own"}, firstPassword, "a brand new passphrase"); err != nil {
		t.Error(err)
	}
}

// A body can take minutes. Who signs out meanwhile, or whose session ends, has changed nothing with it.
func TestStillAsksForTheSession(t *testing.T) {
	p := newIDP(t, "https://id.example.org")
	db := newMemory()
	a := start(t, with(p.env("OIDC_DEFAULT_ROLE", "analyst"), "AUTH", "oidc,local", "ADMIN_USERNAME", "admin", "ADMIN_PASSWORD", firstPassword), db, p.client)
	for name, signIn := range map[string]func(*browser){
		"provider": func(b *browser) { b.get(p.approve(b.get("/login/sso").location())) },
		"local":    func(b *browser) { b.login("admin", firstPassword) },
	} {
		for how, end := range map[string]func(*browser){
			"signed out": func(b *browser) { db.TakeSession(t.Context(), b.cookie) },
			"expired":    func(*browser) { a.now = func() time.Time { return time.Now().Add(48 * time.Hour) } },
		} {
			a.now = time.Now
			b := &browser{auth: a}
			signIn(b)
			u := b.get("/api/summary").user
			if u == nil {
				t.Fatal(name, "is not signed in")
			}
			if err := a.Still(t.Context(), u); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			end(b)
			if refused := new(Error); !errors.As(a.Still(t.Context(), u), &refused) || refused.Status != 401 {
				t.Errorf("%s, %s: still allowed", name, how)
			}
		}
	}
}

func TestParallelGuesses(t *testing.T) {
	a := start(t, localOnly, newMemory(), nil)
	many := func(name, address string) (blocked int32) {
		var n atomic.Int32
		var all sync.WaitGroup
		for i := range 30 {
			all.Go(func() {
				b := &browser{auth: a, address: strings.ReplaceAll(address, "*", fmt.Sprint(i))}
				if b.login(strings.ReplaceAll(name, "*", fmt.Sprint(i)), fmt.Sprint("wrong password ", i)).code() == 429 {
					n.Add(1)
				}
			})
		}
		all.Wait()
		return n.Load()
	}
	many("admin", "10.1.0.1")
	if (&browser{auth: a, address: "10.1.0.1"}).login("admin", firstPassword).code() == 302 {
		t.Error("thirty guesses at once do not keep their sender out")
	}
	if n := many("user*", "10.3.0.1"); n != 10 {
		t.Errorf("one address gets %d attempts at once", 30-n)
	}
	if len(a.accounts.byName) != 0 {
		t.Error("locks stay in memory")
	}
	b := &browser{auth: start(t, localOnly, newMemory(), nil)}
	for range 19 {
		b.login("nobody", "wrong password")
	}
	if b.login("admin", firstPassword).code() != 302 || b.login("nobody", "wrong password").code() != 401 || b.login("nobody", "wrong password").code() != 429 {
		t.Error("a successful sign-in uses up an attempt")
	}
}

func TestBlockSurvivesManyAddresses(t *testing.T) {
	var l limiter
	now := time.Now()
	for range 20 {
		if !l.start("192.0.2.1", now) {
			t.Fatal("blocked too early")
		}
	}
	for i := range 10001 {
		l.start(fmt.Sprintf("2001:db8::%x", i), now)
	}
	if l.start("192.0.2.1", now) {
		t.Error("attempts from many addresses lift the block")
	}
	if !l.start("192.0.2.1", now.Add(10*time.Minute)) {
		t.Error("the block does not end")
	}
}

func TestChangePassword(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	session := "borrowed"
	try := func(current, next string) string {
		if err := a.ChangePassword(t.Context(), &User{Username: "admin", session: session}, current, next); err != nil {
			return err.Error()
		}
		return ""
	}
	const fresh = "a brand new passphrase"
	if got := try(firstPassword, "short"); !strings.Contains(got, "12 characters") {
		t.Error(got)
	}
	if got := try(firstPassword, firstPassword); !strings.Contains(got, "different") {
		t.Error(got)
	}
	var all sync.WaitGroup
	for i := range 12 {
		all.Go(func() { try(fmt.Sprint("guess number ", i), fresh) })
	}
	all.Wait()
	if got := try(firstPassword, fresh); !strings.Contains(got, "too many attempts") {
		t.Errorf("not locked: %q", got)
	}
	b := &browser{auth: a}
	if !matches(firstPassword, account(db, "admin").Hash) || b.login("admin", firstPassword).code() != 302 {
		t.Error("somebody who guesses in a borrowed session keeps the owner out")
	}
	session = "of the owner"
	a.now = func() time.Time { return time.Now().Add(time.Second) } // cheap hashes would fit in one millisecond
	if got := try(firstPassword, fresh); got != "" {
		t.Error(got)
	}
	if u := account(db, "admin"); !matches(fresh, u.Hash) || u.MustChange {
		t.Error("the password is not changed")
	}
	if b.get("/api/summary").code() != 401 {
		t.Error("older sessions go on")
	}
	db.afterRead = func() { change(db, "admin", func(u *Account) { u.Disabled = true }) }
	if got := try(fresh, "one more passphrase"); !strings.Contains(got, "changed meanwhile") {
		t.Errorf("%q", got)
	}
}

func TestAPITokens(t *testing.T) {
	db := newMemory()
	start(t, localOnly, db, nil) // makes the account that has made the token
	key, record := NewToken("grafana", "Ana", 24*time.Hour)
	record.Actor = "local:admin"
	hash := record.Hash
	db.write(db.tokens, hash, record)
	if text := db.tokens[hash]; strings.Contains(text, key) || !strings.HasSuffix(text, `"used":null}`) || !regexp.MustCompile(`^ff_[A-Za-z0-9_-]{43}$`).MatchString(key) {
		t.Errorf("%s", text)
	}
	for name, a := range map[string]*Auth{"live": start(t, localOnly, db, nil), "demo": Demo(db, true)} {
		b := &browser{auth: a, header: map[string]string{"Authorization": "Bearer " + key}}
		u := b.get("/api/summary").user
		if u == nil || u.Actor != "token:grafana" || u.Name != "API token grafana" || u.Edit || u.Admin || u.Groups == nil {
			t.Fatalf("%s: %+v", name, u)
		}
		for _, c := range [][2]string{{"POST", "/api/decision"}, {"DELETE", "/api/x"}, {"GET", "/"}, {"POST", "/logout"}} {
			if got := b.do(c[0], c[1], url.Values{}); got.code() != 403 {
				t.Errorf("%s: %v: %d", name, c, got.code())
			}
		}
		b.header["Authorization"] = "Bearer ff_" + random(32)
		if b.get("/api/summary").code() != 401 {
			t.Errorf("%s: an unknown token works", name)
		}
	}
	if db.tokenUses != 1 {
		t.Errorf("the last use was written %d times", db.tokenUses)
	}
	a := start(t, localOnly, db, nil)
	b := &browser{auth: a, header: map[string]string{"Authorization": "Bearer " + key}}
	a.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if b.get("/api/summary"); db.tokenUses != 2 {
		t.Error("the last use is not updated after an hour")
	}
	a.now = func() time.Time { return time.Now().Add(25 * time.Hour) }
	if b.get("/api/summary").code() != 401 {
		t.Error("an expired token works")
	}
	a.now = time.Now
	db.write(db.tokens, hash, &Token{Name: "grafana", Actor: "user-1", Expires: "soon"})
	if b.get("/api/summary").code() != 401 {
		t.Error("a token without a readable end works")
	}
}

func TestDemo(t *testing.T) {
	got := (&browser{auth: Demo(newMemory(), false)}).get("/anything")
	text, _ := json.Marshal(got.user)
	if string(text) != `{"name":"Demo analyst","actor":"Demo analyst","edit":true,"admin":false,"groups":["g-platform"]}` {
		t.Errorf("%s", text)
	}
}

// A request that was on its way when the person signed out must not bring the session back.
func TestSignOutWhileTheAccountChanges(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	b := &browser{auth: a}
	if got := b.login("admin", firstPassword); got.code() != 302 {
		t.Fatal(got.code())
	}
	change(db, "admin", func(u *Account) { u.MustChange, u.Name = false, "Kim" })
	db.afterRead = func() { clear(db.sessions) }
	if got := b.get("/api/summary"); got.user != nil || len(db.sessions) > 0 {
		t.Errorf("%+v, %d sessions", got.user, len(db.sessions))
	}
}
