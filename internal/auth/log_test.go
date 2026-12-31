package auth

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The log says who signed in, with the role, and has neither a password nor a session.
func TestSignInsAreInTheLog(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	a := start(t, localOnly, newMemory(), nil)
	b := &browser{auth: a}
	b.login("admin", "guess-4711")
	if strings.Contains(log.String(), "Signed in") {
		t.Error("a wrong password counts as a sign-in")
	}
	if got := b.login("admin", firstPassword); got.code() != 302 {
		t.Fatal(got.code())
	}
	text := log.String()
	if !strings.Contains(text, `msg="Signed in" actor=local:admin name=admin role=admin`) || strings.Contains(text, firstPassword) || strings.Contains(text, "guess-4711") {
		t.Error(text)
	}
}

// What was refused is in the log with the account, when there is one. What was typed is not: people type a password into
// the field for the name.
func TestRefusedSignInsAreInTheLog(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	db, _, on := replicas(t)
	add := func(name string, change func(*Account)) {
		u := Account{Username: name, Name: name, Role: "reader", Groups: []string{}, Hash: hashOf(t, "correct horse battery"), Changed: "x"}
		change(&u)
		db.SaveUser(t.Context(), u)
	}
	add("ana", func(*Account) {})
	add("ben", func(u *Account) { u.Disabled = true })
	add("new", func(u *Account) { u.Temporary, u.MustChange = true, true })
	refused := func(what, address, name, password string, status int, want ...string) {
		t.Helper()
		log.Reset()
		if got := from(on[0], address).login(name, password); got.code() != status {
			t.Fatalf("%s: %d", what, got.code())
		}
		if n := strings.Count(log.String(), "level=WARN"); n != len(want) || n != strings.Count(log.String(), "\n") {
			t.Errorf("%s: %d lines: %s", what, n, log.String())
		}
		for _, text := range want {
			if !strings.Contains(log.String(), text) {
				t.Errorf("%s: no %q in %s", what, text, log.String())
			}
		}
		for _, no := range []string{address, "guess-4711", "correct horse", "hunter-2-hunter"} {
			if strings.Contains(log.String(), no) {
				t.Errorf("%s: the log has %q: %s", what, no, log.String())
			}
		}
	}
	const wrong = "guess-4711"
	refused("a wrong password", "10.9.0.1", "Ana", wrong, 401, `msg="Wrong password" actor=local:ana`)
	refused("no such account", "10.9.0.1", "hunter-2-hunter", wrong, 401)
	refused("a disabled account", "10.9.0.1", "ben", "correct horse battery", 401, `msg="Sign-in refused: the account is disabled" actor=local:ben`)

	for range freeTries - 2 {
		refused("another one", "10.9.0.1", "ana", wrong, 401, "actor=local:ana\n")
	}
	refused("the last free one", "10.9.0.1", "ana", wrong, 401, "actor=local:ana pause=15m0s")
	refused("during the pause", "10.9.0.1", "ana", "correct horse battery", 401, `msg="Sign-in refused: this sender has to wait after wrong passwords" actor=local:ana`)
	for i := range maxAttempts - freeTries - 3 {
		refused("other names", "10.9.0.1", fmt.Sprint("hunter-2-hunter", i), wrong, 401)
	}
	refused("the address is used up", "10.9.0.1", "hunter-2-hunter", wrong, 429, `msg="Sign-ins refused: one address has used up its attempts for all accounts" until=`)
	refused("still used up", "10.9.0.1", "hunter-2-hunter", wrong, 429) // said once: it can go on for as long as they like

	for i := range strangers - freeTries - 1 {
		refused("from many addresses", fmt.Sprint("10.9.1.", i), "ana", wrong, 401, "actor=local:ana\n")
	}
	refused("the lock begins", "10.9.2.1", "ana", wrong, 401, "actor=local:ana\n", `msg="Account locked after wrong passwords: only known browsers and addresses can sign in" actor=local:ana until=`)
	refused("during the lock", "10.9.2.2", "ana", "correct horse battery", 401, "has to wait")
	for i := range strangers { // a temporary password keeps nobody out
		refused("a temporary password", fmt.Sprint("10.9.3.", i), "new", wrong, 401, "actor=local:new\n")
	}

	log.Reset()
	if on[0].ChangePassword(t.Context(), &User{Username: "ana", session: "borrowed"}, wrong, "a brand new passphrase") == nil {
		t.Fatal("changed with a wrong password")
	}
	if text := log.String(); !strings.Contains(text, `level=WARN msg="Wrong password" actor=local:ana`) || strings.Contains(text, wrong) || strings.Contains(text, "brand new") {
		t.Error("to change the password:", text)
	}
}

// The server hears of a single sign-on with the mail address and the role, and not of a local sign-in.
func TestSignedInIsTold(t *testing.T) {
	p := entra(t)
	a := start(t, entraEnv("AUTH", "oidc,local", "ADMIN_USERNAME", "admin", "ADMIN_PASSWORD", firstPassword), newMemory(), p.client)
	var told []string
	a.SignedIn = func(_ context.Context, u *User, role string) { told = append(told, u.Actor+" "+u.Mail+" "+role) }
	(&browser{auth: a}).login("admin", firstPassword)
	if len(told) != 0 {
		t.Error(told)
	}
	b := &browser{auth: a}
	p.claims = claims{"tid": tenant, "oid": "user-7", "name": "Kim", "email": "kim@example.org", "roles": []string{"Triage.Admin"}}
	if got := b.get(p.approve(b.get("/login/sso").location())); got.code() != 302 {
		t.Fatal(got.code())
	}
	if len(told) != 1 || !strings.HasSuffix(told[0], "user-7 kim@example.org admin") {
		t.Error(told)
	}
}
