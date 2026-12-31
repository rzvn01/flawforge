package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

// memorySessions keeps the sessions in memory, because SQLite has no table for them.
type memorySessions struct {
	accounts
	mu  sync.Mutex
	all map[string]json.RawMessage
}

func (m *memorySessions) Session(_ context.Context, id string) (json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.all[id], nil
}

func (m *memorySessions) TakeSession(_ context.Context, id string) (json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.all[id]
	delete(m.all, id)
	return s, nil
}

func (m *memorySessions) SaveSession(_ context.Context, id string, session any, _ time.Duration) error {
	text, err := json.Marshal(session)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.all[id] = text
	return err
}

func (m *memorySessions) ChangeSession(ctx context.Context, id string, session any, length time.Duration) (bool, error) {
	if old, _ := m.Session(ctx, id); old == nil {
		return false, nil
	}
	return true, m.SaveSession(ctx, id, session, length)
}

func (m *memorySessions) UseOnce(context.Context, string, time.Duration) (bool, error) {
	return true, nil
}

const testPassword = "a passphrase for tests"

// withPeople starts a server in live mode with a real sign-in and signs one person in for each account. The person
// "token" uses an API token and "nobody" is not signed in.
func withPeople(t *testing.T, roles map[string]string) (*Server, map[string]*person) {
	t.Helper()
	return withPeopleOn(t, ":memory:", roles)
}

func withPeopleOn(t *testing.T, file string, roles map[string]string) (*Server, map[string]*person) {
	t.Helper()
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}), nil), file, "a")
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	for name, role := range roles {
		ok(t, s.db.SaveUser(t.Context(), store.User{Username: name, Name: name, Role: role, Groups: []string{}, Hash: hash, Changed: "x"}))
	}
	s.auth, err = auth.New(t.Context(), s.cfg.SignIn, s.origin, &memorySessions{accounts: accounts{s.db}, all: map[string]json.RawMessage{}}, nil)
	ok(t, err)
	s.auth.Counts = &s.metrics.signIns
	readNow(t, s, "one")
	s.cfg.SignIn.SSO = true // whoever made the token of these tests is from there
	secret, token := auth.NewToken("script", "Admin", time.Hour)
	token.Actor = "oid-admin"
	ok(t, s.db.SaveToken(t.Context(), stored(token)))
	people := map[string]*person{"nobody": {t: t}, "token": {t: t, bearer: secret}}
	for name := range roles {
		people[name] = &person{t: t}
		form := url.Values{"username": {name}, "password": {testPassword}}.Encode()
		if w := people[name].send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form)); w.Code != http.StatusFound {
			t.Fatalf("%s cannot sign in: %d", name, w.Code)
		}
	}
	return s, people
}

// What belongs to one person is not for another one with the same role.
func TestOwnThings(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "rita": "reader", "root": "admin"})
	ana, ben, rita, root := by["ana"], by["ben"], by["rita"], by["root"]

	id := ana.v1(s, "POST /views", object{"name": "mine", "path": "/hosts?q=secret"}, 201)["id"].(string)
	for name, p := range by {
		if name == "ana" || name == "nobody" {
			continue
		}
		equal(t, "views of "+name, len(p.v1(s, "GET /views", nil, 200)["items"].([]any)), 0)
	}
	rita.v1(s, "GET /views/"+id, nil, 404)
	rita.v1(s, "DELETE /views/"+id, nil, 404)
	equal(t, "the view of the other", len(ana.v1(s, "GET /views", nil, 200)["items"].([]any)), 1)

	ana.v1(s, "POST /vulnerabilities/CVE-1/comments", object{"text": "hello"}, 201)
	at := "/vulnerabilities/CVE-1/comments/" + ben.v1(s, "GET /vulnerabilities/CVE-1/comments", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	ben.v1(s, "DELETE "+at, nil, 403)
	rita.v1(s, "DELETE "+at, nil, 403)
	root.v1(s, "DELETE "+at, nil, 204)

	root.v1(s, "PATCH /settings", object{"values": object{"approval": "analyst"}, "revision": 0}, 200)
	ids := ana.decide(s, "CVE-1", "Duplicate")
	ana.v1(s, "POST /decisions/approve", object{"ids": ids}, 403)
	ana.v1(s, "POST /decisions/"+ids.([]any)[0].(string)+"/approve", nil, 403)
	ben.v1(s, "POST /decisions/undo", object{"ids": ids}, 409)
	equal(t, "before the approval", ana.stateOf(s, "CVE-1"), "Needs review")
	ben.v1(s, "POST /decisions/"+ids.([]any)[0].(string)+"/approve", nil, 204)
	equal(t, "after it", ana.stateOf(s, "CVE-1"), "Duplicate")
	root.v1(s, "PATCH /settings", object{"values": object{"approval": "admin"}, "revision": 1}, 200)
	ids = root.decide(s, "CVE-2", "Duplicate")
	ben.v1(s, "POST /decisions/approve", object{"ids": ids}, 403)
	root.v1(s, "POST /decisions/approve", object{"ids": ids}, 403)

	// A change of the account counts from the next request.
	root.v1(s, "PATCH /users/ben", object{"role": "reader"}, 200)
	ben.v1(s, "POST /vulnerabilities/CVE-1/comments", object{"text": "late"}, 403)
	root.v1(s, "PATCH /users/ana", object{"disabled": true}, 200)
	ana.v1(s, "GET /summary", nil, 401)
	password := root.v1(s, "POST /users/rita/password", nil, 200)["password"]
	rita.v1(s, "GET /summary", nil, 401)
	form := url.Values{"username": {"rita"}, "password": {password.(string)}}.Encode()
	rita.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))
	rita.v1(s, "GET /vulnerabilities", nil, 403) // first a new password

	root.v1(s, "DELETE /tokens/"+root.v1(s, "GET /tokens", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string), nil, 204)
	by["token"].v1(s, "GET /summary", nil, 401)
	for path, answer := range map[string]*httptest.ResponseRecorder{"users": root.send(s, "GET", "/api/v1/users", "", nil), "tokens": root.send(s, "GET", "/api/v1/tokens", "", nil), "settings": root.send(s, "GET", "/api/v1/settings", "", nil), "about": root.send(s, "GET", "/api/v1/about", "", nil)} {
		for _, secret := range []string{"scrypt", "secret-of-the-indexer", "nothing@"} {
			if strings.Contains(answer.Body.String(), secret) {
				t.Errorf("%s tells %q", path, secret)
			}
		}
	}
}

// Among the accounts, an administrator cannot lock themselves out: with only one, nobody could let them in again.
func TestOwnAccountStaysOpen(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "root": "admin"})
	root := by["root"]
	refused := func(what string, body any, says string) {
		t.Helper()
		equal(t, what, root.v1(s, what, body, 400)["detail"], any(says))
	}
	refused("POST /users/root/password", nil, "You cannot reset your own password here. Change it in your profile")
	refused("DELETE /users/root", nil, "You cannot delete your own account")
	refused("PATCH /users/root", object{"disabled": true}, "You cannot remove your own administrator access")
	refused("PATCH /users/root", object{"role": "analyst"}, "You cannot remove your own administrator access")
	root.v1(s, "GET /summary", nil, 200)
	equal(t, "a temporary password", root.v1(s, "GET /users/root", nil, 200)["mustChange"], any(false))
	records, err := s.db.Records(t.Context())
	ok(t, err)
	equal(t, "in the audit trail", slices.ContainsFunc(records, func(r store.Record) bool { return r.Subject == "root" }), false)

	// Another administrator can.
	by["ana"].v1(s, "POST /users/root/password", nil, 200)
	root.v1(s, "GET /summary", nil, 401)
}

// Whoever opens the panels of many CVEs at once, or a script that asks for all of them, must not flood the indexer: it
// also serves Wazuh itself.
func TestFewQuestionsToTheScannerAtOnce(t *testing.T) {
	found := map[string][]string{"web": {}}
	for i := range 40 {
		found["web"] = append(found["web"], fmt.Sprint("CVE-", i))
	}
	x := newIndexer(t, found)
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	before, hold := x.count(), make(chan struct{})
	x.set(found, hold)
	var asking sync.WaitGroup
	for i := range 40 {
		asking.Go(func() { (&person{t: t}).v1(s, fmt.Sprint("GET /vulnerabilities/CVE-", i, "/details"), nil, 200) })
	}
	time.Sleep(time.Second)
	if n := x.count() - before; n > mostDetails {
		t.Errorf("%d questions at once", n)
	}
	close(hold)
	asking.Wait()
	equal(t, "questions in all, two for each", x.count()-before, 80)
}

// The details of one CVE take 1.6 MB when it is on 10,000 hosts, and anybody can ask for all CVEs one after the other.
func TestFewDetailsStayInMemory(t *testing.T) {
	found := map[string][]string{"web": {}}
	for i := range 60 {
		found["web"] = append(found["web"], fmt.Sprint("CVE-", i))
	}
	s := onFile(t, liveSettings(t, newIndexer(t, found), nil), ":memory:", "a")
	readNow(t, s, "one")
	for i := range 60 {
		(&person{t: t}).v1(s, fmt.Sprint("GET /vulnerabilities/CVE-", i, "/details"), nil, 200)
	}
	if n := len(s.details.items); n > 50 {
		t.Errorf("%d CVEs in memory", n)
	}
}

// A token works as long as the account that made it is an active administrator.
func TestTokensEndWithTheirMaker(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "root": "admin"})
	root := by["root"]
	tokens := func() map[string]any {
		out := map[string]any{}
		for _, x := range root.v1(s, "GET /tokens", nil, 200)["items"].([]any) {
			out[x.(map[string]any)["name"].(string)] = x.(map[string]any)["ended"]
		}
		return out
	}
	make := func(p *person, name, kind string) *person {
		return &person{t: t, bearer: p.v1(s, "POST /tokens", object{"name": name, "days": 5, "kind": kind}, 201)["token"].(string)}
	}
	read, reports, other := make(by["ana"], "ana reads", "read"), make(by["ana"], "ana reports", "reports"), make(root, "root reads", "read")
	try := func(what string, status int, ended bool) {
		t.Helper()
		equal(t, what+": reading", read.send(s, "GET", "/api/v1/summary", "", nil).Code, status)
		// 415 or another answer about the empty file means that the token was taken.
		equal(t, what+": reports", reports.send(s, "POST", "/api/v1/reports", "application/octet-stream", nil).Code == 401, status == 401)
		equal(t, what+": the other", other.send(s, "GET", "/api/v1/summary", "", nil).Code, 200)
		equal(t, what+": of a person from the provider", by["token"].send(s, "GET", "/api/v1/summary", "", nil).Code, 200)
		equal(t, what+": the list", fmt.Sprint(tokens()), fmt.Sprintf("map[ana reads:%t ana reports:%t root reads:false script:false]", ended, ended))
	}
	try("at first", 200, false)
	root.v1(s, "PATCH /users/ana", object{"disabled": true}, 200)
	try("disabled", 401, true)
	root.v1(s, "PATCH /users/ana", object{"disabled": false}, 200)
	try("enabled", 200, false)
	root.v1(s, "PATCH /users/ana", object{"role": "analyst"}, 200)
	try("no administrator", 401, true)
	root.v1(s, "PATCH /users/ana", object{"role": "admin"}, 200)
	root.v1(s, "DELETE /users/ana", nil, 204)
	try("deleted", 401, true)
	time.Sleep(2 * time.Millisecond)
	root.v1(s, "POST /users", object{"username": "ana", "name": "Another Ana", "role": "admin"}, 201)
	try("another person with this name", 401, true)
}

// Every token names who made it. One that does not could not end with an account, so it opens nothing.
func TestATokenWithoutAMakerDoesNotWork(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin"})
	secret, token := auth.NewToken("build", "Root", time.Hour)
	try := func(actor string, status int) {
		t.Helper()
		token.Actor = actor
		ok(t, s.db.SaveToken(t.Context(), stored(token)))
		equal(t, "made by "+actor, (&person{t: t, bearer: secret}).send(s, "GET", "/api/v1/summary", "", nil).Code, status)
		for _, x := range by["root"].v1(s, "GET /tokens", nil, 200)["items"].([]any) {
			if x := x.(map[string]any); x["name"] == "build" {
				equal(t, "the list, made by "+actor, x["ended"], status == 401)
			}
		}
	}
	try("local:root", 200)
	try("", 401)
}

// Whoever gets the user name of a deleted account gets nothing else of it.
func TestAUserNameUsedAgain(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "root": "admin"})
	ana, root := by["ana"], by["root"]
	ana.v1(s, "POST /views", object{"name": "mine", "path": "/hosts?q=secret"}, 201)
	ana.v1(s, "POST /vulnerabilities/CVE-1/comments", object{"text": "hello"}, 201)
	root.v1(s, "POST /views", object{"name": "stays", "path": "/hosts"}, 201)
	root.v1(s, "DELETE /users/ana", nil, 204)
	time.Sleep(2 * time.Millisecond)
	made := root.v1(s, "POST /users", object{"username": "ana", "name": "Another Ana", "role": "analyst"}, 201)
	next := &person{t: t}
	form := url.Values{"username": {"ana"}, "password": {made["password"].(string)}}.Encode()
	next.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))
	next.v1(s, "PUT /me/password", object{"current": made["password"], "next": "another passphrase for tests"}, 204)
	form = url.Values{"username": {"ana"}, "password": {"another passphrase for tests"}}.Encode()
	next.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))
	equal(t, "views", len(next.v1(s, "GET /views", nil, 200)["items"].([]any)), 0)
	equal(t, "views of others", len(root.v1(s, "GET /views", nil, 200)["items"].([]any)), 1)
	comment := next.v1(s, "GET /vulnerabilities/CVE-1/comments", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "own", comment["own"], any(false))
	next.v1(s, "DELETE /vulnerabilities/CVE-1/comments/"+comment["id"].(string), nil, 403)
}
