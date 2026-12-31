package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const chosen = "a passphrase of my own"

// twins are an installation with two replicas on PostgreSQL.
type twins struct {
	*testing.T
	on      [2]*Server
	address string
	root    *person
}

func newTwins(t *testing.T) *twins {
	x := &twins{T: t, address: schema(t)}
	c := liveSettings(t, newIndexer(t, map[string][]string{"web": sixCVEs}), map[string]string{"DATABASE_URL": x.address, "TRUST_PROXY": "1", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	for i := range x.on {
		x.on[i] = start(t, c)
		t.Cleanup(x.on[i].Close)
	}
	for _, s := range x.on {
		eventually(t, "ready", func() bool {
			return !s.missing() && (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
		})
	}
	x.root = &person{t: t}
	x.root.signIn(x.on[0], "the first password")
	x.root.v1(x.on[0], "PUT /me/password", object{"current": "the first password", "next": chosen}, 204)
	x.root = x.signIn("admin", chosen, "192.0.2.1", 0)
	return x
}

// login sends a password from an address and tells whether it was right.
func (x *twins) login(p *person, name, password, address string, replica int) bool {
	r := p.request(http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(url.Values{"username": {name}, "password": {password}}.Encode()))
	r.Header.Set("X-Forwarded-For", address)
	return p.do(x.on[replica], r).Code == http.StatusFound
}

func (x *twins) signIn(name, password, address string, replica int) *person {
	x.Helper()
	p := &person{t: x.T}
	if !x.login(p, name, password, address, replica) {
		x.Fatal(name, "cannot sign in")
	}
	return p
}

// make adds an account that has chosen its password.
func (x *twins) make(name, role string) {
	x.Helper()
	x.calm()
	temporary := x.root.v1(x.on[0], "POST /users", object{"username": name, "name": name, "role": role}, 201)["password"].(string)
	p := x.signIn(name, temporary, "192.0.2.1", 1)
	p.v1(x.on[0], "PUT /me/password", object{"current": temporary, "next": chosen}, 204)
}

// calm lets a test change more in a minute than a person may.
func (x *twins) calm() {
	for _, s := range x.on {
		s.limits.mu.Lock()
		clear(s.limits.from)
		s.limits.mu.Unlock()
	}
}

func (x *twins) status(p *person, replica int, what string, body any) int {
	method, path, _ := strings.Cut(what, " ")
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	return p.send(x.on[replica], method, v1+path, "application/json", data).Code
}

// is asks both replicas with a cookie or a token as somebody has kept it.
func (x *twins) is(what string, p *person, want int) {
	x.Helper()
	for i := range x.on {
		kept := *p
		if got := x.status(&kept, i, "GET /hosts", nil); got != want {
			x.Errorf("%s, replica %d: %d, expected %d", what, i, got, want)
		}
	}
}

const aComment = "POST /vulnerabilities/CVE-1/comments"

// lateBody is a body whose end comes when the test wants it.
type lateBody struct {
	first *strings.Reader
	asked chan struct{}
	open  chan struct{}
	once  sync.Once
	rest  *strings.Reader
}

func (b *lateBody) Read(p []byte) (int, error) {
	if n, err := b.first.Read(p); err == nil {
		return n, nil
	}
	b.once.Do(func() { close(b.asked) })
	<-b.open
	return b.rest.Read(p)
}

// meanwhile sends a request to the second replica and does something while its body is on the way.
func (x *twins) meanwhile(p *person, path, kind, text string, do func()) int {
	b := &lateBody{first: strings.NewReader(text[:3]), asked: make(chan struct{}), open: make(chan struct{}), rest: strings.NewReader(text[3:])}
	r := p.request(http.MethodPost, path, kind, nil)
	r.Body, r.ContentLength = io.NopCloser(b), int64(len(text))
	code := make(chan int, 1)
	go func() {
		w := httptest.NewRecorder()
		x.on[1].ServeHTTP(w, r)
		code <- w.Code
	}()
	<-b.asked
	do()
	close(b.open)
	return <-code
}

// What ends on one replica has ended on the other one, also for a request that is on its way there.
func TestAccessEndsOnBothReplicas(t *testing.T) {
	x := newTwins(t)
	x.make("ana", "analyst")
	x.make("bob", "admin")
	a, b := x.on[0], x.on[1]
	new := func(name string) *person { return x.signIn(name, chosen, "192.0.2.1", 0) }

	ana := new("ana")
	x.is("signed in", ana, 200)
	kept := *ana
	r := ana.request(http.MethodPost, "/logout", "application/x-www-form-urlencoded", nil)
	equal(t, "signing out", ana.do(a, r).Code, http.StatusSeeOther)
	x.is("signed out", &kept, 401)
	equal(t, "a change after it", x.status(&kept, 1, aComment, object{"text": "x"}), 401)

	ana, other := new("ana"), new("ana")
	equal(t, "an analyst", x.status(ana, 1, aComment, object{"text": "x"}), 201)
	x.root.v1(a, "PATCH /users/ana", object{"role": "reader"}, 200)
	equal(t, "a reader now", []int{x.status(ana, 1, aComment, object{"text": "x"}), x.status(other, 0, aComment, object{"text": "x"})}, []int{403, 403})
	x.is("still signed in", ana, 200)
	bob := new("bob")
	equal(t, "an administrator", x.status(bob, 1, "GET /settings", nil), 200)
	x.root.v1(a, "PATCH /users/bob", object{"role": "analyst"}, 200)
	equal(t, "none any more", []int{x.status(bob, 1, "GET /settings", nil), x.status(bob, 0, "POST /tokens", object{"name": "x", "days": 1})}, []int{403, 403})

	for _, c := range []struct {
		what string
		do   func()
	}{
		{"disabled", func() { x.root.v1(a, "PATCH /users/ana", object{"disabled": true}, 200) }},
		{"new temporary password", func() { x.root.v1(a, "POST /users/ana/password", nil, 200) }},
		{"deleted", func() { x.root.v1(a, "DELETE /users/ana", nil, 204) }},
	} {
		x.calm()
		x.root.send(a, http.MethodDelete, v1+"/users/ana", "application/json", nil)
		x.make("ana", "analyst")
		ana := new("ana")
		x.is(c.what+", before", ana, 200)
		code := x.meanwhile(ana, v1+"/vulnerabilities/CVE-1/comments", "application/json", `{"text":"too late"}`, c.do)
		equal(t, c.what+", while a change is on its way", code, 401)
		x.is(c.what, ana, 401)
		if c.what == "disabled" {
			x.root.v1(b, "PATCH /users/ana", object{"disabled": false}, 200)
			x.is("enabled again, with the earlier session", ana, 401)
		}
		if c.what == "deleted" {
			x.make("ana", "admin")
			x.is("another account with the same name", ana, 401)
		}
	}
	for _, text := range x.root.v1(a, "GET /vulnerabilities/CVE-1/comments", nil, 200)["items"].([]any) {
		if text.(map[string]any)["text"] == "too late" {
			t.Error("the late change was saved")
		}
	}

	// A new password ends the other sessions of the account.
	x.calm()
	x.make("eve", "reader")
	one, two := new("eve"), new("eve")
	one.v1(b, "PUT /me/password", object{"current": chosen, "next": chosen + " again"}, 204)
	x.is("the other session", two, 401)
	x.is("the same session", one, 401)
}

func TestTokensEndOnBothReplicas(t *testing.T) {
	x := newTwins(t)
	x.make("bob", "admin")
	a := x.on[0]
	bob := x.signIn("bob", chosen, "192.0.2.1", 1)
	n := 0
	token := func(by *person, kind string) (p *person, id string) {
		n++
		out := by.v1(a, "POST /tokens", object{"name": fmt.Sprint("t", n), "days": 5, "kind": kind}, 201)
		return &person{t: t, bearer: out["token"].(string)}, out["id"].(string)
	}
	p, id := token(x.root, "read")
	x.is("a token", p, 200)
	x.root.v1(a, "DELETE /tokens/"+id, nil, 204)
	x.is("revoked", p, 401)

	const report = `{"SchemaVersion":2,"ArtifactName":"late:1","ArtifactType":"container_image","Results":[]}`
	p, id = token(x.root, "reports")
	code := x.meanwhile(p, v1+"/reports", "application/octet-stream", report, func() { x.root.v1(a, "DELETE /tokens/"+id, nil, 204) })
	equal(t, "a report that was on its way", code, 401)

	for _, change := range []object{{"disabled": true}, {"role": "analyst"}} {
		p, _ = token(bob, "read")
		x.is("of an administrator", p, 200)
		x.root.v1(a, "PATCH /users/bob", change, 200)
		x.is(fmt.Sprint("its maker is changed: ", change), p, 401)
		x.root.v1(a, "PATCH /users/bob", object{"disabled": false, "role": "admin"}, 200)
		bob = x.signIn("bob", chosen, "192.0.2.1", 1)
	}
	p, _ = token(bob, "read")
	x.root.v1(a, "DELETE /users/bob", nil, 204)
	x.make("bob", "admin")
	x.is("its maker is deleted, and the name is used again", p, 401)
	equal(t, "assets of late reports", len(x.root.v1(a, "GET /assets", nil, 200)["items"].([]any)), 0)
}

// Wrong passwords count for both replicas together, and keep nobody out who is signed in.
func TestGuessesOnTwoReplicas(t *testing.T) {
	x := newTwins(t)
	x.make("ana", "analyst")
	ana := x.signIn("ana", chosen, "192.0.2.1", 0)
	for i := range 10 {
		if x.login(&person{t: t}, "ana", "a wrong guess", "198.51.100.1", i%2) {
			t.Fatal("a wrong password is right")
		}
	}
	for i := range x.on {
		equal(t, "the sender has to wait", x.login(&person{t: t}, "ana", chosen, "198.51.100.1", i), false)
		equal(t, "another one does not", x.login(&person{t: t}, "ana", chosen, "203.0.113.9", i), true)
	}
	for i := range 40 {
		x.login(&person{t: t}, "ana", "a wrong guess", fmt.Sprint("198.51.100.", 10+i), i%2)
	}
	for i := range x.on {
		equal(t, "strangers wait", x.login(&person{t: t}, "ana", chosen, "198.51.100.200", i), false)
		equal(t, "a known address does not", x.login(&person{t: t}, "ana", chosen, "192.0.2.1", i), true)
	}
	x.is("signed in all the time", ana, 200)
	for _, u := range x.root.v1(x.on[1], "GET /users", nil, 200)["items"].([]any) {
		if u := u.(map[string]any); u["username"] == "ana" {
			equal(t, "locked in the list", u["locked"], true)
		}
	}
	x.root.v1(x.on[0], "PATCH /users/ana", object{"locked": false}, 200)
	equal(t, "unlocked", x.login(&person{t: t}, "ana", chosen, "198.51.100.200", 1), true)
}

// Whatever happens at the same moment, nothing that has ended comes back.
func TestNothingEndedComesBack(t *testing.T) {
	x := newTwins(t)
	a, b := x.on[0], x.on[1]
	together := func(do ...func()) {
		var all sync.WaitGroup
		begin := make(chan struct{})
		for _, f := range do {
			all.Go(func() { <-begin; f() })
		}
		close(begin)
		all.Wait()
	}
	const rounds = 6
	for n := range rounds {
		x.calm()
		name := fmt.Sprint("user", n)
		x.make(name, "analyst")
		p := x.signIn(name, chosen, "192.0.2.1", 0)
		// A new name has the next request save the session again, while it ends on the other replica.
		x.root.v1(a, "PATCH /users/"+name, object{"name": name + " new"}, 200)
		ask := func() { kept := *p; x.status(&kept, 1, "GET /hosts", nil) }
		together(ask, ask, func() {
			kept := *p
			kept.do(a, kept.request(http.MethodPost, "/logout", "application/x-www-form-urlencoded", nil))
		}, ask)
		x.is("signed out in the middle", p, 401)

		// A sign-in with the old password while an administrator gives a new one.
		var got [3]*person
		in := func(i int) func() {
			return func() {
				if q := (&person{t: t}); x.login(q, name, chosen, "192.0.2.1", i%2) {
					got[i] = q
				}
			}
		}
		together(in(0), in(1), in(2), func() { x.root.v1(b, "POST /users/"+name+"/password", nil, 200) })
		for _, q := range got {
			if q != nil {
				x.is("signed in with the old password", q, 401)
			}
		}

		// A token that is used while it is revoked.
		out := x.root.v1(a, "POST /tokens", object{"name": name, "days": 1}, 201)
		script := &person{t: t, bearer: out["token"].(string)}
		use := func() { x.status(script, 1, "GET /hosts", nil) }
		together(use, func() { x.root.v1(a, "DELETE /tokens/"+out["id"].(string), nil, 204) }, use, use)
		x.is("revoked while it was used", script, 401)
	}

	// Two administrators take the role from each other: one stays.
	x.calm()
	x.make("second", "admin")
	for range rounds {
		x.calm()
		one, two := x.signIn("admin", chosen, "192.0.2.1", 0), x.signIn("second", chosen, "192.0.2.1", 1)
		together(func() { x.status(one, 0, "PATCH /users/second", object{"role": "reader"}) }, func() { x.status(two, 1, "PATCH /users/admin", object{"role": "reader"}) })
		left := one
		if x.status(one, 1, "GET /users", nil) != 200 {
			left = two
		}
		rows := left.v1(a, "GET /users", nil, 200)["items"].([]any)
		if !slices.ContainsFunc(rows, func(u any) bool { u2 := u.(map[string]any); return u2["role"] == "admin" }) {
			t.Fatal("nobody is an administrator")
		}
		for _, name := range []string{"admin", "second"} {
			left.v1(a, "PATCH /users/"+name, object{"role": "admin"}, 200)
		}
	}
}

// One answer of the provider and one session are for one request, and the database has no secret as it is. Binary columns are
// searched too, but not what is compressed in them.
func TestOnceInTheDatabase(t *testing.T) {
	x := newTwins(t)
	for n := range 20 {
		key := fmt.Sprint("key", n)
		ok(t, x.on[0].db.SaveSession(t.Context(), key, object{"until": 1}, time.Minute))
		var mu sync.Mutex
		var all sync.WaitGroup
		once, taken := 0, 0
		for i := range 12 {
			all.Go(func() {
				first, err := x.on[i%2].db.UseOnce(t.Context(), "state:"+key, time.Minute)
				got, err2 := x.on[i%2].db.TakeSession(t.Context(), key)
				mu.Lock()
				defer mu.Unlock()
				if err != nil || err2 != nil {
					t.Error(err, err2)
				}
				if first {
					once++
				}
				if got != nil {
					taken++
				}
			})
		}
		all.Wait()
		equal(t, "used and taken", []int{once, taken}, []int{1, 1})
	}
	ok(t, x.on[0].db.SaveSession(t.Context(), "short", object{"until": 1}, time.Second))
	time.Sleep(1200 * time.Millisecond)
	gone, err := x.on[1].db.Session(t.Context(), "short")
	ok(t, err)
	equal(t, "over", gone == nil, true)

	token := x.root.v1(x.on[0], "POST /tokens", object{"name": "t", "days": 5}, 201)["token"].(string)
	_, cookie, _ := strings.Cut(x.root.cookie, "=")
	db, err := pgx.Connect(t.Context(), x.address)
	ok(t, err)
	defer db.Close(t.Context())
	var tables []string
	rows, err := db.Query(t.Context(), "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()")
	ok(t, err)
	tables, err = pgx.CollectRows(rows, pgx.RowTo[string])
	ok(t, err)
	if len(tables) < 10 {
		t.Fatal(tables)
	}
	for _, table := range tables {
		for what, secret := range map[string]string{"the session": cookie, "the token": token, "the password": chosen} {
			var n int
			ok(t, db.QueryRow(t.Context(), "SELECT count(*) FROM "+pgx.Identifier{table}.Sanitize()+" t WHERE strpos(t::text, $1) > 0 OR strpos(t::text, encode(convert_to($1, 'UTF8'), 'hex')) > 0", secret).Scan(&n))
			if n > 0 {
				t.Errorf("%s is in the table %s", what, table)
			}
		}
	}
}
