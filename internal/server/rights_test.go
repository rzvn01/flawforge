package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

var allMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// caller sends one request of somebody and tells whether it got through.
type caller func(method, path, kind string, change func(*http.Request)) bool

func fromElsewhere(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }
func nowhereAtAll(r *http.Request) {
	r.Header.Del("Origin")
	r.Header.Del("Sec-Fetch-Site")
}
func asForm(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") }

// callers are all kinds of people and scripts, in a real installation and in the public demo.
func callers(t *testing.T) (map[string]caller, *Server) {
	s, by := withPeople(t, map[string]string{"reader": "reader", "analyst": "analyst", "admin": "admin", teamOnly: auth.TeamReader})
	for name, days := range map[string]time.Duration{"reports": time.Hour, "expired": -time.Hour} {
		make := auth.NewReportToken
		if name == "expired" {
			make = auth.NewToken
		}
		secret, token := make(name, "Admin", days)
		token.Actor = "local:admin"
		ok(t, s.db.SaveToken(t.Context(), stored(token)))
		by[name] = &person{t: t, bearer: secret}
	}
	secret, token := auth.NewDecisionToken("decides", "Admin", time.Hour)
	token.Actor = "local:admin"
	ok(t, s.db.SaveToken(t.Context(), stored(token)))
	by[deciding] = &person{t: t, bearer: secret}
	// Somebody with a temporary password.
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	ok(t, s.db.SaveUser(t.Context(), store.User{Username: "temporary", Name: "x", Role: "admin", Groups: []string{}, Hash: hash, Changed: "x", MustChange: true}))
	by["temporary"] = &person{t: t}
	form := url.Values{"username": {"temporary"}, "password": {testPassword}}.Encode()
	by["temporary"].send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))

	out := map[string]caller{}
	of := func(p *person, always func(*http.Request)) caller {
		return func(method, path, kind string, change func(*http.Request)) bool {
			s.limits.mu.Lock()
			clear(s.limits.from)
			s.limits.mu.Unlock()
			r := p.request(method, path, kind, []byte("{}"))
			for _, f := range []func(*http.Request){always, change} {
				if f != nil {
					f(r)
				}
			}
			return arrived(p.do(s, r))
		}
	}
	for name, p := range by {
		out[name] = of(p, nil)
	}
	// The token of a calendar, sent in the address and as a header.
	calendar, feed := auth.NewCalendarToken("calendar", "Admin", "", time.Hour)
	feed.Actor = "local:admin"
	ok(t, s.db.SaveToken(t.Context(), stored(feed)))
	withToken := of(&person{t: t, bearer: calendar}, nil)
	out["calendar"] = func(method, path, kind string, change func(*http.Request)) bool {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		return withToken(method, path+sep+"token="+calendar, kind, change)
	}
	out["admin from another site"] = of(by["admin"], fromElsewhere)
	out["admin from nowhere"] = of(by["admin"], nowhereAtAll)
	out["admin with a form"] = of(by["admin"], asForm)

	demo := openPublic(t)
	tour := func(always func(*http.Request)) caller {
		p := newTourist(t, demo, "192.0.2.1")
		return func(method, path, kind string, change func(*http.Request)) bool {
			demo.forgetLimits()
			r := p.request(method, path, []byte("{}"))
			r.Header.Set("Origin", demoOrigin)
			r.Header.Set("Content-Type", kind)
			for _, f := range []func(*http.Request){always, change} {
				if f != nil {
					f(r)
				}
			}
			return arrived(p.send(r))
		}
	}
	out["visitor"], out["visitor from another site"] = tour(nil), tour(fromElsewhere)
	return out, s
}

// teamOnly sees only the hosts of the own teams: it may do a part of what a reader may, and forTeamReaders has the list.
const teamOnly = "teamreader"

// deciding is an API token that decides: it reads what a reader reads, and saves, changes and revokes single decisions.
const deciding = "decides"

// arrived tells whether a request got to the route, whose work the test has taken away.
func arrived(w *httptest.ResponseRecorder) bool {
	return strings.Contains(w.Body.String(), "the route itself")
}

// rights reads testdata/rights.txt: who may call each address, in the words that are explained there.
func rights(t *testing.T) map[string][]string {
	t.Helper()
	text, err := os.ReadFile("testdata/rights.txt")
	ok(t, err)
	out := map[string][]string{}
	for line := range strings.Lines(string(text)) {
		if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
			continue
		}
		at, words, found := strings.Cut(line, ": ")
		if !found || out[at] != nil {
			t.Fatalf("testdata/rights.txt: %q", line)
		}
		out[at] = strings.Split(words, ", ")
	}
	return out
}

// mayCall are the callers that words of testdata/rights.txt stand for. What only asks is the same for an administrator on
// the page of another site; a change from there is refused.
func mayCall(t *testing.T, at string, words []string) map[string]bool {
	t.Helper()
	asks, demo, out := strings.HasPrefix(at, "GET "), !slices.Contains(words, "not in the demo"), map[string]bool{}
	for _, word := range words {
		names, ok := map[string][]string{
			"readers": {"reader", "analyst", "admin"}, "people": {"reader", "analyst", "admin", "temporary"}, "analysts": {"analyst", "admin"}, "administrators": {"admin"},
			"temporary password": {"temporary"}, "report token": {"reports"}, "decision token": {deciding}, "calendar token": {"calendar"}, "not in the demo": {},
		}[word]
		if !ok {
			t.Fatalf("testdata/rights.txt: nobody knows what %q is, for %s", word, at)
		}
		for _, name := range names {
			out[name] = true
		}
		if word == "readers" && asks {
			out["token"], out[deciding] = true, true
		}
	}
	out["visitor"] = demo && out["admin"]
	for _, name := range []string{"admin from another site", "admin from nowhere", "admin with a form"} {
		out[name] = asks && out["admin"]
	}
	out["visitor from another site"] = asks && out["visitor"]
	return out
}

// Every address with every method and everybody who could ask: nobody gets to more, or to less, than testdata/rights.txt
// says.
func TestNobodyMayDoMore(t *testing.T) {
	who, _ := callers(t)
	table, forTeams := rights(t), teamReaderWords()

	ran := func(*Server, *call) (any, error) { return object{"this": "is the route itself"}, nil }
	for _, methods := range api {
		for _, e := range methods {
			if e.nothing {
				continue
			}
			does := e.does
			e.does = ran
			defer func() { e.does = does }()
		}
	}

	n, seen := 0, map[string]bool{}
	for path, methods := range api {
		if strings.HasPrefix(path, "/log") || path == "/callback" {
			continue // package auth answers these, and has tests for them
		}
		at := path
		for _, part := range []string{"{cve}", "{id}", "{key}", "{username}"} {
			at = strings.ReplaceAll(at, part, "x")
		}
		at = strings.TrimSuffix(at, "{$}")
		for _, method := range allMethods {
			e := methods[method]
			if method == http.MethodHead {
				e = methods[http.MethodGet]
			}
			address := strings.Replace(method, "HEAD", "GET", 1) + " " + strings.TrimSuffix(path, "{$}")
			may, anyone, kind, query := map[string]bool{}, false, "application/json", ""
			if e != nil && !e.nothing {
				words := table[address]
				if seen[address] = true; words == nil {
					t.Errorf("%s: say in testdata/rights.txt who may call it", address)
					continue
				}
				if anyone = slices.Equal(words, []string{"anyone"}); !anyone {
					may = mayCall(t, address, words)
				}
				if may[teamOnly] = e.page || forTeams[e.at].open(); may[teamOnly] && !may["reader"] && !anyone {
					t.Errorf("%s: a team reader may do more than a reader", address)
				}
				if e.upload {
					kind = "application/octet-stream"
				}
				for _, p := range e.params {
					if p.needed {
						value := "x"
						if p.words != nil {
							value = p.words[0]
						}
						query += map[bool]string{true: "?", false: "&"}[query == ""] + p.name + "=" + value
					}
				}
			}
			for name, ask := range who {
				n++
				if got, want := ask(method, at+query, kind, nil), anyone || may[name]; got != want {
					t.Errorf("%s %s as %s: %v, and the table says %v", method, path, name, got, want)
				}
			}
		}
	}
	for address := range table {
		if !seen[address] {
			t.Errorf("testdata/rights.txt has %s, which is no address", address)
		}
	}
	t.Logf("%d requests", n)
}

// What is not there says so: 404 for an address, 405 with the right ones for a method, and the page for people. None of
// it is for strangers who ask for data.
func TestWhatIsNotThere(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader"})
	for _, c := range []struct {
		who, method, path string
		status            int
		allow, holds      string
	}{
		{"reader", "GET", "/api/v1/nothing", 404, "", `"detail":"Missing route"`}, {"nobody", "GET", "/api/v1/nothing", 401, "", "Sign in again"}, {"reader", "GET", "/api/nothing", 404, "", `"detail":"Missing route"`}, {"reader", "GET", "/api/summary", 404, "", `"detail":"Missing route"`}, {"nobody", "GET", "/api/summary", 401, "", "Sign in again"}, {"reader", "POST", "/api/reports", 404, "", `"detail":"Missing route"`}, {"reader", "GET", "/api", 404, "", `"detail":"Missing route"`},
		{"reader", "PUT", "/api/v1/hosts", 405, "GET, HEAD", "Allow names"}, {"reader", "GET", "/api/v1/decisions/preview", 405, "POST", ""}, {"reader", "TRACE", "/api/v1/decisions/x", 405, "DELETE, GET, HEAD, PATCH", ""}, {"nobody", "PUT", "/api/v1/hosts", 401, "", ""},
		{"reader", "GET", "/nothing", 404, "", "Page not found"}, {"nobody", "GET", "/nothing", 404, "", "Page not found"}, {"nobody", "GET", "/hosts/a/b", 404, "", "Page not found"}, {"reader", "POST", "/hosts", 405, "GET, HEAD", ""}, {"nobody", "GET", "/hosts/x", 200, "", "<title>Sign in"}, {"nobody", "GET", "/login", 200, "", "<title>Sign in"},
		{"reader", "GET", "/hosts/image:a%2Fb:1", 200, "", `id="root"`}, {"reader", "GET", "/hosts/app:https:%2F%2Fexample.org%2F..%2Fx", 200, "", `id="root"`}, {"reader", "GET", "/hosts/../x", 404, "", "Page not found"},
	} {
		w := by[c.who].send(s, c.method, c.path, "application/json", nil)
		if w.Code != c.status || w.Header().Get("Allow") != c.allow && c.allow != "" || !strings.Contains(w.Body.String(), c.holds) {
			t.Errorf("%s as %s: %d, Allow %q, %.300s", c.path, c.who, w.Code, w.Header().Get("Allow"), w.Body)
		}
		kind := w.Header().Get("Content-Type")
		if w.Code >= 400 && (strings.HasPrefix(c.path, "/api") || c.method != "GET") != (kind == "application/problem+json") {
			t.Errorf("%s: %s", c.path, kind)
		}
		if (w.Header().Get("WWW-Authenticate") != "") != (w.Code == 401) {
			t.Errorf("%s: %v", c.path, w.Header())
		}
	}
	for from, to := range map[string]string{"/hosts/": "/hosts", "/vulnerabilities/?q=a%26b": "/vulnerabilities?q=a%26b", "/login": "/"} {
		if w := by["reader"].send(s, "GET", from, "", nil); w.Code != 302 || w.Header().Get("Location") != to {
			t.Errorf("%s: %d %s", from, w.Code, w.Header().Get("Location"))
		}
	}
}

// A page that the browser may keep comes back with the Back button after signing out, with everything that was on it.
func TestNoPageIsKept(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader"})
	n := 0
	for path, methods := range api {
		if e := methods[http.MethodGet]; e == nil || !e.page || strings.HasPrefix(path, "/log") || path == "/callback" {
			continue
		}
		n++
		at := strings.TrimSuffix(strings.NewReplacer("{cve}", "CVE-1", "{id}", "x", "{tab}", "teams").Replace(path), "{$}")
		w := by["reader"].send(s, "GET", at, "", nil)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d, %q", path, w.Code, w.Header())
		}
	}
	if n < 10 {
		t.Errorf("only %d pages", n)
	}
}

// What is about this installation is for people who are signed in, and stays in no cache.
func TestStrangersAndCaches(t *testing.T) {
	s, by := withPeople(t, map[string]string{"admin": "admin"})
	for path, methods := range api {
		at := strings.TrimSuffix(strings.NewReplacer("{cve}", "CVE-1", "{id}", "x", "{key}", "x", "{username}", "admin").Replace(path), "{$}")
		for method, e := range methods {
			if e.page || strings.HasPrefix(path, "/log") || path == "/callback" {
				continue
			}
			if w := by["nobody"].send(s, method, at, "application/json", []byte("{}")); w.Code != 401 && e.who != anybody {
				t.Errorf("%s for a stranger: %d", e.at, w.Code)
			}
			if method == http.MethodGet {
				if w := by["admin"].send(s, method, at, "", nil); w.Header().Get("Cache-Control") != "no-store" || w.Code >= 500 {
					t.Errorf("%s: %d, %q", e.at, w.Code, w.Header().Get("Cache-Control"))
				}
			}
		}
	}
	by["admin"].v1(s, "DELETE /demo/copy", nil, 404)
}
