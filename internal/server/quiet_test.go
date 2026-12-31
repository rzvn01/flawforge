package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
)

// Errors for the operator name hosts, ports and files. Readers learn only that something does not work.
func TestReadersSeeNoInnerNames(t *testing.T) {
	s, by := withPeople(t, map[string]string{"rita": "reader", "root": "admin"})
	s.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) {
		return nil, fmt.Errorf("reading: %w", &url.Error{Op: "Get", URL: "https://wazuh-api.inner:55000/agents", Err: errors.New("dial tcp 10.9.8.7:55000: connection refused")})
	})
	s.assess(t.Context())
	for _, path := range []string{"GET /summary"} {
		text, _ := json.Marshal(by["rita"].v1(s, path, nil, 200))
		if strings.Contains(string(text), "wazuh-api.inner") || strings.Contains(string(text), "10.9.8.7") || !strings.Contains(string(text), "The Wazuh API cannot be reached") {
			t.Errorf("%s: %s", path, text)
		}
	}
	for text, want := range map[string]string{"Wazuh API sign-in failed: HTTP 401": "Wazuh API sign-in failed: HTTP 401", `ERROR: relation "triage_blobs" (SQLSTATE 42P01)`: "It failed. The log of FlawForge says more"} {
		equal(t, text, checksProblem(errors.New(text)), want)
	}
	for err, want := range map[error]string{
		fmt.Errorf("the Wazuh API failed for 20 agents, keeping the previous results: %w", &net.OpError{Op: "read", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 9, 8, 7), Port: 55000}, Err: errors.New("reset")}): "The Wazuh API cannot be reached",
		fmt.Errorf("the Wazuh API failed for 20 agents, keeping the previous results: %w", errors.New("Wazuh API /sca/001: HTTP 500")):                                                                                 "Wazuh API /sca/001: HTTP 500",
		fmt.Errorf("the Wazuh API failed for 20 agents, keeping the previous results: %w", errors.New("invalid character 'x' of 10.9.8.7")):                                                                            "It failed. The log of FlawForge says more",
		fmt.Errorf("%w: the Wazuh API allows it agent:restart", scan.ErrNotReadOnly):                                                                                                                                   "The user of the Wazuh API can change something there, so it is not used. The log of FlawForge says what",
	} {
		equal(t, err.Error(), checksProblem(err), want)
	}
	unread := []connection{{ID: "1", Unread: []string{"shop: Something in front of scanner.inner:443 blocks FlawForge (403 without a word)."}, Bad: []string{"web:1: The file ends at scanner.inner"}}}
	forReaders(unread)
	equal(t, "unread", fmt.Sprint(unread[0].Unread, unread[0].Bad), "[shop] [web:1]")
	list := []connection{{ID: "1", Problem: "The connection to scanner.inner:9390 failed.", Do: "Look at /etc/secret."}, {ID: "2"}}
	forReaders(list)
	equal(t, "for readers", fmt.Sprint(list[0].Problem, list[0].Do, list[1].Problem), "It cannot be read now. An administrator can see why.")
}

func TestTheDescriptionDoesNotTellTheVersion(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin"})
	s.version = "9.8.7-inner"
	if w := by["nobody"].send(s, "GET", "/api/v1/openapi.json", "", nil); w.Code != 200 || strings.Contains(w.Body.String(), s.version) {
		t.Error(w.Code, "the version is told to everybody")
	}
}

// Somebody who sends slowly keeps only the own next file waiting.
func TestASlowUploadBlocksNobodyElse(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst"})
	data, err := os.ReadFile("../report/testdata/trivy-image.json")
	ok(t, err)
	body, slow := io.Pipe()
	r := by["ana"].request("POST", "/api/v1/reports?name=slow", "application/octet-stream", nil)
	r.Body, r.ContentLength = body, -1
	first := make(chan *httptest.ResponseRecorder)
	go func() { first <- by["ana"].do(s, r) }()
	slow.Write(data[:100])
	second := make(chan int, 1)
	go func() {
		second <- by["ben"].send(s, "POST", "/api/v1/reports?name=fast", "application/octet-stream", data).Code
	}()
	select {
	case code := <-second:
		equal(t, "the other", code, 200)
	case <-time.After(10 * time.Second):
		t.Error("the other waits for the slow one")
	}
	io.Copy(slow, bytes.NewReader(data[100:]))
	slow.Close()
	equal(t, "the slow one", (<-first).Code, http.StatusOK)
}

func TestTheQueueOfSenders(t *testing.T) {
	q := queue{most: 2}
	in := func(who string) bool { return q.enter(t.Context(), who, 20*time.Millisecond) }
	equal(t, "first", []bool{in("a"), in("a"), in("b"), in("c")}, []bool{true, false, true, false})
	go func() { time.Sleep(10 * time.Millisecond); q.leave("a") }()
	equal(t, "after one left", q.enter(t.Context(), "c", 5*time.Second), true)
}

// The environment can get a longer default than the administrators allow. Their limit stays.
func TestTheLongestDecisionStays(t *testing.T) {
	c := liveSettings(t, newIndexer(t, nil), map[string]string{"DEFAULT_EXPIRY_DAYS": "90"})
	s := onFile(t, c, ":memory:", "a")
	save := func(values map[string]json.RawMessage) {
		t.Helper()
		ok(t, s.db.SaveSettings(t.Context(), store.SettingsChange{Values: values}, s.db.Settings().N))
	}
	save(map[string]json.RawMessage{"maxExpiryDays": json.RawMessage("60")})
	now, _ := s.settings()
	equal(t, "lengths", []int{now.DefaultExpiryDays, now.MaxExpiryDays}, []int{60, 60})
	save(map[string]json.RawMessage{"approval": json.RawMessage(`"admin"`), "ofANewerVersion": json.RawMessage("1"), "notice": json.RawMessage("7")})
	now, _ = s.settings()
	equal(t, "the other settings", now.Approval, "admin")
	save(map[string]json.RawMessage{"maxExpiryDays": json.RawMessage(`"x"`)})
	now, _ = s.settings()
	equal(t, "not valid", []int{now.DefaultExpiryDays, now.MaxExpiryDays}, []int{90, 365})
}

// Reading the texts of a large report takes memory, so it happens once for a CVE and not many times at the same moment.
func TestTextsOfReportsAreReadOnce(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst"})
	data, err := os.ReadFile("../report/testdata/trivy-image.json")
	ok(t, err)
	equal(t, "report", by["ana"].send(s, "POST", "/api/v1/reports?name=shop", "application/octet-stream", data).Code, 200)
	cve := ""
	for _, x := range by["ana"].v1(s, "GET /vulnerabilities?scanner=Trivy", nil, 200)["items"].([]any) {
		cve = x.(map[string]any)["id"].(string)
	}
	ask := func() string {
		text, _ := json.Marshal(by["ana"].v1(s, "GET /vulnerabilities/"+cve+"/details", nil, 200))
		return string(text)
	}
	first := ask()
	s.unpacking <- struct{}{} // nobody can read now
	equal(t, "from memory", ask(), first)
	<-s.unpacking
}

// A problem of the database is no reason to refuse a report, and its text is not for the one who hands it in.
func TestDatabaseErrorsAreNoRefusal(t *testing.T) {
	s, _ := withPeople(t, map[string]string{"ana": "analyst"})
	h, err := s.handed(t.Context(), handedBy{})
	ok(t, err)
	_, err = h.Texts("x")
	ok(t, err)
	s.db.Close()
	_, texts := h.Texts("x")
	_, waiting := h.Waiting("x")
	equal(t, "outages", []bool{isOutage(texts), isOutage(waiting), isOutage(errors.New("This report is too old"))}, []bool{true, true, false})
}

// Whoever loses the rights while the body of a change is on its way does not get it done any more.
func TestRightsCountWhenTheBodyIsThere(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "root": "admin"})
	begin := func() (*io.PipeWriter, chan int) {
		body, slow := io.Pipe()
		r := by["ana"].request("POST", "/api/v1/users", "application/json", nil)
		r.Body, r.ContentLength = body, -1
		done := make(chan int, 1)
		go func() { done <- by["ana"].do(s, r).Code }()
		io.WriteString(slow, `{"username":"eve",`)
		return slow, done
	}
	end := func(slow *io.PipeWriter) { io.WriteString(slow, `"role":"admin"}`); slow.Close() }
	slow, done := begin()
	by["root"].v1(s, "PATCH /users/ana", object{"role": "reader"}, 200)
	end(slow)
	equal(t, "another role", <-done, 403)
	by["root"].v1(s, "PATCH /users/ana", object{"role": "admin"}, 200)
	slow, done = begin()
	by["root"].v1(s, "PATCH /users/ana", object{"disabled": true}, 200)
	end(slow)
	equal(t, "disabled", <-done, 401)
	// A session that nobody used while the account was off does not come back with it.
	by["root"].v1(s, "PATCH /users/ana", object{"disabled": false}, 200)
	by["ana"].v1(s, "GET /summary", nil, 401)
	by["root"].v1(s, "GET /users/eve", nil, 404)
}

// Unlocking an account and a new password let everybody try again; the list says when strangers have to wait.
func TestUnlockingAnAccount(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "root": "admin"})
	later := store.Stamp(time.Now().Add(time.Hour))
	lock := func() {
		_, err := s.db.ChangeUser(t.Context(), "ana", func(u *store.User) bool {
			u.LockedUntil, u.Tries, u.Failed = later, []store.Try{{From: "a1", N: 20, At: later}}, 3
			return true
		})
		ok(t, err)
	}
	lock()
	equal(t, "locked", by["root"].v1(s, "GET /users/ana", nil, 200)["locked"], any(true))
	by["root"].v1(s, "PATCH /users/ana", object{"locked": false}, 200)
	u, err := s.db.User(t.Context(), "ana")
	ok(t, err)
	equal(t, "unlocked", []any{u.LockedUntil, len(u.Tries), u.Failed, len(u.Known)}, []any{"", 0, 0, 2})
	lock()
	by["root"].v1(s, "POST /users/ana/password", nil, 200)
	u, err = s.db.User(t.Context(), "ana")
	ok(t, err)
	equal(t, "new password", []any{u.LockedUntil, len(u.Tries), u.Failed, len(u.Known)}, []any{"", 0, 0, 0})
}

// A file can take minutes too. Whoever loses the rights meanwhile, or the token, changes nothing with it.
func TestRightsCountWhenTheFileIsThere(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "root": "admin"})
	data, err := os.ReadFile("../report/testdata/trivy-image.json")
	ok(t, err)
	made := by["root"].v1(s, "POST /tokens", object{"name": "pipeline", "days": 5, "kind": "reports"}, 201)
	script := &person{t: t, bearer: made["token"].(string)}
	for name, c := range map[string]struct {
		who  *person
		end  string
		body any
		want int
		done int
	}{
		"an account":   {by["ana"], "PATCH /users/ana", object{"disabled": true}, 401, 200},
		"an API token": {script, "DELETE /tokens/" + made["id"].(string), nil, 401, 204},
	} {
		body, slow := io.Pipe()
		r := c.who.request("POST", "/api/v1/reports?name="+url.QueryEscape(name), "application/octet-stream", nil)
		r.Body, r.ContentLength = body, -1
		got := make(chan int, 1)
		go func() { got <- c.who.do(s, r).Code }()
		slow.Write(data[:100])
		by["root"].v1(s, c.end, c.body, c.done)
		slow.Write(data[100:])
		slow.Close()
		equal(t, name, <-got, c.want)
	}
	equal(t, "assets", len(s.reports.Load().All()), 0)
}

// An owner team can be removed while an account still has it. That must not keep anybody from ending the account.
func TestAnAccountOfARemovedTeam(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "admin", "root": "admin"})
	_, err := s.db.ChangeUser(t.Context(), "ana", func(u *store.User) bool { u.Groups = []string{"g-gone"}; return true })
	ok(t, err)
	by["root"].v1(s, "PATCH /users/ana", object{"disabled": true}, 200)
	by["root"].v1(s, "PATCH /users/ana", object{"groups": []string{"g-gone"}}, 400)
	by["root"].v1(s, "POST /users", object{"username": "eve", "role": "reader", "groups": []string{"g-gone"}}, 400)
}

// A tab that belongs to one person must not go on as the next one who signs in in the same browser.
func TestATabOfSomebodyElse(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst"})
	mark := by["ana"].send(s, "GET", "/api/v1/summary", "", nil).Header().Get("Account")
	if mark == "" || strings.Contains(mark, "ana") {
		t.Fatal(mark)
	}
	comment := func(p *person) int {
		r := p.request("POST", "/api/v1/vulnerabilities/CVE-1/comments", "application/json", []byte(`{"text":"hello"}`))
		r.Header.Set("Account", mark)
		return p.do(s, r).Code
	}
	equal(t, "the same person", comment(by["ana"]), 201)
	equal(t, "another person", comment(by["ben"]), 409)
	equal(t, "a script", by["token"].send(s, "GET", "/api/v1/summary", "", nil).Header().Get("Account"), "")
}

// What was on the screen counts: a finding that is rated higher now is not decided on unseen.
func TestWhatWasShownCounts(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst"})
	ana := by["ana"]
	id := ana.v1(s, "GET /hosts", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	body := func(severity string) object {
		return object{"cves": []string{"CVE-1"}, "severities": []string{severity}, "state": "investigating", "owner": "g-ot", "revision": 0}
	}
	at := "POST /hosts/" + url.PathEscape(id) + "/decisions/preview"
	equal(t, "as shown", ana.v1(s, at, body("high"), 200)["count"], any(1.0))
	equal(t, "higher on the page", ana.v1(s, at, body("critical"), 200)["count"], any(1.0))
	if text := fmt.Sprint(ana.v1(s, at, body("medium"), 409)["detail"]); !strings.Contains(text, "CVE-1 is rated higher now") {
		t.Error(text)
	}
}

// Without a local administrator, one who signs in with a provider still ends other accounts.
func TestAccountsWithoutALocalAdministrator(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "root": "admin"})
	_, err := s.db.ChangeUser(t.Context(), "root", func(u *store.User) bool { u.Disabled = true; return true })
	ok(t, err)
	s.auth = auth.Demo(accounts{s.db}, true) // as somebody who is not in the list
	(&person{t: t}).v1(s, "PATCH /users/ana", object{"disabled": true}, 200)
	_ = by
}

// A view that was saved while its account went does not wait for the next one with this name.
func TestLeftView(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin"})
	ok(t, s.db.SaveView(t.Context(), "local:ana", store.View{Name: "left", Page: "/hosts"}))
	by["root"].v1(s, "POST /users", object{"username": "ana", "role": "reader"}, 201)
	all, err := s.db.Views(t.Context(), "local:ana")
	ok(t, err)
	equal(t, "views", len(all), 0)
}

func TestOneExportForEachPerson(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader", "ben": "reader"})
	if !s.readers.enter(t.Context(), "local:ana", time.Second) {
		t.Fatal("no place")
	}
	equal(t, "another person", by["ben"].send(s, "GET", "/api/v1/exports/hosts.csv", "", nil).Code, 200)
	early, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	r := by["ana"].request("GET", "/api/v1/exports/hosts.csv", "", nil).WithContext(early)
	equal(t, "a second one", by["ana"].do(s, r).Code, http.StatusServiceUnavailable)
	s.readers.leave("local:ana")
}

// What a reader sees of an error names no host, file or folder of the server. An administrator sees it all.
func TestErrorsForReaders(t *testing.T) {
	s, by := withPeople(t, map[string]string{"rita": "reader", "root": "admin"})
	const feed, checks = "dial tcp 10.9.8.7:3128: connection refused", "The file /run/secrets/wazuh cannot be read"
	s.status.mu.Lock()
	s.status.feeds, s.status.checks = feed, checks
	s.status.mu.Unlock()
	for _, path := range []string{"/api/v1/about", "/api/v1/summary"} {
		all := map[string]string{}
		for _, who := range []string{"root", "rita", "token"} {
			all[who] = by[who].send(s, "GET", path, "", nil).Body.String()
		}
		if !strings.Contains(all["root"], "10.9.8.7") && !strings.Contains(all["root"], "/run/secrets") {
			t.Error(path, "tells the administrator nothing")
		}
		for _, who := range []string{"rita", "token"} {
			if strings.Contains(all[who], "10.9.8.7") || strings.Contains(all[who], "/run/secrets") {
				t.Error(path, "tells", who, "too much")
			}
		}
	}
	for _, known := range []string{"", checksLate, "Wazuh API /sca/001: HTTP 500"} {
		equal(t, "a known sentence", forReader(known), known)
	}
}

// Two administrators remove each other at the same moment. One of them stays.
func TestTheLastTwoAdministrators(t *testing.T) {
	s, err := New(t.Context(), withoutWazuh(t, map[string]string{"DATABASE_URL": schema(t), "ADMIN_USERNAME": "one", "ADMIN_PASSWORD": testPassword}).cfg)
	ok(t, err)
	t.Cleanup(s.Close)
	ok(t, s.startReports(t.Context()))
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	by := map[string]*person{}
	for _, name := range []string{"one", "two"} {
		ok(t, s.db.SaveUser(t.Context(), store.User{Username: name, Name: name, Role: "admin", Hash: hash, Changed: "x"}))
		by[name] = &person{t: t}
		form := url.Values{"username": {name}, "password": {testPassword}}.Encode()
		if w := by[name].send(s, "POST", "/login", "application/x-www-form-urlencoded", []byte(form)); w.Code != http.StatusFound {
			t.Fatal(w.Code)
		}
	}
	before, err := s.db.Users(t.Context())
	ok(t, err)
	var mu sync.Mutex
	codes := map[int]int{}
	count := func(code int) { mu.Lock(); defer mu.Unlock(); codes[code]++ }
	for round := range 30 {
		for _, u := range before {
			ok(t, s.db.SaveUser(t.Context(), u))
		}
		var all sync.WaitGroup
		begin := make(chan struct{})
		for me, other := range map[string]string{"one": "two", "two": "one"} {
			all.Go(func() {
				<-begin
				if round%2 == 0 {
					count(by[me].send(s, "DELETE", "/api/v1/users/"+other, "", nil).Code)
				} else {
					count(by[me].send(s, "PATCH", "/api/v1/users/"+other, "application/json", []byte(`{"disabled":true}`)).Code)
				}
			})
		}
		close(begin)
		all.Wait()
		users, err := s.db.Users(t.Context())
		ok(t, err)
		if !slices.ContainsFunc(users, func(u store.User) bool { return u.Role == "admin" && !u.Disabled }) {
			t.Fatal("nobody is left in round", round)
		}
	}
	if codes[400] == 0 {
		t.Log("they never met", codes)
	}
}

// Bytes that are no text in an address are no fault of the server.
func TestAddressesThatAreNoText(t *testing.T) {
	s, err := New(t.Context(), liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), map[string]string{"DATABASE_URL": schema(t), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": testPassword}))
	ok(t, err)
	t.Cleanup(s.Close)
	ok(t, s.refresh(t.Context(), time.Hour))
	_, err = s.db.ChangeUser(t.Context(), "admin", func(u *store.User) bool { u.MustChange = false; return true })
	ok(t, err)
	me := &person{t: t}
	me.signIn(s, testPassword)
	for _, e := range slices.Concat(calls, exports) {
		method, path, _ := strings.Cut(e.at, " ")
		if method != "GET" {
			continue
		}
		path = regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(path, "a%FFb")
		for _, address := range []string{path, path + "?q=%FF&host=%FF&team=%FF&group=%FF&cve=%FF&id=%FF"} {
			if w := me.send(s, "GET", address, "", nil); w.Code >= 500 {
				t.Errorf("%s: %d %s", address, w.Code, w.Body)
			}
		}
	}
}
