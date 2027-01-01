package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A new read keeps the first days, records what was fixed and what came back, and leaves running requests alone.
func TestNewRead(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	me := &person{t: t}
	equal(t, "before the first read", me.v1(s, "GET /summary", nil, 503)["detail"], "Inventory is starting")
	if w := me.send(s, http.MethodGet, "/", "", nil); w.Code != 200 {
		t.Errorf("the page needs no inventory: %d", w.Code)
	}
	if w := me.send(s, http.MethodGet, "/ready", "", nil); w.Code != 503 {
		t.Errorf("ready without an inventory: %d", w.Code)
	}

	readNow(t, s, "one")
	equal(t, "findings", me.v1(s, "GET /about", nil, 200)["pairs"], 3)
	old := s.now.Load()
	x.set(map[string][]string{"web": {"CVE-1", "CVE-3"}, "db": {"CVE-1"}}, nil)
	readNow(t, s, "two")
	equal(t, "a request that is running", old.Inv.CVE("CVE-3"), -1)
	kind := func(cve string) (kinds []any) {
		for _, r := range me.v1(s, "GET /vulnerabilities/"+cve+"/changes", nil, 200)["items"].([]any) {
			kinds = append(kinds, r.(map[string]any)["kind"])
		}
		return
	}
	equal(t, "gone", kind("CVE-2"), "[fixed]")
	equal(t, "new", kind("CVE-3"), "[]")
	x.set(map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}, "db": {"CVE-1"}}, nil)
	readNow(t, s, "three")
	if got := kind("CVE-2"); len(got) != 2 {
		t.Errorf("came back: %v", got)
	}
	team := me.v1(s, "GET /teams/g-ot", nil, 200)
	equal(t, "today's trend", team["trend"].([]any)[0].(map[string]any)["open"], team["open"])
	equal(t, "installed version", me.v1(s, "GET /vulnerabilities/CVE-1/details", nil, 200)["installed"].(map[string]any)["web@web"].([]any)[0].(map[string]any)["version"], "3.0.1")
}

// Two servers on one database are like two replicas: each sees at once what was saved through the other.
func TestReplicas(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2026-0002"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	me := &person{t: t}
	ids := me.decide(a, "CVE-1", "Duplicate")
	equal(t, "on the other", me.stateOf(b, "CVE-1"), "Duplicate")
	me.v1(b, "POST /decisions/undo", object{"ids": ids}, 204)
	equal(t, "taken back", me.stateOf(a, "CVE-1"), "Needs review")

	me.v1(a, "PATCH /settings", object{"values": object{"approval": "admin", "notice": "Hello"}, "revision": 0}, 200)
	in := object{"cve": "CVE-2026-0002", "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "g-ot"}
	in["fingerprint"] = me.v1(b, "POST /decisions/preview", in, 200)["fingerprint"]
	equal(t, "approval switched on elsewhere", me.v1(b, "POST /decisions", in, 201)["waiting"], true)
	equal(t, "waits", me.v1(b, "GET /decisions?list=approvals", nil, 200)["total"], 1)
	equal(t, "nobody approves an own decision", me.v1(b, "GET /decisions?list=approvals&approvable=true", nil, 200)["total"], 0)
	equal(t, "notice", me.v1(b, "GET /summary", nil, 200)["notice"], "Hello")

	// An uploaded list arrives on the other replica through the database.
	list := `{"catalogVersion":"2026.12.20","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0002","dateAdded":"2026-12-20","dueDate":"2027-01-10"}]}`
	if w := me.send(a, http.MethodPut, "/api/v1/exploit-data", "application/octet-stream", []byte(list)); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	equal(t, "exploited here", me.v1(a, "GET /summary", nil, 200)["kevCVEs"], 1)
	eventually(t, "the upload on the other replica", func() bool { return me.v1(b, "GET /summary", nil, 200)["kevCVEs"].(float64) == 1 })
}

func TestDecisionsPauseWhileStale(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	// The next read fails, because SQLite has no shared inventories. The data is still good.
	s.read(t.Context(), 0)
	equal(t, "failed", me.v1(s, "GET /about", nil, 200)["failed"], true)
	equal(t, "fresh data", me.v1(s, "GET /summary", nil, 200)["stale"], false)
	refresh := s.cfg.Refresh
	s.cfg.Refresh = -readLate
	s.read(t.Context(), 0)
	s.cfg.Refresh = refresh
	equal(t, "stale", me.v1(s, "GET /summary", nil, 200)["stale"], true)
	equal(t, "stale for the page", me.v1(s, "GET /sync", nil, 200)["stale"], true)
	if text := me.v1(s, "POST /decisions", object{}, 409)["detail"].(string); !strings.Contains(text, "paused") {
		t.Error(text)
	}
	me.v1(s, "POST /vulnerabilities/CVE-1/comments", object{"text": "still possible"}, 201)
	readNow(t, s, "two")
	me.decide(s, "CVE-1", "Duplicate")
}

func TestSyncOnlyAfterAPause(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	me.v1(s, "POST /sync", nil, 409)
	s.syncPause = 0
	equal(t, "started", me.v1(s, "POST /sync", nil, 202)["started"], true)
	again := me.v1(s, "POST /sync", nil, 202)
	equal(t, "asked twice", []any{again["started"], again["reading"]}, "[false true]")
	if len(s.sync) != 1 {
		t.Error("the read was not asked for once")
	}
}

// Closing ends the regular work, but waits for a round that has begun.
func TestCloseWaits(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	begun, release := make(chan struct{}), make(chan struct{})
	var rounds, finished atomic.Int32
	s.every(0, time.Millisecond, func(ctx context.Context) {
		if rounds.Add(1) == 1 {
			close(begun)
		}
		<-release
		finished.Add(1)
	})
	<-begun
	closed := make(chan struct{})
	go func() { s.Close(); close(closed) }()
	select {
	case <-closed:
		t.Fatal("did not wait")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-closed
	if finished.Load() == 0 || rounds.Load() != finished.Load() {
		t.Errorf("%d rounds, %d finished", rounds.Load(), finished.Load())
	}
}

// assessor plays the configuration assessment.
type assessor func(before *scan.Assessment) (*scan.Assessment, error)

func (a assessor) Assess(_ context.Context, _ []triage.Host, before *scan.Assessment) (*scan.Assessment, error) {
	return a(before)
}

// While the first reading is on its way, the pages show what is there and say so. The next one shows the last whole result.
func TestAPartOfTheAssessment(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	me := &person{t: t}
	key := "p:1:" + strings.Repeat("a", 32)
	some := func(of int, hosts ...string) *scan.Assessment {
		out := &scan.Assessment{Updated: time.Now().UTC().Truncate(time.Second), Checks: map[string]scan.Check{key: {Policy: "p", PolicyName: "P", ID: 1, Title: "T"}}, Agents: map[string][]scan.Policy{}, Of: of}
		for _, h := range hosts {
			out.Agents[h] = []scan.Policy{{Policy: "p", Failed: []string{key}}}
		}
		return out
	}
	told := func(s *Server) string {
		checks := me.v1(s, "GET /summary", nil, 200)["checks"].(map[string]any)
		return fmt.Sprint(checks["reading"], checks["read"], checks["of"], checks["checks"])
	}
	a.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) { return nil, scan.ErrBusy })
	b.assessor = a.assessor
	keep := a.checksProgress(t.Context(), "", nil, true)
	keep.Save(some(2, "web"))
	equal(t, "at the one that reads", told(a), "true 1 2 1")
	ok(t, b.loadChecks(t.Context(), ""))
	equal(t, "at the other one", told(b), "true 1 2 1")
	equal(t, "to go on from", len(b.checksProgress(t.Context(), "", nil, true).Load().Agents), 1)
	keep.Save(some(3, "web", "db"))
	ok(t, b.loadChecks(t.Context(), ""))
	equal(t, "more of it", told(b), "true 2 3 1")

	a.cfg.WazuhAPI.Every = time.Hour
	a.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) { return some(0, "web", "db"), nil })
	a.assess(t.Context())
	equal(t, "all of it", told(a), "<nil> <nil> <nil> 1")
	if part := a.checksProgress(t.Context(), "", nil, false).Load(); part != nil {
		t.Error("the part is still there")
	}
	a.checksProgress(t.Context(), "", nil, false).Save(some(2, "web"))
	ok(t, a.loadChecks(t.Context(), ""))
	equal(t, "during the next one", told(a), "<nil> <nil> <nil> 1")
}

// A replica that was killed cannot give its claim back. Another one goes on when nothing was heard of it for a while, and not
// only when the next reading is due.
func TestAssessmentAfterAHardStop(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	reads := 0
	var during func()
	var problem error
	for _, s := range []*Server{a, b} {
		readNow(t, s, "one")
		s.cfg.WazuhAPI.Every = 12 * time.Hour
		s.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) {
			reads++
			if during != nil {
				during()
			}
			return &scan.Assessment{Updated: time.Now().UTC(), Agents: map[string][]scan.Policy{"web": {{Policy: "p"}}}}, problem
		})
	}
	if killed, err := a.db.ClaimBlob(t.Context(), checksBlob, 0, time.Now().Add(-time.Minute)); err != nil || killed == nil {
		t.Fatal(killed, err)
	}
	b.lease = 2 * time.Minute
	b.assess(t.Context())
	equal(t, "reads while the other may still be at work", reads, 0)
	b.lease = 30 * time.Second
	b.assess(t.Context())
	equal(t, "reads after nothing was heard of it", reads, 1)
	a.assess(t.Context())
	b.assess(t.Context())
	equal(t, "reads before the next one is due", reads, 1)

	// One that is at work for longer says so all the time.
	for _, s := range []*Server{a, b} {
		s.cfg.WazuhAPI.Every, s.lease, s.beat = 0, 2*time.Second, 100*time.Millisecond
	}
	during = func() {
		during = nil
		time.Sleep(3 * time.Second)
		b.assess(t.Context())
		equal(t, "reads at the same time", reads, 2)
	}
	time.Sleep(5 * time.Millisecond)
	a.assess(t.Context())
	equal(t, "reads after the long one", reads, 2)

	// After a failure, nobody asks again at once.
	problem = scan.ErrBusy
	time.Sleep(5 * time.Millisecond)
	a.assess(t.Context())
	b.assess(t.Context())
	equal(t, "reads after a failure", reads, 3)
}

func TestAssessment(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	calls, key := 0, "p:1:"+strings.Repeat("a", 32)
	var failed []string
	a.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) {
		calls++
		out := &scan.Assessment{Updated: time.Now().UTC(), Checks: map[string]scan.Check{key: {Policy: "p", PolicyName: "P", ID: 1, Title: "T"}}, Agents: map[string][]scan.Policy{"web": {{Policy: "p", Failed: []string{key}}}, "db": {{Policy: "p", Failed: []string{key}}}}, Failed: failed}
		for _, id := range failed {
			delete(out.Agents, id)
		}
		return out, nil
	})
	b.assessor = assessor(func(*scan.Assessment) (*scan.Assessment, error) { return nil, scan.ErrNotReadOnly })
	readNow(t, a, "one")
	readNow(t, b, "one")
	a.cfg.WazuhAPI.Every = time.Hour
	me := &person{t: t}
	a.assess(t.Context())
	a.assess(t.Context())
	b.assess(t.Context()) // takes the result of the other
	equal(t, "reads", calls, 1)
	for _, s := range []*Server{a, b} {
		equal(t, "hosts that fail", me.v1(s, "GET /checks/"+key, nil, 200)["hosts"], 2)
	}
	// An agent that cannot be read keeps its previous result.
	a.cfg.WazuhAPI.Every, failed = 0, []string{"db"}
	time.Sleep(5 * time.Millisecond)
	a.assess(t.Context())
	equal(t, "reads", calls, 2)
	equal(t, "hosts that fail", me.v1(a, "GET /checks/"+key, nil, 200)["hosts"], 2)
	equal(t, "hosts that could not be read", me.v1(a, "GET /summary", nil, 200)["checks"].(map[string]any)["unread"], 1)
	equal(t, "which one", me.v1(a, "GET /checks/unread", nil, 200)["items"], "[map[earlier:true id:db@db name:db]]")
	equal(t, "a check beside it", me.v1(a, "GET /checks/"+segment(key), nil, 200)["title"], "T")

	// A setting that has to stay: with a reason and an end, and never without a trace.
	at := "/checks/" + segment(key) + "/accepted"
	me.v1(a, "PUT "+at, object{"reason": "  "}, 400)
	me.v1(a, "PUT "+at, object{"reason": "The old printers need it", "until": "2020-01-01"}, 400)
	me.v1(a, "PUT "+at, object{"reason": "The old printers need it", "until": "2199-01-01"}, 400)
	me.v1(a, "PUT /checks/nothing:1/accepted", object{"reason": "x"}, 404)
	me.v1(a, "PUT "+at, object{"reason": "The old printers need it"}, 200)
	me.v1(a, "PUT "+at, object{"reason": "The old printers need it until spring"}, 200) // in its place
	accepted := me.v1(a, "GET /checks/accepted", nil, 200)["items"].([]any)
	equal(t, "one for each setting", len(accepted), 1)
	equal(t, "the last reason", accepted[0].(map[string]any)["reason"], "The old printers need it until spring")
	equal(t, "it is not over", accepted[0].(map[string]any)["over"], false)
	me.v1(a, "DELETE "+at, nil, 204)
	me.v1(a, "DELETE "+at, nil, 404)
	equal(t, "none is left", me.v1(a, "GET /checks/accepted", nil, 200)["total"], 0.0)
	trail := me.send(a, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String()
	for _, text := range []string{"Insecure setting accepted", "The old printers need it until spring", "Insecure setting to be corrected again"} {
		if !strings.Contains(trail, text) {
			t.Errorf("the audit trail does not say %q", text)
		}
	}
	// A user that may do too much is not used again, and the page says why.
	time.Sleep(5 * time.Millisecond)
	b.assess(t.Context())
	b.assess(t.Context())
	if text := me.v1(b, "GET /summary", nil, 200)["checks"].(map[string]any)["error"].(string); !strings.Contains(text, "can change something") || !b.status.checksOff {
		t.Error(text)
	}
}

func TestLogLines(t *testing.T) {
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(newLogger(&out))
	defer slog.SetDefault(before)
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	out.Reset()
	r := httptest.NewRequest(http.MethodGet, "/api/nothing?q=secret", nil)
	r.Host = "flawforge.example.org"
	r.Header.Set("X-Request-ID", "check-1")
	s.ServeHTTP(httptest.NewRecorder(), r)
	(&person{t: t}).send(s, http.MethodGet, "/style.css", "", nil)
	(&person{t: t}).send(s, http.MethodGet, "/health", "", nil)
	fatal("The end", "problems", []string{"one"})
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatal(out.String())
	}
	var line struct {
		Time                            time.Time
		Level, Msg, ReqID, Method, Path string
		Status                          int
		Ms                              *int
		Problems                        []string
	}
	ok(t, json.Unmarshal([]byte(lines[0]), &line))
	if line.Level != "info" || line.Msg != "request" || line.ReqID != "check-1" || line.Method != "GET" || line.Path != "/api/nothing" || line.Status != 404 || line.Ms == nil || time.Since(line.Time) > time.Minute {
		t.Error(lines[0])
	}
	ok(t, json.Unmarshal([]byte(lines[1]), &line))
	if line.Level != "fatal" || line.Problems[0] != "one" {
		t.Error(lines[1])
	}
}

// The line of a request names the API token that asked, but never a person: nobody has to find in a log what a colleague has
// opened. What the sign-in refuses is counted.
func TestWhichTokenAskedIsInTheLog(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst"})
	expired, old := auth.NewToken("old", "Admin", -time.Hour)
	ok(t, s.db.SaveToken(t.Context(), stored(old)))
	by["expired"], by["invented"] = &person{t: t, bearer: expired}, &person{t: t, bearer: "ff_" + strings.Repeat("x", 43)}
	var out bytes.Buffer
	before := slog.Default()
	slog.SetDefault(newLogger(&out))
	defer slog.SetDefault(before)
	type line struct{ Level, Msg, ReqID, Actor string }
	lines := func() (all []line) {
		for text := range strings.Lines(out.String()) {
			var x line
			ok(t, json.Unmarshal([]byte(text), &x))
			all = append(all, x)
		}
		out.Reset()
		return all
	}
	for _, c := range []struct {
		who, method, path string
		status            int
		actor             string
	}{
		{"ana", "GET", "/summary", 200, ""},
		{"ana", "GET", "/users", 403, ""},
		{"token", "GET", "/summary", 200, "token:script"},
		{"token", "POST", "/vulnerabilities/CVE-1/comments", 403, "token:script"},
		{"expired", "GET", "/summary", 401, "token:old"},
		{"invented", "GET", "/summary", 401, ""},
		{"nobody", "GET", "/summary", 401, ""},
	} {
		what := c.who + " " + c.method + " " + c.path
		equal(t, what, by[c.who].send(s, c.method, v1+c.path, "application/json", []byte("{}")).Code, c.status)
		if all := lines(); len(all) != 1 || all[0].Msg != "request" || all[0].Actor != c.actor {
			t.Errorf("%s: %+v", what, all)
		}
	}

	try := func(name string) {
		r := by["nobody"].request(http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(url.Values{"username": {name}, "password": {"wrong password"}}.Encode()))
		r.Header.Set("X-Request-ID", "try-1")
		equal(t, "refused", by["nobody"].do(s, r).Code, 401)
	}
	try("ana")
	equal(t, "a wrong password", lines(), []line{{"warn", "Wrong password", "try-1", "local:ana"}, {"info", "request", "try-1", ""}})
	try("hunter-2")
	equal(t, "no such account", lines(), []line{{"info", "request", "try-1", ""}})
	equal(t, "counted", measure(s, "flawforge_sign_ins_refused_total"), []string{
		`flawforge_sign_ins_refused_total{reason="wrong_password"} 1`,
		`flawforge_sign_ins_refused_total{reason="unknown_account"} 1`,
		`flawforge_sign_ins_refused_total{reason="disabled_account"} 0`,
		`flawforge_sign_ins_refused_total{reason="waiting"} 0`,
		`flawforge_sign_ins_refused_total{reason="address_limit"} 0`,
		`flawforge_sign_ins_refused_total{reason="changed_meanwhile"} 0`,
	})
	equal(t, "locks", measure(s, "flawforge_account_locks_total"), []string{"flawforge_account_locks_total 0"})
}

func TestWhatIsWorthAnotherTry(t *testing.T) {
	for _, c := range []struct {
		err  error
		code string
		wait bool
	}{
		{&pgconn.PgError{Code: "28P01"}, "28P01", false},
		{&pgconn.PgError{Code: "57P03"}, "57P03", true}, // the database is starting
		{&auth.Error{Status: 400, Text: "Set OIDC_ISSUER"}, "", false},
		{errors.New("fetch failed"), "", true},
	} {
		if errorCode(c.err) != c.code || retryable(c.err) != c.wait {
			t.Errorf("%v: code %q, wait %v", c.err, errorCode(c.err), retryable(c.err))
		}
	}
}

func TestStrangersStayOut(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	for _, c := range []struct {
		method, target, host, origin, kind string
		status                             int
	}{
		{"GET", "/api/v1/summary", "flawforge.example.org", "", "", 200},
		{"GET", "/api/v1/summary", "other.example.org", "", "", 403},
		{"GET", "//flawforge.example.org/api/v1/summary", "flawforge.example.org", "", "", 403},
		{"GET", "http://flawforge.example.org/api/v1/summary", "flawforge.example.org", "", "", 403},
		{"GET", "/api/v1//summary", "flawforge.example.org", "", "", 404},
		{"GET", "/api/v1/summary/", "flawforge.example.org", "", "", 404},
		{"GET", "/web.go", "flawforge.example.org", "", "", 404},
		{"HEAD", "/api/v1/summary", "flawforge.example.org", "", "", 200},
		{"DELETE", "/api/v1/summary", "flawforge.example.org", "", "", 405},
		{"POST", "/api/v1/summary", "flawforge.example.org", publicOrigin, "application/json", 405},
		{"POST", "/api/v1/vulnerabilities/CVE-1/comments", "flawforge.example.org", "https://other.example.org", "application/json", 403},
		{"POST", "/api/v1/vulnerabilities/CVE-1/comments", "flawforge.example.org", "", "application/json", 403},
		{"POST", "/api/v1/vulnerabilities/CVE-1/comments", "flawforge.example.org", publicOrigin, "text/plain", 403},
		{"POST", "/api/v1/vulnerabilities/CVE-1/comments", "flawforge.example.org", publicOrigin, "application/json", 400},
		{"DELETE", "/api/v1/views/x", "flawforge.example.org", "", "", 403},
		{"DELETE", "/api/v1/views/x", "flawforge.example.org", "https://other.example.org", "", 403},
		{"DELETE", "/api/v1/views/x", "flawforge.example.org", publicOrigin, "text/plain", 403},
		{"DELETE", "/api/v1/views/x", "flawforge.example.org", publicOrigin, "", 404},
		{"GET", "/health", "other.example.org", "", "", 200},
	} {
		r := httptest.NewRequest(c.method, "/", strings.NewReader("no JSON"))
		r.RequestURI, r.Host = c.target, c.host
		r.URL.Path = strings.TrimPrefix(c.target, "http://flawforge.example.org")
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		r.Header.Set("Content-Type", c.kind)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != c.status {
			t.Errorf("%s %s to %s: %d, expected %d", c.method, c.target, c.host, w.Code, c.status)
		}
		if w.Header().Get("Strict-Transport-Security") == "" || w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s has no security headers", c.target)
		}
	}
	big := `{"text":"` + strings.Repeat("x", mostInput) + `"}`
	if w := (&person{t: t}).send(s, http.MethodPost, "/api/v1/vulnerabilities/CVE-1/comments", "application/json", []byte(big)); w.Code != 413 {
		t.Errorf("a large body: %d", w.Code)
	}
}

// The database fails over to a copy without the last decision, and the other replica saves one in its place.
func TestADecisionTheDatabaseLost(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	me := &person{t: t}
	me.decide(a, "CVE-1", "Duplicate")
	db, err := sql.Open("sqlite", file)
	ok(t, err)
	defer db.Close()
	_, err = db.Exec("DELETE FROM triage_events")
	ok(t, err)
	me.decide(b, "CVE-2", "Duplicate")
	for _, s := range []*Server{a, b} {
		equal(t, "lost", me.stateOf(s, "CVE-1"), "Needs review")
		equal(t, "saved", me.stateOf(s, "CVE-2"), "Duplicate")
	}
}

// A marked fix goes back to review when its time is over, not when the next inventory happens to arrive.
func TestAMarkedFixRunsOutOnTime(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	at := store.Stamp(time.Now().Add(-7*24*time.Hour + 500*time.Millisecond))
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "f", CVE: "CVE-1", Scope: "host", Value: "web@web", MaxSeverity: "Critical", State: "Fixed", Hosts: []string{"web@web"}, At: at, FixedAt: at}}, 0, ""))
	me := &person{t: t}
	equal(t, "in time", me.stateOf(s, "CVE-1"), "Fixed")
	time.Sleep(600 * time.Millisecond)
	equal(t, "out of time", me.stateOf(s, "CVE-1"), "Needs review")
}

// The figures for the monitoring are those of the pages, also before anybody opens one.
func TestMetricsFollowDecisions(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	overdue := func() string {
		var out bytes.Buffer
		s.writeMetrics(&out)
		_, after, _ := strings.Cut(out.String(), "\nflawforge_overdue_findings ")
		return after[:1]
	}
	equal(t, "past due", overdue(), "1")
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "d", CVE: "CVE-1", Scope: "all", Value: "*", MaxSeverity: "Critical", State: "Duplicate", Hosts: []string{"web@web"}, At: stamp()}}, 0, ""))
	equal(t, "decided", overdue(), "0")
}

// An indexer that did not answer once is asked again when the panel is opened again.
func TestDetailsAfterAFailure(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	scanner := s.scanner
	s.scanner = brokenScanner{scanner}
	equal(t, "no details", me.v1(s, "GET /vulnerabilities/CVE-1/details", nil, 200)["info"], nil)
	s.scanner = scanner
	if me.v1(s, "GET /vulnerabilities/CVE-1/details", nil, 200)["info"] == nil {
		t.Error("the failure is remembered")
	}
}

type brokenScanner struct{ scan.Scanner }

func (brokenScanner) Detail(context.Context, string) (*scan.Detail, error) {
	return nil, errors.New("no answer")
}

// brokenLister is a Wazuh that has only a part of an answer about a host.
type brokenLister struct{ scan.Scanner }

func (brokenLister) PackagesOf(context.Context, string) (map[string][]scan.Installed, error) {
	return nil, errors.New("partial index result")
}

// A part of the packages is never taken for all of them, and the next request asks again.
func TestAPartOfThePackagesOfAHost(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	scanner := s.scanner
	s.scanner = brokenLister{scanner}
	got := me.v1(s, "GET /hosts/web@web/installed", nil, 200)
	equal(t, "without an answer", []any{got["partial"], got["installed"]}, "[true map[]]")
	s.scanner = scanner
	got = me.v1(s, "GET /hosts/web@web/installed", nil, 200)
	equal(t, "with one", []any{got["partial"], len(got["installed"].(map[string]any))}, "[<nil> 1]")
}

// A replica that cannot read an uploaded list when it notices it must not go on without it.
func TestAnUploadThatCouldNotBeRead(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0002"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	b.poll = time.Millisecond
	me := &person{t: t}
	list := `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-0002","dateAdded":"2026-12-20"}]}`
	if w := me.send(a, http.MethodPut, "/api/v1/exploit-data", "application/octet-stream", []byte(list)); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	db, err := sql.Open("sqlite", file+"?_pragma=busy_timeout(5000)") // the other replica reads it again and again
	ok(t, err)
	defer db.Close()
	_, err = db.Exec("ALTER TABLE triage_blobs RENAME TO away")
	ok(t, err)
	equal(t, "not there yet", me.v1(b, "GET /summary", nil, 200)["kevCVEs"], 0)
	time.Sleep(50 * time.Millisecond)
	_, err = db.Exec("ALTER TABLE away RENAME TO triage_blobs")
	ok(t, err)
	eventually(t, "the upload on the other replica", func() bool { return me.v1(b, "GET /summary", nil, 200)["kevCVEs"].(float64) == 1 })
}

// With hours between two looks, data of that age is as current as it can be.
func TestLongPausesDoNotPauseDecisions(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"LISTEN_MINUTES": "720"}), ":memory:", "a")
	s.cfg.Listen = 0
	readNow(t, s, "one")
	s.cfg.Listen = 12 * time.Hour
	for hours, want := range map[int]bool{7: false, 12: false, 13: true} {
		s.now.Load().Inv.Updated = time.Now().Add(-time.Duration(hours) * time.Hour)
		s.checkAge()
		equal(t, fmt.Sprint("stale after ", hours, " hours"), s.stale.Load(), want)
	}
}

// The same for a setting: the number of saves is then as before.
func TestASettingTheDatabaseLost(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	c, file := liveSettings(t, x, nil), filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "one")
	readNow(t, b, "one")
	save := func(s *Server, notice, at string) {
		ok(t, s.db.SaveSettings(t.Context(), store.SettingsChange{Values: map[string]json.RawMessage{"notice": json.RawMessage(`"` + notice + `"`)}, Changed: []string{"notice"}, At: at}, 0))
	}
	save(a, "first", "2026-12-01T10:00:00.000Z")
	equal(t, "saved", a.fresh().Settings.Notice, "first")
	db, err := sql.Open("sqlite", file)
	ok(t, err)
	defer db.Close()
	_, err = db.Exec("DELETE FROM triage_settings")
	ok(t, err)
	save(b, "second", "2026-12-01T10:01:00.000Z")
	for _, s := range []*Server{a, b} {
		ok(t, s.db.Sync(t.Context()))
		equal(t, "in force", s.fresh().Settings.Notice, "second")
	}
}

func TestLinksThatNoBrowserCanOpen(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), nil), ":memory:", "a")
	readNow(t, s, "one")
	kept := &scan.Detail{Links: []string{"https://a:99999/", "https://", "https://nvd.example/x"}}
	s.details.get("CVE-1", func() (*scan.Detail, error) { return kept, nil })
	info := (&person{t: t}).v1(s, "GET /vulnerabilities/CVE-1/details", nil, 200)["info"].(map[string]any)
	equal(t, "links", fmt.Sprint(info["links"]), "[https://nvd.example/x]")
	equal(t, "what others get", len(kept.Links), 3)
}

// The heading of a list for one host comes from the server, not from the address that somebody sent.
func TestTheListNamesItsHost(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), nil), ":memory:", "a")
	readNow(t, s, "one")
	p := &person{t: t}
	equal(t, "name", p.v1(s, "GET /vulnerabilities?host="+url.QueryEscape(p.v1(s, "GET /hosts", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)), nil, 200)["host"], any("web"))
	equal(t, "unknown", p.v1(s, "GET /vulnerabilities?host=x", nil, 400)["host"], any(nil))
	equal(t, "all", p.v1(s, "GET /vulnerabilities", nil, 200)["host"], any(nil))
}

var sixCVEs = []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6"}

func TestDecidedAtTheSameMoment(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": sixCVEs}), nil), ":memory:", "a")
	readNow(t, s, "one")
	decideTogether(t, &person{t: t}, s, s)
}

// decideTogether has several people save at the same moment. Each has a finding of their own, except for two.
func decideTogether(t *testing.T, me *person, on ...*Server) {
	t.Helper()
	cves := sixCVEs
	var asked []object
	for i := range 7 {
		in := object{"cve": cves[i%6], "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "g-ot", "reason": fmt.Sprint(i)}
		in["fingerprint"] = me.v1(on[i%2], "POST /decisions/preview", in, 200)["fingerprint"]
		asked = append(asked, in)
	}
	codes, start := make([]int, len(asked)), make(chan struct{})
	var all sync.WaitGroup
	for i, in := range asked {
		body, _ := json.Marshal(in)
		all.Go(func() {
			<-start
			codes[i] = (&person{t: t, cookie: me.cookie}).send(on[i%2], http.MethodPost, "/api/v1/decisions", "application/json", body).Code
		})
	}
	close(start)
	all.Wait()
	equal(t, "those with a finding of their own", codes[1:6], "[201 201 201 201 201]")
	if codes[0]+codes[6] != 201+409 {
		t.Errorf("two on the same finding: %d and %d, one of them has to look again", codes[0], codes[6])
	}
	ok(t, on[0].db.Sync(t.Context()))
	equal(t, "saved", len(on[0].db.Events()), 6)
}
