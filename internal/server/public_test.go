package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const demoOrigin = "https://demo.example.org"

// openPublic starts a public demo. Whatever tries to leave the machine fails the test.
func openPublic(t *testing.T) *Server {
	t.Helper()
	out := http.DefaultTransport.(*http.Transport)
	dial, lookup := out.DialContext, net.DefaultResolver
	caught := func(what, where string) error {
		t.Errorf("the demo goes out: %s %s", what, where)
		return errors.New("caught")
	}
	out.DialContext = func(_ context.Context, network, address string) (net.Conn, error) {
		return nil, caught(network, address)
	}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(_ context.Context, network, address string) (net.Conn, error) {
		return nil, caught("lookup "+network, address)
	}}
	t.Cleanup(func() { out.DialContext, net.DefaultResolver = dial, lookup })

	c, problems := config.Load(environment(map[string]string{"MODE": "demo", "DEMO_ORIGIN": demoOrigin, "TRUST_PROXY": "1"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s, err := New(t.Context(), c)
	ok(t, err)
	t.Cleanup(s.Close)
	return s
}

// tourist is a visitor with a browser: it keeps the cookie and says which copy its page shows.
type tourist struct {
	t       *testing.T
	s       *Server
	from    string // address
	cookie  string
	role    string // chosen in the menu; empty for the administrator that everybody is first
	showing string
}

func newTourist(t *testing.T, s *Server, from string) *tourist {
	p := &tourist{t: t, s: s, from: from}
	p.do(http.MethodGet, "/", nil)
	if p.cookie == "" {
		t.Fatal("the page came without a cookie")
	}
	return p
}

func (p *tourist) request(method, path string, body any) *http.Request {
	data, plain := body.([]byte)
	if !plain && body != nil {
		data, _ = json.Marshal(body)
	}
	r := httptest.NewRequest(method, path, bytes.NewReader(data))
	r.Host = strings.TrimPrefix(demoOrigin, "https://")
	r.Header.Set("X-Forwarded-For", p.from)
	if method != http.MethodGet {
		r.Header.Set("Origin", demoOrigin)
		r.Header.Set("Content-Type", "application/json")
		if p.showing != "" {
			r.Header.Set(copyHeader, p.showing)
		}
	}
	if p.cookie != "" {
		r.Header.Set("Cookie", p.cookie)
	}
	if p.role != "" {
		r.AddCookie(&http.Cookie{Name: "demo-role", Value: p.role})
	}
	return r
}

func (p *tourist) do(method, path string, body any) *httptest.ResponseRecorder {
	return p.send(p.request(method, path, body))
}

func (p *tourist) send(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	p.s.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		p.cookie = c.Name + "=" + c.Value
	}
	return w
}

// v1 sends a request to the API, such as "DELETE /views/1", and expects a status.
func (p *tourist) v1(what string, body any, status int) map[string]any {
	p.t.Helper()
	method, path, _ := strings.Cut(what, " ")
	w := p.do(method, v1+path, body)
	if w.Code != status {
		p.t.Fatalf("%s: status %d, expected %d: %s", what, w.Code, status, w.Body)
	}
	data, _ := json.Marshal(body)
	asDescribed(p.t, method, v1+path, data, w)
	out := map[string]any{}
	if w.Code != http.StatusNoContent {
		ok(p.t, json.Unmarshal(w.Body.Bytes(), &out))
	}
	return out
}

const comments = v1 + "/vulnerabilities/" + oneCVE + "/comments"

func (p *tourist) comment(text string, status int) map[string]any {
	p.t.Helper()
	return p.v1("POST /vulnerabilities/"+oneCVE+"/comments", object{"text": text}, status)
}

func (p *tourist) comments() []any {
	p.t.Helper()
	return p.v1("GET /vulnerabilities/"+oneCVE+"/comments", nil, 200)["items"].([]any)
}

// look reads the summary like the page does.
func (p *tourist) look() map[string]any {
	p.t.Helper()
	s := p.v1("GET /summary", nil, 200)
	p.showing, _ = s["demo"].(map[string]any)["copy"].(string)
	return s
}

const (
	mark   = "kilroywashere"
	oneCVE = "CVE-2021-44228"
)

func (p *tourist) decision(cve, state string) map[string]any {
	p.t.Helper()
	in := object{"cve": cve, "scope": "all", "value": "*", "severity": "all", "state": triage.Word(state), "owner": "g-ot", "reason": mark}
	in["fingerprint"] = p.v1("POST /decisions/preview", in, 200)["fingerprint"]
	return in
}

// decide saves a decision and returns its ID.
func (p *tourist) decide(cve string) string {
	p.t.Helper()
	return p.v1("POST /decisions", p.decision(cve, "Duplicate"), 201)["id"].(string)
}

func (p *tourist) revision() any { return p.v1("GET /summary", nil, 200)["revision"] }

// writes says for every route that changes something how a visitor uses it, with a text that can be found again.
var writes = map[string]func(p *tourist){
	"PUT /vulnerabilities/{cve}/taken": func(p *tourist) { p.v1("PUT /vulnerabilities/"+oneCVE+"/taken", object{}, 200) },
	"DELETE /vulnerabilities/{cve}/taken": func(p *tourist) {
		p.v1("PUT /vulnerabilities/"+oneCVE+"/taken", object{}, 200)
		p.v1("DELETE /vulnerabilities/"+oneCVE+"/taken", object{}, 200)
	},
	// A visitor can decide, so there is nothing to ask for, and no request to answer.
	"POST /requests/{id}/answer": func(p *tourist) { p.v1("POST /requests/"+mark+"/answer", object{"reason": mark}, 404) },
	"POST /vulnerabilities/{cve}/requests": func(p *tourist) {
		p.v1("POST /vulnerabilities/"+oneCVE+"/requests", object{"hosts": []string{mark}, "reason": mark, "until": "2099-01-01"}, 409)
	},
	"POST /decisions/preview": func(p *tourist) { p.decision(oneCVE, "Duplicate") },
	"POST /decisions":         func(p *tourist) { p.decide(oneCVE) },
	"PATCH /decisions/{id}": func(p *tourist) {
		p.v1("PATCH /decisions/"+p.decide("CVE-2023-34362"), object{"revision": p.revision(), "reason": mark + " edited"}, 200)
	},
	"DELETE /decisions/{id}": func(p *tourist) {
		p.v1("DELETE /decisions/"+p.decide("CVE-2024-3400"), object{"reason": mark, "revision": p.revision()}, 204)
	},
	// Nobody can approve their own decision, so these only try.
	// The demo has no finding that nobody reports any more.
	"POST /decisions/unreported/preview": func(p *tourist) {
		p.v1("POST /decisions/unreported/preview", object{"list": "state=open&unreported=yes", "owner": "x", "reason": mark, "revision": p.v1("GET /summary", nil, 200)["revision"]}, 400)
	},
	"POST /decisions/unreported": func(p *tourist) {
		p.v1("POST /decisions/unreported", object{"list": "state=open&unreported=yes", "owner": "x", "reason": mark, "revision": p.v1("GET /summary", nil, 200)["revision"], "fingerprint": mark}, 400)
	},
	"POST /decision-sets/preview": func(p *tourist) { p.v1("POST /decision-sets/preview", p.many(), 200) },
	"POST /decision-sets":         func(p *tourist) { p.signMany() },
	"DELETE /decision-sets/{id}": func(p *tourist) {
		p.v1("DELETE /decision-sets/"+p.signMany(), object{"reason": mark}, 204)
	},
	"POST /decision-sets/{id}/undo":    func(p *tourist) { p.v1("POST /decision-sets/"+p.signMany()+"/undo", nil, 204) },
	"POST /decision-sets/{id}/approve": func(p *tourist) { p.v1("POST /decision-sets/"+mark+"/approve", object{"fingerprint": mark}, 404) },
	"POST /decisions/approve":          func(p *tourist) { p.v1("POST /decisions/approve", object{"ids": []string{mark}}, 409) },
	"POST /decisions/{id}/approve":     func(p *tourist) { p.v1("POST /decisions/"+mark+"/approve", nil, 409) },
	"POST /decisions/undo": func(p *tourist) {
		p.v1("POST /decisions/undo", object{"ids": []string{p.decide("CVE-2024-3400")}}, 204)
	},
	"POST /decisions/{id}/undo": func(p *tourist) { p.v1("POST /decisions/"+p.decide("CVE-2024-3400")+"/undo", nil, 204) },
	"POST /hosts/{id}/decisions": func(p *tourist) {
		host, in := p.onAHost()
		p.v1("POST /hosts/"+host+"/decisions", in, 201)
	},
	"POST /hosts/{id}/decisions/preview": func(p *tourist) {
		host, in := p.onAHost()
		equal(p.t, "count", p.v1("POST /hosts/"+host+"/decisions/preview", in, 200)["count"], 1)
	},
	"POST /plan/decisions": func(p *tourist) { p.v1("POST /plan/decisions", p.step(), 201) },
	"POST /plan/decisions/preview": func(p *tourist) {
		p.v1("POST /plan/decisions/preview", p.step(), 200)
	},
	"POST /vulnerabilities/{cve}/comments": func(p *tourist) { p.comment(mark, 201) },
	"DELETE /vulnerabilities/{cve}/comments/{id}": func(p *tourist) {
		p.v1("DELETE /vulnerabilities/"+oneCVE+"/comments/"+p.comment(mark, 201)["id"].(string), nil, 204)
	},
	"POST /vulnerabilities/{cve}/tickets": func(p *tourist) {
		made := p.v1("POST /vulnerabilities/"+oneCVE+"/tickets", object{"title": mark, "note": mark}, 201)
		equal(p.t, "ticket", []any{made["number"], made["url"]}, "[DEMO-1 <nil>]")
	},
	"POST /views": func(p *tourist) {
		p.v1("POST /views", object{"name": mark, "path": "/hosts?q=" + mark, "start": true}, 201)
	},
	"PATCH /views/{id}": func(p *tourist) {
		p.v1("PATCH /views/"+p.v1("POST /views", object{"name": "x", "path": "/hosts"}, 201)["id"].(string), object{"path": "/hosts?q=" + mark}, 200)
	},
	"DELETE /views/{id}": func(p *tourist) {
		p.v1("DELETE /views/"+p.v1("POST /views", object{"name": mark, "path": "/hosts"}, 201)["id"].(string), nil, 204)
	},
	"PUT /me/start-page":    func(p *tourist) { p.v1("PUT /me/start-page", object{"path": "/teams"}, 204) },
	"PUT /me/appearance":    func(p *tourist) { p.v1("PUT /me/appearance", object{"look": "quiet"}, 200) },
	"PUT /settings/logo":    func(p *tourist) { p.v1("PUT /settings/logo", object{"x": mark}, 403) },
	"DELETE /settings/logo": func(p *tourist) { p.v1("DELETE /settings/logo", nil, 403) },
	"PATCH /settings": func(p *tourist) {
		owners := object{"g-platform": "Platform team", "g-ot": "OT engineering", "g-secops": "Security operations", mark: mark}
		p.v1("PATCH /settings", object{"revision": p.v1("GET /settings", nil, 200)["revision"], "values": object{"notice": mark, "owners": owners, "approval": "analyst",
			"hostOwners": []object{{"match": "*", "team": mark}}, "hostContext": []object{{"match": "*", "critical": true, "control": mark}},
			"notify": object{"enabled": true, "recipients": []object{{"team": "all", "emails": []string{mark + "@example.org"}}}}}}, 200)
	},
	"POST /settings/teams/check": func(p *tourist) {
		got := p.v1("POST /settings/teams/check", object{"owners": object{mark: mark}, "hostOwners": []object{{"match": "demo-*", "team": mark}}}, 200)
		if text := fmt.Sprint(got); !strings.Contains(text, mark) {
			p.t.Errorf("the rules that somebody still writes are not in the answer: %.300s", text)
		}
	},
	"POST /settings/test-message": func(p *tourist) {
		if text := p.v1("POST /settings/test-message", object{"email": mark + "@example.org", "kind": "weekly"}, 200)["shown"].(string); !strings.Contains(text, "week in review") {
			p.t.Error(text)
		}
		if text := p.v1("POST /settings/test-message", object{"email": mark + "@example.org", "kind": "monthly"}, 200)["shown"].(string); !strings.Contains(text, "vulnerability report for ") || !strings.Contains(text, "What to do next") {
			p.t.Error(text)
		}
	},
	"POST /vulnerabilities/{cve}/ratings": func(p *tourist) {
		p.v1("POST /vulnerabilities/"+oneCVE+"/ratings", object{"severity": "critical", "scope": "all", "reason": mark}, 403)
	},
	"DELETE /vulnerabilities/{cve}/ratings/{id}": func(p *tourist) {
		p.v1("DELETE /vulnerabilities/"+oneCVE+"/ratings/"+mark, nil, 403)
	},
	"POST /tokens":                    func(p *tourist) { p.v1("POST /tokens", object{"name": mark, "days": 5}, 403) },
	"DELETE /tokens/{id}":             func(p *tourist) { p.v1("DELETE /tokens/"+mark, nil, 403) },
	"POST /users":                     func(p *tourist) { p.v1("POST /users", object{"username": mark}, 403) },
	"PATCH /users/{username}":         func(p *tourist) { p.v1("PATCH /users/"+mark, object{"name": mark}, 403) },
	"DELETE /users/{username}":        func(p *tourist) { p.v1("DELETE /users/"+mark, nil, 403) },
	"POST /users/{username}/password": func(p *tourist) { p.v1("POST /users/"+mark+"/password", nil, 403) },
	"PUT /me/password":                func(p *tourist) { p.v1("PUT /me/password", object{"current": mark, "next": mark}, 403) },
	"PUT /exploit-data":               func(p *tourist) { p.v1("PUT /exploit-data", object{"x": mark}, 403) },
	"POST /reports":                   func(p *tourist) { p.v1("POST /reports?name="+mark, object{"x": mark}, 403) },
	"POST /vex":                       func(p *tourist) { p.v1("POST /vex?name="+mark, object{"x": mark}, 403) },
	"DELETE /assets":                  func(p *tourist) { p.v1("DELETE /assets", object{"ids": []string{mark}}, 403) },
	"DELETE /assets/{id}":             func(p *tourist) { p.v1("DELETE /assets/"+mark, nil, 403) },
	"PUT /assets/{id}/host":           func(p *tourist) { p.v1("PUT /assets/"+mark+"/host", object{"host": mark}, 403) },
	"DELETE /assets/{id}/host":        func(p *tourist) { p.v1("DELETE /assets/"+mark+"/host", nil, 403) },
	"POST /sync":                      func(p *tourist) { p.v1("POST /sync", nil, 202) },
	"POST /connections":               func(p *tourist) { p.v1("POST /connections", object{"kind": mark}, 403) },
	"POST /connections/check":         func(p *tourist) { p.v1("POST /connections/check", object{"kind": mark}, 403) },
	"PATCH /connections/{id}":         func(p *tourist) { p.v1("PATCH /connections/"+mark, object{"mark": mark, "password": mark}, 403) },
	"DELETE /connections/{id}":        func(p *tourist) { p.v1("DELETE /connections/"+mark, object{"mark": mark, "findings": "keep"}, 403) },
	"POST /connections/{id}/check":    func(p *tourist) { p.v1("POST /connections/"+mark+"/check", object{"password": mark}, 403) },
	"POST /connections/{id}/confirm":  func(p *tourist) { p.v1("POST /connections/"+mark+"/confirm", object{"sort": mark}, 403) },
	"POST /connections/{id}/fetch":    func(p *tourist) { p.v1("POST /connections/"+mark+"/fetch", nil, 403) },
	"POST /ticket-systems":            func(p *tourist) { p.v1("POST /ticket-systems", object{"kind": mark}, 403) },
	"POST /ticket-systems/check":      func(p *tourist) { p.v1("POST /ticket-systems/check", object{"kind": mark}, 403) },
	"PATCH /ticket-systems/{id}":      func(p *tourist) { p.v1("PATCH /ticket-systems/"+mark, object{"mark": mark, "password": mark}, 403) },
	"DELETE /ticket-systems/{id}":     func(p *tourist) { p.v1("DELETE /ticket-systems/"+mark, object{"mark": mark}, 403) },
	"POST /ticket-systems/{id}/check": func(p *tourist) { p.v1("POST /ticket-systems/"+mark+"/check", object{"password": mark}, 403) },
	"POST /plan/tickets": func(p *tourist) {
		in := p.step()
		delete(in, "owner")
		delete(in, "reason")
		delete(in, "revision")
		in["title"], in["note"] = mark, mark
		p.v1("POST /plan/tickets", in, 201)
	},
	"PUT /checks/{key}/accepted":    func(p *tourist) { p.v1("PUT /checks/cis_win11_enterprise:26001/accepted", object{"reason": mark}, 403) },
	"DELETE /checks/{key}/accepted": func(p *tourist) { p.v1("DELETE /checks/cis_win11_enterprise:26001/accepted", nil, 403) },
	"DELETE /demo/copy":             func(p *tourist) { p.v1("DELETE /demo/copy", nil, 204) },
}

func (p *tourist) onAHost() (host string, in object) {
	host = p.v1("GET /hosts", nil, 200)["items"].([]any)[0].(map[string]any)["id"].(string)
	cve := p.v1("GET /hosts/"+host, nil, 200)["cves"].([]any)[0].(map[string]any)["id"]
	return host, object{"cves": []any{cve}, "state": "duplicate", "owner": "g-ot", "reason": mark, "revision": p.revision()}
}

// many is a list with something on it.
func (p *tourist) many() object {
	in := object{"severity": "medium", "expires": time.Now().UTC().AddDate(0, 0, 20).Format(time.DateOnly), "owner": "g-ot", "reason": mark}
	for _, x := range p.v1("GET /packages?limit=500", nil, 200)["items"].([]any) {
		in["package"] = x.(map[string]any)["pkg"]
		if seen := p.v1("POST /decision-sets/preview", in, 200); seen["count"].(float64) > 0 {
			in["fingerprint"] = seen["fingerprint"]
			return in
		}
	}
	p.t.Fatal("nothing in the demo can be accepted together")
	return nil
}

func (p *tourist) signMany() string {
	return p.v1("POST /decision-sets", p.many(), 201)["id"].(string)
}

func (p *tourist) step() object {
	return object{"plan": "take=5", "update": "Log4j Core", "owner": "g-ot", "reason": mark, "revision": p.revision()}
}

// unseen are the routes that leave nothing behind, in the own copy either.
var unseen = map[string]bool{"PUT /checks/{key}/accepted": true, "DELETE /checks/{key}/accepted": true, "POST /vulnerabilities/{cve}/ratings": true, "DELETE /vulnerabilities/{cve}/ratings/{id}": true, "POST /decision-sets/preview": true, "POST /decision-sets/{id}/approve": true, "POST /decisions/preview": true, "POST /decisions/approve": true, "POST /decisions/{id}/approve": true, "POST /hosts/{id}/decisions/preview": true, "POST /plan/decisions/preview": true,
	"POST /decisions/unreported": true, "POST /decisions/unreported/preview": true, "DELETE /views/{id}": true, "POST /settings/test-message": true, "POST /settings/teams/check": true, "POST /tokens": true, "DELETE /tokens/{id}": true, "POST /users": true, "PATCH /users/{username}": true, "DELETE /users/{username}": true,
	"POST /users/{username}/password": true, "PUT /me/password": true, "PUT /settings/logo": true, "DELETE /settings/logo": true, "PUT /exploit-data": true, "POST /reports": true, "POST /vex": true, "POST /vulnerabilities/{cve}/requests": true, "POST /requests/{id}/answer": true, "DELETE /assets": true, "DELETE /assets/{id}": true, "PUT /assets/{id}/host": true, "DELETE /assets/{id}/host": true, "POST /sync": true,
	"POST /connections": true, "POST /connections/check": true, "PATCH /connections/{id}": true, "DELETE /connections/{id}": true, "POST /connections/{id}/check": true, "POST /connections/{id}/fetch": true, "POST /connections/{id}/confirm": true,
	"POST /ticket-systems": true, "POST /ticket-systems/check": true, "PATCH /ticket-systems/{id}": true, "DELETE /ticket-systems/{id}": true, "POST /ticket-systems/{id}/check": true}

// reads says for every route that only reads what to ask. An empty text is the route alone. x is put in the
// place of a part in braces when nothing else is said.
var reads = map[string][]string{
	"/summary": {""}, "/requests": {""}, "/calendar.ics": {""}, "/me": {""}, "/me/appearance": {""}, "/about": {""}, "/sync": {""}, "/scanners": {""}, "/connections": {""}, "/connections/{id}": {""}, "/ticket-systems": {""}, "/ticket-systems/{id}": {""}, "/settings": {""}, "/settings/teams": {""}, "/tokens": {""}, "/tokens/{id}": {""}, "/users": {""}, "/users/{username}": {""}, "/views": {"", "limit=1"}, "/views/{id}": {""}, "/openapi.json": {""},
	"/vulnerabilities":       {"", "state=needs-review,investigating&severity=critical,high&kev=true&sort=due&direction=asc", "q=" + mark, "kind=image&scanner=Trivy&limit=3&offset=2", "team=none&overdue=true&fix=no", "taken=me", "taken=somebody", "taken=nobody&limit=2"},
	"/vulnerabilities/{cve}": {"", "CVE-2023-34362", "CVE-2024-3400"}, "/vulnerabilities/{cve}/details": {""}, "/vulnerabilities/{cve}/hosts/{id}": {"demo-1", "demo-2", "x"}, "/vulnerabilities/{cve}/hosts": {"", "state=needs-review&severity=critical&limit=2", "q=web&overdue=true"},
	"/vulnerabilities/{cve}/changes": {"", "limit=1"}, "/vulnerabilities/{cve}/comments": {""}, "/vulnerabilities/{cve}/comments/{id}": {""}, "/vulnerabilities/{cve}/tickets": {""},
	"/hosts": {"", "agent=disconnected", "agent=never-connected", "agent=no-data", "context=critical", "kind=image", "sort=overdue", "team=" + mark}, "/hosts/{id}": {"demo-1"}, "/hosts/{id}/changes": {"demo-1"}, "/hosts/{id}/report-changes": {"demo-1"}, "/hosts/{id}/installed": {"demo-1"},
	"/packages": {"", "scanner=Trivy", "sort=pkg&direction=asc"}, "/checks": {"", "policy=x"}, "/other-results": {"", "severity=medium&sort=host&direction=asc"}, "/columns/other-results": {"column=result"}, "/exports/other-results.csv": {""}, "/exports/other-results.xlsx": {""}, "/checks/unread": {""}, "/checks/accepted": {""}, "/checks/{key}": {"cis_win11_enterprise:26001"},
	"/plan": {"", "take=3&team=" + mark, "kind=image&first=critical"}, "/plan/hosts": {"update=Log4j+Core"}, "/plan/commands": {"update=Log4j+Core"},
	"/decisions": {"", "history=true&limit=500", "list=rules", "list=expiring&days=30", "list=approvals&approvable=true", "list=my-teams", "list=my-teams&work=overdue", "covers=nothing", "covers=nothing&list=rules"}, "/decisions/{id}": {"demo-0"}, "/decision-sets": {"", "limit=3"}, "/decision-sets/{id}": {""}, "/tickets": {"", "open=true"}, "/tickets/{id}": {""},
	"/assets": {"", "scanner=Trivy", "q=" + mark, "old=true"}, "/assets/{id}": {""}, "/teams": {""}, "/teams/{id}": {"g-ot", "none", mark}, "/remediation": {"", "days=90"}, "/remediation/changes": {"", "days=365&change=fixed"}, "/comparison": {"", "period=month", "team=g-ot", "team=" + mark, "period=dates&from=2027-01-02&to=2027-01-01"},
	"/exports/findings.csv": {"severity=critical&kev=true"}, "/exports/findings.xlsx": {"severity=critical&kev=true"},
	"/columns/vulnerabilities": {"column=pkg"}, "/columns/hosts": {"column=group"}, "/columns/packages": {"column=severity"}, "/columns/checks": {"column=policy"}, "/columns/decisions": {"column=owner"}, "/columns/tickets": {"column=by"}, "/columns/assets": {"column=scanner"}, "/columns/remediation": {"column=day"},
	"/exports/vulnerabilities.csv": {"", "state=open&severity=high"}, "/exports/vulnerabilities.xlsx": {"", "state=open&severity=high"}, "/exports/hosts.csv": {""}, "/exports/hosts.xlsx": {""}, "/exports/packages.csv": {""}, "/exports/packages.xlsx": {""}, "/exports/vulnerability-hosts.csv": {"cve=" + oneCVE}, "/exports/vulnerability-hosts.xlsx": {"cve=" + oneCVE}, "/exports/checks.csv": {""}, "/exports/checks.xlsx": {""}, "/exports/decisions.csv": {"", "list=rules", "history=true"}, "/exports/decisions.xlsx": {"", "list=rules", "history=true"}, "/exports/decision-set.csv": {"id=x"}, "/exports/decision-set.xlsx": {"id=x"}, "/exports/findings-to-accept.csv": {"severity=medium&package=openssl"}, "/exports/findings-to-accept.xlsx": {"severity=medium&package=openssl"}, "/exports/tickets.csv": {""}, "/exports/tickets.xlsx": {""}, "/exports/plan.csv": {"", "update=Log4j+Core"}, "/exports/plan.xlsx": {"", "update=Log4j+Core"},
	"/exports/remediation.csv": {""}, "/exports/remediation.xlsx": {""}, "/exports/comparison.csv": {""}, "/exports/comparison.xlsx": {""}, "/exports/comparison.pdf": {""}, "/exports/audit-trail.csv": {""}, "/exports/audit-trail.xlsx": {""}, "/exports/evidence.zip": {""}, "/exports/openvex.json": {""}, "/exports/csaf.json": {""}, "/exports/cyclonedx.json": {""},
}

// addressOf puts what reads says about a route into its address.
func addressOf(path, how string) string {
	at := v1 + strings.Replace(path, "{cve}/", oneCVE+"/", 1)
	if strings.HasSuffix(at, "}") {
		if how == "" {
			how = map[bool]string{true: oneCVE, false: "x"}[strings.HasSuffix(at, "{cve}")]
		}
		return at[:strings.LastIndex(at, "/")+1] + how
	}
	if at = strings.Replace(at, "/hosts/{id}/", "/hosts/demo-1/", 1); how == "demo-1" {
		how = ""
	}
	return strings.TrimSuffix(at+"?"+how, "?")
}

// allReads calls do for every question there is.
func allReads(do func(path, address string)) {
	for path, hows := range reads {
		for _, how := range hows {
			do(path, addressOf(path, how))
		}
	}
}

// everyRoute fails when a route is not in one of the two tables above.
func everyRoute(t *testing.T) {
	t.Helper()
	for path, methods := range api {
		for method, e := range methods {
			short := strings.TrimPrefix(path, v1)
			if e.page || !strings.HasPrefix(path, "/api/") {
				continue
			}
			if method != http.MethodGet && writes[method+" "+short] == nil || method == http.MethodGet && reads[short] == nil {
				t.Errorf("%s: say in this test how visitors use it", e.at)
			}
		}
	}
}

// moving are fields that change by themselves: times of the answer, and the name of the own copy.
var moving = map[string]bool{"checked": true, "synced": true, "good": true, "tried": true, "next": true, "again": true, "copy": true, "@id": true, "timestamp": true, "serialNumber": true, "tracking": true}

func still(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if moving[k] {
				delete(v, k)
			} else {
				v[k] = still(x)
			}
		}
	case []any:
		for i := range v {
			v[i] = still(v[i])
		}
	}
	return v
}

// everything asks every question there is and returns the answers by path.
func (p *tourist) everything() map[string]string {
	p.t.Helper()
	out := map[string]string{}
	allReads(func(_, address string) {
		w := p.do(http.MethodGet, address, nil)
		if w.Code >= 500 {
			p.t.Errorf("%s: %d %s", address, w.Code, w.Body)
		}
		asDescribed(p.t, http.MethodGet, address, nil, w)
		text := w.Body.String()
		if strings.Contains(address, ".xlsx") && w.Code == http.StatusOK {
			// Compressed, so that nothing could be found in it.
			text = ""
			_, sheets := sheetsOf(p.t, w.Body.Bytes())
			for _, row := range slices.Concat(sheets...) {
				text += strings.Join(row, ",") + "\n"
			}
		}
		text, _, _ = strings.Cut(text, ",Exported,") // with the time of this answer, which begins the line
		if strings.HasSuffix(address, "audit") || strings.Contains(address, "audit-trail") {
			text = text[:strings.LastIndexByte(text, '\n')+1]
		}
		var v any
		if json.Unmarshal(w.Body.Bytes(), &v) == nil {
			data, _ := json.Marshal(still(v))
			text = string(data)
		}
		out[address] = fmt.Sprint(w.Code, " ", text)
	})
	return out
}

// Whatever one visitor does, no other one can see any of it: neither somebody with a copy nor somebody without. The
// test goes over the table of routes, so a new route has to be added here. It is noon and stays the same day: at midnight
// every deadline comes a day closer, for everybody at once.
func TestVisitorsAreAlone(t *testing.T) {
	atNoon(t, visitorsAreAlone)
}

func visitorsAreAlone(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(newLogger(&log))
	s := openPublic(t)
	everyRoute(t)
	owner, reader := newTourist(t, s, "192.0.2.2"), newTourist(t, s, "192.0.2.3")
	owner.v1("POST /vulnerabilities/CVE-2024-6387/comments", object{"text": "my own"}, 201)
	theirs, everybodys := owner.everything(), reader.everything()
	n := 0
	for path, use := range writes {
		n++
		writer := newTourist(t, s, fmt.Sprintf("192.0.2.%d", 10+n))
		own := writer.everything()
		use(writer)
		left := false
		for q, now := range writer.everything() {
			left = left || now != own[q]
		}
		if left == unseen[path] && path != "DELETE /demo/copy" {
			t.Errorf("%s: something is left in the own copy: %v", path, left)
		}
		for who, p := range map[string]*tourist{"somebody with a copy": owner, "somebody without": reader} {
			was := theirs
			if p == reader {
				was = everybodys
			}
			for q, now := range p.everything() {
				if now != was[q] {
					t.Errorf("after %s, %s sees another %s", path, who, q)
				}
				if strings.Contains(now, mark) && !strings.Contains(q, mark) {
					t.Errorf("after %s, %s reads the text of a visitor in %s", path, who, q)
				}
			}
			p.s.forgetLimits()
		}
	}
	if strings.Contains(strings.ToLower(log.String()), mark) {
		t.Error("the log holds what a visitor typed")
	}
	if s.public.size() == 0 {
		t.Error("nobody has a copy")
	}
}

// Which hosts a team has is a setting of each copy. So what is worked out for the hosts of a team in one copy is for
// nobody else, whatever role they chose and whoever asks first.
func TestVisitorsAreAloneInEveryRole(t *testing.T) {
	atNoon(t, visitorsAreAloneInEveryRole)
}

func visitorsAreAloneInEveryRole(t *testing.T) {
	// The administrator is the last one: what a role left behind would reach everybody.
	roles := []string{auth.TeamReader, auth.TeamAnalyst, "analyst", "reader", ""}
	inEach := func(p *tourist, ask func() map[string]string) map[string]string {
		out := map[string]string{}
		for _, p.role = range roles {
			for q, now := range ask() {
				out[p.role+" "+q] = now
			}
			p.s.forgetLimits()
		}
		return out
	}
	visitors := func(s *Server) map[string]*tourist {
		owner := newTourist(t, s, "192.0.2.2")
		owner.v1("PUT /me/start-page", object{"path": "/teams"}, 204)
		return map[string]*tourist{"somebody with a copy": owner, "somebody without": newTourist(t, s, "192.0.2.3")}
	}
	same := func(who string, now, was map[string]string) {
		t.Helper()
		for q := range was {
			if now[q] != was[q] {
				t.Errorf("%s sees another %s", who, q)
			}
		}
	}
	// give makes a team of the hosts with this name in the copy of a visitor, who then looks at it.
	give := func(p *tourist, name string) {
		t.Helper()
		p.role = ""
		p.v1("PATCH /settings", object{"revision": p.v1("GET /settings", nil, 200)["revision"], "values": object{"hostOwners": []object{{"match": name, "team": "g-platform"}}}}, 200)
		p.role = auth.TeamReader
	}

	// What the visitors see in a demo in which nobody else has asked for anything.
	alone, name := openPublic(t), ""
	p, asks := newTourist(t, alone, "192.0.2.1"), []string{v1 + "/vulnerabilities/" + oneCVE + "/details"}
	p.role = auth.TeamReader
	for _, x := range p.v1("GET /vulnerabilities/"+oneCVE+"/hosts?limit=3", nil, 200)["items"].([]any) {
		h := x.(map[string]any)
		name = h["name"].(string)
		asks = append(asks, v1+"/hosts/"+h["id"].(string)+"/installed")
	}
	if len(asks) < 3 {
		t.Fatal("the team has too few hosts with this CVE: ", asks)
	}
	packages := func(p *tourist) map[string]string {
		out := map[string]string{}
		for _, q := range asks {
			out[q] = p.do(http.MethodGet, q, nil).Body.String()
		}
		return out
	}
	was := map[string]map[string]string{}
	for who, p := range visitors(alone) {
		was[who] = inEach(p, func() map[string]string { return packages(p) })
	}

	s := openPublic(t)
	writer := newTourist(t, s, "192.0.2.1")
	give(writer, name)
	if n := len(writer.v1("GET /vulnerabilities/"+oneCVE+"/hosts", nil, 200)["items"].([]any)); n != 1 {
		t.Fatalf("the team has %d hosts with this CVE in the copy", n)
	}
	for who, p := range visitors(s) {
		same(who, inEach(p, func() map[string]string {
			packages(writer) // always the first one who asks
			return packages(p)
		}), was[who])
	}
	// The own copy follows its settings at once.
	give(writer, "*")
	for q, now := range packages(writer) {
		if strings.HasSuffix(q, "/installed") && now != was["somebody without"][" "+q] {
			t.Errorf("the own copy after its team got all hosts: %s: %.300s", q, now)
		}
	}

	// And everything else that can be asked.
	others := visitors(s)
	for who, p := range others {
		was[who] = inEach(p, p.everything)
	}
	give(writer, name)
	inEach(writer, writer.everything)
	for who, p := range others {
		same(who, inEach(p, p.everything), was[who])
	}
}

// forgetLimits lets a test ask more than a person would.
func (s *Server) forgetLimits() {
	s.public.mu.Lock()
	defer s.public.mu.Unlock()
	for _, a := range s.public.addresses {
		a.asked, a.made, a.sent = 0, 0, 0
	}
	for _, v := range s.public.copies {
		v.limits.mu.Lock()
		clear(v.limits.from)
		v.limits.mu.Unlock()
	}
}

func (p *tourist) copy() *visitor {
	p.s.public.mu.Lock()
	defer p.s.public.mu.Unlock()
	return p.s.public.copies[p.s.public.known(p.request(http.MethodGet, "/", nil))]
}

// Looking around costs nothing: the copy comes with the first change.
func TestCopyComesWithTheFirstChange(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	p.everything()
	p.decision(oneCVE, "Duplicate")
	p.v1("POST /sync", nil, 202)
	p.v1("POST /nothing", object{}, 404)
	p.v1("PUT /hosts", object{}, 405)
	p.v1("POST /tokens", object{"name": "x"}, 403)
	if s.public.size() != 0 {
		t.Fatal("a copy without a change")
	}
	if p.look()["demo"].(map[string]any)["copy"] != nil {
		t.Error("the page thinks there is one")
	}
	p.comment("x", 201)
	if s.public.size() != 1 {
		t.Error("no copy")
	}
	for _, path := range []string{"/", "/settings", "/hosts/x"} {
		if w := p.do(http.MethodGet, path, nil); w.Code != 200 || w.Body.String() != string(s.shown().dress(t.Context(), s.files["/"].Data, "x")) {
			t.Error("the page for somebody with a copy:", path, w.Code, w.Body.Len())
		}
	}
	// The shared database cannot be changed, not even by mistake.
	if _, err := s.shown().db.DeleteComment(t.Context(), "x", &store.Record{ID: "x"}); err == nil {
		t.Error("the shared data can be changed")
	}
}

func TestCopiesEnd(t *testing.T) {
	s := openPublic(t)
	for what, age := range map[string]func(v *visitor){
		"not used":   func(v *visitor) { v.used = v.used.Add(-copyIdle - time.Second) },
		"too old":    func(v *visitor) { v.born = v.born.Add(-copyAge - time.Second) },
		"start over": nil,
		"restart":    func(*visitor) { s.public.key[0]++ },
	} {
		p := newTourist(t, s, "192.0.2.1")
		p.comment(mark, 201)
		p.look()
		if age == nil {
			p.v1("DELETE /demo/copy", nil, 204)
		} else {
			age(p.copy())
		}
		// The page still shows the old copy, so what it sends is refused with a reason, and nothing breaks.
		if text := p.comment("late", 410)["detail"].(string); !strings.Contains(text, "is gone") {
			t.Errorf("%s: %s", what, text)
		}
		if n := len(p.comments()); n != 0 {
			t.Errorf("%s: %d comments are left", what, n)
		}
		p.look()
		p.comment("again", 201)
		s.forgetLimits()
	}
	p := newTourist(t, s, "192.0.2.9")
	p.comment("x", 201)
	s.public.mu.Lock()
	for _, v := range s.public.copies {
		v.used = v.used.Add(-2 * copyIdle)
	}
	s.public.mu.Unlock()
	s.public.sweep(t.Context())
	if n := s.public.size(); n != 0 {
		t.Errorf("%d copies after the sweep", n)
	}
	s.public.mu.Lock()
	for _, a := range s.public.addresses {
		a.minute = a.minute.Add(-time.Hour)
	}
	s.public.mu.Unlock()
	s.public.sweep(t.Context())
	if n := len(s.public.addresses); n != 0 {
		t.Errorf("%d addresses are remembered", n)
	}
}

// A copy that ends while it is used stays open until the last request is done.
func TestCopyEndsUnderARequest(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	p.comment("x", 201)
	v := p.copy()
	inside, err := s.public.enter(httptest.NewRecorder(), p.request(http.MethodGet, "/api/v1/hosts", nil), api["/api/v1/hosts"]["GET"])
	ok(t, err)
	p.v1("DELETE /demo/copy", nil, 204)
	if inside.Server != v.Server || v.Server.db.Ping(t.Context()) != nil {
		t.Error("closed under a request")
	}
	inside.leave()
	if v.Server.db.Ping(t.Context()) == nil {
		t.Error("still open")
	}
	// A new fleet does not disturb a copy.
	p.comment("x", 201)
	ok(t, s.public.renew(t.Context()))
	p.decide(oneCVE)
	if p.stateOf(oneCVE) != "Duplicate" {
		t.Error("the decision is lost")
	}
	// The old fleet stays for as long as the copy reads its history.
	old := s.public.retired[0]
	old.since = old.since.Add(-time.Hour)
	s.public.sweep(t.Context())
	p.v1("GET /vulnerabilities/"+oneCVE+"/changes", nil, 200)
	p.v1("GET /teams", nil, 200)
	p.v1("DELETE /demo/copy", nil, 204)
	s.public.sweep(t.Context())
	if len(s.public.retired) != 0 || old.db.Ping(t.Context()) == nil {
		t.Error("the old fleet is still there")
	}
}

func (p *tourist) stateOf(cve string) any {
	return stateIn(p.v1("GET /vulnerabilities/"+cve, nil, 200)["hosts"].([]any)[0].(map[string]any)["state"])
}

func TestCookies(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	set := p.send(httptestGet(p, "")).Header().Get("Set-Cookie")
	for _, part := range []string{"__Host-", "Path=/", "HttpOnly", "Secure", "SameSite=Lax"} {
		if !strings.Contains(set, part) {
			t.Errorf("the cookie has no %s: %s", part, set)
		}
	}
	p.comment(mark, 201)
	name, value, _ := strings.Cut(p.cookie, "=")
	id, signature, _ := strings.Cut(value, ".")
	for what, cookie := range map[string]string{
		"no signature":        name + "=" + id,
		"empty signature":     name + "=" + id + ".",
		"changed ID":          name + "=" + id[1:] + "." + signature,
		"chosen ID":           name + "=mine." + signature,
		"empty":               name + "=",
		"another cookie name": "flawforge-demo=" + value,
	} {
		thief := &tourist{t: t, s: s, from: "192.0.2.5", cookie: cookie}
		if n := len(thief.comments()); n != 0 {
			t.Errorf("%s opens a copy", what)
		}
		// A change goes to a copy with a new ID, not to one that somebody chose.
		thief.comment("x", 201)
		if thief.cookie == cookie || s.public.copies["mine"] != nil {
			t.Errorf("%s was taken as an ID", what)
		}
	}
	// What the page knows about a copy does not open it.
	stranger := newTourist(t, s, "192.0.2.6")
	p.look()
	stranger.cookie = copyCookie + "=" + p.showing
	if n := len(stranger.comments()); n != 0 {
		t.Error("the name of a copy opens it")
	}
	if strings.Contains(p.do(http.MethodGet, v1+"/summary", nil).Body.String(), id) {
		t.Error("the page can read the ID")
	}
}

func httptestGet(p *tourist, cookie string) *http.Request {
	r := p.request(http.MethodGet, "/", nil)
	r.Header.Set("Cookie", cookie)
	return r
}

func TestPublicLimits(t *testing.T) {
	s := openPublic(t)
	comment := object{"text": "x"}

	// One address: ten copies, then its own oldest one goes.
	var first *tourist
	for i := range mostOfAddress + 1 {
		p := newTourist(t, s, "2001:db8:1:2::"+fmt.Sprint(i+1)) // one network
		p.comment("x", 201)
		if i == 0 {
			first = p
			p.copy().used = time.Now().Add(-copyInUse)
		}
		s.forgetLimits()
	}
	if n := s.public.size(); n != mostOfAddress || first.copy() != nil {
		t.Errorf("%d copies of one address", n)
	}
	// Another person behind this address who reads for some minutes keeps the copy.
	for _, v := range s.public.copies {
		v.used = time.Now().Add(1*time.Minute - copyInUse)
	}
	newTourist(t, s, "2001:db8:1:2::ff").comment("x", 503)
	s.forgetLimits()
	// Many copies in a minute.
	p := newTourist(t, s, "192.0.2.1")
	status := 0
	for range mostMade + 1 {
		p.cookie = ""
		status = p.do(http.MethodPost, comments, comment).Code
	}
	equal(t, "copies in a minute", status, 429)
	// Many requests in a minute, and only of this address.
	for range mostAsked {
		status = p.do(http.MethodGet, v1+"/sync", nil).Code
	}
	equal(t, "requests in a minute", status, 429)
	newTourist(t, s, "192.0.2.2").v1("GET /summary", nil, 200)
	// Changes of one copy in a minute.
	p = newTourist(t, s, "192.0.2.3")
	for range changesAMinute + 1 {
		status = p.do(http.MethodPost, comments, comment).Code
	}
	equal(t, "changes in a minute", status, 429)
	// Another role is the same visitor.
	p.role = "analyst"
	equal(t, "changes in another role", p.do(http.MethodPost, comments, comment).Code, 429)
	// Without a copy, Sync of all visitors does not count together.
	for i := range changesAMinute + 5 {
		newTourist(t, s, fmt.Sprintf("198.51.100.%d", i)).v1("POST /sync", nil, 202)
	}

	// Large input.
	p = newTourist(t, s, "192.0.2.4")
	equal(t, "a large body", p.do(http.MethodPost, comments, object{"text": strings.Repeat("x", mostTyped)}).Code, 413)
	r := p.request(http.MethodPost, comments, object{"text": strings.Repeat("x", mostTyped)})
	r.ContentLength = -1
	equal(t, "a large body of unknown length", p.send(r).Code, 413)
	equal(t, "bytes on their way", s.public.moving, 0)

	// A full copy can still be read and thrown away.
	long := object{"text": strings.Repeat("€", 2000)}
	for status = 201; status == 201; status = p.do(http.MethodPost, comments, long).Code {
		s.forgetLimits()
	}
	equal(t, "a full copy", status, 507)
	if n := len(p.comments()); n < 20 {
		t.Errorf("full after %d comments", n)
	}
	p.v1("GET /summary", nil, 200)
	p.look()
	p.v1("DELETE /demo/copy", nil, 204)
	p.look()
	p.comment("x", 201)
}

// When all copies are in use, reading goes on and a change is refused. As soon as one is idle, it makes room.
func TestFullDemo(t *testing.T) {
	s := openPublic(t)
	people := make([]*tourist, mostCopies)
	for i := range people {
		people[i] = newTourist(t, s, fmt.Sprintf("203.0.113.%d", i))
		people[i].comment("x", 201)
	}
	late := newTourist(t, s, "198.51.100.1")
	late.v1("GET /summary", nil, 200)
	if text := late.comment("x", 503)["detail"].(string); !strings.Contains(text, "full at the moment") {
		t.Error(text)
	}
	people[7].copy().used = time.Now().Add(-2 * copyInUse)
	people[9].copy().used = time.Now().Add(-3 * copyInUse)
	late.comment("x", 201)
	if s.public.size() != mostCopies || people[9].copy() != nil || people[7].copy() == nil {
		t.Error("not the one that was idle for the longest time went")
	}
}

// Two tabs of one visitor that change something at the same moment work in the same copy.
func TestTwoTabs(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	var both sync.WaitGroup
	for i := range 20 {
		tab := *p
		both.Go(func() {
			w := tab.do(http.MethodPost, "/api/v1/vulnerabilities/"+oneCVE+"/comments", object{"text": fmt.Sprint("tab ", i)})
			if w.Code != 201 {
				t.Errorf("tab %d: %d %s", i, w.Code, w.Body)
			}
		})
	}
	both.Wait()
	if n := len(p.comments()); n != 20 || s.public.size() != 1 {
		t.Errorf("%d comments in %d copies", n, s.public.size())
	}
	// Changes, reading and Start over all at once.
	for i := range 24 {
		tab := *p
		both.Go(func() {
			switch i % 4 {
			case 0:
				tab.do(http.MethodDelete, "/api/v1/demo/copy", nil)
			case 1:
				tab.do(http.MethodPost, "/api/v1/vulnerabilities/"+oneCVE+"/comments", object{"text": "x"})
			default:
				if w := tab.do(http.MethodGet, v1+"/vulnerabilities", nil); w.Code != 200 {
					t.Errorf("reading: %d %s", w.Code, w.Body)
				}
			}
		})
	}
	both.Wait()
	for _, v := range s.public.copies {
		if v.busy != 0 {
			t.Errorf("%d requests are still counted", v.busy)
		}
	}
	for _, a := range s.public.addresses {
		if a.open != 0 {
			t.Errorf("%d requests are still open", a.open)
		}
	}
	if len(s.public.slots) != 0 || len(s.public.exports) != 0 || s.public.moving != 0 {
		t.Error("places are still taken")
	}
}

func TestPublicHeaders(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	head := func(path string) http.Header { return p.do(http.MethodGet, path, nil).Header() }
	for path, want := range map[string]string{"/": "", "/?utm=x": "noindex", "/api/v1/summary": "noindex", "/hosts/x?q=y": "noindex", "/api/v1/hosts": "noindex", "/robots.txt": "noindex", "/nothing": "noindex", "/theme.js": "noindex"} {
		h := head(path)
		equal(t, "X-Robots-Tag of "+path, h.Get("X-Robots-Tag"), want)
		for _, name := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "Referrer-Policy", "Cross-Origin-Opener-Policy"} {
			if h.Get(name) == "" {
				t.Errorf("%s has no %s", path, name)
			}
		}
	}
	// Nothing that belongs to one visitor may stay in a cache between the visitors.
	for _, path := range []string{"/", "/hosts", "/hosts/x", "/api/v1/summary", comments, "/api/v1/hosts", "/api/v1/exports/hosts.csv", "/nothing", "/api/v1/nothing"} {
		if h := head(path); h.Get("Cache-Control") != "no-store" || h.Get("Vary") != "Cookie" {
			t.Errorf("%s: %q, Vary %q", path, h.Get("Cache-Control"), h.Get("Vary"))
		}
	}
	for path := range s.files {
		if h := head(path); path != "/" && h.Get("Set-Cookie") != "" {
			t.Errorf("%s comes with a cookie", path)
		}
	}
	if text := p.do(http.MethodGet, "/robots.txt", nil).Body.String(); text != robots {
		t.Error(text)
	}
	r := p.request(http.MethodGet, v1+"/summary", nil)
	r.Header.Set("X-Request-ID", mark)
	if p.send(r).Header().Get("X-Request-ID") == mark {
		t.Error("a visitor chooses what is in the log")
	}
}

func TestStrangersInPublic(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	for what, change := range map[string]func(r *http.Request){
		"another host":          func(r *http.Request) { r.Host = "evil.example" },
		"host with a port":      func(r *http.Request) { r.Host += ":8443" },
		"another site":          func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"a page on a subdomain": func(r *http.Request) { r.Header.Set("Origin", "https://x.demo.example.org") },
		"no origin":             func(r *http.Request) { r.Header.Del("Origin") },
		"a sandboxed frame":     func(r *http.Request) { r.Header.Set("Origin", "null") },
		"a form":                func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") },
		"a form with JSON":      func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		for _, method := range []string{http.MethodPost, http.MethodDelete} {
			r := p.request(method, "/api/v1/vulnerabilities/"+oneCVE+"/comments"+map[bool]string{true: "/x"}[method == http.MethodDelete], object{"text": "x"})
			change(r)
			if w := p.send(r); w.Code != 403 {
				t.Errorf("%s, %s: %d", what, method, w.Code)
			}
		}
	}
	r := p.request(http.MethodGet, v1+"/summary", nil)
	r.Header.Set("Authorization", "Bearer ff_"+strings.Repeat("a", 43))
	equal(t, "an API token", p.send(r).Code, 401)
	if s.public.size() != 0 {
		t.Error("strangers made a copy")
	}
	// An address that the client made up is not the one that counts.
	r = p.request(http.MethodGet, v1+"/summary", nil)
	r.Header.Set("X-Forwarded-For", "1.1.1.1, 2.2.2.2, 192.0.2.1")
	equal(t, "address", clientOf(r, 1), "192.0.2.1")
	r.Header.Set("X-Forwarded-For", "2001:db8:1:2:3:4:5:6")
	equal(t, "address", clientOf(r, 1), "2001:db8:1:2::/64")
	r.Header.Set("X-Forwarded-For", "::ffff:192.0.2.1")
	equal(t, "address", clientOf(r, 1), "192.0.2.1")
	r.Header.Set("X-Forwarded-For", "192.0.2.1:40001") // some proxies add the port, another one each time
	equal(t, "address", clientOf(r, 1), "192.0.2.1")
}

// Input that no page sends: the answer is always an error for people, never a crash.
func TestStrangeInput(t *testing.T) {
	// A computer with a lot of other work makes the demo busy, and then it says to try again. That is no error.
	patient := func(ask func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
		w := ask()
		for i := 0; i < 200 && w.Code == http.StatusServiceUnavailable && strings.Contains(w.Body.String(), busy); i++ {
			time.Sleep(20 * time.Millisecond)
			w = ask()
		}
		return w
	}
	s := openPublic(t)
	texts := []string{"", "null", "[]", "{", `"x"`, "7", "{}", `{"a":` + strings.Repeat("[", 20000) + "}", strings.Repeat("{\"a\":", 5000), "\x00\xff\xfe", "{\"cve\":\"\\ud800\"}"}
	values := []any{nil, true, -1, 1e308, "", "<script>alert(1)</script>", "'; DROP TABLE triage_events; --", "\x00", strings.Repeat("(a+)+$*", 500), "../../etc/passwd", "=cmd|' /C calc'!A0", []any{}, []any{nil}, object{}, object{"x": object{"y": nil}}}
	fields := []string{"cve", "scope", "value", "severity", "state", "owner", "expires", "reason", "justification", "future", "hosts", "fingerprint", "id", "ids", "revision", "host", "cves", "preview", "text", "delete", "name", "page", "query", "start", "startPage", "title", "note", "team", "values", "email", "kind", "path", "plan", "update", "role", "groups", "locked"}
	settings := []string{"sla", "owners", "hostOwners", "hostContext", "defaultExpiryDays", "maxExpiryDays", "quietDays", "notice", "notify", "approval", "reasonRequired"}
	n := 0
	try := func(what string, body any) {
		method, path, _ := strings.Cut(what, " ")
		path = v1 + strings.NewReplacer("{cve}", oneCVE, "{id}", "demo-1", "{username}", "x").Replace(path)
		if n++; n%20 == 0 {
			s.forgetLimits()
		}
		s.public.mu.Lock()
		for _, v := range s.public.copies {
			v.used = v.used.Add(-copyInUse) // so that there is place for the next one
		}
		s.public.mu.Unlock()
		p := &tourist{t: t, s: s, from: "192.0.2.1"}
		if w := patient(func() *httptest.ResponseRecorder { return p.do(method, path, body) }); w.Code >= 500 || w.Code != 204 && !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s with %.80v: %d %s", path, body, w.Code, w.Body)
		}
	}
	for path := range writes {
		for _, text := range texts {
			try(path, []byte(text))
		}
		for _, field := range fields {
			for _, v := range values {
				try(path, object{"cve": oneCVE, "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "g-ot", field: v})
				try(path, object{field: v})
			}
		}
	}
	for _, key := range settings {
		for _, v := range values {
			try("PATCH /settings", object{"revision": 0, "values": object{key: v}})
		}
	}
	p := newTourist(t, s, "192.0.2.2")
	for path := range reads {
		path := addressOf(path, "")
		for _, field := range []string{"q", "state", "severity", "limit", "offset", "sort", "team", "take", "kind=cves&q", "kind=assets&q", "kind=events&q", "kind=cves&offset", "kind=cves&limit", "kind=cves&sort", "id", "cve", "host", "key", "days", "kind"} {
			for _, v := range []string{"-1", "99999999999999999999", "%00", "%zz", "%ff", strings.Repeat("a", 8000), "<script>", "'%20OR%201=1", "(((((a%2B)%2B)%2B"} {
				if n++; n%100 == 0 { // 200 times the description of the API are more than one address gets in a minute
					s.forgetLimits()
				}
				r := p.request(http.MethodGet, "/", nil)
				r.RequestURI = path + "?" + field + "=" + v
				r.URL.Path, r.URL.RawQuery = path, field+"="+v
				if w := patient(func() *httptest.ResponseRecorder { return p.send(r) }); w.Code >= 500 {
					t.Errorf("%s: %d %s", r.RequestURI[:min(80, len(r.RequestURI))], w.Code, w.Body)
				}
			}
		}
	}
	t.Logf("%d requests", n)
}

// Slow readers keep nobody waiting: the place of a request is free once its answer is worked out.
func TestSlowReader(t *testing.T) {
	s := openPublic(t)
	host := httptest.NewServer(s)
	defer host.Close()
	stuck := make(chan struct{})
	defer close(stuck)
	for i := range mostAtOnce + 2 {
		w := &stuckWriter{httptest.NewRecorder(), stuck, make(chan struct{})}
		p := &tourist{t: t, s: s, from: fmt.Sprintf("192.0.2.%d", i)}
		go s.ServeHTTP(w, p.request(http.MethodGet, v1+"/vulnerabilities?limit=500", nil))
		<-w.begun
	}
	began := time.Now()
	newTourist(t, s, "198.51.100.1").v1("GET /summary", nil, 200)
	if took := time.Since(began); took > slotWait/2 {
		t.Errorf("waited %v", took)
	}
}

type stuckWriter struct {
	*httptest.ResponseRecorder
	until, begun chan struct{}
}

func (w *stuckWriter) Write(p []byte) (int, error) {
	close(w.begun)
	<-w.until
	return len(p), io.ErrClosedPipe
}

func TestPublicSettings(t *testing.T) {
	load := func(env map[string]string) (*config.Config, string) {
		c, problems := config.Load(environment(env))
		return c, strings.Join(problems, " | ")
	}
	if c, problems := load(map[string]string{"DEMO_ORIGIN": "https://Demo.Example.org:443/"}); problems != "" || c.Origin != demoOrigin || !c.Demo.Public || c.Demo.File != ":memory:" || c.MetricsPort != 9464 {
		t.Error(problems, c.Origin, c.Demo, c.MetricsPort)
	}
	if c, _ := load(nil); c.Demo.Public || c.Origin != "http://127.0.0.1:4317" || c.MetricsPort != 0 {
		t.Error("a demo without an address is for this computer only", c.Origin)
	}
	for name, env := range map[string]map[string]string{
		"MODE=demo only":     {"MODE": "live"},
		"https://":           {"DEMO_ORIGIN": "http://demo.example.org"},
		"without a path":     {"DEMO_ORIGIN": demoOrigin + "/demo"},
		"SMTP_URL cannot":    {"SMTP_URL": "smtp://mail.example.org", "SMTP_FROM": "a@example.org"},
		"NOTIFY_WEBHOOK_URL": {"NOTIFY_WEBHOOK_URL": "https://chat.example.org/x"},
		"TICKET_SYSTEMS":     {"TICKET_SYSTEMS": `[{"name":"Desk","kind":"webhook","address":"https://t.example.org"}]`},
		"DEMO_DB":            {"DEMO_DB": "x.sqlite"},
		"DATABASE_URL":       {"DATABASE_URL": "postgres://db.example.org/x"},
		"INDEXER_URL":        {"INDEXER_URL": "https://indexer.example.org"},
		"WAZUH_DASHBOARD":    {"WAZUH_DASHBOARD_URL": "https://wazuh.example.org"},
		"NOTIFY belongs":     {"NOTIFY": `{"recipients":[{"team":"all","emails":["a@example.org"]}]}`},
		"TRUST_PROXY":        {"TRUST_PROXY": "many"},
	} {
		if env["DEMO_ORIGIN"] == "" {
			env["DEMO_ORIGIN"] = demoOrigin
		}
		if _, problems := load(env); !strings.Contains(problems, name) {
			t.Errorf("%s: %q", name, problems)
		}
	}
}

// One address cannot fetch files without end, and what is refused does not fill the log.
func TestEveryRequestCounts(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(newLogger(&log))
	s := openPublic(t)
	big := ""
	for path, f := range s.files {
		if big == "" || len(f.Data) > len(s.files[big].Data) {
			big = path
		}
	}
	p, got := newTourist(t, s, "192.0.2.1"), 0
	for range mostAsked {
		if w := p.do(http.MethodGet, big, nil); w.Code == 200 {
			got += w.Body.Len()
		} else if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("a cache may keep the refusal of a file")
		}
	}
	if got < 10<<20 || got > mostSent {
		t.Errorf("%d bytes to one address in a minute", got)
	}
	p, log = newTourist(t, s, "192.0.2.2"), bytes.Buffer{}
	for range mostAsked + 500 {
		p.do(http.MethodGet, "/nothing", nil)
	}
	if n := strings.Count(log.String(), "\n"); n > mostAsked {
		t.Errorf("%d lines in the log", n)
	}
	for _, a := range s.public.addresses {
		if a.open != 0 || a.moving != 0 {
			t.Errorf("still counted: %+v", *a)
		}
	}
}

// What the platform asks is there for visitors too, and then it counts like the rest. The platform itself does not come
// through the proxy: it always gets an answer, or the pod would be taken away from everybody.
func TestProbesOfVisitorsCount(t *testing.T) {
	s := openPublic(t)
	probe := func(when, path string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "10.0.0.7:4317"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		equal(t, when+", the platform asks "+path, w.Code, 200)
	}
	served := func() (n int) {
		s.metrics.mu.Lock()
		defer s.metrics.mu.Unlock()
		for _, times := range s.metrics.requests {
			n += times
		}
		return n
	}
	for i, path := range []string{"/health", "/ready"} {
		p, before := &tourist{t: t, s: s, from: fmt.Sprintf("192.0.2.%d", i+1)}, served()
		for range mostAsked {
			equal(t, path, p.do(http.MethodGet, path, nil).Code, 200)
		}
		equal(t, "one more "+path, p.do(http.MethodGet, path, nil).Code, 429)
		for range mostAsked + 1 {
			probe("often", path)
		}
		equal(t, "in the metrics", served()-before, mostAsked+1)
	}
	// Visitors share one connection to the database, and a probe neither takes it nor waits for it.
	s.shown().db.Close()
	probe("without the database", "/ready")
}

// One person with a large IPv6 network, or with some addresses, can neither keep the others out nor take all of the
// program.
func TestNobodyKeepsTheOthersOut(t *testing.T) {
	for what, address := range map[string]func(n int) string{
		"a /48 network":    func(n int) string { return fmt.Sprintf("2001:db8:7:%x::1", n/mostOfAddress) },
		"twenty addresses": func(n int) string { return fmt.Sprintf("192.0.2.%d", n/mostOfAddress) },
	} {
		s := openPublic(t)
		early := newTourist(t, s, "198.51.100.1")
		early.comment("x", 201)
		for n := range mostCopies + 50 {
			p := newTourist(t, s, address(n%mostCopies))
			p.comment("x", 201)
			p.copy().used = time.Now().Add(-copyInUse) // what was used a moment ago stays
			s.forgetLimits()
		}
		for n := range 5 {
			newTourist(t, s, fmt.Sprintf("198.51.100.%d", 10+n)).comment("x", 201)
		}
		if early.copy() == nil {
			t.Errorf("%s: the copy of somebody else went", what)
		}
		if n := s.public.size(); n > mostCopies {
			t.Errorf("%s: %d copies", what, n)
		}
	}
	s := openPublic(t)
	answered := 0
	for n := range 5 * mostAsked {
		p := &tourist{t: t, s: s, from: fmt.Sprintf("2001:db8:7:%x::1", n)}
		if p.do(http.MethodGet, "/robots.txt", nil).Code == 200 {
			answered++
		}
	}
	if answered != timesAround*mostAsked {
		t.Errorf("%d requests of one network in a minute", answered)
	}
	if got := newTourist(t, s, "2001:db8:8::1").do(http.MethodGet, v1+"/summary", nil).Code; got != 200 {
		t.Errorf("another network gets %d", got)
	}
}

// An answer that nobody reads stays with its request, where it counts, and does not pile up in the system.
func TestUnreadAnswersStayWithTheirRequest(t *testing.T) {
	plain, err := net.Listen("tcp4", "127.0.0.1:0")
	ok(t, err)
	written := make(chan int, 1)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		n := 0
		for part := make([]byte, 16<<10); ; {
			if _, err := w.Write(part); err != nil {
				written <- n
				return
			}
			n += len(part)
		}
	})}
	go server.Serve(&crowd{plain, make(chan struct{}, 1)})
	defer server.Close()
	client, err := net.Dial("tcp4", plain.Addr().String())
	ok(t, err)
	defer client.Close()
	io.WriteString(client, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if n := <-written; n > 400<<10 { // without a limit, Linux takes 650 KB
		t.Errorf("the system took %d bytes of an answer that nobody reads", n)
	}
}
