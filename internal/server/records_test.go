package server

import (
	tables "encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Whoever deletes something leaves an entry, and the text of a comment is nowhere any more.
func TestDeletedThingsLeaveAnEntry(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "root": "admin"})
	const cve = "CVE-1"
	say := func(who, text string) string {
		time.Sleep(2 * time.Millisecond) // they are in the order of their time
		return by[who].v1(s, "POST /vulnerabilities/"+cve+"/comments", object{"text": text}, 201)["id"].(string)
	}
	at := "/vulnerabilities/" + cve + "/comments/"
	lines := func() int {
		t.Helper()
		all, err := tables.NewReader(strings.NewReader(by["root"].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String())).ReadAll()
		ok(t, err) // it refuses a file with a line that is shorter than the first one
		return len(all)
	}
	before := lines()
	first, second, third := say("ana", "the password is hunter2"), say("ana", "secret two"), say("ben", "stays")
	by["ben"].v1(s, "DELETE "+at+first, nil, 403)
	defer func() {
		if n := lines(); n <= before {
			t.Errorf("%d lines in the audit trail, %d before", n, before)
		}
	}()
	by["ana"].v1(s, "DELETE "+at+first, nil, 204)
	by["root"].v1(s, "DELETE "+at+second, nil, 204)
	by["root"].v1(s, "DELETE "+at+second, nil, 404)

	items := by["ben"].v1(s, "GET /vulnerabilities/"+cve+"/comments", nil, 200)["items"].([]any)
	equal(t, "comments", len(items), 3)
	for i, want := range []struct{ id, of, by, text string }{{first, "local:ana", "local:ana", ""}, {second, "local:ana", "local:root", ""}, {third, "local:ben", "", "stays"}} {
		c := items[i].(map[string]any)
		deleter := ""
		if d, ok := c["deleted"].(map[string]any); ok {
			deleter = d["actor"].(string)
		}
		equal(t, "a comment", []any{c["id"], c["actor"], deleter, c["text"]}, "["+strings.Join([]string{want.id, want.of, want.by, want.text}, " ")+"]")
	}

	by["root"].v1(s, "POST /tokens", object{"name": "grafana", "days": 30}, 201)
	id := ""
	for _, x := range by["root"].v1(s, "GET /tokens", nil, 200)["items"].([]any) {
		if x := x.(map[string]any); x["name"] == "grafana" {
			id = x["id"].(string)
		}
	}
	by["root"].v1(s, "DELETE /tokens/"+id, nil, 204)
	_, err := s.takeReports(t.Context(), []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1")}, handedBy{who: "script"})
	ok(t, err)
	by["root"].v1(s, "DELETE /assets/"+segment(s.asset("web:1").ID), nil, 204)
	by["root"].v1(s, "DELETE /users/ana", nil, 204)

	export := func(who string) string {
		return by[who].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String()
	}
	all, some := export("root"), export("ben")
	if n := strings.Count(some, "Comment deleted"); n != 2 || !strings.Contains(some, "local:root") || !strings.Contains(some, cve) || strings.Contains(some, "Account deleted") || strings.Contains(some, "API token deleted") {
		t.Error(some)
	}
	if !strings.Contains(all, "API token deleted") || !strings.Contains(all, "grafana") || !strings.Contains(all, "Account deleted") || !strings.Contains(all, "Trivy: web:1") || strings.Count(all, "Comment deleted") != 2 {
		t.Error(all)
	}
	if strings.Contains(all+some, "hunter2") || strings.Contains(all+some, "secret two") {
		t.Error("the text is still there")
	}
}

// Making and changing accounts and tokens is in the audit trail, and no password or token is.
func TestAccountsInTheAuditTrail(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "root": "admin"})
	root := by["root"]
	secret := root.v1(s, "POST /tokens", object{"name": "grafana", "days": 30, "kind": "reports"}, 201)["token"]
	first := root.v1(s, "POST /users", object{"username": "kim", "role": "reader"}, 201)["password"]
	root.v1(s, "PATCH /users/kim", object{"role": "admin", "disabled": true}, 200)
	root.v1(s, "PATCH /users/kim", object{"role": "admin"}, 200) // changes nothing
	second := root.v1(s, "POST /users/kim/password", nil, 200)["password"]
	export := func(who string) string {
		return by[who].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String()
	}
	all := export("root")
	for _, want := range []string{"API token created", "To upload reports", "Account created", "Role: reader", "Account changed", "Role: reader to admin, Disabled", "Password reset"} {
		if !strings.Contains(all, want) {
			t.Error("missing:", want)
		}
	}
	equal(t, "changes", strings.Count(all, "Account changed"), 1)
	records, err := s.db.Records(t.Context())
	ok(t, err)
	kim, err := s.db.User(t.Context(), "kim")
	ok(t, err)
	for _, value := range []any{secret, first, second, kim.Hash} {
		if text, is := value.(string); !is || text == "" || strings.Contains(all+fmt.Sprint(records), text) {
			t.Error("a secret is missing or in the trail")
		}
	}
	if some := export("ana"); strings.Contains(some, "kim") || strings.Contains(some, "grafana") {
		t.Error(some)
	}
}

// An administrator cannot make a colleague of the own decision: the name of somebody else is refused, the account is
// beside the name, and all of it is in the trail.
func TestNameOfSomebodyElse(t *testing.T) {
	s, by := withPeople(t, map[string]string{"elena": "analyst", "root": "admin"})
	root := by["root"]
	name := func(user, name string) {
		t.Helper()
		_, err := s.db.ChangeUser(t.Context(), user, func(u *store.User) bool { u.Name = name; return true })
		ok(t, err)
	}
	name("elena", "Elena Analyst")
	helper := object{"username": "helper", "role": "admin", "name": "elena  ANALYST"}
	root.v1(s, "POST /users", helper, 409)
	helper["name"] = "Helper"
	root.v1(s, "POST /users", helper, 201)
	root.v1(s, "PATCH /users/helper", object{"name": "Elena Analyst"}, 409)
	root.v1(s, "PATCH /users/helper", object{"name": "elena"}, 409)
	root.v1(s, "PATCH /users/helper", object{"name": "Helper 2"}, 200)
	// Also when that person is gone, but did something here.
	id := by["elena"].v1(s, "POST /vulnerabilities/CVE-1/comments", object{"text": "x"}, 201)["id"].(string)
	root.v1(s, "DELETE /vulnerabilities/CVE-1/comments/"+id, nil, 204)
	root.v1(s, "DELETE /users/elena", nil, 204)
	root.v1(s, "PATCH /users/helper", object{"name": "Elena"}, 409)
	root.v1(s, "PATCH /users/helper", object{"name": "Elena Analyst"}, 409)
}

// The file says what it leaves out, for whom and when it was made, by which version, and in which time zone.
func TestEndOfTheAuditTrail(t *testing.T) {
	s, by := withPeople(t, map[string]string{"rita": "reader", "root": "admin"})
	s.version = "1.2.3"
	root := by["root"]
	root.v1(s, "PATCH /settings", object{"revision": 0, "values": object{"notice": "Hello"}}, 200)
	root.v1(s, "POST /users", object{"username": "kim", "role": "reader"}, 201)
	for who, want := range map[string][]string{
		"rita":  {"Left out", "Changes of the settings: 1. Of accounts, API tokens, assets, connections, ticket systems and reports sent as complete: 1.", "Exported", "local:rita", "FlawForge 1.2.3. All times are in UTC"},
		"token": {"Left out", "Exported", "FlawForge 1.2.3"},
		"root":  {"Settings changed", "Account created", "Exported", "local:root", "FlawForge 1.2.3"},
	} {
		text := by[who].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String()
		for _, part := range want {
			if !strings.Contains(text, part) {
				t.Errorf("%s: %q is missing in %s", who, part, text)
			}
		}
		if who == "root" && strings.Contains(text, "Left out") {
			t.Error("an administrator gets everything")
		}
	}
	equal(t, "for the page", by["rita"].v1(s, "GET /summary", nil, 200)["settingsSaves"], 1)
}

// One person can have two accounts. The approval says when they have something in common, and the trail has both.
func TestTwoAccountsOfOnePerson(t *testing.T) {
	s, by := withPeople(t, map[string]string{"elena@example.org": "analyst", "ben": "analyst", "root": "admin"})
	by["root"].v1(s, "PATCH /settings", object{"values": object{"approval": "analyst"}, "revision": 0}, 200)
	sso := &auth.User{Name: "Elena Analyst", Mail: "Elena@example.org", Actor: "1111-2222", Edit: true}
	s.signedIn(t.Context(), sso, "analyst")
	s.signedIn(t.Context(), sso, "analyst")
	// What single sign-on decided, and the local account of the same address approves.
	ask := triage.Event{CVE: "CVE-1", Scope: "all", Value: "*", Severity: "High", MaxSeverity: "High", State: "Duplicate", Hosts: []string{"web@web"}, Actor: sso.Actor, Name: sso.Name, At: stamp(), Waiting: true}
	for i, who := range []string{"elena@example.org", "ben"} {
		e := ask
		e.ID, e.CVE = fmt.Sprint("ask", i), fmt.Sprint("CVE-", i+1)
		ok(t, s.db.Append(t.Context(), []triage.Event{e}, len(s.db.Events()), ""))
		by[who].v1(s, "POST /decisions/approve", object{"ids": []string{e.ID}}, 204)
		row := by[who].v1(s, "GET /decisions/"+e.ID, nil, 200)
		same, _ := row["approval"].(map[string]any)["same"].(bool)
		equal(t, "approved by "+who, same, i == 0)
	}
	trail := by["root"].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String()
	equal(t, "in the trail", []int{strings.Count(trail, "Both accounts have the same name or mail address"), strings.Count(trail, "First single sign-on")}, []int{1, 1})
}
