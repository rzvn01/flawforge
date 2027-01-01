package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Why something was decided and by whom is not for team readers, unless an administrator says so. The severity is that of
// their own hosts.
func TestNotesForTeamReaders(t *testing.T) {
	s, by := twoTeams(t, true)
	n := 2
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "with-note", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Risk accepted", Severity: "Critical", MaxSeverity: "Critical", Reason: "because of zzmark-1", Actor: "zz", Name: "Zoe", At: stamp(), Expires: "2099-01-01", Waiting: true, Count: &n, Hosts: []string{"web-1@web-1", "zzmark-1@zzmark-1"}},
		{ID: "agreed", CVE: "CVE-1", Approves: "with-note", State: "Approved", Actor: "boss", Name: "Bob", At: stamp()}}, len(s.db.Events()), ""))
	see := func() string {
		var all strings.Builder
		for _, at := range []string{"/decisions/with-note", "/decisions?history=true&limit=100", "/vulnerabilities/CVE-1", "/hosts/web-1@web-1", "/exports/decisions.csv?history=true", "/exports/vulnerability-hosts.csv?cve=CVE-1", "/exports/openvex.json", "/exports/csaf.json", "/exports/cyclonedx.json"} {
			w := by["tom"].send(s, "GET", v1+at, "", nil)
			equal(t, at, w.Code, 200)
			all.WriteString(w.Body.String())
		}
		return all.String()
	}
	text := see()
	for _, hidden := range []string{"because of", "Zoe", `"zz"`, "Bob", "boss", "ops"} {
		if strings.Contains(text, hidden) {
			t.Errorf("a team reader sees %q", hidden)
		}
	}
	d := by["tom"].v1(s, "GET /decisions/with-note", nil, 200)
	equal(t, "what is shown", fmt.Sprint(d["reason"], d["name"], d["severity"], d["maxSeverity"], d["count"]), fmt.Sprint(triage.ReasonNotShown, triage.NameNotShown, "high", "high", 1))
	equal(t, "nothing by the name", by["tom"].v1(s, "GET /decisions?q=zoe", nil, 200)["total"], 0)
	by["root"].v1(s, "PATCH /settings", object{"values": object{"teamReaderNotes": "shown"}, "revision": 0}, 200)
	d = by["tom"].v1(s, "GET /decisions/with-note", nil, 200)
	equal(t, "after the setting", fmt.Sprint(d["reason"], d["name"], d["severity"]), "because of zzmark-1Zoehigh")
	by["root"].v1(s, "PATCH /settings", object{"values": object{"teamReaderNotes": "nonsense"}, "revision": 1}, 400)
}

// The tokens of somebody from the provider stop at the first sign-in that says less, and the audit trail says so.
func TestTokensFollowTheSignIn(t *testing.T) {
	s, by := twoTeams(t, true)
	s.cfg.SignIn.SSO = true
	secret, token := auth.NewToken("their script", "Kim", time.Hour)
	token.Actor = "oid-kim"
	ok(t, s.db.SaveToken(t.Context(), stored(token)))
	script, kim, db := &person{t: t, bearer: secret}, &auth.User{Actor: "oid-kim", Name: "Kim"}, accounts{s.db}
	ended := func() (out any) {
		for _, x := range by["root"].v1(s, "GET /tokens", nil, 200)["items"].([]any) {
			if m := x.(map[string]any); m["name"] == "their script" {
				out = m["ended"]
			}
		}
		return
	}
	script.v1(s, "GET /hosts", nil, 200)
	for range 2 { // the second sign-in says nothing new
		ok(t, db.SignedInAs(t.Context(), kim, auth.TeamReader))
		script.v1(s, "GET /hosts", nil, 401)
		equal(t, "in the list", ended(), true)
	}
	ok(t, db.SignedInAs(t.Context(), kim, "admin"))
	script.v1(s, "GET /hosts", nil, 200)
	equal(t, "in the list", ended(), false)
	ok(t, db.SignedInAs(t.Context(), kim, auth.NoRole))
	script.v1(s, "GET /hosts", nil, 401)
	trail := by["root"].send(s, "GET", v1+"/exports/audit-trail.csv", "", nil).Body.String()
	for text, n := range map[string]int{"API token stopped": 2, "API token works again": 1, "Role: admin to team-reader": 1, "Role: team-reader to admin": 1, "Role: admin to none": 1} {
		equal(t, text, strings.Count(trail, text), n)
	}
	// Of somebody without a token only the role is kept, under a hash and without a record: an earlier session of an
	// administrator must not make a token after it.
	ok(t, db.SignedInAs(t.Context(), &auth.User{Actor: "oid-lee"}, "reader"))
	role, err := s.db.RoleOf(t.Context(), "oid-lee")
	ok(t, err)
	equal(t, "of somebody without a token", role, "reader")
	if after := by["root"].send(s, "GET", v1+"/exports/audit-trail.csv", "", nil).Body.String(); strings.Count(after, "Role: ") != strings.Count(trail, "Role: ") {
		t.Error("a first sign-in is told as a change of role")
	}
}

// The list says of each token from single sign-on when its maker signed in last and until when it works, as the check of the
// token does.
func TestTokensSayWhenTheirMakerSignedIn(t *testing.T) {
	s, by := twoTeams(t, true)
	root := by["root"]
	s.cfg.SignIn.SSO = true
	ago := func(days int) string { return store.Stamp(time.Now().AddDate(0, 0, -days)) }
	scripts := map[string]*person{}
	for name, made := range map[string]string{"active": ago(200), "away": ago(200), "never seen": ago(20), "long ago": ago(100)} {
		secret, token := auth.NewToken(name, "Kim", 400*24*time.Hour)
		token.Actor, token.Created, scripts[name] = "oid-"+name, made, &person{t: t, bearer: secret}
		ok(t, s.db.SaveToken(t.Context(), stored(token)))
	}
	ok(t, s.db.SavePerson(t.Context(), store.Person{Actor: "oid-active", Username: "kim", At: ago(80)}))
	ok(t, s.db.SavePerson(t.Context(), store.Person{Actor: "oid-away", Username: "lee", At: ago(91)}))
	root.v1(s, "POST /tokens", object{"name": "local", "days": 5}, 201)
	list := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, x := range root.v1(s, "GET /tokens", nil, 200)["items"].([]any) {
			out[x.(map[string]any)["name"].(string)] = x.(map[string]any)
		}
		return out
	}
	day := func(moment any) string { text, _ := moment.(string); return text[:min(10, len(text))] }
	all := list()
	for name, want := range map[string]struct {
		last, suspends string
		suspended      bool
	}{
		"active":     {ago(80), ago(-10), false},
		"away":       {ago(91), ago(1), true},
		"never seen": {"", ago(-70), false},
		"long ago":   {"", ago(10), true},
	} {
		m, _ := all[name]["makerSignIn"].(map[string]any)
		equal(t, name, []any{all[name]["ended"], day(m["last"]), day(m["suspends"]), m["suspended"]}, []any{false, day(want.last), day(want.suspends), want.suspended})
		status := 200
		if want.suspended {
			status = 401
		}
		answer := scripts[name].v1(s, "GET /hosts", nil, status)
		if want.suspended && !strings.Contains(fmt.Sprint(answer["detail"]), "has not signed in since ") {
			t.Errorf("%s: the answer does not say why: %v", name, answer)
		}
	}
	if m, found := all["local"]["makerSignIn"]; found {
		t.Error("a token of a FlawForge account depends on single sign-on:", m)
	}
	days := func() any { return root.v1(s, "GET /summary", nil, 200)["signIn"].(map[string]any)["tokenMakerDays"] }
	equal(t, "the pages know the days", days(), any(90.0))

	// A sign-in counts also when the provider sends no username, and the one from before is kept.
	ok(t, accounts{s.db}.SignedInAs(t.Context(), &auth.User{Actor: "oid-away", Name: "Lee"}, "admin"))
	scripts["away"].v1(s, "GET /hosts", nil, 200)
	equal(t, "after a sign-in", list()["away"]["makerSignIn"].(map[string]any)["suspended"], any(false))
	names, err := s.db.Usernames(t.Context())
	ok(t, err)
	equal(t, "the username", names["oid-away"], "lee")

	s.cfg.SignIn.SSO = false
	equal(t, "single sign-on is off", []any{list()["active"]["ended"], list()["local"]["ended"], days()}, []any{true, false, nil})
	scripts["active"].v1(s, "GET /hosts", nil, 401)
}

// Whoever hands in a report can give a host that Wazuh does not know another name or group, and so another team. That is
// in the audit trail and where administrators look at the teams, and it is bounded.
func TestMovedHostsAreNoted(t *testing.T) {
	s, by := twoTeams(t, true)
	root := by["root"]
	equal(t, "at first", len(root.v1(s, "GET /settings/teams", nil, 200)["moved"].([]any)), 0)
	r := hostReport("192.0.2.77", time.Now(), "CVE-1", "CVE-ZZMARK-8")
	r.Asset.Name = "zzmark-db"
	_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "somebody", actor: "token:x", group: "web"})
	ok(t, err)
	s.fresh()
	if !strings.Contains(by["tom"].names(s), "zzmark-db") {
		t.Fatal("the report does not move the host any more: say so in the docs, and in this test")
	}
	var moved []any
	eventually(t, "the move is recorded", func() bool {
		moved = root.v1(s, "GET /settings/teams", nil, 200)["moved"].([]any)
		return len(moved) == 1
	})
	m := moved[0].(map[string]any)
	if m["host"] != "zzmark-db" || m["by"] != "somebody" || !strings.Contains(fmt.Sprint(m["note"]), "From Team zzmark to Team A, because of a report of Greenbone. Its group is web") {
		t.Errorf("%v", m)
	}
	if trail := root.send(s, "GET", v1+"/exports/audit-trail.csv", "", nil).Body.String(); !strings.Contains(trail, "Host changed its team") {
		t.Error("it is not in the audit trail")
	}
	reported := 0.0
	for _, r := range root.v1(s, "GET /settings/teams", nil, 200)["rules"].([]any) {
		reported += r.(map[string]any)["reported"].(float64)
	}
	equal(t, "hosts that only reports know", reported, 3)
	// A change of the rules is in the history of the settings already.
	root.v1(s, "PATCH /settings", object{"values": object{"hostOwners": []object{{"match": "*", "team": "g-a"}}}, "revision": 0}, 200)
	s.fresh()
	s.jobs.Wait()
	equal(t, "after another rule", len(root.v1(s, "GET /settings/teams", nil, 200)["moved"].([]any)), 1)
	many := make([]store.Record, 1100)
	for i := range many {
		many[i] = store.Record{ID: fmt.Sprintf("%05d", i), At: fmt.Sprintf("2027-01-01T00:00:00.%03dZ", i%1000), Subject: "x"}
	}
	ok(t, s.db.AddMoved(t.Context(), many))
	list, err := s.db.Moved(t.Context(), 5000)
	ok(t, err)
	equal(t, "how many are kept", len(list), 1000)
}
