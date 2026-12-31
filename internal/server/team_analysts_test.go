package server

import (
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/triage"
)

// oneDecision is what the pages send for some hosts.
func oneDecision(cve string, hosts []string, more object) object {
	in := object{"cve": cve, "scope": "selection", "value": "Selected hosts", "hosts": hosts, "severity": "all", "state": "investigating", "owner": "g-a", "reason": "We look at it"}
	for k, v := range more {
		in[k] = v
	}
	return in
}

// savedBy previews and saves a decision, as the pages do.
func (p *person) savedBy(s *Server, in object, status int) object {
	p.t.Helper()
	in["fingerprint"] = p.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
	return p.v1(s, "POST /decisions", in, status)
}

// states is what is decided about a CVE on each host, as an administrator sees it.
func states(t *testing.T, s *Server, by *person, cve string) string {
	t.Helper()
	var out []string
	for _, h := range by.v1(s, "GET /vulnerabilities/"+cve+"/hosts?limit=500", nil, 200)["items"].([]any) {
		h := h.(map[string]any)
		state := "-"
		if d, ok := h["decision"].(map[string]any); ok {
			state = fmt.Sprint(d["state"])
		} else if h["state"] != nil {
			state = fmt.Sprint(h["state"])
		}
		out = append(out, fmt.Sprint(h["name"], " ", state))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

// A team analyst decides on the hosts of the own teams, and nothing that is saved reaches another host.
func TestTeamAnalystDecidesOnOwnHosts(t *testing.T) {
	s, by := twoTeams(t, true)
	theo, root := by["theo"], by["root"]
	before := states(t, s, root, "CVE-1")
	made := theo.savedBy(s, oneDecision("CVE-1", []string{"web-1@web-1"}, object{"state": "remediation-required"}), 201)
	after := states(t, s, root, "CVE-1")
	t.Log(before, " -> ", after)
	if before == after || !strings.Contains(after, "web-1 remediation-required") {
		t.Error("nothing was decided")
	}
	for _, part := range strings.Split(before, ", ") {
		if !strings.HasPrefix(part, "web-1 ") && !strings.Contains(after, part) {
			t.Errorf("%s is changed too: %s", part, after)
		}
	}
	id := made["id"].(string)
	equal(t, "own note", theo.v1(s, "GET /decisions/"+id, nil, 200)["reason"], "We look at it")
	e := s.fresh().Events.Find(func(e *triage.Event) bool { return e.ID == id })
	equal(t, "marked", []any{e.ByTeam, e.Future, e.Hosts, e.OwnerGroup}, "[true false [web-1@web-1] g-a]")

	// The own decision can be changed and taken back.
	revision := func() any { return theo.v1(s, "GET /summary", nil, 200)["revision"] }
	next := theo.v1(s, "PATCH /decisions/"+id, object{"revision": revision(), "reason": "Longer"}, 200)
	equal(t, "changed", next["reason"], "Longer")
	theo.v1(s, "DELETE /decisions/"+next["id"].(string), object{"revision": revision(), "reason": "Done"}, 204)
	equal(t, "taken back", states(t, s, root, "CVE-1"), before)

	// Several vulnerabilities of one host.
	saved := theo.v1(s, "POST /hosts/web-1@web-1/decisions", object{"cves": []string{"CVE-1", "CVE-2"}, "revision": revision(), "state": "investigating", "owner": "g-a", "reason": "Both"}, 201)
	equal(t, "two of a host", len(saved["ids"].([]any)), 2)
	theo.v1(s, "POST /decisions/undo", object{"ids": saved["ids"]}, 204)
	equal(t, "undone", states(t, s, root, "CVE-1"), before)
}

// Whatever is sent, nothing is saved about a host of others, for hosts that come later, or in place of what others decided.
// The answer never tells whether there is such a host or decision.
func TestTeamAnalystCannotReachOthers(t *testing.T) {
	s, by := twoTeams(t, true)
	theo, ana, root := by["theo"], by["ana"], by["root"]
	foreign := ana.savedBy(s, oneDecision("CVE-1", []string{"zzmark-1@zzmark-1"}, object{"owner": "g-zzmark"}), 201)["id"].(string)
	both := ana.savedBy(s, oneDecision("CVE-1", []string{"web-2@web-2", "zzmark-1@zzmark-1"}, nil), 201)["id"].(string)
	ofAnalyst := ana.savedBy(s, oneDecision("CVE-2", []string{"web-1@web-1"}, nil), 201)["id"].(string)
	saved, before := s.fresh().Events.Len(), states(t, s, root, "CVE-1")+states(t, s, root, "CVE-2")

	refused := func(what, at string, in object) {
		t.Helper()
		method, path, _ := strings.Cut(at, " ")
		w := theo.send(s, method, v1+path, "application/json", mustText(t, in))
		if w.Code < 400 || w.Code >= 500 {
			t.Errorf("%s: %d %.200s", what, w.Code, w.Body)
		}
		if strings.Contains(strings.ToLower(w.Body.String()), secret) {
			t.Errorf("%s tells about others: %s", what, w.Body)
		}
	}
	for what, more := range map[string]object{
		"a host of others":             {"hosts": []string{"zzmark-1@zzmark-1"}},
		"an own one and one of others": {"hosts": []string{"web-1@web-1", "zzmark-1@zzmark-1"}},
		"one host of others":           {"scope": "host", "value": "zzmark-1@zzmark-1", "hosts": nil},
		"all hosts":                    {"scope": "all", "value": "*", "hosts": nil},
		"all hosts, a rule":            {"scope": "all", "value": "*", "hosts": nil, "future": true, "state": "not-affected"},
		"the own group":                {"scope": "group", "value": "web", "hosts": nil},
		"the own group, a rule":        {"scope": "group", "value": "web", "hosts": nil, "future": true, "state": "not-affected"},
		"an image":                     {"scope": "image", "value": "web", "hosts": nil},
		"another team as the owner":    {"owner": "g-zzmark"},
		"no team as the owner":         {"owner": "somebody"},
	} {
		in := oneDecision("CVE-1", []string{"web-1@web-1"}, more)
		refused(what+", preview", "POST /decisions/preview", in)
		in["fingerprint"] = "x"
		refused(what, "POST /decisions", in)
	}
	refused("a CVE of others", "POST /decisions/preview", oneDecision("CVE-ZZMARK-3", []string{"zzmark-1@zzmark-1"}, nil))
	revision := theo.v1(s, "GET /summary", nil, 200)["revision"]
	refused("a rule for one host", "POST /hosts/web-1@web-1/decisions", object{"cves": []string{"CVE-1"}, "anyVersion": true, "revision": revision, "state": "investigating", "owner": "g-a"})
	refused("the page of a host of others", "POST /hosts/zzmark-1@zzmark-1/decisions", object{"cves": []string{"CVE-1"}, "revision": revision, "state": "investigating", "owner": "g-a"})

	answers := map[string]bool{}
	for what, id := range map[string]string{"of others": foreign, "that also holds on hosts of others": both, "of an analyst": ofAnalyst, "that is not there": "nothing"} {
		for _, change := range []string{"PATCH", "DELETE"} {
			w := theo.send(s, change, v1+"/decisions/"+id, "application/json", mustText(t, object{"revision": revision, "reason": "mine"}))
			if w.Code != denied {
				t.Errorf("%s a decision %s: %d %s", change, what, w.Code, w.Body)
			}
			answers[w.Body.String()] = true
		}
		refused("undo "+what, "POST /decisions/"+id+"/undo", nil)
	}
	if len(answers) != 1 {
		t.Errorf("the answers differ, which tells what is there: %v", answers)
	}
	for _, at := range []string{"POST /decisions/approve", "POST /decisions/" + ofAnalyst + "/approve", "POST /decision-sets", "POST /decision-sets/preview", "POST /vulnerabilities/CVE-1/ratings", "POST /tokens", "PATCH /settings", "POST /users", "POST /plan/decisions", "POST /decisions/unreported", "POST /vulnerabilities/CVE-1/comments", "POST /reports"} {
		refused(at, at, object{"ids": []string{ofAnalyst}})
	}
	equal(t, "entries", s.fresh().Events.Len(), saved)
	equal(t, "states", states(t, s, root, "CVE-1")+states(t, s, root, "CVE-2"), before)

	// Without a team there is nothing to decide on.
	equal(t, "hosts without a team", by["nick"].v1(s, "GET /hosts", nil, 200)["total"], 0)
	w := by["nick"].send(s, "POST", v1+"/decisions/preview", "application/json", mustText(t, oneDecision("CVE-1", []string{"web-1@web-1"}, nil)))
	if w.Code < 400 {
		t.Error("somebody without a team decides", w.Body)
	}
	// Somebody who only reads still cannot decide, and an analyst decides on everything as before.
	by["tom"].v1(s, "POST /decisions/preview", oneDecision("CVE-1", []string{"web-1@web-1"}, nil), 403)
}

// The last look before something is saved does not trust what is before it.
func TestLastLookAtWhatATeamSaves(t *testing.T) {
	s, _ := twoTeams(t, true)
	c := asTeam(t, s, &auth.User{Name: "theo", Actor: "local:theo", TeamReader: true, TeamDecides: true, Groups: []string{"g-a"}})
	good := triage.Event{CVE: "CVE-1", Scope: "selection", Hosts: []string{"web-1@web-1"}, OwnerGroup: "g-a"}
	for what, change := range map[string]func(e *triage.Event){
		"as it should be":       nil,
		"a host of others":      func(e *triage.Event) { e.Hosts = append(e.Hosts, "zzmark-1@zzmark-1") },
		"another ID of others":  func(e *triage.Event) { e.Also = []string{"zzmark-1@zzmark-1"} },
		"no host":               func(e *triage.Event) { e.Hosts = nil },
		"a host that is gone":   func(e *triage.Event) { e.Hosts = []string{"gone@gone"} },
		"a rule":                func(e *triage.Event) { e.Future = true },
		"a group":               func(e *triage.Event) { e.Scope = "group" },
		"an approval":           func(e *triage.Event) { e.Approves = "x" },
		"what is not there":     func(e *triage.Event) { e.Revokes = "x" },
		"in place of something": func(e *triage.Event) { e.Replaces = "x" },
		"another team":          func(e *triage.Event) { e.OwnerGroup = "g-zzmark" },
		"no team":               func(e *triage.Event) { e.OwnerGroup = "" },
	} {
		e := good
		if change != nil {
			change(&e)
		}
		list := []triage.Event{e}
		if err := c.onOwnHosts(list); (err == nil) != (change == nil) || err == nil && !list[0].ByTeam {
			t.Errorf("%s: %v", what, err)
		}
	}
	c.user.TeamDecides = false
	if err := c.onOwnHosts([]triage.Event{good}); err == nil {
		t.Error("a team reader decides")
	}
}

// A decision that needs an approval waits for an analyst, and a host that goes to another team takes the decision along.
func TestTeamAnalystWaitsForApproval(t *testing.T) {
	s, by := twoTeams(t, true)
	theo, ana, root := by["theo"], by["ana"], by["root"]
	in := oneDecision("CVE-1", []string{"web-1@web-1"}, object{"state": "not-affected", "reason": "Not used here"})
	made := theo.savedBy(s, in, 201)
	equal(t, "waits", made["waiting"], true)
	theo.v1(s, "POST /decisions/"+made["id"].(string)+"/approve", nil, 403)
	ana.v1(s, "POST /decisions/"+made["id"].(string)+"/approve", nil, 204)
	if now := states(t, s, root, "CVE-1"); !strings.Contains(now, "web-1 not-affected") {
		t.Error(now)
	}
	// The host belongs to the other team from now on: whoever decided can neither see nor change it.
	values := root.v1(s, "GET /settings", nil, 200)
	root.v1(s, "PATCH /settings", object{"revision": values["revision"], "values": object{"hostOwners": []object{{"match": "web-1", "team": "g-zzmark"}, {"match": "web*", "team": "g-a"}}}}, 200)
	theo.v1(s, "GET /decisions/"+made["id"].(string), nil, 404)
	theo.v1(s, "DELETE /decisions/"+made["id"].(string), object{"revision": theo.v1(s, "GET /summary", nil, 200)["revision"]}, 403)
	if now := states(t, s, root, "CVE-1"); !strings.Contains(now, "web-1 not-affected") {
		t.Error("the decision is lost: ", now)
	}
}

// The note of an analyst can name hosts of others, so it stays hidden from the team, also on a decision that the team made.
func TestNoteOfAnAnalystOnWhatATeamDecided(t *testing.T) {
	s, by := twoTeams(t, true)
	theo, ana := by["theo"], by["ana"]
	id := theo.savedBy(s, oneDecision("CVE-1", []string{"web-1@web-1"}, object{"state": "remediation-required"}), 201)["id"].(string)
	next := ana.v1(s, "PATCH /decisions/"+id, object{"revision": ana.v1(s, "GET /summary", nil, 200)["revision"], "reason": "As on zzmark-1"}, 200)["id"].(string)
	seen := theo.v1(s, "GET /decisions/"+next, nil, 200)
	if strings.Contains(fmt.Sprint(seen), secret) || seen["byTeam"] != nil {
		t.Error("the team reads the note: ", seen)
	}
	theo.v1(s, "DELETE /decisions/"+next, object{"revision": theo.v1(s, "GET /summary", nil, 200)["revision"]}, 403)
}

// Each role can be tried in the demo, and what the browser sends never gives more than the demo has.
func TestRolesOfTheDemo(t *testing.T) {
	for role, want := range map[string]string{"": "admin", "admin": "admin", "root": "admin", "analyst": "edit", "reader": "none", auth.TeamReader: "team", auth.TeamAnalyst: "team decides"} {
		for _, admin := range []bool{true, false} {
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Cookie", "demo-role="+role)
			u, err := auth.Demo(nil, admin).Authenticate(httptest.NewRecorder(), r, auth.Ask{})
			ok(t, err)
			got := "none"
			switch {
			case u.Admin:
				got = "admin"
			case u.Edit:
				got = "edit"
			case u.TeamDecides && u.TeamReader:
				got = "team decides"
			case u.TeamReader:
				got = "team"
			}
			if !admin {
				want = "edit"
			}
			equal(t, fmt.Sprint(role, admin), got, want)
		}
	}
}

// asTeam is a call of somebody, with the state that the person sees.
func asTeam(t *testing.T, s *Server, u *auth.User) *call {
	t.Helper()
	c := &call{r: httptest.NewRequest("GET", "/", nil), user: u}
	ok(t, s.stateFor(c))
	return c
}
