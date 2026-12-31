package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

// Somebody who can only read asks for an exception. It is off until an administrator turns it on, it changes nothing about
// a finding, it reaches no host outside the teams of the person and tells nothing about one, an API token cannot ask, and
// only the person and the people who decide see it.
func TestAskForAnException(t *testing.T) {
	s, by := twoTeams(t, true)
	tom, rita, ana, root := by["tom"], by["rita"], by["ana"], by["root"]
	until := time.Now().AddDate(0, 1, 0).UTC().Format(time.DateOnly)
	asking := func(reason string, hosts ...string) object {
		return object{"hosts": hosts, "reason": reason, "until": until}
	}
	saved := func() []store.Ask {
		t.Helper()
		all, err := s.db.Asks(t.Context())
		ok(t, err)
		return all
	}
	raw := func(p *person, at string, body any) (int, string) {
		data, _ := json.Marshal(body)
		w := p.send(s, http.MethodPost, v1+at, "application/json", data)
		return w.Code, w.Body.String()
	}

	// Nobody has turned it on.
	tom.v1(s, "POST /vulnerabilities/CVE-1/requests", asking("please", "web-1@web-1"), 409)
	equal(t, "the summary says that it is off", tom.v1(s, "GET /summary", nil, 200)["askExceptions"], nil)
	root.v1(s, "PATCH /settings", object{"values": object{"askExceptions": "nonsense"}, "revision": 0}, 400)
	root.v1(s, "PATCH /settings", object{"values": object{"askExceptions": "readers"}, "revision": 0}, 200)
	equal(t, "the summary says that it is on", tom.v1(s, "GET /summary", nil, 200)["askExceptions"], true)

	// Nothing about a finding changes: not its state, not its deadline, not a count, for nobody.
	seen := func() (out []any) {
		for _, p := range []*person{tom, rita, ana} {
			for _, at := range []string{"GET /vulnerabilities", "GET /vulnerabilities/CVE-1", "GET /vulnerabilities/CVE-1/hosts", "GET /hosts", "GET /decisions", "GET /teams"} {
				out = append(out, p.v1(s, at, nil, 200))
			}
			figures := p.v1(s, "GET /summary", nil, 200)
			for _, name := range []string{"total", "review", "overdue", "open", "waiting", "toApprove", "revision", "priority", "topHosts"} {
				out = append(out, figures[name])
			}
		}
		return out
	}
	before := seen()
	first := tom.v1(s, "POST /vulnerabilities/CVE-1/requests", asking("  The update comes with the next window  ", "web-1@web-1", "web-2@web-2", "web-1@web-1"), 201)
	equal(t, "nothing about the findings", seen(), before)
	equal(t, "the hosts, each once", len(first["hosts"].([]any)), 2)
	equal(t, "the reason", first["reason"], "The update comes with the next window")
	equal(t, "no answer yet", first["answer"], nil)
	if first["actor"] != nil || first["name"] != nil {
		t.Errorf("a team reader gets names of people: %v", first)
	}
	equal(t, "one line in the audit trail", saved()[0].CVE, "CVE-1")

	// A host of another team is like one that is not there, alone or among the own ones, and so is a CVE that only others have.
	for _, pair := range [][2]object{
		{asking("x", secret+"-1@"+secret+"-1"), asking("x", "nothing@nothing")},
		{asking("x", "web-1@web-1", secret+"-1@"+secret+"-1"), asking("x", "web-1@web-1", "nothing@nothing")},
		{asking("x", "web-3@web-3"), asking("x", "nothing@nothing")}, // an own host without the finding
	} {
		code, text := raw(tom, "/vulnerabilities/CVE-2/requests", pair[0])
		same, nothing := raw(tom, "/vulnerabilities/CVE-2/requests", pair[1])
		if code != 409 || same != 409 || text != nothing || strings.Contains(text, secret) {
			t.Errorf("a host of others: %d %s, and one that is not there: %d %s", code, text, same, nothing)
		}
	}
	code, text := raw(tom, "/vulnerabilities/CVE-ZZMARK-3/requests", asking("x", secret+"-1@"+secret+"-1"))
	same, nothing := raw(tom, "/vulnerabilities/CVE-NONE/requests", asking("x", secret+"-1@"+secret+"-1"))
	if code != 404 || same != 404 || text != nothing {
		t.Errorf("a CVE of others: %d %s, and one that is not there: %d %s", code, text, same, nothing)
	}
	// Somebody in no team that FlawForge knows has no host to ask about.
	if code, _ := raw(by["nora"], "/vulnerabilities/CVE-1/requests", asking("x", "web-1@web-1")); code != 404 {
		t.Errorf("without a team: %d", code)
	}
	equal(t, "nothing of it is saved", len(saved()), 1)

	// What is refused: too long, no reason, a day in the past, no hosts, too many, a second one while the first waits, and
	// somebody who can decide.
	for _, c := range []struct {
		who  *person
		at   string
		body object
		want int
	}{
		{tom, "CVE-2", asking(strings.Repeat("x", 2001), "web-1@web-1"), 400}, {tom, "CVE-2", asking("  ", "web-1@web-1"), 400}, {tom, "CVE-2", asking("x"), 400},
		{tom, "CVE-2", object{"hosts": []string{"web-1@web-1"}, "reason": "x", "until": "2020-01-01"}, 400}, {tom, "CVE-2", object{"hosts": []string{"web-1@web-1"}, "reason": "x", "until": "soon"}, 400},
		{tom, "CVE-2", asking("x", make([]string, 201)...), 400}, {tom, "CVE-1", asking("x", "web-2@web-2"), 409}, {ana, "CVE-2", asking("x", "web-1@web-1"), 409}, {root, "CVE-2", asking("x", "web-1@web-1"), 409},
	} {
		if code, text := raw(c.who, "/vulnerabilities/"+c.at+"/requests", c.body); code != c.want {
			t.Errorf("%v: %d %s", c.body, code, text)
		}
	}
	equal(t, "still one", len(saved()), 1)

	// An API token cannot ask, whatever it may do else.
	for name, newToken := range map[string]func(string, string, time.Duration) (string, auth.Token){"reads": auth.NewToken, "reports": auth.NewReportToken, "decides": auth.NewDecisionToken} {
		key, token := newToken(name, "Admin", time.Hour)
		token.Actor = "local:root"
		ok(t, s.db.SaveToken(t.Context(), stored(token)))
		script := &person{t: t, bearer: key}
		if code, text := raw(script, "/vulnerabilities/CVE-2/requests", asking("x", "web-1@web-1")); code != 401 && code != 403 {
			t.Errorf("a token that %s asks: %d %s", name, code, text)
		}
		if code, text := raw(script, "/requests/"+first["id"].(string)+"/answer", object{"reason": "no"}); code != 401 && code != 403 {
			t.Errorf("a token that %s answers: %d %s", name, code, text)
		}
	}
	equal(t, "nothing from a token", len(saved()), 1)

	// Who sees it: the person, and the people who decide.
	count := func(p *person) int { return len(p.v1(s, "GET /requests", nil, 200)["items"].([]any)) }
	equal(t, "the own one", count(tom), 1)
	equal(t, "another reader", count(rita), 0)
	equal(t, "another team reader", count(by["nora"]), 0)
	equal(t, "an analyst", count(ana), 1)
	forAna := ana.v1(s, "GET /requests", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "who asked", forAna["name"], "tom")

	// Only people who decide answer. A refusal has a reason, which the person reads, without the name of who refused.
	id := first["id"].(string)
	for _, p := range []*person{tom, rita} {
		p.v1(s, "POST /requests/"+id+"/answer", object{"reason": "no"}, 403)
	}
	ana.v1(s, "POST /requests/"+id+"/answer", object{}, 400)
	ana.v1(s, "POST /requests/nothing/answer", object{"reason": "no"}, 404)
	ana.v1(s, "POST /requests/"+id+"/answer", object{"reason": "It is exploited, so it has to be patched"}, 200)
	ana.v1(s, "POST /requests/"+id+"/answer", object{"reason": "again"}, 409)
	own := tom.v1(s, "GET /requests", nil, 200)["items"].([]any)[0].(map[string]any)
	answer := own["answer"].(map[string]any)
	equal(t, "refused", answer["refused"], true)
	equal(t, "why", answer["reason"], "It is exploited, so it has to be patched")
	if answer["name"] != nil || answer["actor"] != nil {
		t.Errorf("the person reads who refused: %v", answer)
	}
	equal(t, "nothing about the findings after a refusal", seen(), before)

	// An analyst who agrees decides as always, and then says which decision it was. One about another CVE is none.
	second := tom.v1(s, "POST /vulnerabilities/CVE-2/requests", asking("Not reachable", "web-1@web-1"), 201)["id"].(string)
	decide := func(cve string) string {
		in := object{"cve": cve, "scope": "host", "value": "web-1@web-1", "severity": "all", "state": "investigating", "owner": "g-a", "reason": "asked for"}
		in["fingerprint"] = ana.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
		return ana.v1(s, "POST /decisions", in, 201)["id"].(string)
	}
	ana.v1(s, "POST /requests/"+second+"/answer", object{"decision": decide("CVE-1")}, 409)
	ana.v1(s, "POST /requests/"+second+"/answer", object{"decision": "nothing"}, 409)
	decided := decide("CVE-2")
	equal(t, "the decision in the answer", ana.v1(s, "POST /requests/"+second+"/answer", object{"decision": decided}, 200)["answer"].(map[string]any)["decision"], decided)
	own = tom.v1(s, "GET /requests", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "which request", own["id"], second)
	answer = own["answer"].(map[string]any)
	equal(t, "not refused", answer["refused"], false)
	equal(t, "what was decided", answer["state"], "investigating")
	equal(t, "it is in force", answer["now"], nil)
	ana.v1(s, "DELETE /decisions/"+decided, object{"reason": "a mistake", "revision": ana.v1(s, "GET /summary", nil, 200)["revision"]}, 204)
	own = tom.v1(s, "GET /requests", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "it was taken back", own["answer"].(map[string]any)["now"], "ended")

	// A decision that is only about hosts of others says nothing to the person: no state, no end, no name of a host.
	third := tom.v1(s, "POST /vulnerabilities/CVE-1/requests", asking("Once more", "web-2@web-2"), 201)["id"].(string)
	foreign := object{"cve": "CVE-1", "scope": "host", "value": secret + "-2@" + secret + "-2", "severity": "all", "state": "risk-accepted", "owner": "g-" + secret, "reason": "theirs", "expires": until}
	foreign["fingerprint"] = ana.v1(s, "POST /decisions/preview", foreign, 200)["fingerprint"]
	ana.v1(s, "POST /requests/"+third+"/answer", object{"decision": ana.v1(s, "POST /decisions", foreign, 201)["id"]}, 200)
	text = tom.send(s, http.MethodGet, v1+"/requests", "", nil).Body.String()
	own = tom.v1(s, "GET /requests", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "the third request", own["id"], third)
	answer = own["answer"].(map[string]any)
	if answer["refused"] != false || answer["state"] != nil || answer["expires"] != nil || answer["waiting"] != nil || answer["decision"] != nil || strings.Contains(text, secret) {
		t.Errorf("a decision about hosts of others tells the person something: %v", answer)
	}
	for _, x := range ana.v1(s, "GET /requests", nil, 200)["items"].([]any) {
		if r := x.(map[string]any); r["id"] == third && r["answer"].(map[string]any)["state"] != "risk-accepted" {
			t.Errorf("an analyst does not see what was decided: %v", r["answer"])
		}
	}

	// Each step is in the audit trail, which administrators get.
	kinds := map[string]int{}
	records, err := s.db.Records(t.Context())
	ok(t, err)
	for _, r := range records {
		kinds[r.Kind]++
	}
	equal(t, "asked", kinds[store.ExceptionAsked], 3)
	equal(t, "refused", kinds[store.ExceptionRefused], 1)
	equal(t, "decided", kinds[store.ExceptionDecided], 2)
	trail := root.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
	for _, want := range []string{"Exception requested", "Request for an exception declined", "Decided after a request for an exception", "The update comes with the next window"} {
		if !strings.Contains(trail, want) {
			t.Errorf("the audit trail of an administrator is without %q", want)
		}
	}
	if file := rita.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String(); strings.Contains(file, "The update comes") {
		t.Error("a reader gets the requests of others in the audit trail")
	}
}
