package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

// One decision holds findings of two teams. Somebody who sees only the hosts of one of them reads that the own finding is
// accepted and until when, and nothing about the rest: no other host or CVE, no number, no owner, not that it is one for many.
func TestTeamReaderAndADecisionForManyFindings(t *testing.T) {
	found := map[string][]string{"web-1": {"CVE-1"}, secret + "-1": {"CVE-1", "CVE-ZZMARK-3"}, secret + "-2": {"CVE-1", "CVE-ZZMARK-3"}}
	s := onFile(t, liveSettings(t, newIndexer(t, found), map[string]string{"OWNER_GROUPS": `{"g-a":"Team A","g-zzmark":"Team zzmark"}`,
		"HOST_OWNERS": `[{"match":"web-1","team":"g-a"},{"match":"*zzmark*","team":"g-zzmark"}]`}), ":memory:", "a")
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	by := map[string]*person{}
	for name, role := range map[string]string{"tom": auth.TeamReader, "ana": "analyst"} {
		ok(t, s.db.SaveUser(t.Context(), store.User{Username: name, Name: name, Role: role, Groups: []string{"g-a"}, Hash: hash, Changed: "x"}))
	}
	s.auth, err = auth.New(t.Context(), s.cfg.SignIn, s.origin, &memorySessions{accounts: accounts{s.db}, all: map[string]json.RawMessage{}}, nil)
	ok(t, err)
	inv, err := s.scan(t.Context(), nil)
	ok(t, err)
	s.reading.Store(false)
	ok(t, s.take(t.Context(), &store.Snapshot{Inventory: inv, Version: "one"}, fixedNow()))
	for _, name := range []string{"tom", "ana"} {
		by[name] = &person{t: t}
		form := url.Values{"username": {name}, "password": {testPassword}}.Encode()
		if w := by[name].send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form)); w.Code != http.StatusFound {
			t.Fatalf("%s cannot sign in: %d", name, w.Code)
		}
	}
	knowing(s)
	id := by["ana"].sign(s, manyOf(object{"owner": "g-zzmark", "reason": "zzmark reason"}))
	equal(t, "held for everybody", by["ana"].v1(s, "GET /decision-sets/"+id, nil, 200)["holds"], 5)
	tom := by["tom"]
	state := func(p *person) any {
		return p.v1(s, "GET /vulnerabilities/CVE-1/hosts?q=web-1", nil, 200)["items"].([]any)[0].(map[string]any)["state"]
	}
	equal(t, "the own finding", state(tom), state(by["ana"]))
	list := tom.v1(s, "GET /decisions", nil, 200)["items"].([]any)
	if len(list) != 1 {
		t.Fatal("decisions:", list)
	}
	d := list[0].(map[string]any)
	equal(t, "as a single decision", fmt.Sprint(d["cve"], d["state"], d["expires"], d["reason"], d["owner"], d["scope"], d["covered"], d["many"]), fmt.Sprint("CVE-1", "risk-accepted", inDays(20), "Reason not shown", "Another team", "selection", 1, nil))
	for _, at := range []string{"/summary", "/about", "/sync", "/hosts", "/hosts/web-1@web-1", "/vulnerabilities", "/vulnerabilities/CVE-1", "/vulnerabilities/CVE-1/hosts", "/packages", "/plan", "/decisions", "/decisions?list=expiring", "/decisions?list=approvals",
		"/decisions?list=my-teams", "/decisions/" + fmt.Sprint(d["id"]), "/teams", "/exports/vulnerabilities.csv", "/exports/hosts.csv", "/exports/decisions.csv", "/exports/plan.csv", "/exports/vulnerability-hosts.csv?cve=CVE-1", "/exports/openvex.json", "/exports/csaf.json", "/exports/cyclonedx.json",
		"/decisions/" + id, "/hosts/" + secret + "-1@" + secret + "-1", "/vulnerabilities/CVE-ZZMARK-3"} {
		text := tom.send(s, "GET", v1+at, "", nil).Body.String()
		for _, never := range []string{secret, "ZZMARK", id, `"many":{`, `"findings":5`} {
			if strings.Contains(text, never) {
				t.Errorf("%s says %s: %.400s", at, never, text)
			}
		}
	}
	for _, at := range []string{"GET /decision-sets", "GET /decision-sets/" + id, "DELETE /decision-sets/" + id, "POST /decision-sets", "POST /decision-sets/preview", "POST /decision-sets/" + id + "/approve", "POST /decision-sets/" + id + "/undo",
		"GET /exports/decision-set.csv?id=" + id, "GET /exports/findings-to-accept.csv?package=openssl&severity=high", "GET /remediation"} {
		tom.v1(s, at, object{}, 403)
	}
	equal(t, "still whole after being looked at", by["ana"].v1(s, "GET /decision-sets/"+id, nil, 200)["holds"], 5)
}
