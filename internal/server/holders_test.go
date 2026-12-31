package server

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// "I take this one" says who takes care of it, and changes nothing else: no state, no deadline, no approval, no figure.
func TestITakeThisOne(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "eve": "reader", "ada": "admin"})
	ana, ben, eve := by["ana"], by["ben"], by["eve"]
	const at = "/vulnerabilities/CVE-1/taken"
	// All that a decision could change, without who takes care of it.
	figures := func() string {
		sum := eve.v1(s, "GET /summary", nil, 200)
		h := eve.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any)[0].(map[string]any)
		return fmt.Sprint(sum["byStatus"], sum["overdue"], sum["revision"], sum["waiting"], sum["pendingCVEs"], h["state"], h["due"], h["overdue"], h["owner"], h["waiting"], len(eve.v1(s, "GET /decisions?history=true", nil, 200)["items"].([]any)))
	}
	listed := func(p *person, taken string) string {
		out := ""
		for _, x := range p.v1(s, "GET /vulnerabilities?taken="+taken, nil, 200)["items"].([]any) {
			out += x.(map[string]any)["id"].(string) + " "
		}
		return out
	}
	who := func(p *person) any {
		h := p.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any)[0].(map[string]any)["taken"]
		if h == nil {
			return nil
		}
		return h.(map[string]any)["name"]
	}
	before := figures()
	equal(t, "nobody has anything", []string{listed(ana, "me"), listed(ana, "somebody"), listed(ana, "nobody")}, "[  CVE-1 CVE-2 ]")

	got := ana.v1(s, "PUT "+at, object{"hosts": []string{"web@web"}}, 200)
	equal(t, "taken", []any{got["hosts"], got["others"], got["taken"]}, "[1 0 [web@web]]")
	equal(t, "only what is new can be undone", ana.v1(s, "PUT "+at, object{}, 200)["taken"], nil)
	equal(t, "everybody sees it", who(eve), "ana")
	equal(t, "nothing else has changed", figures(), before)
	equal(t, "her list", []string{listed(ana, "me"), listed(ana, "nobody"), listed(ben, "me"), listed(ben, "somebody")}, "[CVE-1  CVE-2   CVE-1 ]")
	row := ana.v1(s, "GET /vulnerabilities?q=CVE-1", nil, 200)
	equal(t, "in the row", row["items"].([]any)[0].(map[string]any)["taken"], "map[hosts:1 mine:1 names:[ana]]")
	equal(t, "beside the list", []any{row["risk"].(map[string]any)["taken"], ben.v1(s, "GET /vulnerabilities", nil, 200)["risk"].(map[string]any)["taken"]}, "[1 0]")

	// It stays with her until somebody says that it goes to him. He cannot give it back for her.
	got = ben.v1(s, "PUT "+at, object{}, 200)
	equal(t, "it stays", []any{got["hosts"], got["others"], got["names"], who(ben)}, "[0 1 [ana] ana]")
	equal(t, "not his", ben.v1(s, "DELETE "+at, object{}, 200)["hosts"], 0)
	equal(t, "still hers", who(ben), "ana")
	equal(t, "taken over", ben.v1(s, "PUT "+at, object{"over": true}, 200)["hosts"], 1)
	equal(t, "his now", who(ana), "ben")
	equal(t, "given back", ben.v1(s, "DELETE "+at, object{"hosts": []string{"web@web"}}, 200)["hosts"], 1)
	equal(t, "nobody's", who(ana), nil)
	equal(t, "all is as before", figures(), before)

	// The audit trail has each step, for everybody.
	file := eve.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
	for _, line := range []string{",Taken,ana,local:ana,CVE-1,,web,", ",Taken,ben,local:ben,CVE-1,,web,,,,Reassigned from ana,", ",Given back,ben,local:ben,CVE-1,,web,"} {
		if !strings.Contains(file, line) {
			t.Errorf("%q is not in the audit trail:\n%s", line, file)
		}
	}
	// A saved view keeps the filter.
	view := ana.v1(s, "POST /views", object{"name": "Mine", "path": "/vulnerabilities?state=open&taken=me"}, 201)
	equal(t, "view", view["path"], "/vulnerabilities?state=open&taken=me")

	eve.v1(s, "PUT "+at, object{}, 403)
	eve.v1(s, "DELETE "+at, object{}, 403)
	by["token"].v1(s, "PUT "+at, object{}, 403)
	ana.v1(s, "PUT /vulnerabilities/CVE-9/taken", object{}, 404)
	ana.v1(s, "PUT "+at, object{"hosts": []string{"nothing"}}, 409)
	ana.v1(s, "GET /vulnerabilities?taken=ana", nil, 400)
}

// Another replica on the same database sees it with the next question, and so does one that starts later.
func TestTakenOnAnotherReplica(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	file := filepath.Join(t.TempDir(), "db")
	me := &person{t: t}
	one := onFile(t, liveSettings(t, x, nil), file, "a")
	readNow(t, one, "one")
	two := onFile(t, liveSettings(t, x, nil), file, "b")
	readNow(t, two, "one")
	mine := func(s *Server) any { return me.v1(s, "GET /vulnerabilities?taken=me", nil, 200)["total"] }
	equal(t, "nothing", []any{mine(one), mine(two)}, "[0 0]")
	me.v1(one, "PUT /vulnerabilities/CVE-1/taken", object{}, 200)
	equal(t, "both", []any{mine(one), mine(two)}, "[1 1]")
	readNow(t, two, "two")
	equal(t, "after another read", mine(two), 1)
	me.v1(two, "DELETE /vulnerabilities/CVE-1/taken", object{}, 200)
	equal(t, "neither", []any{mine(one), mine(two)}, "[0 0]")
}
