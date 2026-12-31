package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A token that decides does what an analyst does with one decision, and nothing that only a person may.
func TestDecisionTokens(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin", "boss": "admin", "ana": "analyst"})
	root, boss, ana := by["root"], by["boss"], by["ana"]
	for _, who := range []string{"ana", "token"} {
		by[who].v1(s, "POST /tokens", object{"name": "no", "days": 5, "kind": "decisions"}, 403)
	}
	secret := root.v1(s, "POST /tokens", object{"name": "bot", "days": 5, "kind": "decisions"}, 201)["token"].(string)
	if !strings.HasPrefix(secret, "ffd_") {
		t.Fatal("the secret looks like one of another kind")
	}
	bot := &person{t: t, bearer: secret}
	bot.v1(s, "GET /summary", nil, 200)

	// As a script sends it: without an origin and without the type of the body.
	send := func(method, path string, body any, status int) map[string]any {
		t.Helper()
		s.limits.mu.Lock()
		clear(s.limits.from)
		s.limits.mu.Unlock()
		data, err := json.Marshal(body)
		ok(t, err)
		r := bot.request(method, v1+path, "", data)
		r.Header.Del("Origin")
		r.Header.Del("Sec-Fetch-Site")
		r.Header.Del("Content-Type")
		w := bot.do(s, r)
		if w.Code != status {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		out := map[string]any{}
		if w.Body.Len() > 0 {
			ok(t, json.Unmarshal(w.Body.Bytes(), &out))
		}
		return out
	}
	asked := func(cve, state string, more object) object {
		t.Helper()
		in := object{"cve": cve, "scope": "all", "value": "*", "severity": "all", "state": state, "owner": "g-ot"}
		for name, v := range more {
			in[name] = v
		}
		return in
	}
	previewed := func(in object) object {
		t.Helper()
		in["fingerprint"] = send("POST", "/decisions/preview", in, 200)["fingerprint"]
		return in
	}
	rows := func() int { return s.now.Load().Events.Len() }
	revision := func() any { return bot.v1(s, "GET /summary", nil, 200)["revision"] }

	in := previewed(asked("CVE-1", "duplicate", nil))
	id := send("POST", "/decisions", in, 201)["id"].(string)
	n := rows()
	send("POST", "/decisions", in, 409) // the same request again
	if again := send("POST", "/decisions", previewed(in), 201); again["id"] != id || again["unchanged"] != true || rows() != n {
		t.Error("a second decision", again)
	}
	if e := s.now.Load().Events.At(n - 1); e.Actor != "token:bot" || e.Name != "API token bot (made by root)" || e.Maker != "local:root" {
		t.Error("who decided:", e.Actor, e.Name, e.Maker)
	}

	// What only a person may say, and the limits of the pages with their reason.
	for body, want := range map[string]object{
		"fixed": asked("CVE-2", "fixed", nil), "checked": asked("CVE-2", "no-longer-reported", nil),
		"no end": asked("CVE-2", "risk-accepted", object{"reason": "x"}), "too long": asked("CVE-2", "risk-accepted", object{"reason": "x", "expires": inDays(4000)}),
	} {
		for _, path := range []string{"/decisions/preview", "/decisions"} {
			if detail, _ := send("POST", path, want, 422)["detail"].(string); detail == "" {
				t.Error("no reason in words:", body)
			}
		}
	}
	send("PATCH", "/decisions/"+id, object{"revision": revision(), "state": "fixed"}, 422)
	send("PATCH", "/decisions/"+id, object{"revision": 0, "reason": "old"}, 409)
	id = send("PATCH", "/decisions/"+id, object{"revision": revision(), "reason": "more"}, 200)["id"].(string)
	if rows() != n+1 {
		t.Error("something else was saved", rows()-n)
	}
	// What a person has marked as fixed, a token cannot keep or renew.
	fixed := ana.decide(s, "CVE-2", "Fixed").([]any)[0].(string)
	send("PATCH", "/decisions/"+fixed, object{"revision": revision(), "reason": "still"}, 422)

	for _, what := range []string{
		"POST /hosts/x/decisions", "POST /hosts/x/decisions/preview", "POST /plan/decisions", "POST /decision-sets", "POST /decision-sets/preview",
		"POST /decisions/unreported", "POST /decisions/unreported/preview", "POST /decisions/approve", "POST /decisions/" + id + "/approve",
		"POST /decisions/undo", "POST /decisions/" + id + "/undo", "POST /vulnerabilities/CVE-1/comments", "PUT /vulnerabilities/CVE-1/taken", "POST /vulnerabilities/CVE-1/ratings", "DELETE /vulnerabilities/CVE-1/ratings/x",
		"POST /vulnerabilities/CVE-1/tickets", "POST /reports", "POST /sync", "PATCH /settings", "GET /settings", "GET /tokens", "POST /tokens",
		"POST /users", "POST /connections", "POST /views", "PUT /me/appearance",
	} {
		method, path, _ := strings.Cut(what, " ")
		send(method, path, object{}, 403)
	}

	// With approval, what it saves waits, and neither the token nor its maker approves it.
	root.v1(s, "PATCH /settings", object{"revision": root.v1(s, "GET /settings", nil, 200)["revision"], "values": object{"approval": "analyst"}}, 200)
	waiting := send("POST", "/decisions", previewed(asked("CVE-1", "risk-accepted", object{"reason": "x", "expires": inDays(20)})), 201)
	waits := waiting["id"].(string)
	if !slices.ContainsFunc(s.now.Load().Sum.Waiting, func(e *triage.Event) bool { return e.ID == waits }) {
		t.Fatal("it does not wait", waiting)
	}
	send("POST", "/decisions/"+waits+"/approve", object{}, 403)
	root.v1(s, "POST /decisions/"+waits+"/approve", nil, 403)
	if d := root.v1(s, "GET /decisions/"+waits, nil, 200); d["mayApprove"] == true {
		t.Error("the maker is asked to approve", d)
	}
	boss.v1(s, "POST /decisions/"+waits+"/approve", nil, 204)

	// A broken script stops.
	stop := 0
	for range app.TokenRowsAnHour {
		s.limits.mu.Lock()
		clear(s.limits.from)
		s.limits.mu.Unlock()
		p := previewed(asked("CVE-1", "investigating", object{"scope": "host", "value": "web@web"}))
		data, err := json.Marshal(p)
		ok(t, err)
		w := bot.send(s, http.MethodPost, v1+"/decisions", "application/json", data)
		if w.Code == 429 {
			if w.Header().Get("Retry-After") == "" {
				t.Error("no time to wait")
			}
			stop = rows()
			break
		}
		if w.Code != 201 {
			t.Fatal(w.Code, w.Body)
		}
		var saved struct{ ID string }
		ok(t, json.Unmarshal(w.Body.Bytes(), &saved))
		w = bot.send(s, http.MethodDelete, v1+"/decisions/"+saved.ID, "application/json", fmt.Appendf(nil, `{"revision":%v}`, revision()))
		if w.Code == 429 {
			stop = rows()
			break
		}
		if w.Code != 204 {
			t.Fatal(w.Code, w.Body)
		}
	}
	mine := 0
	for _, e := range s.now.Load().Events.All() {
		if e.Actor == "token:bot" {
			mine++
		}
	}
	if stop == 0 || mine != app.TokenRowsAnHour {
		t.Error("saved in an hour:", mine)
	}
	ana.decide(s, "CVE-2", "Duplicate") // a person goes on

	// It ends with its maker.
	boss.v1(s, "PATCH /users/root", object{"role": "analyst"}, 200)
	bot.v1(s, "GET /summary", nil, 401)
}
