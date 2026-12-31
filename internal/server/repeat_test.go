package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Decisions that repeat themselves store nothing, and nobody can save more than so many in a day.
func TestTheSameDecisionAgain(t *testing.T) {
	cves := []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"}
	file := filepath.Join(t.TempDir(), "d.db")
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": cves}), nil), file, "a")
	readNow(t, s, "0")
	me, host := &person{t: t}, s.fresh().Inv.Hosts[0].ID
	at := "POST /hosts/" + url.PathEscape(host) + "/decisions"
	several := func(change object, on ...string) object {
		in := object{"revision": len(s.db.Events()), "cves": on, "state": "remediation-required", "owner": "g-ot", "reason": "next week"}
		for k, v := range change {
			in[k] = v
		}
		return in
	}
	is := func(what string, got object, ids int, unchanged any, events int) {
		t.Helper()
		if n := len(got["ids"].([]any)); n != ids || fmt.Sprint(got["unchanged"]) != fmt.Sprint(unchanged) || len(s.db.Events()) != events {
			t.Errorf("%s: %v, and %d entries", what, got, len(s.db.Events()))
		}
	}
	is("first", me.v1(s, at, several(nil, cves[:2]...), 201), 2, nil, 2)
	is("the same again", me.v1(s, at, several(nil, cves[:2]...), 201), 0, 2, 2)
	is("one more", me.v1(s, at, several(nil, cves[:3]...), 201), 1, 2, 3)
	is("another note", me.v1(s, at, several(object{"reason": "in March"}, cves[:3]...), 201), 3, nil, 6)
	is("another state", me.v1(s, at, several(object{"reason": "in March", "state": "investigating"}, cves[:3]...), 201), 3, nil, 9)

	// One decision, with a preview and without. An undo ends it, so that it can be made again.
	in := object{"cve": cves[3], "scope": "all", "value": "*", "severity": "all", "state": "risk-accepted", "owner": "g-ot", "reason": "not reachable", "expires": time.Now().AddDate(0, 3, 0).Format(time.DateOnly)}
	decide := func() object {
		t.Helper()
		in["fingerprint"] = me.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
		return me.v1(s, "POST /decisions", in, 201)
	}
	n := len(s.db.Events())
	first := decide()
	second := decide()
	if first["unchanged"] != nil || second["unchanged"] != true || second["id"] != first["id"] || len(s.db.Events()) != n+1 {
		t.Errorf("%v, then %v; %d entries", first, second, len(s.db.Events())-n)
	}
	in["expires"] = time.Now().AddDate(0, 4, 0).Format(time.DateOnly)
	if third := decide(); third["unchanged"] != nil || third["id"] == first["id"] {
		t.Error("another end is another decision", third)
	} else {
		// Taken back, so the one from before is in force again.
		me.v1(s, "POST /decisions/undo", object{"ids": []any{third["id"]}}, 204)
		n := len(s.db.Events())
		in["expires"] = time.Now().AddDate(0, 3, 0).Format(time.DateOnly)
		if back := decide(); back["id"] != first["id"] || len(s.db.Events()) != n {
			t.Error("the one from before is in force again", back)
		}
		me.v1(s, "POST /decisions/undo", object{"ids": []any{first["id"]}}, 204)
		if anew := decide(); anew["unchanged"] != nil || anew["id"] == first["id"] {
			t.Error("nothing is in force any more", anew)
		}
	}

	// The limit counts new decisions of this person in the last 24 hours, on all replicas.
	b := onFile(t, s.cfg, file, "b")
	readNow(t, b, "0")
	mine := 0
	for _, e := range s.db.Events() {
		if e.Revokes == "" {
			mine++
		}
	}
	s.mostDecisions, b.mostDecisions = mine+2, mine+2
	last := me.v1(b, at, several(object{"reason": "a"}, cves[1:3]...), 201)
	ok(t, s.db.Sync(t.Context()))
	data, _ := json.Marshal(several(object{"reason": "b"}, cves[1:3]...))
	w := me.send(s, "POST", v1+"/hosts/"+url.PathEscape(host)+"/decisions", "application/json", data)
	wait, _ := strconv.Atoi(w.Header().Get("Retry-After"))
	if w.Code != 429 || wait < 23*3600 || wait > 24*3600 || !strings.Contains(w.Body.String(), fmt.Sprintf("One person can save %d decisions in 24 hours. You have saved %d, and these are 2 more. It goes on at ", mine+2, mine+2)) {
		t.Errorf("%d, wait %d: %s", w.Code, wait, w.Body)
	}
	count := len(s.db.Events())
	is("a repetition is no new one", me.v1(s, at, several(object{"reason": "a"}, cves[1:3]...), 201), 0, 2, count)
	me.v1(s, "POST /decisions/undo", object{"ids": last["ids"]}, 204) // always possible
}

// Two replicas save at the same moment. Together they keep to the limit, and the same decision is there once.
func TestTheLimitOfTwoReplicas(t *testing.T) {
	cves := make([]string, 40)
	for i := range cves {
		cves[i] = fmt.Sprint("CVE-2026-", i+1)
	}
	c := liveSettings(t, newIndexer(t, map[string][]string{"web": cves}), map[string]string{"DATABASE_URL": schema(t), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	on := []*Server{start(t, c), start(t, c)}
	for _, s := range on {
		defer s.Close()
		s.mostDecisions = 25
		eventually(t, "ready", func() bool {
			return !s.missing() && (&person{t: t}).send(s, "GET", "/ready", "", nil).Code == 200
		})
	}
	admin := &person{t: t}
	admin.signIn(on[0], "the first password")
	admin.v1(on[0], "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	admin.signIn(on[0], "another password")
	host := on[0].fresh().Inv.Hosts[0].ID
	send := func(s *Server, cve string) int {
		me, in := &person{t: t, cookie: admin.cookie}, object{"cve": cve, "scope": "host", "value": host, "severity": "all", "state": "investigating", "owner": "g-ot"}
		post := func(path string) (int, object) {
			data, _ := json.Marshal(in)
			w := me.send(s, "POST", v1+path, "application/json", data)
			var out object
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			return w.Code, out
		}
		for { // the other one can save the same between the two
			_, shown := post("/decisions/preview")
			in["fingerprint"] = shown["fingerprint"]
			if code, _ := post("/decisions"); code != 409 {
				return code
			}
		}
	}
	var mu sync.Mutex
	codes := map[int]int{}
	var all sync.WaitGroup
	for i, s := range on {
		all.Go(func() {
			for k := range 28 { // the minute allows 30 of them on each
				code := send(s, cves[(k+i*14)%40])
				mu.Lock()
				codes[code]++
				mu.Unlock()
			}
		})
	}
	all.Wait()
	ok(t, on[0].db.Sync(t.Context()))
	events := on[0].db.Events()
	seen := map[string]int{}
	for _, e := range events {
		seen[e.CVE]++
	}
	if len(events) != 25 || len(seen) != 25 || codes[201] < 25 || codes[429] == 0 || codes[201]+codes[429] != 56 {
		t.Errorf("%d entries about %d CVEs, answers %v", len(events), len(seen), codes)
	}
}
