package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// knowing gives a server both lists of exploited CVEs, read now.
func knowing(s *Server, exploited ...string) {
	kev, epss := &feeds.Part{Kind: "kev", Date: today(), At: store.Stamp(time.Now()), Exploited: map[string]app.Exploit{"CVE-99": {Added: "2026-01-01"}}}, &feeds.Part{Kind: "epss", Date: today(), At: store.Stamp(time.Now()), Chance: map[string]app.Probability{"CVE-99": 1}}
	for _, id := range exploited {
		kev.Exploited[id] = app.Exploit{Added: today()}
	}
	s.useFeeds([]*feeds.Part{kev, epss})
}

func inDays(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }

func manyOf(more object) object {
	in := object{"package": "openssl", "severity": "high", "expires": inDays(20), "owner": "g-ot", "reason": "Replaced soon"}
	for k, v := range more {
		in[k] = v
	}
	return in
}

// sign previews and saves a decision for many findings and returns its ID.
func (p *person) sign(s *Server, in object) string {
	p.t.Helper()
	in["fingerprint"] = p.v1(s, "POST /decision-sets/preview", in, 200)["fingerprint"]
	return p.v1(s, "POST /decision-sets", in, 201)["id"].(string)
}

func TestManyLife(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "rita": "reader", "root": "admin"})
	ana, ben, rita := by["ana"], by["ben"], by["rita"]
	// The lists are not there: nobody can sign anything.
	ana.v1(s, "POST /decision-sets/preview", manyOf(nil), 409)
	ana.v1(s, "POST /decision-sets", manyOf(nil), 409)
	knowing(s, "CVE-2")
	in := manyOf(nil)
	seen := ana.v1(s, "POST /decision-sets/preview", in, 200)
	equal(t, "on the list", fmt.Sprint(seen["count"], seen["leftOut"]), "1 [map[count:1 why:exploited]]")
	ana.v1(s, "POST /decision-sets", in, 409) // without what was seen
	for _, name := range []string{"rita", "token"} {
		by[name].v1(s, "POST /decision-sets/preview", in, 403)
		by[name].v1(s, "POST /decision-sets", in, 403)
	}
	id := ana.sign(s, in)
	equal(t, "accepted", rita.stateOf(s, "CVE-1"), "Risk accepted")
	equal(t, "exploited", rita.stateOf(s, "CVE-2"), "Needs review")
	for _, name := range []string{"rita", "token"} {
		equal(t, "seen by "+name, by[name].v1(s, "GET /decision-sets/"+id, nil, 200)["holds"], 1)
		equal(t, "listed for "+name, by[name].v1(s, "GET /decision-sets", nil, 200)["total"], 1)
		by[name].v1(s, "DELETE /decision-sets/"+id, object{}, 403)
		by[name].v1(s, "POST /decision-sets/"+id+"/undo", nil, 403)
		by[name].v1(s, "POST /decision-sets/"+id+"/approve", object{"fingerprint": "x"}, 403)
	}
	list := rita.v1(s, "GET /decisions", nil, 200)["items"].([]any)
	equal(t, "among the decisions", len(list), 1)
	for _, x := range []struct{ path, holds string }{{"/exports/audit-trail.csv", "Decided for many"}, {"/exports/decisions.csv", "openssl, up to High"}, {"/exports/decision-set.csv?id=" + id, "CVE-1,web,"}, {"/exports/openvex.json", "Risk accepted: Replaced soon"}, {"/exports/cyclonedx.json", "CVE-1"}} {
		if w := rita.send(s, http.MethodGet, v1+x.path, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), x.holds) {
			t.Errorf("%s: %d without %q: %s", x.path, w.Code, x.holds, w.Body)
		}
	}
	// The evidence for an auditor has the decision, each of its findings, and what it covers now.
	w := rita.send(s, http.MethodGet, v1+"/exports/evidence.zip?period=dates&from="+inDays(-3)+"&to="+today(), "", nil)
	files, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	ok(t, err)
	for _, f := range files.File {
		for name, want := range map[string]string{"decisions.csv": id + ",1 CVE,Risk accepted,,Replaced soon,", "decision-hosts.csv": id + ","} {
			if !strings.HasSuffix(f.Name, "/"+name) {
				continue
			}
			r, err := f.Open()
			ok(t, err)
			text, err := io.ReadAll(r)
			ok(t, err)
			if !strings.Contains(string(text), want) || name == "decision-hosts.csv" && !strings.Contains(string(text), ",yes,yes") {
				t.Errorf("%s of the evidence: %s", name, text)
			}
		}
	}
	if w := rita.send(s, http.MethodGet, v1+"/exports/findings-to-accept.csv?package=openssl&severity=high", "", nil); w.Code != 200 || strings.Contains(w.Body.String(), "CVE-") {
		t.Errorf("a second list has something: %d %s", w.Code, w.Body)
	}
	rita.v1(s, "GET /decision-sets/x", nil, 404)
	ben.v1(s, "POST /decision-sets/"+id+"/undo", nil, 409)
	ana.v1(s, "POST /decision-sets/"+id+"/undo", nil, 204)
	equal(t, "undone", rita.stateOf(s, "CVE-1"), "Needs review")
	ana.v1(s, "DELETE /decision-sets/"+id, object{}, 409)

	// With approval, the same person cannot do it, and what is approved is what was seen.
	by["root"].v1(s, "PATCH /settings", object{"values": object{"approval": "analyst"}, "revision": 0}, 200)
	id = ana.sign(s, manyOf(nil))
	equal(t, "waits", rita.stateOf(s, "CVE-1"), "Needs review")
	print := ben.v1(s, "GET /decision-sets/"+id, nil, 200)["today"].(map[string]any)["fingerprint"]
	ana.v1(s, "POST /decision-sets/"+id+"/approve", object{"fingerprint": print}, 403)
	ben.v1(s, "POST /decision-sets/"+id+"/approve", object{"fingerprint": "x"}, 409)
	ben.v1(s, "POST /decision-sets/"+id+"/approve", object{"fingerprint": print}, 200)
	equal(t, "approved", rita.stateOf(s, "CVE-1"), "Risk accepted")

	// It becomes known as exploited, and the next day the list does not have it any more.
	knowing(s, "CVE-1")
	equal(t, "exploited now", rita.stateOf(s, "CVE-1"), "Needs review")
	ok(t, s.keepBack(t.Context()))
	knowing(s)
	equal(t, "for good", rita.stateOf(s, "CVE-1"), "Needs review")

	// While Wazuh cannot be read nobody can sign. Taking back only opens, so that goes on.
	s.stale.Store(true)
	ana.v1(s, "POST /decision-sets/preview", manyOf(nil), 409)
	ben.v1(s, "DELETE /decision-sets/"+id, object{"reason": "Enough"}, 204)
}

// Two people save at the same moment: the same list, or one decides on one finding alone. With one replica, and with two.
func TestManyAtTheSameMoment(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": sixCVEs, "db": sixCVEs}), nil), ":memory:", "a")
	readNow(t, s, "one")
	signTogether(t, &person{t: t}, s, s)
}

func TestManyAtTheSameMomentOnTwoReplicas(t *testing.T) {
	c := liveSettings(t, newIndexer(t, map[string][]string{"web": sixCVEs, "db": sixCVEs}), map[string]string{"DATABASE_URL": schema(t), "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	a, b := start(t, c), start(t, c)
	defer a.Close()
	defer b.Close()
	for _, s := range []*Server{a, b} {
		eventually(t, "ready", func() bool {
			return !s.missing() && (&person{t: t}).send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK
		})
	}
	me := &person{t: t}
	me.signIn(a, "the first password")
	me.v1(a, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(a, "another password")
	signTogether(t, me, a, b)
}

func signTogether(t *testing.T, me *person, a, b *Server) {
	t.Helper()
	both, entries := []*Server{a, b}, 0
	for round := range 12 {
		for _, s := range both {
			knowing(s)
			s.limits = limiter{}
		}
		in := manyOf(nil)
		seen := me.v1(a, "POST /decision-sets/preview", in, 200)
		in["fingerprint"] = seen["fingerprint"]
		one := object{"cve": sixCVEs[round%6], "scope": "all", "value": "*", "severity": "all", "state": "investigating", "owner": "g-ot", "reason": fmt.Sprint(round)}
		one["fingerprint"] = me.v1(b, "POST /decisions/preview", one, 200)["fingerprint"]
		var codes [3]int
		var all sync.WaitGroup
		start := make(chan struct{})
		sent := []struct {
			s    *Server
			path string
			in   object
		}{{a, "/decision-sets", in}, {b, "/decision-sets", in}, {both[round%2], "/decisions", one}}
		// Each of them starts first in some rounds: the scheduler favours the one started last.
		for k := range sent {
			i := (k + round) % len(sent)
			what := sent[i]
			body, _ := json.Marshal(what.in)
			all.Go(func() {
				<-start
				codes[i] = (&person{t: t, cookie: me.cookie}).send(what.s, http.MethodPost, v1+what.path, "application/json", body).Code
			})
		}
		close(start)
		all.Wait()
		if codes[0]+codes[1] != 201+409 && codes[0]+codes[1] != 409+409 || codes[2] != 201 {
			t.Fatalf("round %d: %v", round, codes)
		}
		cve, id := one["cve"].(string), ""
		for _, s := range both {
			ok(t, s.db.Sync(t.Context()))
			ok(t, s.keepBack(t.Context()))
			equal(t, "the decision on one", me.stateOf(s, cve), "Investigating")
		}
		for _, x := range me.v1(a, "GET /decision-sets", nil, 200)["items"].([]any) {
			if x := x.(map[string]any); x["state"] == "active" {
				if id != "" {
					t.Fatal("two hold at once")
				}
				id = x["id"].(string)
			}
		}
		if (id != "") != (codes[0]+codes[1] == 201+409) {
			t.Fatalf("round %d: %v, and in force is %q", round, codes, id)
		}

		// Both replicas see that a finding comes back, and it is noted once.
		if id != "" {
			before := len(a.db.Sets())
			other := sixCVEs[(round+1)%6]
			for _, s := range both {
				knowing(s, other)
			}
			var noted sync.WaitGroup
			for _, s := range both {
				noted.Go(func() {
					if err := s.keepBack(t.Context()); err != nil {
						t.Error(err)
					}
				})
			}
			noted.Wait()
			for _, s := range both {
				ok(t, s.db.Sync(t.Context()))
				equal(t, "entries", len(s.db.Sets()), before+1)
				equal(t, "exploited", me.stateOf(s, other), "Needs review")
			}
			me.v1(b, "DELETE /decision-sets/"+id, object{}, 204)
			equal(t, "after the end", me.stateOf(a, sixCVEs[(round+2)%6]) != "Risk accepted", true)
			entries++
		}
		// The next round begins with nothing decided.
		for _, s := range both {
			ok(t, s.db.Sync(t.Context()))
		}
		for _, x := range me.v1(a, "GET /decisions?limit=500", nil, 200)["items"].([]any) {
			me.v1(a, "DELETE /decisions/"+x.(map[string]any)["id"].(string), object{"revision": len(a.db.Events())}, 204)
			a.limits = limiter{}
		}
		if entries == 0 && round == 11 {
			t.Error("no set was ever saved")
		}
	}
}

// A finding is fixed and found again on the day of the signature: it needs a decision of its own.
func TestManyAndWhatWasFixedAndIsBack(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}), nil), ":memory:", "a")
	readNow(t, s, "one")
	knowing(s)
	me := &person{t: t}
	me.sign(s, manyOf(nil))
	for _, kind := range []string{store.Fixed, store.Reopened} {
		ok(t, s.db.AddChanges(t.Context(), kind, today(), []triage.Change{{CVE: "CVE-1", Host: s.now.Load().Inv.Hosts[0].ID, Severity: 3, Name: "web"}}))
	}
	ok(t, s.db.Sync(t.Context()))
	equal(t, "fixed and found again", me.stateOf(s, "CVE-1"), "Needs review")
	equal(t, "the other", me.stateOf(s, "CVE-2"), "Risk accepted")
}

// 30,000 findings and more at once: how long it takes, and what it keeps in memory.
func TestManyAtOnce(t *testing.T) {
	const hosts, cves = 1000, 100 // 100,000 findings
	list, found := make([]triage.Host, hosts), map[string][]triage.Finding{}
	day := int(time.Now().Unix()/86400) - 30
	for i := range list {
		list[i] = triage.Host{ID: fmt.Sprintf("%04d@server-%d", i, i), Name: fmt.Sprintf("server-%d", i), Group: []string{"Test", "Live", "Office"}[min(2, i/300)], OS: "Ubuntu 22.04"}
	}
	for k := range cves {
		for i := range list {
			found[fmt.Sprintf("CVE-2027-%04d", k)] = append(found[fmt.Sprintf("CVE-2027-%04d", k)], triage.Finding{Host: i, Level: 1 + k%2, Score: 50, Day: day})
		}
	}
	s := onFile(t, liveSettings(t, newIndexer(t, nil), nil), ":memory:", "a")
	s.mu.Lock()
	s.use(s.build(&store.Snapshot{Inventory: triage.Make(list, found), Version: "one"}))
	s.mu.Unlock()
	knowing(s)
	me := &person{t: t}
	size := func() int64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	in := manyOf(object{"package": "package", "severity": "medium", "group": "Test"})
	in["owner"] = "g-ot"
	me.v1(s, "GET /summary", nil, 200)
	before, began := size(), time.Now()
	seen := me.v1(s, "POST /decision-sets/preview", in, 200)
	preview := time.Since(began)
	equal(t, "on the list", seen["count"], 30000)
	in["fingerprint"] = seen["fingerprint"]
	began = time.Now()
	id := me.v1(s, "POST /decision-sets", in, 201)["id"].(string)
	saved := time.Since(began)
	me.v1(s, "GET /summary", nil, 200)
	kept := size() - before
	began = time.Now()
	if w := me.send(s, http.MethodGet, v1+"/exports/decision-set.csv?id="+id, "", nil); strings.Count(w.Body.String(), "\n") != 30001 {
		t.Errorf("%d: %d lines", w.Code, strings.Count(w.Body.String(), "\n"))
	}
	written := time.Since(began)
	text, err := json.Marshal(s.db.Sets()[0])
	ok(t, err)
	t.Logf("30,000 findings: preview %v, save %v, file %v, %d KB more in memory, %d KB in the database", preview, saved, written, kept>>10, len(text)>>10)
	if len(text) > 300<<10 || preview > testrace.Time(20*time.Second) || saved > testrace.Time(20*time.Second) {
		t.Error("that is too much")
	}
	// All of them come back at once.
	now := s.now.Load()
	exploited := []string{}
	for i := range now.Inv.CVEs {
		exploited = append(exploited, now.Inv.CVEs[i].ID)
	}
	began = time.Now()
	knowing(s, exploited...)
	ok(t, s.keepBack(t.Context()))
	t.Logf("all of them come back in %v", time.Since(began))
	equal(t, "left", me.v1(s, "GET /decision-sets/"+id, nil, 200)["holds"], 0)
	// More than anybody can look at.
	delete(in, "group")
	knowing(s)
	s.mu.Lock()
	more := found["CVE-2027-0000"]
	found["CVE-2027-9999"] = more
	s.use(s.build(&store.Snapshot{Inventory: triage.Make(list, found), Version: "two"}))
	s.mu.Unlock()
	me.v1(s, "DELETE /decision-sets/"+id, object{}, 204)
	if got := me.v1(s, "POST /decision-sets/preview", in, 400)["detail"].(string); !strings.Contains(got, "101,000 findings") {
		t.Error(got)
	}
}
