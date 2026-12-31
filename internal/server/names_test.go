package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
)

const (
	redisA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	redisB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// earlier makes the book look like one of a version that did not know how the images are named.
func earlier(t *testing.T, s *Server) {
	t.Helper()
	b := connect.Book{}
	_, err := s.db.LoadBlob(t.Context(), bookBlob("trivy"), &b)
	ok(t, err)
	for _, k := range b.Units {
		k.Names = 0
	}
	ok(t, s.db.SaveBlob(t.Context(), bookBlob("trivy"), b))
}

// Images that had a wrong name leave without a fix, and what was decided about them applies to the right name.
func TestWrongNamesOfEarlierVersions(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-48 * time.Hour)
	put := func(unit, name, digest, or string, cves ...string) {
		r := imageReport(name, digest, at, cves...)
		r.Asset.Or = or
		east.units[unit] = &toyUnit{1, unit, unit, []parser.Report{r}}
	}
	put("tagged", "nginx:1.16.1", "sha256:d20", "", "CVE-1")
	put("pinned", "nginx:nginx:1.16.1", "sha256:d20", "", "CVE-1", "CVE-2")
	put("old", "redis:redis", redisA, "", "CVE-3")
	put("new", "redis:redis", redisB, "", "CVE-4")
	put("mongo", "mongo:mongo", redisA, "", "CVE-5")
	put("real", "python:python", redisB, "", "CVE-6")
	fetchNow(t, s, "East")
	equal(t, "one asset with both", s.openOn("redis:redis"), "[CVE-3 CVE-4]")
	me := &person{t: t}
	for host, cve := range map[string]string{"image:nginx:nginx:1.16.1": "CVE-2", "image:mongo:mongo": "CVE-5", "image:redis:redis": "CVE-3"} {
		in := object{"cve": cve, "scope": "host", "value": host, "severity": "all", "state": "duplicate", "owner": "g-ot"}
		in["fingerprint"] = me.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
		me.v1(s, "POST /decisions", in, 201)
	}
	equal(t, "before", []any{me.stateOf(s, "CVE-2"), me.stateOf(s, "CVE-5"), me.stateOf(s, "CVE-3")}, "[Duplicate Duplicate Duplicate]")
	earlier(t, s)
	put("pinned", "nginx:1.16.1", "sha256:d20", "", "CVE-1", "CVE-2")
	put("old", "redis@"+redisA, redisA, "redis:redis", "CVE-3")
	put("new", "redis@"+redisB, redisB, "redis:redis", "CVE-4")
	put("mongo", "mongo@"+redisA, redisA, "mongo:mongo", "CVE-5")
	put("real", "python@"+redisB, redisB, "python:python", "CVE-6")
	put("proof", "python:python", redisB, "", "CVE-6")
	fetchNow(t, s, "East")
	var names []string
	for _, a := range s.reports.Load().All() {
		names = append(names, a.Name)
	}
	if len(names) != 5 || strings.Contains(strings.Join(names, " "), "nginx:nginx") {
		t.Error(names)
	}
	equal(t, "nginx", s.openOn("nginx:1.16.1"), "[CVE-1 CVE-2]")
	equal(t, "one build", s.openOn("redis@"+redisA), "[CVE-3]")
	equal(t, "the other", s.openOn("redis@"+redisB), "[CVE-4]")
	equal(t, "a tag like the name", s.openOn("python:python"), "[CVE-6]")
	for i := range 6 {
		equal(t, "nothing is fixed", s.fixes(t, "CVE-"+string(rune('1'+i))), 0)
	}
	equal(t, "decisions go along", []any{me.stateOf(s, "CVE-2"), me.stateOf(s, "CVE-5")}, "[Duplicate Duplicate]")
	equal(t, "but not one about several builds", me.stateOf(s, "CVE-3"), "Needs review")
	gets := east.gets
	fetchNow(t, s, "East")
	equal(t, "read again only once", east.gets, gets)
}

// A workload that moves from one digest to another runs another image. That alone is no repair: the packages of the new one
// have to show it.
func TestAnotherDigestIsNoFix(t *testing.T) {
	for _, listed := range []bool{false, true} {
		on, of := withToys(t, "toy-images", 1, "East")
		s, east := on[0], of["East"]
		run := func(pod, digest string, cves ...string) {
			r := imageReport("redis@"+digest, digest, time.Now().Add(-time.Hour), cves...)
			r.Asset.Or = "redis:redis"
			if !listed {
				r.Packages = nil
			}
			delete(east.units, "before")
			east.units[pod] = &toyUnit{1, "shop/ReplicaSet/" + pod + "/redis", "shop/ReplicaSet/cache/redis", []parser.Report{r}}
		}
		run("before", redisA, "CVE-1", "CVE-2", "CVE-3")
		fetchNow(t, s, "East")
		run("after", redisB, "CVE-3")
		fetchNow(t, s, "East")
		equal(t, "open", s.openOn("redis@"+redisB), "[CVE-3]")
		equal(t, "the old build", s.asset("redis@"+redisA) == nil, true)
		for cve, shown := range map[string]int{"CVE-1": 1, "CVE-2": 1, "CVE-3": 0} {
			if !listed {
				shown = 0
			}
			equal(t, fmt.Sprint(cve, " with a list of packages: ", listed), s.fixes(t, cve), shown)
		}
	}
}

// Of several builds under a wrong name, one can be read again before the others. What it had is not fixed there.
func TestWrongNameIsReadInParts(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-time.Hour)
	east.units["a"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("redis:redis", redisA, at, "CVE-1", "CVE-2")}}
	east.units["b"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("redis:redis", redisB, at, "CVE-3")}}
	fetchNow(t, s, "East")
	earlier(t, s)
	east.units["a"].list = []parser.Report{imageReport("redis@"+redisA, redisA, at, "CVE-1", "CVE-2")}
	east.units["b"].list = []parser.Report{imageReport("redis@"+redisB, redisB, at, "CVE-3")}
	east.refuses = map[string]error{"b": &connect.StatusError{Status: 500}}
	fetchNow(t, s, "East")
	equal(t, "nothing fixed yet", s.fixes(t, "CVE-1")+s.fixes(t, "CVE-2")+s.fixes(t, "CVE-3"), 0)
	east.refuses = nil
	fetchNow(t, s, "East")
	equal(t, "nothing fixed", s.fixes(t, "CVE-1")+s.fixes(t, "CVE-2")+s.fixes(t, "CVE-3"), 0)
	equal(t, "both", s.openOn("redis@" + redisA)[0]+s.openOn("redis@" + redisB)[0], "CVE-1CVE-3")
	equal(t, "the wrong name", s.asset("redis:redis") == nil, true)
}

// After a rollout, an image that still runs elsewhere is complete when the report that went with the workload had
// nothing more.
func TestTheLaterReportWentWithItsWorkload(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-5 * time.Hour)
	for want, later := range map[bool][]string{true: {"CVE-1"}, false: {"CVE-1", "CVE-2"}} {
		name := map[bool]string{true: "web:1", false: "web:2"}[want]
		east.units[name+"stays"] = &toyUnit{1, name + "stays", name + "stays", []parser.Report{imageReport(name, "d"+name, at, "CVE-1")}}
		east.units[name+"goes"] = &toyUnit{1, name + "goes", name + "spot", []parser.Report{imageReport(name, "d"+name, at.Add(time.Hour), later...)}}
	}
	fetchNow(t, s, "East")
	for _, name := range []string{"web:1", "web:2"} {
		delete(east.units, name+"goes")
		east.units[name+"new"] = &toyUnit{1, name + "new", name + "spot", []parser.Report{imageReport("other:"+name[4:], "x"+name, at, "CVE-9")}}
	}
	fetchNow(t, s, "East")
	equal(t, "nothing more", s.asset("web:1").Partial, "")
	equal(t, "something more", []any{s.asset("web:2").Partial != "", s.openOn("web:2")}, "[true [CVE-1 CVE-2]]")
	equal(t, "nothing fixed", s.fixes(t, "CVE-2"), 0)
}

// The row of a connection counts the findings of the same images that it counts.
func TestFindingsOfWhatRuns(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-time.Hour)
	east.units["a"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("a:1", "a", at, "CVE-1", "CVE-2")}}
	east.units["b"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("b:1", "b", at, "CVE-3")}}
	fetchNow(t, s, "East")
	delete(east.units, "b")
	fetchNow(t, s, "East")
	row := (&person{t: t}).v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "assets and findings", []any{row["assets"], row["findings"], row["stopped"]}, "[1 2 1]")
}
