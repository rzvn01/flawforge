package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A decision without any finding is on a list of its own, with the reason. It stays in force: when the finding comes back, it
// counts again.
func TestDecisionsThatCoverNothing(t *testing.T) { atNoon(t, decisionsThatCoverNothing) }

func decisionsThatCoverNothing(t *testing.T) {
	const api = "registry.example.org/shop/api"
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	built(t, s, shopWeb+":1", 9, "CVE-2026-0001", "CVE-2026-0002")
	built(t, s, api+":1", 9, "CVE-2026-0001")
	on := func(cve, scope, value string, future bool) any {
		return me.decideOn(s, 201, object{"cve": cve, "scope": scope, "value": value, "future": future, "state": "false-positive"})["id"]
	}
	web, other, rule := on("CVE-2026-0001", "host", "image:"+shopWeb+":1", false), on("CVE-2026-0001", "host", "image:"+api+":1", false), on("CVE-2026-0002", "group", "Images", true)
	why := func(list string) map[any]string {
		t.Helper()
		out := map[any]string{}
		for _, x := range me.v1(s, "GET /decisions?covers=nothing"+list, nil, 200)["items"].([]any) {
			x := x.(map[string]any)
			out[x["id"]] = fmt.Sprint(x["empty"])
		}
		return out
	}
	equal(t, "all of them cover something", []int{len(why("")), len(why("&list=rules"))}, "[0 0]")

	built(t, s, shopWeb+":1", 1, "CVE-2026-0003")
	equal(t, "fixed", why(""), map[any]string{web: "map[fixed:1]"})
	equal(t, "a rule", why("&list=rules"), map[any]string{rule: "map[rule:true]"})
	me.v1(s, "DELETE /assets", object{"ids": []string{assetOf(t, s, api+":1")}}, 204)
	equal(t, "gone", why(""), map[any]string{web: "map[fixed:1]", other: "map[gone:1]"})
	built(t, s, api+":2", 0, "CVE-2026-0001")
	equal(t, "another version is there", why("")[other], "map[replaced:1]")
	equal(t, "one of them", me.v1(s, fmt.Sprint("GET /decisions/", other), nil, 200)["empty"], "map[replaced:1]")
	w := me.send(s, http.MethodGet, v1+"/exports/decisions.csv?covers=nothing", "", nil)
	if text := w.Body.String(); !strings.Contains(text, ",fixed: 1") || !strings.Contains(text, ",another version of the image is there: 1") {
		t.Error("the file:", text)
	}

	// While a report cannot be read, nobody can tell whether something is gone.
	s.mu.Lock()
	next := s.build(s.inventory)
	next.Unreadable = 1
	s.use(next)
	s.mu.Unlock()
	equal(t, "not sure", why("")[other], "map[replaced:1 unsure:true]")

	// Nothing went by itself, and the finding that comes back has its decision.
	equal(t, "still in force", len(s.now.Load().Sum.Active), 3)
	built(t, s, shopWeb+":1", 0, "CVE-2026-0001")
	equal(t, "it counts again", me.hostsWith(s, "CVE-2026-0001")["1"], daysAgo(0)+" false false-positive")
	if why("")[web] != "" {
		t.Error("it is still on the list")
	}
}

func assetOf(t *testing.T, s *Server, name string) string {
	t.Helper()
	for _, a := range s.reports.Load().All() {
		if a.Name == name {
			return a.ID
		}
	}
	t.Fatal("no asset " + name)
	return ""
}
