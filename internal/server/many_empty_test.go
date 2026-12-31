package server

import (
	"fmt"
	"slices"
	"testing"
)

// The list of what covers nothing has a decision for many findings only when it accepts none of them any more.
func TestManyThatCoverNothing(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "root": "admin"})
	ana := by["ana"]
	listed := func(query string) (ids []string) {
		t.Helper()
		for _, x := range ana.v1(s, "GET /decisions?"+query, nil, 200)["items"].([]any) {
			ids = append(ids, fmt.Sprint(x.(map[string]any)["id"]))
		}
		return ids
	}
	knowing(s, "CVE-2")
	id := ana.sign(s, manyOf(nil))
	for _, list := range []string{"", "&history=true", "&list=expiring&days=30"} {
		if got := listed("covers=nothing" + list); slices.Contains(got, id) {
			t.Errorf("%s: it covers a finding and is listed: %v", list, got)
		}
		if got := listed(list); !slices.Contains(got, id) {
			t.Errorf("%s: it is not on the list: %v", list, got)
		}
	}
	knowing(s, "CVE-1", "CVE-2")
	equal(t, "it covers nothing now", listed("covers=nothing"), []string{id})

	// One that waits is not in force.
	knowing(s, "CVE-2")
	ana.v1(s, "DELETE /decision-sets/"+id, object{}, 204)
	by["root"].v1(s, "PATCH /settings", object{"values": object{"approval": "analyst"}, "revision": 0}, 200)
	id = ana.sign(s, manyOf(nil))
	equal(t, "it waits", listed("list=approvals"), []string{id})
	equal(t, "and is not among what covers nothing", len(listed("list=approvals&covers=nothing")), 0)
}
