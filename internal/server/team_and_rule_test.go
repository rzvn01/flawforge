package server

import "testing"

// A team and the rule that gives it hosts can go in one step, also when what is left is what the configuration says.
func TestATeamGoesWithItsRule(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin"})
	root := by["root"]
	now := func() (any, map[string]any) {
		got := root.v1(s, "GET /settings", nil, 200)
		return got["revision"], got["values"].(map[string]any)
	}
	save := func(status int, owners, rules any) {
		t.Helper()
		revision, _ := now()
		root.v1(s, "PATCH /settings", object{"revision": revision, "values": object{"owners": owners, "hostOwners": rules}}, status)
	}
	_, before := now()
	owners := object{"network": "Network team"}
	for id, name := range before["owners"].(map[string]any) {
		owners[id] = name
	}
	rules := append([]any{object{"match": "net-*", "team": "network"}}, before["hostOwners"].([]any)...)
	save(200, owners, rules)
	save(400, before["owners"], rules) // the rule is still there
	save(200, before["owners"], before["hostOwners"])
	_, after := now()
	equal(t, "the rules", len(after["hostOwners"].([]any)), len(rules)-1)
}
