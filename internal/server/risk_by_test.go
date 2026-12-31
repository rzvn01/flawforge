package server

import "testing"

// The report over HTTP says who accepted a risk, for one CVE and for many findings.
func TestReportSaysWhoAcceptedARisk(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "rita": "reader"})
	knowing(s)
	by["ana"].sign(s, manyOf(nil))
	by["ben"].savedBy(s, oneDecision("CVE-1", []string{"web@web"}, object{"state": "risk-accepted", "owner": "g-ot", "expires": inDays(10)}), 201)
	got := map[string]any{}
	for _, r := range by["rita"].v1(s, "GET /comparison", nil, 200)["decisions"].(map[string]any)["risks"].([]any) {
		r := r.(map[string]any)
		kind := "one"
		if r["many"] != nil {
			kind = "many"
		}
		got[kind] = r["by"].(map[string]any)["actor"]
	}
	equal(t, "accepted by", got, map[string]any{"one": "local:ben", "many": "local:ana"})
}
