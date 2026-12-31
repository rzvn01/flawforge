package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestPatchPlanOverHTTP(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader", "analyst": "analyst"})
	reader, analyst := by["reader"], by["analyst"]
	plan := func(query string) map[string]any { return reader.v1(s, "GET /plan"+query, nil, 200) }
	step := func() map[string]any { return plan("")["steps"].([]any)[0].(map[string]any) }
	first := step()
	equal(t, "the step", []any{first["key"], first["hosts"], first["cves"], first["findings"], first["pending"], first["fixVersions"]}, []any{"openssl", 1, 2, 2, 2, map[string]string{"Ubuntu 22.04": "3.0.9"}})
	equal(t, "a team without hosts", plan("?team=none")["hosts"], 0)
	reader.v1(s, "GET /plan?take=99", nil, http.StatusBadRequest)
	equal(t, "its hosts", reader.v1(s, "GET /plan/hosts?update=openssl", nil, 200)["items"].([]any)[0].(map[string]any)["name"], "web")
	reader.v1(s, "GET /plan/hosts?update=gone", nil, http.StatusConflict)

	table := reader.send(s, http.MethodGet, v1+"/exports/plan.csv", "", nil)
	if text := table.Body.String(); table.Code != 200 || !strings.Contains(text, "\n1,openssl,3.0.9,web,") || strings.Count(text, "\n") != 2 {
		t.Errorf("%d: %s", table.Code, text)
	}

	mark := object{"plan": url.Values{"team": {"g-ot"}, "take": {"3"}}.Encode(), "update": "openssl", "owner": "g-ot", "reason": "Next window", "revision": 0}
	reader.v1(s, "POST /plan/decisions/preview", mark, http.StatusForbidden)
	preview := analyst.v1(s, "POST /plan/decisions/preview", mark, 200)
	shown := preview["fingerprint"]
	delete(preview, "fingerprint")
	equal(t, "preview", preview, map[string]any{"cves": 2, "findings": 2, "leftCVEs": 0, "leftFindings": 0})
	equal(t, "nothing is saved by a preview", step()["pending"], 2)
	mark["fingerprint"] = "of other findings"
	analyst.v1(s, "POST /plan/decisions", mark, http.StatusConflict)
	mark["fingerprint"] = shown
	saved := analyst.v1(s, "POST /plan/decisions", mark, 201)
	equal(t, "decisions", len(saved["ids"].([]any)), 2)
	equal(t, "state", analyst.stateOf(s, "CVE-1"), "Remediation required")
	equal(t, "left to decide and to install", []any{step()["pending"], step()["findings"]}, []any{0, 2})
	analyst.v1(s, "POST /plan/decisions", mark, http.StatusConflict)
	mark["revision"] = 2
	analyst.v1(s, "POST /plan/decisions", mark, http.StatusBadRequest)
	analyst.v1(s, "POST /decisions/undo", object{"ids": saved["ids"]}, 204)
	equal(t, "after undo", step()["pending"], 2)
}
