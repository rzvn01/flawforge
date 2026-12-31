package server

import (
	"strings"
	"testing"
)

// When the Wazuh API fails, its error names the agent that was asked last and the policy of that agent. A team reader
// must not learn either: it can be a host of another team. Everybody else sees the whole error.
func TestCheckErrorNamesNoAgentForTeamReaders(t *testing.T) {
	s, by := twoTeams(t, true)
	const problem = "Wazuh API /sca/90817/checks/" + secret + "_policy: HTTP 500"
	s.status.mu.Lock()
	s.status.checks = problem
	s.status.mu.Unlock()
	for _, name := range []string{"tom", "nora"} {
		body := by[name].send(s, "GET", "/api/v1/summary", "", nil).Body.String()
		if strings.Contains(body, "90817") || strings.Contains(body, secret) {
			t.Errorf("%s learns which agent and policy the API failed for", name)
		}
		if !strings.Contains(body, "Wazuh API /sca: HTTP 500") {
			t.Errorf("%s does not learn that the Wazuh API failed", name)
		}
	}
	for _, name := range []string{"rita", "ana", "root"} {
		if body := by[name].send(s, "GET", "/api/v1/summary", "", nil).Body.String(); !strings.Contains(body, problem) {
			t.Errorf("%s does not see the whole error", name)
		}
	}
	for text, want := range map[string]string{
		"":                                    "",
		checksLate:                            checksLate,
		"Wazuh API sign-in failed: HTTP 401":  "Wazuh API sign-in failed: HTTP 401",
		"Wazuh API /sca/001: HTTP 500":        "Wazuh API /sca: HTTP 500",
		"Wazuh API /sca/7/checks/a: HTTP 502": "Wazuh API /sca: HTTP 502",
		"Wazuh API /security/users/me/policies: HTTP 403": "Wazuh API /security/users/me/policies: HTTP 403",
	} {
		equal(t, text, withoutAgent(text), want)
	}
}
