package server

import "strings"

// withoutAgent leaves out for which agent and policy the Wazuh API failed. Team readers get the error so: the agent can
// be a host of another team.
func withoutAgent(problem string) string {
	if i := strings.LastIndex(problem, ": HTTP "); i >= 0 && strings.HasPrefix(problem, "Wazuh API /sca/") {
		return "Wazuh API /sca" + problem[i:]
	}
	return problem
}
