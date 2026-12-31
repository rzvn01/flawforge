package server

import "testing"

// The audit trail names a role as the pages do.
func TestRoleInWords(t *testing.T) {
	for role, want := range map[string]string{"admin": "admin", "reader": "reader", "team-reader": "reader, own teams only", "team-analyst": "analyst, own teams only"} {
		equal(t, role, roleText(role), want)
	}
}
