package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Any server that cannot be read may have found a CVE since that no host has here. For somebody who sees only the hosts of some
// teams, only the servers with these hosts count, and no name is told.
func TestPausedDecisionOnACVEThatNoHostHas(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuoWith(t, 0, map[string]string{"OWNER_GROUPS": `{"g-a":"Team A","g-b":"Team B"}`, "HOST_OWNERS": `[{"match":"own-*","team":"g-a"},{"match":"*","team":"g-b"}]`})
		defer d.db.Close()
		fill(d.x, "pc-") // of team B
		fill(d.y, "own-machine-")
		d.rounds(3)
		refused := func(u *auth.User) string {
			t.Helper()
			c := asTeam(t, d.Server, u)
			c.in, c.r = &revocation{Reason: "Enough", revision: revision{new(0)}}, httptest.NewRequest(http.MethodDelete, "/", nil)
			c.r.SetPathValue("id", "not-there")
			_, err := d.revoke(c)
			if err == nil {
				t.Fatal("a decision that is not there was revoked")
			}
			return err.Error()
		}
		read := refused(teamAnalyst("g-b"))
		d.away()
		const says = " cannot be read. Decisions about many findings, and about a CVE that no host has, are paused until it can be read again."
		equal(t, "for the team with its hosts", refused(teamAnalyst("g-a")), "A scanner"+says)
		equal(t, "for everybody", refused(&auth.User{Name: "ana", Actor: "local:ana", Edit: true}), "Second"+says)
		equal(t, "for a team with other hosts", refused(teamAnalyst("g-b")), read)
	})
}

// A decision is refused while the only server that has the CVE cannot be read. Somebody who sees only the hosts of some
// teams is told so without the name of the server.
func TestPausedDecisionNamesNoServerToATeam(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := teamsAtTwoServers(t)
		defer d.db.Close()
		const cve = "CVE-2026-9" // only the second server has it
		d.y.Write(flaw("101", "own-machine-101", cve, "one"), false)
		d.rounds(3)
		refused := func(u *auth.User, host string) string {
			t.Helper()
			state, owner, reason := triage.State("Investigating"), "g-a", "We look at it"
			c := asTeam(t, d.Server, u)
			c.in = &newDecision{CVE: cve, Scope: "selection", Value: "Selected hosts", Severity: "all", Hosts: []string{host}, terms: terms{State: &state, Owner: &owner, Reason: &reason}}
			c.r = httptest.NewRequest(http.MethodPost, "/", nil)
			if _, err := d.preview(c); err != nil {
				return err.Error()
			}
			return ""
		}
		host := secondKey + ".101@own-machine-101"
		ana := &auth.User{Name: "ana", Actor: "local:ana", Edit: true}
		equal(t, "while it is read", refused(teamAnalyst("g-a"), host), "")

		d.away()
		const says = " cannot be read, and only its hosts have this CVE. Decisions about it are paused until it can be read again."
		equal(t, "for the team", refused(teamAnalyst("g-a"), host), "A scanner"+says)
		equal(t, "for everybody", refused(ana, host), "Second"+says)
	})
}
