package auth

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The role comes from the provider only when a name is set for it, and it is the lowest one: with another role somebody
// sees everything.
func TestTeamReaderRole(t *testing.T) {
	p := entra(t)
	set := entraEnv("ROLES_TEAM_READER", "Triage.Team")
	for _, c := range []struct {
		env   map[string]string
		roles []string
		code  int
		team  bool
	}{
		{set, []string{"Triage.Team"}, 302, true}, {set, []string{"Triage.Team", "Triage.Reader"}, 302, false}, {set, []string{"Triage.Reader"}, 302, false}, {entraEnv(), []string{"Triage.Team"}, 403, false}, {entraEnv(), []string{""}, 403, false},
		{with(set, "OIDC_DEFAULT_ROLE", "analyst"), []string{"Triage.Team"}, 302, true},
	} {
		b := &browser{auth: start(t, c.env, newMemory(), p.client)}
		got := p.signIn(b, claims{"tid": tenant, "oid": "user-7", "name": "Kim", "roles": c.roles, "groups": []string{"g-a"}})
		if got.code() != c.code {
			t.Fatalf("%q: %d", c.roles, got.code())
		}
		if c.code != http.StatusFound {
			continue
		}
		if u := b.get("/api/summary").user; u == nil || u.TeamReader != c.team || c.team && (u.Edit || u.Admin || len(u.Groups) != 1) {
			t.Errorf("%q: %+v", c.roles, u)
		}
	}
}

// With other rules for own teams everybody signs in again: somebody who is limited from now on must not go on with a session
// that sees all hosts. The role of a reader and that of an analyst are not the same rule.
func TestRolesForOwnTeamsEndSessions(t *testing.T) {
	marks := map[string][]string{}
	for _, env := range [][]string{nil, {"ROLES_TEAM_READER", "Team"}, {"ROLES_TEAM_ANALYST", "Team"}, {"ROLES_TEAM_READER", "Team", "ROLES_TEAM_ANALYST", "Team"}, {"ROLES_TEAM_READER", "Other"}} {
		c, err := ReadConfig(environment(entraEnv(env...)))
		if err != nil {
			t.Fatal(err)
		}
		if c.TeamReaders() != (env != nil) {
			t.Errorf("%q: somebody can be limited to own teams: %v", env, c.TeamReaders())
		}
		if other, there := marks[c.rules()]; there {
			t.Errorf("%q and %q have the same mark", env, other)
		}
		marks[c.rules()] = env
	}
}

// Roles come from the groups and somebody is in more than 200 of them, so the token has only the marker. The default role can
// be more than the one that is missing in the list, so nobody gets it where team readers are set up. Where they are not,
// the default role stays what it was.
func TestUnknownGroupsGiveNoRole(t *testing.T) {
	p := entra(t)
	marker := claims{"tid": tenant, "oid": "u", "name": "Kim", "_claim_names": claims{"groups": "src1"}, "_claim_sources": claims{"src1": claims{"endpoint": "https://graph.example/x"}}}
	for _, c := range []struct {
		env    []string
		claims claims
		code   int
	}{
		{[]string{"OIDC_ROLES_CLAIM", "groups", "ROLES_TEAM_READER", "g-limited", "OIDC_DEFAULT_ROLE", "reader"}, marker, 403},
		{[]string{"OIDC_ROLES_CLAIM", "groups", "ROLES_TEAM_READER", "g-limited", "OIDC_DEFAULT_ROLE", "reader"}, claims{"tid": tenant, "oid": "u", "hasgroups": true}, 403},
		{[]string{"OIDC_ROLES_CLAIM", "groups", "OIDC_DEFAULT_ROLE", "reader"}, marker, 302}, // no team reader is set up
		{[]string{"OIDC_ROLES_CLAIM", "groups", "OIDC_DEFAULT_ROLE", "reader"}, claims{"tid": tenant, "oid": "u", "hasgroups": true}, 302},
		{[]string{"OIDC_ROLES_CLAIM", "groups", "OIDC_DEFAULT_ROLE", "reader"}, claims{"tid": tenant, "oid": "u", "groups": []string{"other"}}, 302},
		{[]string{"OIDC_DEFAULT_ROLE", "reader"}, marker, 302}, // the roles are not from the groups
	} {
		b := &browser{auth: start(t, entraEnv(c.env...), newMemory(), p.client)}
		got := p.signIn(b, c.claims)
		if got.code() != c.code || c.code == 403 && !strings.Contains(got.Body.String(), "too many groups") {
			t.Errorf("%q: %d %.300s", c.env, got.code(), got.Body)
		}
		if u := b.get("/api/summary").user; (u != nil) != (c.code == 302) {
			t.Errorf("%q: %+v", c.env, u)
		}
	}
}

// A token may not do more than its maker at the last sign-in.
func TestTokenEndsWithTheRole(t *testing.T) {
	p, db := entra(t), newMemory()
	key, record := NewToken("script", "Kim", 24*time.Hour)
	record.Actor = "u"
	db.write(db.tokens, record.Hash, record)
	a := start(t, entraEnv("ROLES_TEAM_READER", "Triage.Team"), db, p.client)
	script := &browser{auth: a, header: map[string]string{"Authorization": "Bearer " + key}}
	works := func(when string, want bool) {
		t.Helper()
		if got := script.get("/api/summary").user != nil; got != want {
			t.Errorf("%s: the token works: %v", when, got)
		}
	}
	works("before any sign-in", true)
	for _, c := range []struct {
		role string
		want bool
	}{{"Triage.Team", false}, {"Triage.Admin", true}, {"Triage.Reader", false}, {"Triage.Admin", true}, {"nothing", false}} {
		p.signIn(&browser{auth: a}, claims{"tid": tenant, "oid": "u", "name": "Kim", "roles": []string{c.role}})
		works("after a sign-in as "+c.role, c.want)
	}
}

// What a team reader sees depends on the groups, so the session is short.
func TestTeamReaderSignsInAgainSoon(t *testing.T) {
	p := entra(t)
	a := start(t, entraEnv("ROLES_TEAM_READER", "Triage.Team"), newMemory(), p.client)
	now := time.Now()
	a.now = func() time.Time { return now }
	team, reader := &browser{auth: a}, &browser{auth: a}
	p.signIn(team, claims{"tid": tenant, "oid": "a", "roles": []string{"Triage.Team"}})
	p.signIn(reader, claims{"tid": tenant, "oid": "b", "roles": []string{"Triage.Reader"}})
	now = now.Add(31 * time.Minute)
	if team.get("/api/summary").user != nil || reader.get("/api/summary").user == nil {
		t.Error("after half an hour a team reader has to sign in again, and a reader not")
	}
}

// The default role is written the same with roles for own teams and without them.
func TestDefaultRoleBesideTeamReaders(t *testing.T) {
	for _, c := range []struct{ team, role, want string }{{"", "reader", "reader"}, {"x", "", ""}, {"x", "reader", "reader"}, {"x", "admin", "admin"}, {"x", "team-reader", "error"}, {"", "root", "error"}} {
		env := entraEnv("ROLES_TEAM_READER", c.team, "OIDC_DEFAULT_ROLE", c.role)
		got := "error"
		if r, err := ReadConfig(environment(env)); err == nil {
			got = r.defaultRole
		}
		if got != c.want {
			t.Errorf("%+v: %s", c, got)
		}
	}
}

// A body can take minutes. Who is taken out of a team meanwhile saves nothing for it any more.
func TestStillAsksForTheTeams(t *testing.T) {
	db := newMemory()
	a := start(t, localOnly, db, nil)
	b := &browser{auth: a}
	b.login("admin", firstPassword)
	change(db, "admin", func(u *Account) {
		u.MustChange, u.Role, u.Groups = false, TeamAnalyst, []string{"g-1", "g-2", "g-gone"}
	})
	u := *b.get("/api/summary").user
	u.Groups = []string{"g-1", "g-2"} // the server leaves out what is no owner team
	for _, c := range []struct {
		groups []string
		want   bool
	}{{[]string{"g-1", "g-2", "g-gone"}, true}, {[]string{"g-2", "g-1", "g-3"}, true}, {[]string{"g-1"}, false}, {nil, false}} {
		change(db, "admin", func(u *Account) { u.Groups = c.groups })
		err := a.Still(t.Context(), &u)
		if refused := new(Error); (err == nil) != c.want || err != nil && (!errors.As(err, &refused) || refused.Status != 403) {
			t.Errorf("%q: %v", c.groups, err)
		}
	}
}
