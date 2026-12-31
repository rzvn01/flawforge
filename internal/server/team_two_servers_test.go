package server

import (
	"bytes"
	tables "encoding/csv"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// teamsAtTwoServers has a machine of team A at both servers, and hosts of team A at the second one. All others belong to
// team B, also a machine at both servers.
func teamsAtTwoServers(t *testing.T) *duo {
	d := newDuoWith(t, 0, map[string]string{"OWNER_GROUPS": `{"g-a":"Team A","g-b":"Team B"}`, "HOST_OWNERS": `[{"match":"own-*","team":"g-a"},{"match":"*","team":"g-b"}]`})
	fill(d.x, "pc-")
	fill(d.y, "own-machine-")
	for w, ids := range map[*wazuhtest.Server][2]string{d.x: {"001", "002"}, d.y: {"007", "008"}} {
		for i, name := range []string{"own-both", "foreign-both"} {
			w.SetAgent(agentAt(ids[i], name, []string{"10.0.0.5", "10.0.0.6"}[i]))
			for _, p := range []string{"base", "one"} {
				w.SetProgram(ids[i], p, "1")
			}
			w.Write(flaw(ids[i], name, "CVE-2026-1", "one"), false)
		}
	}
	d.rounds(6)
	return d
}

func teamAnalyst(group string) *auth.User {
	return &auth.User{Name: "theo", Actor: "local:" + group, TeamReader: true, TeamDecides: true, Groups: []string{group}}
}

// That a further server cannot be read is told to people who see only the hosts of their teams, when it has one of these
// hosts, and never with its name.
func TestTeamHearsThatAFurtherServerIsAway(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := teamsAtTwoServers(t)
		defer d.db.Close()
		look := func(u *auth.User, host string) (stale string, servers []string, failing []string) {
			t.Helper()
			c := asTeam(t, d.Server, u)
			page, err := c.HostPage(host)
			ok(t, err)
			for _, f := range d.syncing(c).Failing {
				failing = append(failing, f.Name)
			}
			if page.Stale != nil {
				stale = *page.Stale
			}
			return stale, page.Servers, failing
		}
		const says = " cannot be read; its findings are what it last reported"
		far := secondKey + ".101@own-machine-101"
		stale, servers, failing := look(teamAnalyst("g-a"), far)
		equal(t, "all is well", []any{stale, servers, failing}, []any{"", []string(nil), []string(nil)})

		d.links.all[0].last.Store(&fetched{Good: time.Now().Add(-48 * time.Hour), Ended: time.Now(), Failures: 5, Problem: "away"})
		time.Sleep(2 * time.Minute)
		stale, servers, failing = look(&auth.User{Name: "rita", Actor: "local:rita"}, far)
		equal(t, "for everybody", []any{stale, servers, failing}, []any{"The Wazuh server Second" + says, []string{"Second"}, []string{"Second"}})
		stale, servers, failing = look(teamAnalyst("g-a"), far)
		equal(t, "for the team", []any{stale, servers, failing}, []any{"A scanner" + says, []string(nil), []string{"A scanner"}})
		c := asTeam(t, d.Server, teamAnalyst("g-a"))
		detail, err := c.Detail("CVE-2026-1")
		ok(t, err)
		if stale := detail.Hosts[0].Stale; stale == nil || *stale != "A scanner"+says {
			t.Error("in the panel: ", stale)
		}
	})
}

// A team whose hosts are all at the first server hears nothing about another one.
func TestTeamHearsNothingOfAServerOfOthers(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuoWith(t, 0, map[string]string{"OWNER_GROUPS": `{"g-a":"Team A","g-b":"Team B"}`, "HOST_OWNERS": `[{"match":"pc-*","team":"g-a"},{"match":"*","team":"g-b"}]`})
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "foreign-machine-")
		d.rounds(6)
		d.links.all[0].last.Store(&fetched{Good: time.Now().Add(-48 * time.Hour), Ended: time.Now(), Failures: 5, Problem: "away"})
		time.Sleep(2 * time.Minute)
		equal(t, "failing", len(d.syncing(asTeam(t, d.Server, teamAnalyst("g-a"))).Failing), 0)
		equal(t, "failing for the team that has it", len(d.syncing(asTeam(t, d.Server, teamAnalyst("g-b"))).Failing), 1)
	})
}

// What the servers say about a CVE is kept for everybody. So it is the same whoever asks first, and somebody who sees only the
// hosts of the own teams gets the part about these.
func TestDetailsOfTwoServersWhoeverAsksFirst(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := teamsAtTwoServers(t) // CVE-2026-900 is on the hosts of team B at the first server and on those of team A at the second
		defer d.db.Close()
		const cve = "CVE-2026-900"
		first, second := "101@pc-101", secondKey+".101@own-machine-101"
		rita := &auth.User{Name: "rita", Actor: "local:rita", Edit: true}
		says := func(u *auth.User) (hosts []string, cut bool) {
			t.Helper()
			info, found, err := d.scannersSay(asTeam(t, d.Server, u), cve)
			ok(t, err)
			for _, id := range []string{first, second} {
				if len(found[id]) > 0 {
					hosts = append(hosts, id)
				}
			}
			equal(t, "hosts in the answer itself", len(info.Hosts), len(found))
			equal(t, "hosts", len(found), 5*len(hosts))
			return hosts, info.Truncated
		}
		// The cells "Installed" of the file, each once.
		installed := func(group string) string {
			t.Helper()
			c := asTeam(t, d.Server, teamAnalyst(group))
			c.q = url.Values{"cve": {cve}}
			out, err := d.exportCVEHosts(c)
			ok(t, err)
			rows, err := tables.NewReader(bytes.NewReader(bytes.TrimPrefix(out.(file).data, []byte("\ufeff")))).ReadAll()
			ok(t, err)
			equal(t, "rows for "+group, len(rows), 6)
			at, cells := slices.Index(rows[0], "Installed"), []string{}
			for _, row := range rows[1:] {
				cells = append(cells, row[at])
			}
			return strings.Join(slices.Compact(cells), ", ")
		}
		look := func(when string, u *auth.User, want []string, wantCut bool) {
			t.Helper()
			hosts, cut := says(u)
			equal(t, when, []any{hosts, cut}, []any{want, wantCut})
		}
		away := func(kind string) int {
			if kind == "detail" {
				return http.StatusForbidden
			}
			return 0
		}

		common := installed("g-a")
		if !strings.HasPrefix(common, "common") || strings.Contains(common, "more") {
			t.Error("in the file of the team:", common)
		}
		look("for everybody, after the team", rita, []string{first, second}, false)
		look("for team A", teamAnalyst("g-a"), []string{second}, false)
		look("for team B", teamAnalyst("g-b"), []string{first}, false)
		look("for everybody again", rita, []string{first, second}, false)

		// Only a team with hosts at the server that does not answer hears that something is missing.
		time.Sleep(11 * time.Minute)
		d.x.Before = away
		equal(t, "file of the team at the server that answers", installed("g-a"), common)
		equal(t, "file of the team at the other", installed("g-b"), notKnown)
		look("for everybody without the first", rita, []string{second}, true)

		time.Sleep(11 * time.Minute)
		d.x.Before, d.y.Before = nil, away
		equal(t, "file of the team at the server that answers now", installed("g-b"), common)
		equal(t, "file of the team at the one that is away now", installed("g-a"), notKnown)
		look("for everybody without the second", rita, []string{first}, true)
	})
}

// What one of the two servers of a machine says is not kept as if it were all: the other one is asked again.
func TestPackagesOfAMachineWhenOneServerIsAway(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := teamsAtTwoServers(t)
		defer d.db.Close()
		d.y.Write(flaw("007", "own-both", "CVE-2026-2", "one"), false) // only the second has it
		d.rounds(2)
		look := func(when string, want ...string) {
			t.Helper()
			c := asTeam(t, d.Server, &auth.User{Name: "rita", Actor: "local:rita"})
			c.r.SetPathValue("id", "001@own-both")
			out, err := d.hostInstalled(c)
			ok(t, err)
			equal(t, when, slices.Sorted(maps.Keys(out.(hostPackages).Installed)), want)
		}
		d.y.Before = func(string) int { return http.StatusForbidden }
		look("without the second", "CVE-2026-1")
		d.y.Before = nil
		look("with both", "CVE-2026-1", "CVE-2026-2")
	})
}

// A machine that two servers know is one host: its team decides on it, changes that and takes it back. The same machine of
// another team stays out of reach under both of its IDs.
func TestTeamDecidesOnAMachineAtTwoServers(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := teamsAtTwoServers(t)
		defer d.db.Close()
		const own, foreign = "001@own-both", "002@foreign-both"
		ownThere, foreignThere := secondKey+".007@own-both", secondKey+".008@foreign-both"
		state, owner, reason := triage.State("Investigating"), "g-a", "We look at it"
		terms := terms{State: &state, Owner: &owner, Reason: &reason}
		asked := func(id string, in any) *call {
			c := asTeam(t, d.Server, teamAnalyst("g-a"))
			c.in = in
			c.r = httptest.NewRequest(http.MethodPost, "/", nil)
			c.r.SetPathValue("id", id)
			return c
		}
		decide := func(host string) (*triage.Event, error) {
			in := &newDecision{CVE: "CVE-2026-1", Scope: "selection", Value: "Selected hosts", Severity: "all", Hosts: []string{host}, terms: terms}
			shown, err := d.preview(asked("", in))
			if err != nil {
				return nil, err
			}
			in.Fingerprint = shown.(*app.Preview).Fingerprint
			_, err = d.decide(asked("", in))
			events := d.fresh().Events
			return events.At(events.Len() - 1), err
		}
		for _, host := range []string{foreign, foreignThere} {
			if _, err := decide(host); err == nil {
				t.Error("decided on a host of others:", host)
			}
		}
		equal(t, "nothing is saved", d.fresh().Events.Len(), 0)

		made, err := decide(own)
		ok(t, err)
		equal(t, "saved for", []any{made.Hosts, made.Also, made.ByTeam}, []any{[]string{own}, []string{ownThere}, true})
		c := asked(made.ID, nil)
		seen := c.Decision(made.ID, c.who)
		equal(t, "the team sees", []any{seen.Reason, seen.Name, len(seen.Also)}, []any{reason, "theo", 0})

		// The last look, whatever comes before it.
		for name, x := range map[string]struct {
			hosts, also []string
			want        bool
		}{"own": {[]string{own}, []string{ownThere}, true}, "others": {[]string{foreign}, []string{foreignThere}, false}, "also of others": {[]string{own}, []string{foreignThere}, false}, "also of nobody": {[]string{own}, []string{secondKey + ".999@none"}, false}} {
			e := triage.Event{CVE: "CVE-2026-1", Scope: "selection", Hosts: x.hosts, Also: x.also, OwnerGroup: "g-a"}
			if err := c.onOwnHosts([]triage.Event{e}); (err == nil) != x.want {
				t.Errorf("%s: %v", name, err)
			}
		}

		longer := "Longer"
		change := &decisionChange{}
		change.Reason = &longer
		at := c.Events.Len()
		change.Revision = &at
		_, err = d.edit(asked(made.ID, change))
		ok(t, err)
		next := d.fresh().Events.At(d.fresh().Events.Len() - 1)
		equal(t, "changed", []any{next.Replaces, next.Reason, next.Hosts, next.Also}, []any{made.ID, longer, []string{own}, []string{ownThere}})
		_, err = d.undo(asked(next.ID, nil))
		if err == nil {
			t.Error("a change that is in force is undone")
		}
		back := &revocation{}
		now := asked("", nil).Events.Len()
		back.Revision = &now
		_, err = d.revoke(asked(next.ID, back))
		ok(t, err)
		equal(t, "in force", len(d.fresh().Sum.Active), 0)
	})
}

// whileRead does something when the body is read.
type whileRead struct {
	io.Reader
	do func()
}

func (b *whileRead) Read(p []byte) (int, error) {
	b.do()
	return b.Reader.Read(p)
}

// Who is taken out of a team while the request is on its way saves nothing on its hosts.
func TestTeamLostWhileTheBodyArrives(t *testing.T) {
	s, by := twoTeams(t, true)
	theo := by["theo"]
	in := oneDecision("CVE-1", []string{"web-1@web-1"}, nil)
	in["fingerprint"] = theo.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
	saved := s.fresh().Events.Len()
	r := theo.request(http.MethodPost, v1+"/decisions", "application/json", nil)
	r.Body = io.NopCloser(&whileRead{bytes.NewReader([]byte(mustText(t, in))), func() {
		u, err := s.db.User(t.Context(), "theo")
		ok(t, err)
		u.Groups = []string{"g-zzmark"}
		ok(t, s.db.SaveUser(t.Context(), *u))
	}})
	if w := theo.do(s, r); w.Code != denied || !strings.Contains(w.Body.String(), "Your teams were changed") || s.fresh().Events.Len() != saved {
		t.Error(w.Code, w.Body)
	}
}

// An administrator's name behind an API token is no more shown to a team than the name of a person.
func TestTeamDoesNotSeeWhoMadeAToken(t *testing.T) {
	s, by := twoTeams(t, true)
	n := 1
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "by-token", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Investigating", Severity: "Critical", MaxSeverity: "Critical", Actor: "token:bot", Name: "API token bot (made by Zoe)", Maker: "local:zoe", At: stamp(), Count: &n, Hosts: []string{"web-1@web-1"}}}, len(s.db.Events()), ""))
	for _, at := range []string{"/decisions/by-token", "/decisions", "/vulnerabilities/CVE-1"} {
		for who, want := range map[string]bool{"tom": false, "theo": false, "rita": true} {
			w := by[who].send(s, http.MethodGet, v1+at, "", nil)
			if got := strings.Contains(w.Body.String(), "local:zoe"); w.Code != 200 || got != want {
				t.Errorf("%s as %s: %d, the maker is shown: %v", at, who, w.Code, got)
			}
		}
	}
}

// The files of the evidence call a rating as the pages do.
func TestCustomRatingInTheEvidence(t *testing.T) {
	rows := evidenceOf(t, demoServer(t), &person{t: t}, "").rows["findings-now.csv"]
	if len(rows) == 0 {
		t.Fatal("no findings")
	}
	if _, is := rows[0]["Custom rating"]; !is {
		t.Error("no column for the custom rating")
	}
}
