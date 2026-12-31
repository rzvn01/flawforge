package server

import (
	"encoding/json"
	"fmt"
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
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// signs accepts all findings of a package with one decision and returns its ID.
func (d *duo) signs(pkg string) string {
	d.Helper()
	knowing(d.Server)
	m := &app.Many{Choice: triage.Choice{Package: pkg, Severity: "High"}, Owner: "me", Expires: inDays(20), Reason: "Replaced soon"}
	p, _, err := d.fresh().PreviewMany(m)
	ok(d.T, err)
	m.Fingerprint = p.Fingerprint
	e, err := d.fresh().SaveMany(m, nil, &app.User{Name: "A", Actor: "a", Edit: true, Admin: true})
	ok(d.T, err)
	ok(d.T, d.db.AppendSets(d.Context(), []triage.SetEntry{*e}, len(d.db.Sets()), len(d.db.Events()), ""))
	return e.ID
}

// set says how many findings a decision holds and why others left it.
func (d *duo) set(id string) string {
	d.Helper()
	x := d.fresh().OneManySet(id, &app.User{Name: "A", Actor: "a", Edit: true, Admin: true})
	out := fmt.Sprint(x.Holds)
	for _, b := range x.Back {
		out += fmt.Sprint(" ", b.Why, ":", b.Count)
	}
	return out
}

func (d *duo) stateOn(host, cve string) string {
	d.Helper()
	page, err := d.fresh().HostPage(host)
	ok(d.T, err)
	for _, c := range page.CVEs {
		if c.ID == cve {
			return string(c.State)
		}
	}
	return "not there"
}

// One decision for many findings holds what was signed: nothing that another server brings to the same host later, and what
// leaves with its server is not repaired, and open when it comes again.
func TestADecisionForManyAndASecondServer(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		twinAgent(d.x, "001", "pc", "early 1", "mine 1")
		d.x.Write(flaw("001", "pc", early, "early"), false)
		d.x.Write(flaw("001", "pc", "CVE-2026-3", "early"), false)
		ok(t, d.readX())
		time.Sleep(d.clock)
		first := d.signs("early")
		d.rounds(1)
		equal(t, "signed with one server", d.set(first), "2")
		twinAgent(d.y, "007", "pc", "early 1", "late 1")
		d.y.Write(flaw("007", "pc", early, "early"), false)
		d.y.Write(flaw("007", "pc", late, "late"), false)
		d.rounds(3)
		equal(t, "with the second server", d.set(first), "1 other:1")
		equal(t, "what both have", d.stateOn("001@pc", early), "Needs review")
		equal(t, "what the first has", d.stateOn("001@pc", "CVE-2026-3"), "Risk accepted")
		// Signed with both.
		second, own := d.signs("late"), d.signs("common")
		d.rounds(3)
		equal(t, "of the second server on a machine of both", d.set(second), "1")
		equal(t, "of hosts of both servers", d.set(own), "10")
		equal(t, "accepted", d.stateOn("001@pc", late), "Risk accepted")
		loseRecord(d.y, "007", late, "late") // it waits for a proof
		d.rounds(3)
		equal(t, "while it waits", d.set(second), "1")
		d.remove()
		equal(t, "without the second server", d.set(second), "0 server:1")
		equal(t, "of hosts that only it had", d.set(own), "5 server:5")
		equal(t, "still the first", d.set(first), "1 other:1")
		table, err := d.fresh().SetTable(second)
		ok(t, err)
		if text := fmt.Sprint(table); !strings.Contains(text, "Gone with its Wazuh server") || strings.Contains(text, "No longer reported") {
			t.Error("the file of the decision:", text)
		}
		equal(t, "fixes", d.fixes(), []string(nil))
		d.links.all = []*link{d.link()}
		d.y.Write(flaw("007", "pc", late, "late"), false)
		d.rounds(3)
		equal(t, "added again", d.set(second), "0 server:1")
		equal(t, "it is open", d.stateOn("001@pc", late), "Needs review")
		equal(t, "and so are the hosts of that server", d.stateOn(secondKey+".101@other-machine-101", "CVE-2026-900"), "Needs review")
	})
}

// does has somebody call one of the ways to decide and returns the answer, or why it was refused.
func (d *duo) does(name, id string, in any, do route) (any, string) {
	d.Helper()
	knowing(d.Server)
	c := asTeam(d.T, d.Server, &auth.User{Name: name, Actor: "local:" + name, Edit: true})
	c.in, c.r = in, httptest.NewRequest(http.MethodPost, "/", nil)
	c.r.SetPathValue("id", id)
	out, err := do(d.Server, c)
	if err != nil {
		return nil, err.Error()
	}
	return out, ""
}

// away has the second server not answer for two days.
func (d *duo) away() {
	d.links.all[0].last.Store(&fetched{Good: time.Now().Add(-48 * time.Hour), Ended: time.Now(), Failures: 5, Problem: "away"})
	time.Sleep(2 * time.Minute)
}

func ofPackage(pkg, print string) *newSet {
	return &newSet{Choice: triage.Choice{Package: pkg, Severity: "High"}, Owner: "me", Expires: inDays(20), Reason: "Replaced soon", Fingerprint: print}
}

// While one of the servers with findings cannot be read, whichever it is, nobody signs or approves a decision for many: what
// that server found since is not in the list. The same goes for a decision about a CVE that no host has. Taking back a
// decision for many only opens findings, so that goes on.
func TestADecisionForManyWaitsForEveryServer(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(26 * 365 * 24 * time.Hour)
		d := newDuoWith(t, 24*time.Hour, map[string]string{"APPROVAL": "analyst"})
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		d.rounds(3)
		ok(t, d.db.Append(t.Context(), []triage.Event{{ID: "old-one", At: store.Stamp(time.Now()), Actor: "local:ana", Name: "ana", CVE: "CVE-2026-777", Scope: "all", Value: "*", State: "Investigating", Owner: "me", Reason: "It was there"}}, len(d.db.Events()), ""))
		revoked := &revocation{Reason: "Enough", revision: revision{new(len(d.db.Events()))}}

		seen, why := d.does("ana", "", ofPackage("common", ""), (*Server).previewSet)
		equal(t, "a preview while both are read", why, "")
		print := seen.(*app.ManyPreview).Fingerprint
		saved, why := d.does("ana", "", ofPackage("common", print), (*Server).saveSet)
		equal(t, "saving while both are read", why, "")
		id := saved.(made).value.(*app.ManySet).ID
		today := &setApproval{d.fresh().OneManySet(id, &app.User{Name: "ben", Actor: "local:ben", Edit: true}).Today.Fingerprint}

		refused := func(when, server string) {
			t.Helper()
			says := server + " cannot be read. Decisions about many findings, and about a CVE that no host has, are paused until it can be read again."
			_, why := d.does("ana", "", ofPackage("common", ""), (*Server).previewSet)
			equal(t, when+": a preview", why, says)
			_, why = d.does("ana", "", ofPackage("common", print), (*Server).saveSet)
			equal(t, when+": saving", why, says)
			_, why = d.does("ben", id, today, (*Server).approveSet)
			equal(t, when+": approving", why, says)
			_, why = d.does("ana", "old-one", revoked, (*Server).revoke)
			equal(t, when+": a CVE that no host has", why, says)
		}
		d.away()
		refused("the second is away", "Second")
		d.rounds(1)
		d.stale.Store(true)
		refused("the first is away", "Wazuh")
		d.stale.Store(false)

		_, why = d.does("ben", id, today, (*Server).approveSet)
		equal(t, "approving when both are read again", why, "")
		_, why = d.does("ana", "old-one", revoked, (*Server).revoke)
		equal(t, "a CVE that no host has when both are read again", why, "")
		d.away()
		_, why = d.does("ana", id, &setEnding{"Enough"}, (*Server).endSet)
		equal(t, "ending while one is away", why, "")
	})
}

// Somebody with the role team-reader sees the hosts of further servers by the same rules, with what their own server says about
// them, and neither which servers there are nor that two of them know the same machine.
func TestATeamReaderWithTwoServers(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(26 * 365 * 24 * time.Hour)
		d := newDuoWith(t, 24*time.Hour, map[string]string{"OWNER_GROUPS": `{"g-a":"Team A","g-b":"Team B"}`, "HOST_OWNERS": `[{"match":"own-*","team":"g-a"},{"match":"*","team":"g-b"}]`})
		defer d.db.Close()
		d.clock = time.Hour
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		twinAgent(d.x, "001", "own-both", "early 1", "late 9")
		twinAgent(d.y, "007", "own-both", "early 1", "late 1")
		twinAgent(d.y, "008", "own-branch", "early 1")
		d.y.SetAgent(agentAt("008", "own-branch", "10.0.0.8"))
		for _, r := range []wazuhtest.Record{flaw("007", "own-both", late, "late"), flaw("007", "own-both", early, "early"), flaw("008", "own-branch", early, "early")} {
			d.y.Write(r, false)
		}
		d.x.Write(flaw("001", "own-both", early, "early"), false)
		d.rounds(4)
		look := func(when string, hosts ...string) {
			t.Helper()
			whole := d.fresh()
			part, err := d.parts.of(t.Context(), d.Server, whole, []string{"g-a"})
			ok(t, err)
			var got []string
			for n := range part.Inv.Hosts {
				h := &part.Inv.Hosts[n]
				got = append(got, h.ID)
				if m := whole.Inv.Host(h.ID); part.Inv.WithoutPrograms(h) != whole.Inv.WithoutPrograms(&whole.Inv.Hosts[m]) || !part.Inv.ReadAt(h).Equal(whole.Inv.ReadAt(&whole.Inv.Hosts[m])) {
					t.Errorf("%s: another answer about %s", when, h.ID)
				}
			}
			slices.Sort(got)
			slices.Sort(hosts)
			equal(t, when+": hosts", got, hosts)
			u := &app.User{Name: "T", Actor: "t", Groups: []string{"g-a"}}
			var all []any
			for _, id := range got {
				page, err := part.HostPage(id)
				ok(t, err)
				all = append(all, page)
			}
			for i := range part.Inv.CVEs {
				x, err := part.Detail(part.Inv.CVEs[i].ID)
				ok(t, err)
				all = append(all, x)
			}
			for _, kind := range []string{"", "assets", "packages", "events", "rules"} {
				x, err := part.List(url.Values{"kind": {kind}}, u, true)
				ok(t, err)
				all = append(all, x)
			}
			all = append(all, part.Figures(u))
			text, err := json.Marshal(all)
			ok(t, err)
			for _, never := range []string{"Second", triage.WhyNoAgent, "alsoKnownAs", secondKey + ".007@", "other-machine", "pc-1", `"servers"`, "Wazuh server"} {
				if slices.ContainsFunc(hosts, func(id string) bool { return strings.HasPrefix(id, never) }) {
					never = "001@own-both" // the ID that is not the one here
				}
				if strings.Contains(string(text), never) {
					at := strings.Index(string(text), never)
					t.Errorf("%s: it says %s: %s", when, never, text[max(0, at-200):min(len(text), at+200)])
				}
			}
		}
		branch := secondKey + ".008@own-branch"
		look("two servers", "001@own-both", branch)
		// A decision for the machine, which goes on under its other ID.
		state, reason, owner, day := triage.State("Risk accepted"), "it is isolated", "g-b", inDays(20)
		p, err := d.fresh().Propose(&app.Request{CVE: late, Scope: "host", Value: "001@own-both", Severity: "all", Terms: app.Terms{State: &state, Reason: &reason, Owner: &owner, Expires: &day}}, &app.User{Name: "A", Actor: "a", Edit: true, Admin: true})
		ok(t, err)
		ok(t, d.db.Append(t.Context(), []triage.Event{p.Event}, len(d.db.Events()), ""))
		d.rounds(1)
		look("decided", "001@own-both", branch)
		d.y.SetAgent(wazuhtest.Agent{ID: "007"})
		d.y.Wipe("007")
		d.rounds(30)
		equal(t, "of the agent that left", d.on(late), []string{"001@own-both"})
		look("without the agent of the second", "001@own-both", branch)
		twinAgent(d.y, "007", "own-both", "early 1", "late 1")
		d.y.Write(flaw("007", "own-both", late, "late"), false)
		d.rounds(3)
		d.x.SetAgent(wazuhtest.Agent{ID: "001"})
		d.x.Wipe("001")
		d.rounds(80)
		equal(t, "under the other ID", d.on(late), []string{secondKey + ".007@own-both"})
		look("without the agent of the first", secondKey+".007@own-both", branch)
	})
}
