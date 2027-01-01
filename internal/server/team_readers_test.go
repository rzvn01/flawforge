package server

import (
	"encoding/json"
	"fmt"
	"go/ast"
	parse "go/parser"
	tokens "go/token"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Everything that belongs to the other team has this mark in its name.
const secret = "zzmark"

// fixedNow is one time for all installations of a test run, so that the times in their answers can be compared.
var fixedNow = sync.OnceValue(func() time.Time { return time.Now().Truncate(time.Second) })

// twoTeams is an installation with things of team A and, with others, also of another team. Without others it is what
// somebody of team A should see: the same installation if only the hosts of A existed.
func twoTeams(t *testing.T, others bool) (*Server, map[string]*person) {
	t.Helper()
	some := func(own []string, more ...string) []string {
		if others {
			return append(own, more...)
		}
		return own
	}
	found := map[string][]string{"web-1": {"CVE-1", "CVE-2"}, "web-2": {"CVE-1"}, "web-3": {}}
	if others {
		found[secret+"-1"], found[secret+"-2"] = []string{"CVE-1", "CVE-ZZMARK-3"}, []string{"CVE-1", "CVE-2", "CVE-ZZMARK-3"}
	}
	settings := map[string]string{"OWNER_GROUPS": `{"g-a":"Team A"}`, "APPROVAL": "analyst", "HOST_OWNERS": `[{"match":"web","team":"g-a"},{"match":"web*","team":"g-a"},{"match":"*web:*","team":"g-a"}]`,
		"HOST_CONTEXT": `[{"match":"web-1","window":"Sunday"}]`}
	if others {
		settings["OWNER_GROUPS"] = `{"g-a":"Team A","g-zzmark":"Team zzmark"}`
		settings["HOST_OWNERS"] = `[{"match":"web","team":"g-a"},{"match":"web*","team":"g-a"},{"match":"*web:*","team":"g-a"},{"match":"*zzmark*","team":"g-zzmark"}]`
		settings["HOST_CONTEXT"] = `[{"match":"web-1","window":"Sunday"},{"match":"zzmark-1","critical":true,"control":"zzmark control","window":"last Friday"}]`
	}
	s := onFile(t, liveSettings(t, newIndexer(t, found), settings), ":memory:", "a")
	hash, err := auth.HashPassword(t.Context(), testPassword)
	ok(t, err)
	people := map[string]*person{}
	roles := map[string]string{"tom": auth.TeamReader, "nora": auth.TeamReader, "theo": auth.TeamAnalyst, "nick": auth.TeamAnalyst, "rita": "reader", "ana": "analyst", "root": "admin"}
	for name, role := range roles {
		groups := []string{"g-a"}
		if name == "nora" || name == "nick" { // she is in no team that FlawForge knows
			groups = []string{"g-gone"}
		}
		ok(t, s.db.SaveUser(t.Context(), store.User{Username: name, Name: name, Role: role, Groups: groups, Hash: hash, Changed: "x"}))
	}
	s.auth, err = auth.New(t.Context(), s.cfg.SignIn, s.origin, &memorySessions{accounts: accounts{s.db}, all: map[string]json.RawMessage{}}, nil)
	ok(t, err)
	inv, err := s.scan(t.Context(), nil)
	ok(t, err)
	s.reading.Store(false)
	ids, about := map[string]string{}, "What it is"
	assessed := &scan.Assessment{Updated: fixedNow(), Checks: map[string]scan.Check{"p:1": {Policy: "p", PolicyName: "Policy", ID: 1, Title: "A check", Description: about}, "zz:2": {Policy: "zz", PolicyName: "zzmark policy", ID: 2, Title: "zzmark check"}}, Agents: map[string][]scan.Policy{}}
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		ids[h.Name] = h.ID
		h.Group = "web"
		if h.Agent != nil {
			h.Agent.LastSeen = fixedNow().UTC().Format(time.RFC3339)
		}
		assessed.Agents[triage.AgentID(h.ID)] = []scan.Policy{{Policy: "p", Name: "Policy", Fail: 1, Failed: []string{"p:1"}}}
		if strings.HasPrefix(h.Name, secret) {
			h.Group, h.OS, h.Agent.IP = "zzmark group", "ZZMARK OS 9", "zzmark ip"
			assessed.Agents[triage.AgentID(h.ID)] = append(assessed.Agents[triage.AgentID(h.ID)], scan.Policy{Policy: "zz", Name: "zzmark policy", Fail: 1, Failed: []string{"zz:2"}})
		}
	}
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		if others {
			c.Conditions = append(slices.Clip(c.Conditions), triage.Condition{Words: &triage.Words{Pkg: "zzmark package", Family: "ZZMARK OS 9", Text: "Package less than 99.zzmark"}})
			c.Multiple = true
			if c.Fixes["ZZMARK OS 9"] = triage.FixedIn("Package less than 99.zzmark"); strings.Contains(c.ID, "ZZ") {
				c.Pkg = "zzmark package"
			}
		}
	}
	ctx, day := t.Context(), func(ago int) string { return fixedNow().UTC().AddDate(0, 0, -ago).Format(time.DateOnly) }
	at := func(minutes int) string {
		return store.Stamp(fixedNow().UTC().Add(-time.Duration(minutes) * time.Minute))
	}

	// History, before today.
	change := func(cve, host, name, group string) triage.Change {
		return triage.Change{CVE: cve, Host: host, Name: name, Group: group, Severity: 3, Days: 4, OnTime: 1, Proof: &triage.Proof{By: triage.Wazuh, Again: true}}
	}
	fixed := []triage.Change{change("CVE-1", ids["web-3"], "web-3", "web"), change("CVE-2", ids["web-2"], "web-2", "web")}
	if others {
		fixed = append(fixed, change("CVE-1", "zzmark-gone", "zzmark-gone", "zzmark group"), change("CVE-ZZMARK-9", ids["zzmark-1"], "zzmark-1", "zzmark group"))
	}
	ok(t, s.db.AddChanges(ctx, store.Fixed, day(3), fixed))
	a := &store.Standing{Findings: [5]int{0, 0, 0, 4, 0}, Open: [5]int{0, 0, 0, 4, 0}, Hosts: 3, Exploited: new(int)}
	whole := *a
	hosts := []store.HostDay{}
	for _, name := range []string{"web-1", "web-2", "web-3"} {
		hosts = append(hosts, store.HostDay{ID: ids[name], Name: name, Group: "web", Team: "g-a"})
	}
	if others {
		whole = store.Standing{Findings: [5]int{0, 0, 0, 40, 9}, Open: [5]int{0, 0, 0, 40, 9}, Hosts: 30, Exploited: new(int)}
		hosts = append(hosts, store.HostDay{ID: "zzmark-gone", Name: "zzmark-gone", Group: "zzmark group", Team: "g-zzmark", Findings: 7})
	}
	for ago := 40; ago > 0; ago-- {
		by := map[string]*store.Standing{"all": &whole, "team:g-a": a, "group:web": a}
		teams := []store.TeamCount{{Team: "g-a", Open: 4}}
		if others {
			by["team:g-zzmark"], teams = &whole, append(teams, store.TeamCount{Team: "g-zzmark", Open: 45, Overdue: 3})
		}
		ok(t, s.db.RecordStandings(ctx, day(ago), by))
		ok(t, s.db.RecordHosts(ctx, day(ago), hosts))
		ok(t, s.db.RecordTeams(ctx, day(ago), teams))
		ok(t, s.db.RecordTrend(ctx, store.TrendPoint{Date: day(ago), Values: whole.Findings[:]}))
	}

	// Decisions: for all hosts, for a group, for chosen hosts, by a rule, and what became of them.
	n := func(k int) *int { return &k }
	event := func(e triage.Event) triage.Event {
		e.MaxSeverity, e.Severity, e.Owner, e.OwnerGroup = "Critical", "Critical", "Team A", "g-a"
		if e.Count = n(len(e.Hosts)); e.Future {
			e.Count = nil
		}
		return e
	}
	all := some([]string{ids["web-1"], ids["web-2"]}, ids["zzmark-1"], ids["zzmark-2"])
	events := []triage.Event{
		event(triage.Event{ID: "d-all", CVE: "CVE-1", Scope: "all", Value: "*", State: "Investigating", Actor: "ops", At: at(300), Hosts: all}),
		event(triage.Event{ID: "d-rule", CVE: "CVE-2", Scope: "all", Value: "*", State: "Risk accepted", Actor: "ops", At: at(290), Expires: day(-9), Future: true, Hosts: []string{}}),
		event(triage.Event{ID: "d-shared", CVE: "CVE-2", Scope: "selection", Value: "Selected hosts", State: "Investigating", Actor: "ops", At: at(285), Reason: "a note", Hosts: some([]string{ids["web-1"]}, ids["zzmark-2"])}),
		event(triage.Event{ID: "d-chosen", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Not affected", Actor: "ops", At: at(280), Waiting: true, Hosts: some([]string{ids["web-1"]}, ids["zzmark-2"])}),
	}
	events[2].Owner, events[2].OwnerGroup = "Somebody", ""
	if others {
		events[2].Owner, events[2].OwnerGroup = "Team zzmark", "g-zzmark"
		mark := func(e triage.Event) triage.Event {
			e = event(e)
			e.Reason, e.Owner, e.OwnerGroup, e.Name = "zzmark reason", "Team zzmark", "g-zzmark", "zzmark person"
			return e
		}
		events = append(events,
			mark(triage.Event{ID: "d-zzmark-host", CVE: "CVE-1", Scope: "host", Value: ids["zzmark-1"], State: "Risk accepted", Actor: "zzmark actor", At: at(270), Expires: day(-5), Hosts: []string{ids["zzmark-1"]}}),
			mark(triage.Event{ID: "d-zzmark-group", CVE: "CVE-1", Scope: "group", Value: "zzmark group", State: "False positive", Actor: "zzmark actor", At: at(260), Future: true, Hosts: []string{}}),
			mark(triage.Event{ID: "d-zzmark-wait", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Not affected", Actor: "zzmark actor", At: at(250), Waiting: true, Hosts: []string{ids["zzmark-1"], ids["zzmark-2"]}}),
			mark(triage.Event{ID: "d-zzmark-cve", CVE: "CVE-ZZMARK-3", Scope: "all", Value: "*", State: "Remediation required", Actor: "zzmark actor", At: at(240), Hosts: []string{ids["zzmark-1"], ids["zzmark-2"]}}))
	}
	ok(t, s.db.Append(ctx, events, 0, ""))
	comments := []store.Comment{{ID: "c-a", CVE: "CVE-1", At: at(200), Actor: "ops", Name: "ops", Text: "hello"}}
	tickets := []store.Ticket{{ID: "t-a", CVE: "CVE-1", Pkg: "openssl", System: "webhook", Number: "1", Team: "g-a", TeamName: "Team A", Title: "Update", Hosts: []string{ids["web-1"]}, Actor: "ops", At: at(190)}}
	if others {
		comments = append(comments, store.Comment{ID: "c-zzmark", CVE: "CVE-1", At: at(199), Actor: "zzmark actor", Name: "zzmark person", Text: "zzmark text"}, store.Comment{ID: "c-zzmark-3", CVE: "CVE-ZZMARK-3", At: at(199), Actor: "zzmark actor", Name: "zzmark person", Text: "zzmark text"})
		tickets = append(tickets, store.Ticket{ID: "t-zzmark", CVE: "CVE-1", Pkg: "zzmark package", System: "webhook", Number: "zzmark-2", Team: "g-zzmark", TeamName: "Team zzmark", Title: "zzmark", Hosts: []string{ids["zzmark-1"]}, Actor: "zzmark actor", At: at(180)})
	}
	for _, x := range comments {
		ok(t, s.db.AddComment(ctx, x))
	}
	for _, x := range tickets {
		ok(t, s.db.AddTicket(ctx, x))
	}
	ok(t, s.take(ctx, &store.Snapshot{Inventory: inv, Version: "one"}, fixedNow()))
	s.useChecks(assessed)
	reports := []parser.Report{imageReport("registry.example.org/web:1", "sha256:a", fixedNow().Add(-time.Hour), "CVE-1", "CVE-5")}
	if others {
		r := imageReport("registry.example.org/zzmark:1", "sha256:b", fixedNow().Add(-time.Hour), "CVE-1", "CVE-5", "CVE-ZZMARK-7")
		r.Asset.Used = []string{"zzmark namespace"}
		for k := range r.Findings {
			r.Findings[k].Description, r.Findings[k].Where = "zzmark description", "zzmark/path"
		}
		// A scanner that only the others have.
		db := hostReport("192.0.2.77", fixedNow().Add(-time.Hour), "CVE-1", "CVE-ZZMARK-8")
		db.Asset.Name = "zzmark-db"
		reports = append(reports, r, db)
	}
	for _, r := range reports {
		_, err := s.takeReports(ctx, []parser.Report{r}, handedBy{who: map[bool]string{true: "zzmark person", false: "ops"}[strings.Contains(r.Asset.Name, secret)]})
		ok(t, err)
	}
	s.fresh()
	for name := range roles {
		people[name] = &person{t: t}
		form := url.Values{"username": {name}, "password": {testPassword}}.Encode()
		if w := people[name].send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form)); w.Code != http.StatusFound {
			t.Fatalf("%s cannot sign in: %d", name, w.Code)
		}
	}
	return s, people
}

// probe is one request.
type probe struct{ method, path, body string }

// probes are requests for every address: with things of the own team, with those of the other one, and with every filter
// that takes a text.
func probes() (out []probe) {
	ids := map[string][]string{"/hosts/": {"web-1@web-1", "zzmark-1@zzmark-1", "nothing", "image:registry.example.org%2Fweb:1", "image:registry.example.org%2Fzzmark:1"}, "/decisions/": {"d-all", "d-rule", "d-chosen", "d-zzmark-host", "nothing"}, "/tickets/": {"t-a", "t-zzmark", "nothing"},
		"/teams/": {"g-a", "g-zzmark", "none", "nothing"}, "/assets/": {"nothing"}, "/comments/": {"c-a", "c-zzmark", "nothing"}, "/checks/": {"p:1", "zz:2", "nothing"}, "/views/": {"nothing"}, "/connections/": {"nothing"}, "/tokens/": {"nothing"}, "/users/": {"rita"}}
	texts := map[string][]string{"q": {secret, "web"}, "group": {"web", "zzmark group"}, "team": {"g-a", "g-zzmark", "none"}, "pkg": {"openssl", "zzmark package"}, "host": {"web-1@web-1", "zzmark-1@zzmark-1", "nothing"}, "window": {"Sunday", "last Friday"}, "cve": {"CVE-1", "CVE-ZZMARK-3", "CVE-NONE"}, "update": {"openssl", "zzmark package"}, "policy": {"p", "zz"}, "scanner": {"trivy"}, "unfixed": {"zzmark package"}, "connection": {"x"}}
	for path, methods := range api {
		for method, e := range methods {
			if e.page || e.nothing || method != http.MethodGet || path == v1+"/openapi.json" {
				continue
			}
			paths := []string{path}
			if strings.Contains(path, "{cve}") {
				paths = nil
				for _, cve := range []string{"CVE-1", "CVE-ZZMARK-3", "CVE-ZZMARK-9", "CVE-NONE"} {
					paths = append(paths, strings.ReplaceAll(path, "{cve}", cve))
				}
			}
			for _, part := range []string{"{id}", "{key}", "{username}"} {
				var next []string
				for _, p := range paths {
					before, after, is := strings.Cut(p, part)
					if !is {
						next = append(next, p)
						continue
					}
					for kind, list := range ids {
						if strings.HasSuffix(before, kind) {
							for _, id := range list {
								next = append(next, before+id+after)
							}
						}
					}
				}
				paths = next
			}
			for _, p := range paths {
				needed := ""
				for _, x := range e.params {
					if x.needed {
						needed = x.name + "=openssl"
					}
				}
				out = append(out, probe{method, p + "?" + needed, ""})
				for _, x := range e.params {
					for _, v := range texts[x.name] {
						out = append(out, probe{method, p + "?" + x.name + "=" + url.QueryEscape(v), ""})
					}
					for _, v := range x.words {
						out = append(out, probe{method, p + "?" + x.name + "=" + v, ""})
					}
				}
			}
		}
	}
	decide := func(cve, scope, value string, hosts ...string) string {
		b, _ := json.Marshal(object{"cve": cve, "scope": scope, "value": value, "severity": "all", "state": "investigating", "owner": "g-a", "hosts": hosts})
		return string(b)
	}
	post := func(path, body string) { out = append(out, probe{"POST", v1 + path, body}) }
	for _, cve := range []string{"CVE-1", "CVE-ZZMARK-3", "CVE-NONE"} {
		post("/decisions/preview", decide(cve, "all", "*"))
		post("/decisions/preview", decide(cve, "group", "zzmark group"))
		post("/decisions/preview", decide(cve, "os", "ZZMARK OS 9"))
		post("/decisions/preview", decide(cve, "host", "zzmark-1@zzmark-1"))
		post("/decisions/preview", decide(cve, "selection", "Selected hosts", "web-1@web-1", "zzmark-1@zzmark-1"))
		post("/hosts/zzmark-1@zzmark-1/decisions/preview", `{"cves":["`+cve+`"],"state":"investigating","owner":"g-a","revision":3}`)
		post("/vulnerabilities/"+cve+"/tickets", `{"title":"x"}`)
	}
	for _, id := range []string{"d-zzmark-host", "d-zzmark-wait", "nothing"} {
		post("/decisions/"+id+"/approve", "{}")
		post("/decisions/"+id+"/undo", "{}")
		out = append(out, probe{"DELETE", v1 + "/decisions/" + id, `{"revision":3}`}, probe{"PATCH", v1 + "/decisions/" + id, `{"revision":3,"reason":"x"}`})
	}
	post("/plan/decisions/preview", `{"plan":"take=5","update":"openssl","owner":"g-a","revision":3}`)
	post("/decisions/unreported/preview", `{"list":"","owner":"g-a","revision":3}`)
	slices.SortFunc(out, func(a, b probe) int { return strings.Compare(a.method+a.path+a.body, b.method+b.path+b.body) })
	return slices.Compact(out)
}

// These differ between two installations: when each was read and asked, and IDs that are made up. All other times count.
var changing_ = regexp.MustCompile(`"(updated|checked|synced|next|again|started|lastSeen|since|timestamp|initial_release_date|current_release_date|Last seen|refreshSeconds)": ?("[^"]*"|[^,}]+)|\d{4}-\d\d-\d\dT[\d:.]+Z(,Exported)|[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f-]{21}|"fingerprint":"\w+"|"date": "[^"]*",\s*"number"`)

// route is the line of the table without what stands behind the question mark, and with the parts of the path as they are.
func (p probe) route() string { at, _, _ := strings.Cut(p.path, "?"); return p.method + " " + at }

// answers sends all of them as somebody. The answers have no times in them.
func answersFor(t *testing.T, s *Server, who *person) map[string]string {
	out := map[string]string{}
	for _, p := range probes() {
		s.limits.mu.Lock()
		clear(s.limits.from)
		s.limits.mu.Unlock()
		w := who.send(s, p.method, p.path, "application/json", []byte(p.body))
		head := fmt.Sprint(w.Code, " ")
		text := changing_.ReplaceAllString(w.Body.String(), "-")
		out[p.method+" "+p.path+" "+p.body] = head + text
	}
	return out
}

// Nothing with the mark of the other team is in any answer to a team reader, for own things, for things of the others and
// for made-up ones, and with every filter. The same requests of a reader show that the test can find it.
func TestTeamReaderFindsNothingOfOthers(t *testing.T) {
	s, by := twoTeams(t, true)
	for name, want := range map[string]bool{"rita": true, "tom": false, "nora": false} {
		found := map[string]bool{}
		for what, answer := range answersFor(t, s, by[name]) {
			text := strings.ToLower(answer)
			if strings.HasPrefix(text, "5") {
				t.Errorf("%s as %s: %.300s", what, name, answer)
			}
			// An error can repeat what was asked.
			if strings.Contains(text, secret) && (strings.HasPrefix(text, "200") || !strings.Contains(strings.ToLower(what), secret)) {
				at, _, _ := strings.Cut(what, "?")
				if found[at] = true; !want {
					t.Errorf("%s as %s: %.1000s", what, name, answer)
				}
			}
		}
		if want && len(found) < 40 {
			t.Errorf("a reader finds the others at %d addresses only, so this test looks at too little", len(found))
		}
	}
}

// The promise itself: every answer is the same as in an installation in which the other team never existed. This finds what
// has no name: numbers, orders, another code or another text of an error.
func TestAsIfOthersDidNotExist(t *testing.T) {
	one, by := twoTeams(t, true)
	two, twin := twoTeams(t, false)
	compare := func(when string) {
		t.Helper()
		a, b := answersFor(t, one, by["tom"]), answersFor(t, two, twin["tom"])
		opened, wrong := 0, 0
		for _, what := range slices.Sorted(maps.Keys(a)) {
			if strings.HasPrefix(a[what], "200") {
				opened++
			}
			if a[what] == b[what] {
				continue
			}
			k := 0
			for k < min(len(a[what]), len(b[what])) && a[what][k] == b[what][k] {
				k++
			}
			cut := func(text string) string { return text[max(0, k-150):min(len(text), k+150)] }
			if wrong++; wrong < 20 {
				t.Errorf("%s: %s\n   %q\n   %q", when, what, cut(a[what]), cut(b[what]))
			}
		}
		if opened < 100 {
			t.Errorf("%s: only %d of %d requests had an answer", when, opened, len(a))
		}
	}
	compare("at first")
	// Everything that is kept for some time is asked for by somebody who sees more, and then again.
	answersFor(t, one, by["root"])
	compare("after an administrator")
	// The other team works on.
	by["ana"].v1(one, "POST /vulnerabilities/CVE-1/comments", object{"text": "zzmark"}, 201)
	in := object{"cve": "CVE-1", "scope": "host", "value": "zzmark-2@zzmark-2", "severity": "all", "state": "investigating", "owner": "g-zzmark"}
	in["fingerprint"] = by["ana"].v1(one, "POST /decisions/preview", in, 200)["fingerprint"]
	by["ana"].v1(one, "POST /decisions", in, 201)
	compare("after a decision of the others")
	_, err := one.takeReports(t.Context(), []parser.Report{imageReport("registry.example.org/zzmark:2", "sha256:c", time.Now().Add(-time.Hour), "CVE-1", "CVE-8")}, handedBy{who: "ops"})
	ok(t, err)
	one.fresh()
	a, b := by["tom"].v1(one, "GET /vulnerabilities", nil, 200), twin["tom"].v1(two, "GET /vulnerabilities", nil, 200)
	equal(t, "after a report of the others", a, b)
}

// forTeamReaders is what each address gives a team reader. A new address fails here until somebody has thought about it: closed is
// the answer when there is any doubt.
var forTeamReaders = map[forTeam]string{
	inView: `GET /vulnerabilities, GET /vulnerabilities/{cve}, GET /vulnerabilities/{cve}/hosts, GET /hosts, GET /hosts/{id}, GET /packages, GET /checks, GET /checks/{key}, GET /other-results, GET /columns/other-results, GET /exports/other-results.csv, GET /exports/other-results.xlsx, GET /plan, GET /plan/hosts, GET /plan/commands, GET /decisions, GET /decisions/{id},
		GET /exports/vulnerabilities.csv, GET /exports/vulnerabilities.xlsx, GET /exports/hosts.csv, GET /exports/hosts.xlsx, GET /exports/packages.csv, GET /exports/packages.xlsx, GET /exports/checks.csv, GET /exports/checks.xlsx, GET /exports/decisions.csv, GET /exports/decisions.xlsx, GET /exports/plan.csv, GET /exports/plan.xlsx, GET /exports/openvex.json, GET /exports/csaf.json, GET /exports/cyclonedx.json,
		GET /exports/findings.csv, GET /exports/findings.xlsx, GET /columns/vulnerabilities, GET /columns/hosts, GET /columns/packages, GET /columns/checks, GET /columns/decisions`,
	sorted:  `GET /summary, GET /about, GET /sync, GET /hosts/{id}/installed, GET /teams, GET /teams/{id}, GET /exports/vulnerability-hosts.csv, GET /exports/vulnerability-hosts.xlsx, POST /vulnerabilities/{cve}/requests, GET /requests`,
	ownOnly: `GET /me, PUT /me/password, PUT /me/start-page, GET /me/appearance, PUT /me/appearance, GET /views, POST /views, GET /views/{id}, PATCH /views/{id}, DELETE /views/{id}`,
	general: `GET /openapi.json`,
	onOwn:   `POST /hosts/{id}/decisions/preview, POST /hosts/{id}/decisions, POST /decisions/preview, POST /decisions, POST /decisions/undo, PATCH /decisions/{id}, DELETE /decisions/{id}, POST /decisions/{id}/undo`,
	closed:  `GET /calendar.ics, POST /vulnerabilities/{cve}/ratings, DELETE /vulnerabilities/{cve}/ratings/{id}, POST /vex, POST /sync, GET /exports/findings-to-accept.csv, GET /exports/findings-to-accept.xlsx, GET /exports/decision-set.csv, GET /exports/decision-set.xlsx, POST /requests/{id}/answer, GET /decision-sets, POST /decision-sets, POST /decision-sets/preview, GET /decision-sets/{id}, DELETE /decision-sets/{id}, POST /decision-sets/{id}/approve, POST /decision-sets/{id}/undo, GET /ticket-systems, POST /ticket-systems, POST /ticket-systems/check, GET /ticket-systems/{id}, PATCH /ticket-systems/{id}, DELETE /ticket-systems/{id}, POST /ticket-systems/{id}/check, POST /plan/tickets, PUT /vulnerabilities/{cve}/taken, DELETE /vulnerabilities/{cve}/taken, GET /vulnerabilities/{cve}/hosts/{id}, GET /vulnerabilities/{cve}/details, GET /vulnerabilities/{cve}/changes, GET /vulnerabilities/{cve}/comments, POST /vulnerabilities/{cve}/comments, GET /vulnerabilities/{cve}/comments/{id}, DELETE /vulnerabilities/{cve}/comments/{id}, GET /vulnerabilities/{cve}/tickets, POST /vulnerabilities/{cve}/tickets, GET /tickets, GET /tickets/{id}, GET /hosts/{id}/changes, GET /hosts/{id}/report-changes, GET /checks/unread, GET /checks/accepted, PUT /checks/{key}/accepted, DELETE /checks/{key}/accepted, POST /plan/decisions/preview, POST /plan/decisions, POST /decisions/unreported/preview, POST /decisions/unreported, POST /decisions/approve, POST /decisions/{id}/approve, GET /scanners, POST /reports, GET /assets, DELETE /assets, GET /assets/{id}, DELETE /assets/{id}, PUT /assets/{id}/host, DELETE /assets/{id}/host, GET /connections, POST /connections, POST /connections/check, GET /connections/{id}, PATCH /connections/{id}, DELETE /connections/{id}, POST /connections/{id}/check, POST /connections/{id}/confirm, POST /connections/{id}/fetch, GET /remediation, GET /remediation/changes, GET /comparison, GET /tokens, POST /tokens, GET /tokens/{id}, DELETE /tokens/{id}, GET /users, POST /users, GET /users/{username}, PATCH /users/{username}, DELETE /users/{username}, POST /users/{username}/password, GET /settings, PATCH /settings, GET /settings/teams, POST /settings/teams/check, POST /settings/test-message, PUT /settings/logo, DELETE /settings/logo, PUT /exploit-data, DELETE /demo/copy, GET /exports/tickets.csv, GET /exports/tickets.xlsx, GET /exports/remediation.csv, GET /exports/remediation.xlsx, GET /exports/comparison.csv, GET /exports/comparison.xlsx, GET /exports/comparison.pdf, GET /exports/evidence.zip, GET /exports/audit-trail.csv, GET /exports/audit-trail.xlsx, GET /columns/tickets, GET /columns/assets, GET /columns/remediation`,
}

// teamReaderWords is forTeamReaders by address.
func teamReaderWords() map[string]forTeam {
	want := map[string]forTeam{}
	for word, list := range forTeamReaders {
		for at := range strings.SplitSeq(list, ",") {
			method, path, _ := strings.Cut(strings.TrimSpace(at), " ")
			want[method+" "+v1+path] = word
		}
	}
	return want
}

func TestEachAddressSaysWhatTeamReadersGet(t *testing.T) {
	want := teamReaderWords()
	s, by := twoTeams(t, true)
	own := strings.NewReplacer("{cve}", "CVE-1", "{id}", "web-1@web-1", "{key}", "p:1", "{username}", "tom")
	foreign := strings.NewReplacer("{cve}", "CVE-ZZMARK-3", "{id}", "zzmark-1@zzmark-1", "{key}", "zz:2", "{username}", "root")
	madeUp := strings.NewReplacer("{cve}", "CVE-NONE", "{id}", "nothing", "{key}", "nothing", "{username}", "nobody")
	for path, methods := range api {
		for method, e := range methods {
			if e.page || e.nothing {
				continue
			}
			word, ok := want[e.at]
			delete(want, e.at)
			if !ok || e.team != word || word == unsaid {
				t.Errorf("%s: the table says %d and this test %d. Say in both what somebody gets who sees only the hosts of some teams", e.at, e.team, word)
			}
			if e.team.open() {
				continue
			}
			refused := denied
			if e.calendar {
				refused = 401 // no session gets it, only the token of a calendar
			}
			answers := map[string]bool{}
			for _, at := range []string{own.Replace(path), foreign.Replace(path), madeUp.Replace(path), own.Replace(path) + "?q=zzmark"} {
				w := by["tom"].send(s, method, at, "application/json", []byte("{}"))
				if answers[w.Body.String()] = true; w.Code != refused {
					t.Errorf("%s %s: %d", method, at, w.Code)
				}
			}
			if len(answers) != 1 {
				t.Errorf("%s: %d different answers", e.at, len(answers))
			}
		}
	}
	for at := range want {
		t.Errorf("%s is not in the table", at)
	}
	// One that says nothing is closed.
	e := api[v1+"/hosts"][http.MethodGet]
	defer func(was forTeam) { e.team = was }(e.team)
	e.team = unsaid
	by["tom"].v1(s, "GET /hosts", nil, 403)
	by["rita"].v1(s, "GET /hosts", nil, 200)
}

// What comes "from the view" must not touch anything that is about all hosts. This reads the source of these answers and of
// the methods of Server that they use.
func TestViewsUseTheirStateOnly(t *testing.T) {
	methods, functions := map[string]*ast.FuncDecl{}, map[string]*ast.FuncDecl{}
	files, err := filepath.Glob("*.go")
	ok(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parse.ParseFile(tokens.NewFileSet(), name, nil, 0)
		ok(t, err)
		for _, d := range f.Decls {
			if f, is := d.(*ast.FuncDecl); is && f.Recv == nil {
				functions[f.Name.Name] = f
			} else if is && strings.Contains(fmt.Sprint(f.Recv.List[0].Type), "Server") {
				methods[f.Name.Name] = f
			}
		}
	}
	fine := map[string]bool{"vex": true, "cfg": true}
	// These look after themselves: syncHolders and doublesIn do nothing for a team reader, proveEmpty asks the database only
	// about hosts that are in the view, and inWazuh gives only the address of a server that knows a host of the view.
	careful := map[string]bool{"syncHolders": true, "doublesIn": true, "proveEmpty": true, "inWazuh": true}
	var look func(f *ast.FuncDecl, seen map[string]bool) []string
	look = func(f *ast.FuncDecl, seen map[string]bool) (out []string) {
		if seen[f.Name.Name] {
			return nil
		}
		seen[f.Name.Name] = true
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				of, is := x.X.(*ast.Ident)
				if !is || of.Name != "s" {
					return true
				}
				if careful[x.Sel.Name] {
					return true
				}
				if m := methods[x.Sel.Name]; m != nil {
					out = append(out, look(m, seen)...)
				} else if !fine[x.Sel.Name] {
					out = append(out, f.Name.Name+" uses s."+x.Sel.Name)
				}
			case *ast.CallExpr:
				if of, is := x.Fun.(*ast.Ident); is && functions[of.Name] != nil {
					out = append(out, look(functions[of.Name], seen)...)
				}
			}
			return true
		})
		return out
	}
	n := 0
	for _, list := range api {
		for _, e := range list {
			if e.team != inView {
				continue
			}
			n++
			name := runtime.FuncForPC(reflect.ValueOf(e.does).Pointer()).Name() // such as .../server.(*Server).hosts, or server.exportView.func1
			_, name, _ = strings.Cut(name, "/server.")
			name = strings.TrimPrefix(name, "(*Server).")
			name, _, _ = strings.Cut(name, ".")
			f := methods[name]
			if f == nil {
				f = functions[name]
			}
			if f == nil {
				t.Errorf("%s: the source of %q was not found", e.at, name)
				continue
			}
			for _, problem := range look(f, map[string]bool{}) {
				t.Errorf("%s: %s. That is about all hosts, so the address cannot be inView", e.at, problem)
			}
		}
	}
	if n < 15 {
		t.Errorf("only %d addresses", n)
	}
	if len(look(methods["remediated"], map[string]bool{})) == 0 || len(look(methods["fileOf"], map[string]bool{})) == 0 {
		t.Error("this test finds nothing where there is something")
	}
}

// Only one function gives a call its state.
func TestOnePlaceSetsTheState(t *testing.T) {
	files, err := filepath.Glob("*.go")
	ok(t, err)
	for _, name := range files {
		text, err := os.ReadFile(name)
		ok(t, err)
		if n := strings.Count(string(text), "c.state = "); name != "team_readers.go" && !strings.HasSuffix(name, "_test.go") && n > 0 {
			t.Errorf("%s sets the state of a call: use stateFor", name)
		}
	}
}

// names are those of the hosts that somebody sees.
func (p *person) names(s *Server) string {
	p.t.Helper()
	var out []string
	for _, h := range p.v1(s, "GET /hosts?limit=500", nil, 200)["items"].([]any) {
		out = append(out, h.(map[string]any)["name"].(string))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

const (
	ofA     = "registry.example.org/web:1 web-1 web-2 web-3"
	ofOther = "registry.example.org/zzmark:1 zzmark-1 zzmark-2 zzmark-db"
)

// Whatever changes counts from the next request, also for somebody who is signed in.
func TestTeamReaderAndChanges(t *testing.T) {
	s, by := twoTeams(t, true)
	tom, root := by["tom"], by["root"]
	equal(t, "at first", tom.names(s), ofA)
	equal(t, "without a team", by["nora"].names(s), "")
	equal(t, "a reader", len(strings.Fields(by["rita"].names(s))), 8)
	for _, x := range s.parts.all {
		if slices.Contains(x.state.Inv.Scanners, "Greenbone") || !slices.Contains(s.fresh().Inv.Scanners, "Greenbone") {
			t.Errorf("scanners: %q", x.state.Inv.Scanners)
		}
	}
	set := func(values object) {
		t.Helper()
		root.v1(s, "PATCH /settings", object{"values": values, "revision": root.v1(s, "GET /settings", nil, 200)["revision"]}, 200)
	}

	// A host gets another team, and comes back.
	set(object{"hostOwners": []object{{"match": "web-1", "team": "g-zzmark"}, {"match": "*web*", "team": "g-a"}, {"match": "*zzmark*", "team": "g-zzmark"}}})
	equal(t, "one host less", tom.names(s), "registry.example.org/web:1 web-2 web-3")
	tom.v1(s, "GET /hosts/web-1@web-1", nil, 404)
	equal(t, "its installed programs", tom.v1(s, "GET /hosts/web-1@web-1/installed", nil, 200)["installed"], map[string]any{})
	set(object{"hostOwners": nil})
	equal(t, "and back", tom.names(s), ofA)

	// Another team, two of them, and none.
	groups := func(list ...string) {
		root.v1(s, "PATCH /users/tom", object{"groups": append([]string{}, list...)}, 200)
	}
	groups("g-zzmark")
	equal(t, "the other team", tom.names(s), ofOther)
	groups("g-zzmark", "g-a")
	equal(t, "both", tom.names(s), strings.Join(slices.Sorted(strings.FieldsSeq(ofA+" "+ofOther)), " "))
	one := tom.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any)
	equal(t, "each host once", len(one), 7)
	groups()
	equal(t, "no team", tom.names(s), "")
	if why := fmt.Sprint(tom.v1(s, "GET /summary", nil, 200)["noTeams"]); !strings.Contains(why, "you are in no team") {
		t.Error(why)
	}
	groups("g-a")

	// The team itself is gone.
	set(object{"owners": object{"g-a": "Team A", "g-b": "Team B", "g-zzmark": "Team zzmark"}, "hostOwners": []object{{"match": "web-3", "team": "g-b"}, {"match": "*web*", "team": "g-a"}, {"match": "*zzmark*", "team": "g-zzmark"}}})
	groups("g-b")
	equal(t, "a new team", tom.names(s), "web-3")
	set(object{"hostOwners": nil})
	set(object{"owners": nil})
	equal(t, "without the team", tom.names(s), "")
	groups("g-a")

	// Another role.
	root.v1(s, "PATCH /users/tom", object{"role": "reader"}, 200)
	equal(t, "as a reader", len(strings.Fields(tom.names(s))), 8)
	root.v1(s, "PATCH /users/tom", object{"role": auth.TeamReader}, 200)
	equal(t, "as before", tom.names(s), ofA)
	root.v1(s, "PATCH /users/tom", object{"disabled": true}, 200)
	tom.v1(s, "GET /hosts", nil, 401)
	equal(t, "shown as disabled", root.v1(s, "GET /users/tom", nil, 200)["disabled"], true)
	root.v1(s, "PATCH /users/tom", object{"disabled": false}, 200)
	equal(t, "shown as enabled", root.v1(s, "GET /users/tom", nil, 200)["disabled"], false)
}

// The rights are those of a request, also while its body is still on the way.
func TestTeamReaderCannotChangeOrHandOn(t *testing.T) {
	s, by := twoTeams(t, true)
	tom := by["tom"]
	tom.v1(s, "POST /tokens", object{"name": "x", "days": 1}, 403)
	tom.v1(s, "POST /decisions", object{"cve": "CVE-1"}, 403)
	equal(t, "a report", tom.send(s, "POST", v1+"/reports?group=web", "application/octet-stream", []byte("{}")).Code, 403)
	// A saved view keeps what was typed, and shows nothing of others.
	id := tom.v1(s, "POST /views", object{"name": "all", "path": "/hosts?team=g-zzmark"}, 201)["id"].(string)
	equal(t, "views of somebody else", len(by["nora"].v1(s, "GET /views", nil, 200)["items"].([]any)), 0)
	by["nora"].v1(s, "GET /views/"+id, nil, 404)
	equal(t, "the hosts of that view", tom.v1(s, "GET /hosts?team=g-zzmark", nil, 200)["total"], 0)

	// No token is one of a team reader: one that an administrator made ends when that account gets the role.
	secret := by["root"].v1(s, "POST /tokens", object{"name": "script", "days": 1}, 201)["token"].(string)
	script := &person{t: t, bearer: secret}
	script.v1(s, "GET /hosts", nil, 200)
	ok(t, s.db.SaveUser(t.Context(), store.User{Username: "root2", Name: "root2", Role: "admin", Groups: []string{}, Hash: "x", Changed: "x"}))
	_, err := s.db.ChangeUser(t.Context(), "root", func(u *store.User) bool { u.Role = auth.TeamReader; return true })
	ok(t, err)
	script.v1(s, "GET /hosts", nil, 401)
	by["root"].v1(s, "GET /settings", nil, 403)
	by["root"].v1(s, "GET /users", nil, 403)
}

// Nothing keeps an answer: neither the browser nor a proxy could give it to somebody else.
func TestTeamReaderAnswersAreNotKept(t *testing.T) {
	s, by := twoTeams(t, true)
	for _, at := range []string{"/summary", "/hosts", "/vulnerabilities/CVE-1", "/exports/hosts.csv", "/exports/openvex.json"} {
		w := by["tom"].send(s, "GET", v1+at, "", nil)
		if h := w.Header(); w.Code != 200 || h.Get("Cache-Control") != "no-store" || h.Get("ETag") != "" || h.Get("Last-Modified") != "" {
			t.Errorf("%s: %d %v", at, w.Code, h)
		}
	}
	// Metrics have no names of teams, and are on a port of their own.
	w := httptest.NewRecorder()
	s.serveMetrics(w, httptest.NewRequest("GET", "/metrics", nil))
	if strings.Contains(w.Body.String(), "g-a") || strings.Contains(w.Body.String(), "Team A") {
		t.Error("the metrics name a team")
	}
	if w := by["tom"].send(s, "GET", "/metrics", "", nil); w.Code != 404 {
		t.Errorf("metrics for a team reader: %d", w.Code)
	}
}

// No more than some states are kept, the oldest goes, and nothing keeps an inventory that was replaced.
func TestFewTeamStatesAreKept(t *testing.T) {
	s, _ := twoTeams(t, true)
	whole := s.fresh()
	made := map[int]*state{}
	for i := range mostParts + 3 {
		x, err := s.parts.of(t.Context(), s, whole, []string{"g-a", fmt.Sprint("g-", i)})
		ok(t, err)
		made[i] = x
		time.Sleep(2 * time.Millisecond) // the clock of some systems is coarse, and the oldest has to be one
		if again, err := s.parts.of(t.Context(), s, whole, []string{fmt.Sprint("g-", i), "g-a", "g-a"}); err != nil || again != x {
			t.Errorf("%d: made twice, %v", i, err)
		}
	}
	equal(t, "kept", len(s.parts.all), mostParts)
	if x, _ := s.parts.of(t.Context(), s, whole, []string{"g-a", "g-0"}); x == made[0] {
		t.Error("the oldest is still there")
	}
	for _, x := range s.parts.all {
		x.bytes = mostPartBytes/2 + 1
	}
	_, err := s.parts.of(t.Context(), s, whole, []string{"g-a", "g-x"})
	ok(t, err)
	equal(t, "large ones", len(s.parts.all), 2)
	// Only a decision is new: the part of the inventory stays.
	key := "g-a\x00g-x"
	inv := s.parts.all[key].state.Inv
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "new", CVE: "CVE-1", Scope: "host", Value: "web-1@web-1", State: "Investigating", MaxSeverity: "Critical", Actor: "x", At: stamp(), Hosts: []string{"web-1@web-1"}}}, len(s.db.Events()), ""))
	next, err := s.parts.of(t.Context(), s, s.fresh(), []string{"g-a", "g-x"})
	ok(t, err)
	if next.Inv != inv || next.Decision("new", &app.User{}) == nil {
		t.Error("the inventory was cut again, or the decision is missing")
	}
	for _, x := range s.parts.all {
		x.used = time.Now().Add(-partUnused)
	}
	s.parts.drop()
	equal(t, "after ten minutes", len(s.parts.all), 0)
}

// When the part cannot be made there is no answer, and never that for everybody.
func TestNoStateNoAnswer(t *testing.T) {
	s, by := twoTeams(t, true)
	events := slices.Clone(s.db.Events())
	for i := range events[:len(events)-1] {
		events[i].CVE = "CVE-NONE" // now the decisions that count are not in the history
	}
	s.fresh().World.Events = triage.HistoryOf(events)
	w := by["tom"].send(s, "GET", v1+"/vulnerabilities", "", nil)
	if w.Code != 503 || strings.Contains(w.Body.String(), "CVE-") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Several people of several teams at once, while decisions are saved.
func TestTeamReadersAtOnce(t *testing.T) {
	s, by := twoTeams(t, true)
	ok(t, s.db.SaveUser(t.Context(), store.User{Username: "nora", Name: "nora", Role: auth.TeamReader, Groups: []string{"g-zzmark"}, Hash: "x", Changed: "x"}))
	var all sync.WaitGroup
	for _, x := range []struct{ who, hosts string }{{"tom", ofA}, {"nora", ofOther}} {
		for range 4 {
			all.Go(func() {
				p := &person{t: t, cookie: by[x.who].cookie}
				for range 15 {
					if got := p.names(s); got != x.hosts {
						t.Errorf("%s sees %s", x.who, got)
					}
				}
			})
		}
	}
	for i := range 10 {
		id := fmt.Sprint("during-", i)
		ok(t, s.db.Append(t.Context(), []triage.Event{{ID: id, CVE: "CVE-1", Scope: "host", Value: "web-1@web-1", State: "Investigating", MaxSeverity: "Critical", Actor: "x", At: stamp(), Hosts: []string{"web-1@web-1"}}}, len(s.db.Events()), ""))
	}
	all.Wait()
}

// The pages for administrators say which rule gives a host its team.
func TestWhichRuleGivesATeam(t *testing.T) {
	s, by := twoTeams(t, true)
	got := by["root"].v1(s, "GET /settings/teams", nil, 200)
	equal(t, "teams", got["teams"], []any{map[string]any{"id": "g-a", "name": "Team A", "hosts": 4.0}, map[string]any{"id": "g-zzmark", "name": "Team zzmark", "hosts": 4.0}})
	var rules []string
	for _, r := range got["rules"].([]any) {
		m := r.(map[string]any)
		rules = append(rules, fmt.Sprint(m["match"], ":", m["hosts"], "+", m["also"]))
	}
	equal(t, "rules", rules, []string{"web:3+0", "web*:0+3", "*web:*:1+0", "*zzmark*:4+0"})
	equal(t, "without", got["without"], 0)
	for _, name := range []string{"tom", "rita", "ana"} {
		by[name].v1(s, "GET /settings/teams", nil, 403)
	}
	// Those who write a note hear who can read it, when somebody can.
	equal(t, "while notes are hidden", by["ana"].v1(s, "GET /summary", nil, 200)["teamReaders"], nil)
	by["root"].v1(s, "PATCH /settings", object{"values": object{"teamReaderNotes": "shown"}, "revision": 0}, 200)
	equal(t, "for an analyst", by["ana"].v1(s, "GET /summary", nil, 200)["teamReaders"], true)
	equal(t, "for a reader", by["rita"].v1(s, "GET /summary", nil, 200)["teamReaders"], nil)
}

// In the demo this role is only something to look at: nobody signs in with it, so no page warns that such people read along.
func TestNoTeamReadersInTheDemo(t *testing.T) {
	s := openPublic(t)
	p := newTourist(t, s, "192.0.2.1")
	r := p.request(http.MethodGet, v1+"/summary", nil)
	w := p.send(r)
	if w.Code != 200 || strings.Contains(w.Body.String(), "teamReader") {
		t.Errorf("%d %.300s", w.Code, w.Body)
	}
}
