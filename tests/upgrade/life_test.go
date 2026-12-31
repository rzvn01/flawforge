package upgrade

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// machines are the hosts of Wazuh: three web servers, two databases, one workstation.
var machines = []struct{ id, name, os string }{
	{"001", "web-1", "Ubuntu 22.04"}, {"002", "web-2", "Ubuntu 22.04"}, {"003", "web-3", "Ubuntu 22.04"}, {"004", "db-1", "Ubuntu 22.04"}, {"005", "db-2", "Ubuntu 22.04"}, {"006", "pc-1", "Windows 11"},
}

func hostID(n int) string { return machines[n].id + "@" + machines[n].name }

func cve(n int) string { return fmt.Sprint("CVE-2026-", 1000+n) }

func (s *site) record(n, host int) wazuhtest.Record {
	levels := []string{"Critical", "High", "Medium", "Low"}
	m := machines[host]
	return wazuhtest.Record{Agent: m.id, Name: m.name, OS: m.os, Package: fmt.Sprint("program-", n), CVE: cve(n), Severity: levels[n%4], Score: []float64{9.8, 8.1, 5.5, 2.5}[n%4], Detected: time.Now().AddDate(0, 0, -n)}
}

// find has Wazuh report a CVE on a host, and install the program.
func (s *site) find(n, host int) {
	r := s.record(n, host)
	s.wazuh.SetProgram(r.Agent, r.Package, "1")
	s.wazuh.Write(r, false)
}

// patch installs a version without the flaw; Wazuh reports nothing any more.
func (s *site) patch(n, host int) {
	r := s.record(n, host)
	s.wazuh.SetProgram(r.Agent, r.Package, "9")
	s.wazuh.Delete(r.Key(), false)
}

// lose has Wazuh forget a finding although the program is as it was.
func (s *site) lose(n, host int) {
	r := s.record(n, host)
	s.wazuh.Delete(r.Key(), false)
}

const mostCVEs = 30

// Two CVEs are in two programs each. The first program of one gets patched, and both of the other.
const half, both2 = 28, 29

// other is the record of the second program.
func (s *site) other(n, host int) wazuhtest.Record {
	r := s.record(n, host)
	r.Package = "second-" + r.Package
	return r
}

// goesOn is what happens in Wazuh while a version runs, for the k-th time. It returns the findings that are really fixed;
// all others have to stay, with their first day.
func (s *site) goesOn(version string, k int) []string {
	host := k%3 + 1
	for h := range machines { // Wazuh writes its records anew, as if it had found them today
		if (1+k+h)%5 != 0 {
			r := s.record(1+k, h)
			r.Detected = time.Now()
			s.wazuh.Write(r, false)
		}
	}
	s.wazuh.SetProgram(machines[0].id, fmt.Sprint("program-", 31+k), "1")
	s.wazuh.Write(s.record(31+k, 0), false) // new
	if s.rounds && !quick(version) {
		return nil // a round believes that something is gone only after minutes
	}
	s.patch(5, host)
	s.lose(10, host)
	s.patch(half, host)
	s.patch(both2, host)
	r := s.other(both2, host)
	s.wazuh.SetProgram(r.Agent, r.Package, "9")
	s.wazuh.Delete(r.Key(), false)
	return []string{cve(5) + " " + hostID(host), cve(both2) + " " + hostID(host)}
}

// fill has every CVE on every host, but for some.
func (s *site) fill() {
	for h, m := range machines {
		s.agent(wazuhtest.Agent{ID: m.id, Name: m.name, OS: m.os, Status: "active"})
		for n := 1; n <= mostCVEs; n++ {
			if (n+h)%5 != 0 || n > 25 {
				s.find(n, h)
			}
			if n == half || n == both2 {
				r := s.other(n, h)
				s.wazuh.SetProgram(r.Agent, r.Package, "1")
				s.wazuh.Write(r, false)
			}
		}
	}
}

// age makes the last read, and what waits for a second look, two days older. The version that runs then reads Wazuh again.
func (s *site) age() {
	s.ageReads()
	s.ageLengths()
	// "away" is since when a program is not in the list any more. The last look stays, as if somebody had looked all the time.
	_, err := s.db.Exec(s.t.Context(), "UPDATE triage_pending SET payload = jsonb_set(payload::jsonb, '{away}', to_jsonb((payload::jsonb->>'away')::bigint - 172800))::text WHERE payload::jsonb ? 'away'")
	ok(s.t, err)
}

func (s *site) ageReads() {
	s.t.Helper()
	for _, what := range []string{"UPDATE triage_cache SET created = created - interval '2 days'", "UPDATE triage_cache SET checked = checked - interval '2 days'", "DELETE FROM triage_refresh",
		`UPDATE triage_pending SET since = to_char((since::timestamptz - interval '2 days') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')`,
		`UPDATE triage_blobs SET created = to_char((created::timestamptz - interval '2 days') AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') WHERE name LIKE 'fixes:%' AND created IS NOT NULL`} {
		if _, err := s.db.Exec(s.t.Context(), what); err != nil && !strings.Contains(err.Error(), "does not exist") {
			s.t.Fatal(err)
		}
	}
}

// nextDay starts a version, has it read Wazuh as if two days had passed, and waits until that is over.
func (s *site) nextDay(version string, more ...string) *program {
	s.t.Helper()
	p := s.start(version, more...)
	s.age()
	return s.waitsForRead(p)
}

func (s *site) waitsForRead(p *program) *program {
	s.t.Helper()
	for range 1500 {
		var new bool
		if err := s.db.QueryRow(s.t.Context(), "SELECT GREATEST((to_jsonb(c)->>'checked')::timestamptz, created) > now() - interval '1 hour' FROM triage_cache c").Scan(&new); err == nil && new {
			time.Sleep(time.Second) // it records what changed after it has stored what it read
			return p
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatalf("%s does not read Wazuh:\n%s", p.version, p.said())
	return nil
}

// firstRead starts a version on an empty database and waits until it has stored what it read. It can be ready before.
func (s *site) firstRead(version string) *program {
	s.t.Helper()
	p := s.start(version)
	for range 1500 {
		var n int
		if err := s.db.QueryRow(s.t.Context(), "SELECT count(*) FROM triage_cache").Scan(&n); err == nil && n > 0 {
			time.Sleep(time.Second)
			return p
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatalf("%s does not read Wazuh for the first time:\n%s", version, p.said())
	return nil
}

// staff are the people of the installation.
type staff struct {
	ada, bob, rita *person // administrator, analyst, reader
	script         *person // an API token
	secrets        []string
}

// decide saves a decision about a CVE and returns its ID.
func (u *person) decide(p *program, in object) string {
	u.t.Helper()
	if in["severity"] == nil {
		in["severity"] = "all"
	}
	if in["owner"] == nil {
		in["owner"] = "g-ot"
	}
	in["fingerprint"] = u.call(p, "POST", "/api/v1/decisions/preview", in)["fingerprint"]
	return u.call(p, "POST", "/api/v1/decisions", in)["id"].(string)
}

func status(u *person, p *program, path string) int {
	n, _ := u.do(p, "GET", path, "", nil)
	return n
}

func (u *person) revision(p *program) any {
	return u.call(p, "GET", "/api/v1/summary", nil)["revision"]
}

func inDays(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }

// file is a report of a scanner from the tests of its reader.
func file(s *site, name string) []byte {
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "report", "testdata", name))
	ok(s.t, err)
	return data
}

// people does what people do in an installation, with one version.
func (s *site) people(p *program) *staff {
	t := s.t
	t.Helper()
	all := &staff{ada: &person{t: t, name: "ada"}, bob: &person{t: t, name: "bob"}, rita: &person{t: t, name: "rita"}}
	ada, bob := all.ada, all.bob
	if !s.demo {
		ada.signIn(p, firstPassword)
		ada.call(p, "PUT", "/api/v1/me/password", object{"current": firstPassword, "next": laterPassword})
		ada.cookie = ""
		ada.signIn(p, laterPassword)
		for _, x := range []struct {
			*person
			role string
		}{{bob, "analyst"}, {all.rita, "reader"}, {&person{t: t, name: "gone"}, "analyst"}} {
			in := object{"username": x.name, "name": "Person " + x.name, "role": x.role, "groups": []string{"g-ot"}}
			first := ada.call(p, "POST", "/api/v1/users", in)["password"].(string)
			if x.name == "gone" {
				ada.call(p, "PATCH", "/api/v1/users/gone", object{"disabled": true})
				continue
			}
			x.signIn(p, first)
			x.call(p, "PUT", "/api/v1/me/password", object{"current": first, "next": laterPassword})
			x.cookie = ""
			x.signIn(p, laterPassword)
		}
	} else {
		bob, all.bob, all.rita = ada, ada, ada
	}
	all.settings(p, object{"notice": "Patch day is Tuesday", "sla": object{"days": object{"Critical": 5, "High": 20, "Medium": 60, "Low": 120, "Unknown": 60}, "kev": 3, "criticalShare": 50}})
	all.settings(p, object{"hostContext": []object{{"match": "db-*", "critical": true, "window": "2nd Sunday"}}})
	if !s.demo {
		s.decisions(p, all)
		list := object{"title": "x", "catalogVersion": time.Now().UTC().Format("2006.01.02"), "dateReleased": time.Now().UTC().Format(time.RFC3339), "count": 1, "vulnerabilities": []object{{"cveID": cve(20), "dateAdded": inDays(-3), "dueDate": inDays(18), "vulnerabilityName": "Made up", "knownRansomwareCampaignUse": "Known"}}}
		data, _ := json.Marshal(list)
		if n, got := ada.do(p, "PUT", "/api/v1/exploit-data", "application/octet-stream", data); n/100 != 2 {
			t.Fatalf("%s: the list of exploited CVEs: %d %s", p.version, n, got)
		}
	}
	about := cve(1)
	if s.demo {
		about = "CVE-2021-44228"
	}
	for i, who := range []*person{ada, bob, bob} {
		all.comment(p, who, about, fmt.Sprint("Comment ", i, " with “quotes” and ünicode"))
	}
	for i, page := range []string{"Vulnerabilities", "Hosts"} {
		bob.call(p, "POST", "/api/v1/views", object{"name": "View " + page, "path": map[string]string{"Hosts": "/hosts?q=web", "Vulnerabilities": "/vulnerabilities?severity=critical"}[page], "start": i == 1})
	}
	if s.demo {
		return all
	}
	token := all.token(p, "script", "")
	all.script = &person{t: t, name: "a script", bearer: token}
	all.secrets = append(all.secrets, token)
	if n := status(all.script, p, "/api/v1/summary"); n != 200 {
		t.Fatalf("%s: the new token answers %d", p.version, n)
	}
	// Reports of other scanners, and connections to them.
	for _, name := range []string{"trivy-image.json", "greenbone.xml", "grype-image.json"} {
		if n, got := bob.do(p, "POST", "/api/v1/reports", "application/octet-stream", file(s, name)); n/100 != 2 {
			t.Fatalf("%s: %s: %d %s", p.version, name, n, got)
		}
	}
	for i, kind := range []string{"harbor", "dependency-track"} {
		in := object{"kind": kind, "values": object{"name": "Source " + kind, "address": fmt.Sprintf("https://%s.example.org", kind), "paused": true}, "password": "secret-of-" + kind}
		if i == 0 {
			in["values"].(object)["username"] = "robot"
		}
		if n, got := ada.do(p, "POST", "/api/v1/connections", "application/json", mustJSON(in)); n/100 != 2 {
			t.Fatalf("%s: a connection to %s: %d %s", p.version, kind, n, got)
		}
		all.secrets = append(all.secrets, in["password"].(string))
	}
	return all
}

func mustJSON(v any) []byte { data, _ := json.Marshal(v); return data }

func (all *staff) token(p *program, name, kind string) string {
	all.ada.t.Helper()
	in := object{"name": name, "days": 90}
	if kind != "" {
		in["kind"] = kind
	}
	return all.ada.call(p, "POST", "/api/v1/tokens", in)["token"].(string)
}

func (all *staff) comment(p *program, who *person, about, text string) {
	who.t.Helper()
	who.call(p, "POST", "/api/v1/vulnerabilities/"+about+"/comments", object{"text": text})
}

func (all *staff) settings(p *program, values object) {
	all.ada.t.Helper()
	all.ada.call(p, "PATCH", "/api/v1/settings", object{"revision": all.ada.call(p, "GET", "/api/v1/settings", nil)["revision"], "values": values})
}

// decisions makes one of every kind.
func (s *site) decisions(p *program, all *staff) {
	s.t.Helper()
	ada, bob := all.ada, all.bob
	const everything = "all"
	type terms = object
	make := func(who *person, n int, scope, value, state string, more object) string {
		s.t.Helper()
		in := terms{"cve": cve(n), "scope": scope, "value": value, "state": state, "reason": fmt.Sprintf("Decision about %s: %s", cve(n), state)}
		for k, v := range more {
			in[k] = v
		}
		return who.decide(p, in)
	}
	make(ada, 1, everything, "*", "investigating", nil)
	make(bob, 2, everything, "*", "remediation-required", object{"owner": "g-web"})
	make(ada, 3, everything, "*", "risk-accepted", object{"expires": inDays(40)})
	make(bob, 4, "group", "Linux", "not-affected", object{"justification": "vulnerable_code_not_present"})
	make(bob, 6, "host", hostID(0), "false-positive", nil)
	make(bob, 7, "selection", "Selected hosts", "risk-accepted", object{"expires": inDays(20), "hosts": []string{hostID(0), hostID(1)}})
	make(ada, 8, everything, "*", "not-affected", object{"future": true, "justification": "component_not_present"}) // a rule
	make(ada, 9, "os", "Ubuntu 22.04", "duplicate", nil)
	make(bob, 11, everything, "*", "fixed", nil)
	edited := make(bob, 12, everything, "*", "risk-accepted", object{"expires": inDays(10)})
	revoked := make(ada, 13, everything, "*", "false-positive", nil)
	bob.call(p, "PATCH", "/api/v1/decisions/"+edited, object{"revision": bob.revision(p), "reason": "Edited later", "expires": inDays(15)})
	ada.call(p, "DELETE", "/api/v1/decisions/"+revoked, object{"revision": ada.revision(p), "reason": "It was wrong"})
	bob.call(p, "POST", "/api/v1/hosts/"+hostID(1)+"/decisions", object{"cves": []string{cve(15), cve(16)}, "state": "duplicate", "owner": "g-ot", "reason": "Several at once", "revision": bob.revision(p)})
	// With a second person: one waits, one is approved, one is rejected.
	all.settings(p, object{"approval": "analyst"})
	make(bob, 17, everything, "*", "risk-accepted", object{"expires": inDays(30)})
	approved := make(bob, 18, everything, "*", "false-positive", nil)
	rejected := make(bob, 19, everything, "*", "not-affected", object{"justification": "component_not_present"})
	ada.call(p, "POST", "/api/v1/decisions/approve", object{"ids": []string{approved}})
	ada.call(p, "DELETE", "/api/v1/decisions/"+rejected, object{"revision": ada.revision(p), "reason": "No"})
}

// madeBy lets a version live through some days: people work, programs are patched, a finding comes back, others wait for
// their second look.
func madeBy(s *site, version string) *staff {
	s.t.Helper()
	s.fill()
	p := s.start(version, "FIX_CONFIRM_HOURS=0")
	all := s.people(p)
	p.stop()
	s.patch(21, 0)
	s.patch(21, 1)
	s.patch(22, 2)
	s.nextDay(version, "FIX_CONFIRM_HOURS=0").stop()
	s.find(22, 2) // it is back
	s.nextDay(version, "FIX_CONFIRM_HOURS=0").stop()
	s.patch(23, 0) // these wait for the second look
	s.lose(24, 2)
	s.nextDay(version).stop()
	if s.rounds {
		// From here on it looks at Wazuh every quarter of an hour and reads only what changed, as installations do.
		s.env["LISTEN_MINUTES"] = "15"
		s.nextDay(version).stop()
	}
	return all
}

// agent sets an agent. The list of programs of a Windows host always has the agent itself; without it the list is not whole.
func (s *site) agent(a wazuhtest.Agent) {
	s.wazuh.SetAgent(a)
	if strings.Contains(a.OS, "Windows") {
		s.wazuh.SetProgram(a.ID, "Wazuh Agent", "4.14.1")
	}
}
