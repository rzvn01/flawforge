package server

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/auth"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// owned is a site with hosts of Wazuh and hosts that only other scanners know, each with an owner, and with decisions that
// would close everything for the group, the names and the system of a laboratory, and for its host lab-7.
type owned struct {
	*Server
	t       *testing.T
	reads   int
	last    *triage.Inventory
	started time.Time
}

func newOwned(t *testing.T) *owned {
	s := &owned{t: t, started: time.Now().Add(-24 * time.Hour)}
	s.Server = onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"OWNER_GROUPS": `{"g-lab":"Laboratory","g-db":"Databases"}`,
		"HOST_OWNERS":  `[{"match":"lab","team":"g-lab"},{"match":"lab-*","team":"g-lab"},{"match":"db","team":"g-db"}]`,
		"HOST_CONTEXT": `[{"match":"lab","control":"no network","window":"Sunday"},{"match":"lab-*","control":"no network"},{"match":"db","critical":true}]`}), ":memory:", "a")
	s.wazuh("10.0.0.1")
	_, err := s.takeReports(t.Context(), []parser.Report{s.report("greenbone", "db-1", "10.0.0.11", "Debian 12.8", "CVE-1", "CVE-2")}, handedBy{who: "FlawForge", group: "db", from: []string{"a connection"}})
	ok(t, err)
	s.person("", "nessus", "db-1", "10.0.0.11", "Debian 12.8", "CVE-2", "CVE-3")
	s.person("db", "nessus", "db-2", "10.0.0.12", "Debian 12.8", "CVE-1", "CVE-3")
	s.person("lab", "greenbone", "lab-7", "10.0.0.17", "Lab OS 1", "CVE-1")
	var events []triage.Event
	for i := range 4 {
		cve := fmt.Sprint("CVE-", i+1)
		for _, scope := range [][2]string{{"group", "lab"}, {"os", "Lab OS 1"}} {
			events = append(events, triage.Event{ID: cve + scope[0], CVE: cve, Scope: scope[0], Value: scope[1], MaxSeverity: "Critical", Severity: "Critical", State: "Risk accepted", Expires: "2099-01-01", Actor: "x", At: stamp(), Future: true, Hosts: []string{}})
		}
		events = append(events, triage.Event{ID: cve + "host", CVE: cve, Scope: "host", Value: "host:lab-7", MaxSeverity: "Critical", Severity: "Critical", State: "Not affected", Actor: "x", At: stamp(), Hosts: []string{"host:lab-7"}})
	}
	s.fresh()
	ok(t, s.db.Append(t.Context(), events, 0, ""))
	return s
}

// wazuh reads one host at an address again.
func (s *owned) wazuh(address string) {
	b := triage.NewBuilder()
	for _, cve := range []string{"CVE-1", "CVE-4"} {
		ok(s.t, b.Add(&triage.Host{ID: "001@web", Name: "web", OS: "Ubuntu 22.04", Group: "web", Agent: &triage.Agent{Status: "active", IP: address, LastSeen: stamp()}},
			&triage.Record{CVE: cve, Severity: "High", Package: "openssl", Version: "3.0.1", Condition: "Package less than 3.0.9", Seen: s.started}))
	}
	next := b.Finish(time.Now())
	use, err := s.saveReports(s.t.Context(), s.db, s.reports.Load().Meet(s.last, next), handedBy{})
	ok(s.t, err)
	use()
	s.last = next
	s.reads++
	ok(s.t, s.take(s.t.Context(), &store.Snapshot{Inventory: next, Version: fmt.Sprint(s.reads)}, time.Now()))
}

func (s *owned) report(scanner, name, address, os string, cves ...string) parser.Report {
	r := parser.Report{Scanner: scanner, Asset: parser.Asset{Kind: "host", Name: name, Address: address, OS: os}, Scanned: time.Now(), Look: parser.Look{Host: "answered", Finished: "yes", Feed: "1"}}
	for _, cve := range cves {
		r.Findings = append(r.Findings, finding(cve, "High", "1", "2"))
	}
	return r
}

func (s *owned) person(group, scanner, name, address, os string, cves ...string) {
	s.t.Helper()
	_, err := s.takeReports(s.t.Context(), []parser.Report{s.report(scanner, name, address, os, cves...)}, handedBy{who: "a person", group: group})
	ok(s.t, err)
}

// what is known about all hosts that a script did not bring: who owns them, what holds there, and the state of what the
// other scanners found.
func (s *owned) stand() map[string]string {
	now, out := s.fresh(), map[string]string{}
	for _, id := range []string{"001@web", "host:db-1", "host:db-2", "host:lab-7"} {
		n := now.Inv.Host(id)
		if n < 0 {
			out[id] = "gone"
			continue
		}
		p, err := now.HostPage(id)
		ok(s.t, err)
		facts := ""
		if p.Context != nil {
			facts = fmt.Sprint(p.Context.Critical, p.Context.Control, p.Context.Window)
		}
		out[id] = strings.Join([]string{now.Inv.Hosts[n].ID, p.Name, p.Group, now.TeamOf(n), facts}, " | ")
		for _, c := range p.CVEs {
			by := strings.Join(c.Scanners, " ")
			if strings.Contains(by, triage.Wazuh) || strings.Contains(strings.ToLower(by), "nessus") || id == "host:db-1" { // and Greenbone there, which a connection fetched
				out[id+" "+c.ID] = string(c.State)
			}
		}
	}
	return out
}

func (s *owned) same(before map[string]string, after string) {
	s.t.Helper()
	now := s.stand()
	for what, was := range before {
		if now[what] != was {
			s.t.Errorf("%s: %s was %q and is %q", after, what, was, now[what])
		}
	}
}

func script(group string) handedBy { return handedBy{who: "API token ci", group: group, script: true} }

// A token that can only hand in reports does not decide who owns a host, which rules hold there, or what is closed.
func TestAScriptOnlyBringsFindings(t *testing.T) {
	for name, attack := range map[string]func(s *owned) error{
		"another group": func(s *owned) error {
			got, err := s.takeReports(t.Context(), []parser.Report{s.report("trivy", "db-1", "", "Debian 12.8", "CVE-9")}, script("lab"))
			if err == nil && got[0].Group != "db" {
				t.Errorf("the answer does not name the group: %+v", got[0])
			}
			return err
		},
		"another group, without a finding": func(s *owned) error {
			_, err := s.takeReports(t.Context(), []parser.Report{s.report("trivy", "db-2", "", "")}, script("lab"))
			return err
		},
		"another group, by the address": func(s *owned) error {
			_, err := s.takeReports(t.Context(), []parser.Report{s.report("trivy", "lab-1", "10.0.0.12", "")}, script("lab"))
			return err
		},
		"another system": func(s *owned) error {
			_, err := s.takeReports(t.Context(), []parser.Report{s.report("trivy", "db-1", "", "Lab OS 1")}, script(""))
			return err
		},
		"in the name of a scanner that a connection reads": func(s *owned) error {
			by := script("lab")
			by.complete = true
			got, err := s.takeReports(t.Context(), []parser.Report{s.report("greenbone", "db-1", "10.0.0.11", "Lab OS 1", "CVE-9")}, by)
			if err == nil && (got[0].New != 1 || got[0].Gone != 0 || got[0].Findings != 3 || !strings.Contains(got[0].Stays, "fetches")) {
				t.Errorf("%+v", got[0])
			}
			return err
		},
		"in the name of a scanner that is there": func(s *owned) error {
			_, err := s.takeReports(t.Context(), []parser.Report{s.report("greenbone", "lab-7", "10.0.0.17", "Lab OS 2")}, script("db"))
			return err
		},
		"a second name and the address of an agent": func(s *owned) error {
			s.wazuh("") // the agent has no address yet
			_, err := s.takeReports(t.Context(), []parser.Report{s.report("trivy", "lab-7", "10.0.0.1", "")}, script(""))
			s.wazuh("10.0.0.1")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := newOwned(t)
			s.t = t
			before := s.stand()
			ok(t, attack(s))
			s.same(before, name)
		})
	}
}

// Whatever a token sends, in any order: nothing changes about the hosts that are there, and no finding of another scanner
// is closed.
func TestAnythingAScriptSends(t *testing.T) {
	seed := uint64(time.Now().UnixNano())
	if text := os.Getenv("SEED"); text != "" { // to look at one that failed
		seed, _ = strconv.ParseUint(text, 10, 64)
	}
	r := rand.New(rand.NewPCG(seed, 1))
	any := func(list ...string) string { return list[r.IntN(len(list))] }
	for k := range 16 {
		s, analyst := newOwned(t), k%4 == 3 // while decisions need approval, an analyst can do no more
		if analyst {
			s.base.Approval = "analyst"
			s.useFeeds(nil)
		}
		before := s.stand()
		for range 25 {
			in := s.report(any("trivy", "grype", "greenbone", "vuls"), any("db-1", "DB-1.example.org", "db-2", "lab-7", "lab-1", "web", "web.example.org", "10.0.0.11", ""), any("10.0.0.1", "10.0.0.11", "10.0.0.12", "10.0.0.17", "10.0.0.99", ""), any("Lab OS 1", "Debian 12.8", "Debian 13", ""),
				[]string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-9"}[:r.IntN(6)]...)
			in.Asset.ID = any("", "", "one", "two")
			by := script(any("", "lab", "db", "web"))
			if analyst {
				by.script, by.analyst = false, true
			}
			by.name, by.complete = any("", "", "db-1", "db-2", "lab-7", "lab-1", "web"), r.IntN(2) == 0
			what := fmt.Sprintf("seed %d: %s name %q address %q system %q ID %q, group %q, ?name=%q, complete %v", seed, in.Scanner, in.Asset.Name, in.Asset.Address, in.Asset.OS, in.Asset.ID, by.group, by.name, by.complete)
			s.takeReports(t.Context(), []parser.Report{in}, by) // it can be refused
			if r.IntN(4) == 0 {
				s.wazuh(any("", "10.0.0.1"))
			}
			if s.same(before, what); t.Failed() {
				return
			}
		}
	}
}

// Another address under a known name can be another machine. Then what was found on the first one leaves without a repair,
// when somebody says that the report is complete. Who needs approval for closing findings cannot say it.
func TestAnotherMachineUnderAName(t *testing.T) {
	for name, c := range map[string]struct {
		by       handedBy
		approval string
		scanner  string
		stays    bool
	}{
		"an analyst who needs approval":              {handedBy{analyst: true}, "analyst", "greenbone", true},
		"an analyst who needs approval, by a person": {handedBy{analyst: true}, "analyst", "nessus", true},
		"a token":                   {handedBy{script: true}, "off", "nessus", true},
		"an analyst who needs none": {handedBy{analyst: true}, "off", "nessus", false},
		"an administrator":          {handedBy{}, "analyst", "nessus", false},
	} {
		s := newOwned(t)
		s.feeds.Exploited["CVE-0"] = app.Exploit{} // without a list, everything counts as exploited and stays
		s.base.Approval = c.approval
		s.useFeeds(nil)
		before := s.stand()
		c.by.name, c.by.complete = "db-1", true
		_, err := s.takeReports(t.Context(), []parser.Report{s.report(c.scanner, "", "10.0.0.99", "Debian 12.8")}, c.by)
		ok(t, err)
		if stays := maps.Equal(before, s.stand()); stays != c.stays {
			t.Errorf("%s: before %v, after %v", name, before, s.stand())
		}
	}
}

// The first report about a host says what it is, and people can change that later.
func TestWhoSpeaksForAHost(t *testing.T) {
	s := newOwned(t)
	team := func() string {
		now := s.fresh()
		return now.TeamOf(now.Inv.Host("host:new"))
	}
	send := func(by handedBy, scanner string) string {
		got, err := s.takeReports(t.Context(), []parser.Report{s.report(scanner, "new", "", "Debian 12.8", "CVE-1")}, by)
		ok(t, err)
		return got[0].Group
	}
	equal(t, "the first one", send(script("db"), "trivy"), "")
	equal(t, "team", team(), "g-db")
	equal(t, "the same again", send(script("db"), "trivy"), "")
	equal(t, "another group", send(script("lab"), "trivy"), "db")
	equal(t, "another scanner", send(script("lab"), "grype"), "db")
	equal(t, "team", team(), "g-db")
	equal(t, "a person", send(handedBy{who: "x", group: "lab"}, "trivy"), "")
	equal(t, "team", team(), "g-lab")
	equal(t, "the script again", send(script("db"), "trivy"), "lab")
	equal(t, "team", team(), "g-lab")
	// Without the report that spoke for it, the host stays what it was.
	ok(t, s.changeReports(t.Context(), handedBy{}, removing(s.reports.Load().All(), "Trivy", "new")))
	equal(t, "team after removing it", team(), "g-lab")
}

// The token itself, through the address that scripts use.
func TestReportsTokenMovesNothing(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst"})
	secret, token := auth.NewReportToken("ci", "Admin", time.Hour)
	token.Actor = "oid-admin"
	ok(t, s.db.SaveToken(t.Context(), stored(token)))
	body := []byte(`{"SchemaVersion":2,"ArtifactName":"registry.example.org/a:1","ArtifactType":"container_image","Results":[{"Target":"a","Class":"os-pkgs","Type":"debian","Vulnerabilities":[{"VulnerabilityID":"CVE-9","PkgName":"x","InstalledVersion":"1","Severity":"LOW"}]}]}`)
	send := func(p *person, group, holds string) {
		t.Helper()
		if w := p.send(s, http.MethodPost, v1+"/reports?group="+group, "application/octet-stream", body); w.Code != 200 || strings.Contains(w.Body.String(), `"group":`) != (holds != "") || !strings.Contains(w.Body.String(), holds) {
			t.Errorf("%s: %d %s", group, w.Code, w.Body)
		}
	}
	script := &person{t: t, bearer: secret}
	send(script, "one", "")
	send(script, "two", `"group":"one"`)
	send(by["ana"], "two", "")
	send(script, "one", `"group":"two"`)
}

func removing(now []*assets.Asset, scanner, name string) func(*assets.Change, *assets.Handed) error {
	return func(c *assets.Change, h *assets.Handed) error {
		for _, a := range now {
			if a.Scanner == scanner && a.Name == name {
				c.Remove(a, h)
			}
		}
		return nil
	}
}

// While decisions need approval, only an administrator changes what a host is that is there already.
func TestAnalystsWhileDecisionsNeedApproval(t *testing.T) {
	for approval, want := range map[string]string{"off": "g-lab", "analyst": "g-db", "admin": "g-db"} {
		s := newOwned(t)
		s.base.Approval = approval
		s.useFeeds(nil)
		send := func(by handedBy) (string, string) {
			got, err := s.takeReports(t.Context(), []parser.Report{s.report("nessus", "db-2", "10.0.0.12", "Debian 12.8", "CVE-1", "CVE-3")}, by)
			ok(t, err)
			now := s.fresh()
			return now.TeamOf(now.Inv.Host("host:db-2")), got[0].Stays
		}
		team, stays := send(handedBy{who: "ana", group: "lab", analyst: true})
		if equal(t, approval, team, want); strings.Contains(stays, "need approval") != (approval != "off") {
			t.Errorf("%s: %q", approval, stays)
		}
		team, stays = send(handedBy{who: "root", group: "lab"})
		equal(t, approval+", an administrator", team+stays, "g-lab")
	}
}

// A new version of an image that is known belongs where the image does, and a new image where its first report says.
func TestNewVersionOfAnImage(t *testing.T) {
	s := newOwned(t)
	send := func(by handedBy, name string) string {
		got, err := s.takeReports(t.Context(), []parser.Report{imageReport(name, "", time.Now(), "CVE-1")}, by)
		ok(t, err)
		now := s.fresh()
		h := now.Inv.Hosts[now.Inv.Host("image:"+name)]
		return h.Group + " " + got[0].Group
	}
	equal(t, "the first one", send(script("db"), "registry.example.org/shop:1"), "db ")
	equal(t, "a new tag", send(script("lab"), "registry.example.org/shop:2"), "db db")
	equal(t, "without a group", send(script(""), "registry.example.org/shop:3"), "db ")
	equal(t, "a person", send(handedBy{who: "x", group: "lab"}, "registry.example.org/shop:4"), "lab ")
	equal(t, "after the person", send(script("db"), "registry.example.org/shop:5"), "lab lab")
	equal(t, "another image", send(script("web"), "registry.example.org/shop-tools:1"), "web ")
}

// A finding without a severity is not covered by a rule "up to High", and a report of another scanner that rates it changes
// nothing about that. It does when its own scanner rates it, or when somebody saw both and made the rule.
func TestRatingAfterTheDecision(t *testing.T) {
	s := newOwned(t)
	r := s.report("nessus", "db-2", "10.0.0.12", "Debian 12.8", "CVE-8")
	r.Findings[0].Severity = "Unknown"
	_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "x"})
	ok(t, err)
	s.fresh()
	ok(t, s.db.Append(t.Context(), []triage.Event{{ID: "up to high", CVE: "CVE-8", Scope: "group", Value: "db", MaxSeverity: "High", Severity: "High", State: "Risk accepted", Expires: "2099-01-01", Actor: "x", At: stamp(), Future: true, Hosts: []string{}}}, len(s.db.Events()), ""))
	before := s.stand()
	_, err = s.takeReports(t.Context(), []parser.Report{s.report("trivy", "db-2", "", "", "CVE-8")}, script(""))
	ok(t, err)
	s.same(before, "a rating by a token")
	state, owner, ends := triage.State("Risk accepted"), "g-db", inDays(20)
	p, err := s.fresh().Propose(&app.Request{Terms: app.Terms{State: &state, Owner: &owner, Expires: &ends, Reason: &owner}, CVE: "CVE-8", Scope: "group", Value: "db", Severity: "High", Future: true}, &app.User{Actor: "y", Edit: true})
	ok(t, err)
	ok(t, s.db.Append(t.Context(), []triage.Event{p.Event}, len(s.db.Events()), ""))
	equal(t, "a rule of somebody who saw both", s.stand()["host:db-2 CVE-8"], "Risk accepted")
}

// Reports that are taken at the same time have an order all the same, also once they are stored and read again by another
// replica: 400 images of one connection have one time.
func TestReportsOfTheSameTime(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	c := liveSettings(t, newIndexer(t, nil), nil)
	var s, other *Server
	for k := range 200 {
		if k%10 == 0 { // a new one, because each report looks at all others
			file := filepath.Join(t.TempDir(), "a.db")
			s, other = onFile(t, c, file, "a"), onFile(t, c, file, "b")
			for _, x := range []*Server{s, other} {
				_, err := x.useInventory(t.Context(), &store.Snapshot{Inventory: triage.NewBuilder().Finish(at), Version: "one"})
				ok(t, err)
			}
		}
		shop, h := fmt.Sprint("shop", k, ":"), fmt.Sprint("h", k)
		send := func(on *Server, by handedBy, scanner, kind, name string) string {
			t.Helper()
			by.at = at
			r := parser.Report{Scanner: scanner, Asset: parser.Asset{Kind: kind, Name: name}, Scanned: at, Findings: []parser.Finding{finding("CVE-1", "High", "1", "2")}}
			_, err := on.takeReports(t.Context(), []parser.Report{r}, by)
			ok(t, err)
			groups := []string{}
			for _, x := range []*Server{s, other} {
				ok(t, x.syncReports(t.Context()))
				now := x.fresh()
				groups = append(groups, now.Inv.Hosts[now.Inv.Host(kind+":"+name)].Group)
			}
			return strings.Join(groups, " ")
		}
		equal(t, "the first tag", send(s, script("db"), "trivy", "image", shop+"1"), "db db")
		equal(t, "a person", send(other, handedBy{who: "x", group: "lab"}, "trivy", "image", shop+"2"), "lab lab")
		equal(t, "a new tag", send(s, script("web"), "trivy", "image", shop+"3"), "lab lab")
		equal(t, "a person again", send(other, handedBy{who: "x", group: "web"}, "trivy", "image", shop+"1"), "web web")
		equal(t, "one more tag", send(s, script("db"), "trivy", "image", shop+"4"), "web web")
		// Of several that may say it, the latest scanner gives the group.
		equal(t, "a host", send(s, handedBy{who: "x", group: "db"}, "trivy", "host", h), "db db")
		equal(t, "another scanner", send(other, handedBy{who: "x", group: "lab"}, "grype", "host", h), "lab lab")
		equal(t, "a third one", send(s, handedBy{who: "x", group: "web"}, "vuls", "host", h), "web web")
		if t.Failed() {
			t.Fatalf("round %d", k)
		}
	}
}
