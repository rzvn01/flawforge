package server

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// withoutWazuh starts a server in live mode that has no scanner to ask.
func withoutWazuh(t *testing.T, extra map[string]string) *Server {
	t.Helper()
	env := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "AUTH": "local", "FEEDS": "off"}
	for k, v := range extra {
		env[k] = v
	}
	c, problems := config.Load(environment(env))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s := onFile(t, c, ":memory:", "a")
	ok(t, s.startReports(t.Context()))
	return s
}

func finding(cve, severity, installed, fixed string) parser.Finding {
	return parser.Finding{CVE: cve, Package: "openssl", Installed: installed, Fixed: fixed, Severity: severity, Description: "What a report says.", Links: []string{"https://example.org/" + cve}, Where: "usr/lib/libssl.so"}
}

var builtSoFar atomic.Int64

func hand(t *testing.T, s *Server, scanner, kind, name string, found ...parser.Finding) {
	t.Helper()
	// Each time it is another build, so what is missing was repaired.
	builds := []string{fmt.Sprint("sha256:", builtSoFar.Add(1))}
	r := parser.Report{Scanner: scanner, Asset: parser.Asset{Kind: kind, Name: name, OS: "Ubuntu 22.04", Builds: builds}, Findings: found}
	if scanner == "greenbone" || scanner == "nessus" {
		r.Method, r.Look = "a task", parser.Look{Host: "answered", Finished: "yes", Feed: "1"}
	} else {
		r.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
		for _, f := range found {
			r.Packages.Put("deb", f.Package, f.Installed)
		}
	}
	got, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test"})
	ok(t, err)
	if got[0].Refused != "" {
		t.Fatal(got[0].Refused)
	}
}

// Without Wazuh and without any report, the app is ready, every page answers, and it says how to begin.
func TestWithoutWazuh(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	pages := func() {
		t.Helper()
		if w := me.send(s, http.MethodGet, "/ready", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"stale":false`) {
			t.Fatal(w.Code, w.Body)
		}
		allReads(func(_, address string) {
			if w := me.send(s, http.MethodGet, address, "", nil); w.Code >= 500 || w.Code == 400 && !strings.Contains(address, "period=dates") {
				t.Errorf("%s: %d %s", address, w.Code, w.Body)
			}
		})
	}
	pages()
	sources := me.v1(s, "GET /scanners", nil, 200)
	equal(t, "sources", sources["items"], "[]")
	equal(t, "address", sources["address"], publicOrigin+"/api/v1/reports")
	equal(t, "Wazuh", me.v1(s, "GET /summary", nil, 200)["wazuh"], false)
	me.v1(s, "POST /sync", nil, 409)

	// The first report, as the file of a scanner.
	data, err := os.ReadFile("../report/testdata/trivy-image.json")
	ok(t, err)
	w := me.send(s, http.MethodPost, "/api/v1/reports?group=Shop", "application/octet-stream", data)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	pages()
	row := me.v1(s, "GET /hosts", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "row", []any{row["kind"], row["group"], row["scanners"]}, "[image Shop [Trivy]]")
	if n := me.v1(s, "GET /summary", nil, 200)["total"].(float64); n == 0 {
		t.Error("no findings")
	}
	s.checkAge()
	equal(t, "stale", s.stale.Load(), false)
	ok(t, s.saveFigures(t.Context()))
	equal(t, "trend", len(s.db.Trend()), 1)

	for path, status := range map[string]int{"reports": 400, "reports?name=" + strings.Repeat("x", 301): 400, "reports?group=" + strings.Repeat("x", 61): 400} {
		if w := me.send(s, http.MethodPost, v1+"/"+path, "application/octet-stream", []byte("hello")); w.Code != status {
			t.Error(path, w.Code, w.Body)
		}
	}
	if w := me.send(s, http.MethodPost, "/api/v1/reports", "application/json", data); w.Code != 403 {
		t.Error("a form of another page:", w.Code)
	}
}

func TestReportTokens(t *testing.T) {
	s, by := withPeople(t, map[string]string{"admin": "admin"})
	data, err := os.ReadFile("../report/testdata/trivy-image.json")
	ok(t, err)
	made := by["admin"].v1(s, "POST /tokens", object{"name": "pipeline", "days": 5, "kind": "reports"}, 201)["token"].(string)
	if !strings.HasPrefix(made, "ffr_") {
		t.Error(made)
	}
	by["admin"].v1(s, "POST /tokens", object{"name": "other", "days": 5, "kind": "everything"}, 400)
	script := &person{t: t, bearer: made}
	r := script.send(s, http.MethodPost, "/api/v1/reports?name=shop", "application/x-www-form-urlencoded", data)
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"name":"shop"`) {
		t.Error(r.Code, r.Body)
	}
	script.v1(s, "GET /summary", nil, 403)
	script.v1(s, "POST /decisions/preview", object{}, 403)
	for _, row := range by["admin"].v1(s, "GET /tokens", nil, 200)["items"].([]any) {
		row := row.(map[string]any)
		if (row["kind"] == "reports") != (row["name"] == "pipeline") {
			t.Error(row)
		}
	}
	// More than a person may change in a minute.
	for range 60 {
		if w := script.send(s, http.MethodPost, "/api/v1/reports", "", data); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
}

func decideFor(p *person, s *Server, cve, scope, value string) {
	p.t.Helper()
	in := object{"cve": cve, "scope": scope, "value": value, "severity": "all", "state": "duplicate", "owner": "g-ot"}
	in["fingerprint"] = p.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
	p.v1(s, "POST /decisions", in, 201)
}

// Two scanners about one host: one row, filters, details, exports, and decisions that stay when either of them goes.
func TestTwoScannersOneHost(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001", "CVE-2026-0002"}, "db": {"CVE-2026-0001"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	decideFor(me, s, "CVE-2026-0002", "host", "web@web")
	hand(t, s, "greenbone", "host", "WEB.example.org", finding("CVE-2026-0002", "Critical", "3.0.1", "3.0.9"), finding("CVE-2026-0003", "Low", "3.0.1", ""))
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0001", "High", "3.0.2", "3.0.10"))

	list := func(q string) string {
		var out []string
		for _, i := range me.v1(s, "GET "+q, nil, 200)["items"].([]any) {
			row := i.(map[string]any)
			name := row["name"]
			if name == nil {
				name = fmt.Sprint(row["id"], " on ", row["total"])
			}
			if row["pkg"] != nil && row["id"] == nil {
				name = fmt.Sprint(row["pkg"], " with ", row["findings"])
			}
			out = append(out, fmt.Sprint(name, row["scanners"]))
		}
		return strings.Join(out, "; ")
	}
	for q, want := range map[string]string{
		"/hosts?sort=name&direction=asc":                        "db[Wazuh]; shop:1[Trivy]; web[Wazuh Greenbone]",
		"/hosts?scanner=Greenbone":                              "web[Wazuh Greenbone]",
		"/hosts?kind=image":                                     "shop:1[Trivy]",
		"/hosts?scanner=Nobody":                                 "",
		"/vulnerabilities?sort=id&direction=asc":                "CVE-2026-0001 on 3[Wazuh Trivy]; CVE-2026-0002 on 1[Wazuh Greenbone]; CVE-2026-0003 on 1[Greenbone]",
		"/vulnerabilities?scanner=Trivy":                        "CVE-2026-0001 on 1[Trivy]",
		"/vulnerabilities?scanner=Wazuh&sort=id&direction=asc":  "CVE-2026-0001 on 2[Wazuh]; CVE-2026-0002 on 1[Wazuh Greenbone]",
		"/vulnerabilities?kind=image":                           "CVE-2026-0001 on 1[Trivy]",
		"/packages":                                             "openssl with 5[Wazuh Greenbone Trivy]",
		"/packages?scanner=Greenbone":                           "openssl with 2[Wazuh Greenbone]",
		"/packages?kind=image":                                  "openssl with 1[Trivy]",
		"/vulnerabilities?scanner=Trivy&severity=critical":      "",
		"/vulnerabilities?scanner=Greenbone&state=needs-review": "CVE-2026-0002 on 1[Wazuh Greenbone]; CVE-2026-0003 on 1[Greenbone]",
	} {
		if got := list(q); got != want {
			t.Errorf("%s:\n got  %s\n want %s", q, got, want)
		}
	}
	// The higher severity of the other scanner brings the finding back to review.
	equal(t, "raised", me.v1(s, "GET /vulnerabilities/CVE-2026-0002", nil, 200)["hosts"].([]any)[0].(map[string]any)["raised"], true)
	decideFor(me, s, "CVE-2026-0002", "host", "web@web")
	equal(t, "decided", me.stateOf(s, "CVE-2026-0002"), "Duplicate")

	info := me.v1(s, "GET /vulnerabilities/CVE-2026-0002/details", nil, 200)
	packages := info["installed"].(map[string]any)["web@web"].([]any)
	text, _ := json.Marshal([]any{packages[0], packages[len(packages)-1]}) // the indexer of the test answers for every CVE
	equal(t, "installed", string(text), `[{"fix":{"exact":true,"version":"3.0.9"},"pkg":"openssl","scanner":"Wazuh","version":"3.0.1"},{"fix":{"exact":true,"version":"3.0.9"},"fixed":"3.0.9","pkg":"openssl","scanner":"Greenbone","version":"3.0.1","where":["usr/lib/libssl.so"]}]`)
	equal(t, "about a CVE that only a report has", me.v1(s, "GET /vulnerabilities/CVE-2026-0003/details", nil, 200)["info"].(map[string]any)["description"], "What a report says.")
	// There is an image, so its column comes behind that of the scanners.
	for kind, end := range map[string][2]string{"vulnerabilities": {",Scanners,Images,Hosts without an update,Why there is no update,Assigned to\r\n", ",0,0,,\r\n"}, "hosts": {",Kind,Scanners,System seems unchecked,No list of programs,End of support,Findings of versions not installed,\"Programs without findings, unlike most hosts\",Kernel flaws can be missing,Reachable from the internet\r\n", ",,,Ubuntu 22.04 2027-05-31 ("}, "packages": {",Scanners,Images\r\n", ",0\r\n"}} {
		if w := me.send(s, http.MethodGet, v1+"/exports/"+kind+".csv?scanner=Greenbone", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), end[0]) || !strings.Contains(w.Body.String(), "\"Wazuh, Greenbone\""+end[1]) {
			t.Error(kind, w.Body)
		}
	}

	// Wazuh loses the host: the report keeps it, with its ID and its decision.
	x.set(map[string][]string{"db": {"CVE-2026-0001"}, "x": {"CVE-2026-0001"}, "y": {"CVE-2026-0001"}}, nil)
	readNow(t, s, "two")
	equal(t, "missing in the list of agents", list("/hosts?scanner=Greenbone"), "web[Wazuh Greenbone]")
	inv := s.inventory.Inventory
	inv.Hosts[inv.Host("web@web")].Agent.Unlisted = time.Now().AddDate(0, 0, -3).UTC().Format(time.RFC3339)
	readNow(t, s, "two days later")
	equal(t, "without Wazuh", list("/hosts?scanner=Greenbone"), "web[Greenbone]")
	equal(t, "still decided", me.stateOf(s, "CVE-2026-0002"), "Duplicate")
	// And back; then the report goes.
	x.set(map[string][]string{"web": {"CVE-2026-0002"}, "db": {"CVE-2026-0001"}, "x": {"CVE-2026-0001"}, "y": {"CVE-2026-0001"}}, nil)
	readNow(t, s, "three")
	page := me.v1(s, "GET /hosts/web@web", nil, 200)
	id := page["reports"].([]any)[0].(map[string]any)["id"]
	me.v1(s, "GET /assets/"+id.(string), nil, 200)
	me.v1(s, "DELETE /assets/"+id.(string), nil, 204)
	me.v1(s, "DELETE /assets/"+id.(string), nil, 404)
	me.v1(s, "GET /assets/"+id.(string), nil, 404)
	equal(t, "without the report", list("/hosts?q=web"), "web[Wazuh]")
	equal(t, "decided to the end", me.stateOf(s, "CVE-2026-0002"), "Duplicate")
	rows, err := s.db.ChangesOfHost(t.Context(), "web@web", 100)
	ok(t, err)
	equal(t, "nothing was fixed", len(rows), 0)
}

// While Wazuh is too old, only decisions about its findings wait.
func TestOldWazuhPausesOnlyItsOwn(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0005", "High", "1", "2"))
	s.stale.Store(true)
	me := &person{t: t}
	ids := me.decide(s, "CVE-2026-0005", "Duplicate")
	me.v1(s, "POST /decisions/undo", object{"ids": ids}, 204)
	me.v1(s, "POST /decisions/preview", object{"cve": "CVE-2026-0001", "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "g-ot"}, 409)
	me.v1(s, "POST /hosts/web@web/decisions", object{"cves": []string{"CVE-2026-0001"}, "state": "duplicate", "owner": "g-ot", "revision": 2}, 409)
	// A report does not make Wazuh newer.
	s.now.Load().Inv.Bare().Updated = time.Now().Add(-100 * time.Hour)
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0005", "High", "1", "2"))
	s.stale.Store(false)
	s.fresh()
	s.checkAge()
	equal(t, "stale", s.stale.Load(), true)
}

func TestOldReports(t *testing.T) {
	s := withoutWazuh(t, map[string]string{"REPORT_DAYS": "10"})
	me := &person{t: t}
	for name, days := range map[string]int{"new": 9, "old": 10} {
		_, err := s.takeReports(t.Context(), []parser.Report{{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: name}, Scanned: time.Now().Add(-time.Duration(days)*24*time.Hour - time.Minute), Findings: []parser.Finding{finding("CVE-2026-0001", "High", "", "")}}}, handedBy{})
		ok(t, err)
	}
	equal(t, "old ones", me.v1(s, "GET /scanners", nil, 200)["items"].([]any)[0].(map[string]any)["old"], 1)
	rows := me.v1(s, "GET /assets?old=true", nil, 200)["items"].([]any)
	equal(t, "old", len(rows), 1)
	row := me.v1(s, "GET /hosts?agent=stale", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "why", row["stale"], "No report of Trivy for 10 days; findings may be out of date")
	equal(t, "an old one does not go by itself", me.v1(s, "GET /summary", nil, 200)["total"], 2)
}

// Two replicas take reports at the same time, and one of them reads Wazuh. Nothing gets lost.
func TestReportsOnTwoReplicas(t *testing.T) {
	address := schema(t)
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}, "db": {"CVE-2026-0001"}})
	c := liveSettings(t, x, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	on := [2]*Server{start(t, c), start(t, c)}
	for _, s := range on {
		defer s.Close()
		s.syncPause = 0
		eventually(t, "ready", func() bool { return s.now.Load() != nil && !s.missing() })
	}
	const each = 20
	// What proves a fix is a list of packages without the one that had the flaw.
	listed := func(r parser.Report) []parser.Report {
		r.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
		for i := range r.Findings {
			f := &r.Findings[i]
			f.Package = "of-" + f.CVE
			r.Packages.Put("deb", f.Package, cmp.Or(f.Installed, "1"))
		}
		return []parser.Report{r}
	}
	errs := make(chan error, 2*each+1)
	for i := range 2 * each {
		go func() {
			name, scanner := fmt.Sprint("image-", i/2), []string{"trivy", "grype"}[i%2]
			_, err := on[i%2].takeReports(t.Context(), listed(parser.Report{Scanner: scanner, Asset: parser.Asset{Kind: "image", Name: name}, Findings: []parser.Finding{finding("CVE-2026-0001", "High", "1", "2"), finding("CVE-2026-0002", "High", "1", "2")}}), handedBy{})
			errs <- err
		}()
	}
	go func() {
		_, err := on[0].takeReports(t.Context(), []parser.Report{{Scanner: "greenbone", Asset: parser.Asset{Kind: "host", Name: "web"}, Findings: []parser.Finding{finding("CVE-2026-0009", "Low", "", "")}}}, handedBy{})
		errs <- err
	}()
	on[1].sync <- struct{}{}
	for range 2*each + 1 {
		ok(t, <-errs)
	}
	for _, s := range on {
		eventually(t, "all reports", func() bool {
			inv := s.fresh().Inv
			return len(inv.Hosts) == each+2 && inv.Count() == 2+2*each+1
		})
		inv := s.fresh().Inv
		equal(t, "the host", inv.Names(inv.Hosts[inv.Host("web@web")].SeenBy()), "[Wazuh Greenbone]")
	}
	// One scanner does not report a CVE any more, then the other one, on the other replica.
	for i, want := range []int{0, 1} {
		scanner := []string{"trivy", "grype"}[i]
		_, err := on[i].takeReports(t.Context(), listed(parser.Report{Scanner: scanner, Asset: parser.Asset{Kind: "image", Name: "image-3"}, Findings: []parser.Finding{finding("CVE-2026-0001", "High", "1", "2")}}), handedBy{})
		ok(t, err)
		rows, err := on[1-i].db.ChangesOfCVE(t.Context(), "CVE-2026-0002", 10)
		ok(t, err)
		equal(t, "fixed", len(rows), want)
	}
	// The history has the new ID when Wazuh finds a host that only a report knew.
	_, err := on[0].takeReports(t.Context(), listed(parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: "late"}, Findings: []parser.Finding{finding("CVE-2026-0001", "High", "1", "")}}), handedBy{})
	ok(t, err)
	_, err = on[1].takeReports(t.Context(), listed(parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: "late"}}), handedBy{})
	ok(t, err)
	x.set(map[string][]string{"web": {"CVE-2026-0001"}, "db": {"CVE-2026-0001"}, "late": {"CVE-2026-0007"}}, nil)
	eventually(t, "no one reads", func() bool { r, _ := on[0].db.Reading(t.Context()); return r == nil })
	on[0].sync <- struct{}{}
	for _, s := range on {
		eventually(t, "the new host", func() bool {
			inv := s.fresh().Inv
			return inv.Host("late@late") >= 0 && inv.Host("host:late") == inv.Host("late@late")
		})
	}
	rows, err := on[0].db.ChangesOfHost(t.Context(), "late@late", 10)
	ok(t, err)
	if len(rows) != 1 {
		t.Fatal("its history:", rows)
	}
	equal(t, "kind", rows[0].Kind, store.Fixed)
}

// Every address that changes decisions waits, also one that is added later.
func TestOldWazuhPausesEveryDecision(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	x.set(map[string][]string{"web": {"CVE-2026-0001", "CVE-2026-0002"}}, nil) // so that there is something that nobody reports any more
	readNow(t, s, "two")
	me := &person{t: t}
	id := me.decide(s, "CVE-2026-0001", "Duplicate").([]any)[0].(string)
	now := me.v1(s, "GET /summary", nil, 200)["revision"]
	one := object{"cve": "CVE-2026-0002", "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "g-ot"}
	saved := maps.Clone(one)
	saved["fingerprint"] = me.v1(s, "POST /decisions/preview", one, 200)["fingerprint"]
	host := object{"cves": []string{"CVE-2026-0002"}, "state": "duplicate", "owner": "g-ot", "revision": now}
	step := object{"plan": "", "update": "openssl", "owner": "g-ot", "revision": now}
	lost := object{"list": "state=open", "owner": "g-ot", "revision": now}
	inv := s.now.Load().Inv
	inv.SetLost(map[int]*triage.Loss{inv.Finding(inv.CVE("CVE-2026-0002"), inv.Host("web@web")): {Since: time.Now(), Why: triage.WhyShrunk}})
	bodies := map[string]any{
		"POST /decisions/preview": one, "POST /decisions": saved,
		"POST /decisions/approve": object{"ids": []string{id}}, "POST /decisions/undo": object{"ids": []string{id}},
		"PATCH /decisions/{id}": object{"reason": "x", "revision": now}, "DELETE /decisions/{id}": object{"reason": "x", "revision": now},
		"POST /decisions/{id}/approve": nil, "POST /decisions/{id}/undo": nil,
		"POST /hosts/{id}/decisions/preview": host, "POST /hosts/{id}/decisions": host,
		"POST /plan/decisions/preview": step, "POST /plan/decisions": step,
		"POST /decisions/unreported/preview": lost, "POST /decisions/unreported": lost,
	}
	s.stale.Store(true)
	for path, methods := range api {
		for method := range methods {
			at := strings.TrimPrefix(path, v1)
			if at == path || method == http.MethodGet || method == http.MethodHead || !strings.Contains(at, "/decisions") {
				continue
			}
			body, known := bodies[method+" "+at]
			if !known {
				t.Errorf("%s %s is not in this test", method, at)
				continue
			}
			to := strings.Replace(at, "/decisions/{id}", "/decisions/"+id, 1)
			answer := me.v1(s, method+" "+strings.Replace(to, "/hosts/{id}", "/hosts/web@web", 1), body, 409)
			if text, _ := answer["detail"].(string); !strings.Contains(text, "Decisions are paused") {
				t.Errorf("%s %s: %s", method, at, text)
			}
			delete(bodies, method+" "+at)
		}
	}
	equal(t, "addresses that are gone", len(bodies), 0)
	equal(t, "nothing was saved", me.v1(s, "GET /summary", nil, 200)["revision"], now)
}

// Several decisions at once cover the severities that were on screen, not one that came after the preview.
func TestBulkDecisionOfWhatWasShown(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	me := &person{t: t}
	in := object{"cves": []string{"CVE-1"}, "state": "duplicate", "owner": "g-ot", "revision": 0}
	in["fingerprint"] = me.v1(s, "POST /hosts/web@web/decisions/preview", in, 200)["fingerprint"]
	_, err := s.takeReports(t.Context(), []parser.Report{{Scanner: "nessus", Asset: parser.Asset{Kind: "host", Name: "web"}, Findings: []parser.Finding{finding("CVE-1", "Critical", "1", "2")}}}, handedBy{who: "script"})
	ok(t, err)
	me.v1(s, "POST /hosts/web@web/decisions", in, 409)
	in["fingerprint"] = me.v1(s, "POST /hosts/web@web/decisions/preview", in, 200)["fingerprint"]
	me.v1(s, "POST /hosts/web@web/decisions", in, 201)
}

// Somebody changes the quiet days on one replica. The other one reads reports by itself, without being asked for a page,
// and has to go by the new number at once.
func TestQuietDaysOfAnotherReplica(t *testing.T) {
	address := schema(t)
	c := liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}}), map[string]string{"DATABASE_URL": address, "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	on := [2]*Server{start(t, c), start(t, c)}
	for _, s := range on {
		defer s.Close()
		eventually(t, "ready", func() bool { return s.now.Load() != nil })
	}
	days := func() int {
		unlock, err := on[1].lockReports(t.Context())
		ok(t, err)
		defer unlock()
		h, err := on[1].handed(t.Context(), handedBy{})
		ok(t, err)
		return h.Calm.Days
	}
	equal(t, "before", days(), 30)
	me := &person{t: t} // asks only the first one
	me.signIn(on[0], "the first password")
	me.v1(on[0], "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
	me.signIn(on[0], "another password")
	me.v1(on[0], "PATCH /settings", object{"values": object{"quietDays": 0}, "revision": 0}, 200)
	equal(t, "at once", days(), 0)
}

// One damaged row of the database does not keep the app from starting.
func TestStartWithAReportThatCannotBeRead(t *testing.T) {
	file := filepath.Join(t.TempDir(), "db")
	c := withoutWazuh(t, nil).cfg
	first := onFile(t, c, file, "a")
	ok(t, first.startReports(t.Context()))
	for _, name := range []string{"one:1", "two:1"} {
		_, err := first.takeReports(t.Context(), []parser.Report{imageReport(name, "d", time.Now(), "CVE-2026-0001")}, handedBy{who: "Ana"})
		ok(t, err)
	}
	broken := first.asset("one:1").ID
	db, err := sql.Open("sqlite", file)
	ok(t, err)
	defer db.Close()
	_, err = db.ExecContext(t.Context(), "UPDATE triage_reports SET payload='', mark='x' WHERE id=$1", broken)
	ok(t, err)
	_, err = db.ExecContext(t.Context(), "UPDATE triage_reports SET mark='x' WHERE id=''")
	ok(t, err)
	next := onFile(t, c, file, "b")
	ok(t, next.startReports(t.Context()))
	equal(t, "the other one is there", []any{next.asset("two:1") != nil, next.asset("one:1") == nil}, "[true true]")
	// A replica that runs already goes on, too.
	ok(t, first.syncReports(t.Context()))
	equal(t, "without it", first.asset("one:1") == nil, true)
	// An administrator sees it, with the same time after a restart and on every replica.
	admin := &person{t: t}
	seen := func(s *Server) map[string]any {
		list := admin.v1(s, "GET /scanners", nil, 200)["unreadable"].([]any)
		equal(t, "one", len(list), 1)
		return list[0].(map[string]any)
	}
	one := seen(next)
	equal(t, "what it is", []any{one["id"] == broken, one["cves"], one["since"] != nil, one["since"] == seen(first)["since"]}, "[true 1 true true]")
	ok(t, next.saveFigures(t.Context()))
	trend := next.db.Trend()
	equal(t, "the day is recorded and marked", trend[len(trend)-1].Unreadable, 1)
	days, err := next.db.Standings(t.Context(), "all", today(), today())
	ok(t, err)
	equal(t, "for the report, too", days[0].Unreadable, 1)
	equal(t, "to do", admin.v1(next, "GET /summary", nil, 200)["unreadable"], 1)
	equal(t, "not for others", len(next.unreadableReports(&call{user: &auth.User{}})), 0)
	equal(t, "no fix", next.fixes(t, "CVE-2026-0001"), 0)
	rows := 0
	ok(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM triage_reports WHERE id=$1", broken).Scan(&rows))
	equal(t, "it stays in the database", rows, 1)
	_, err = next.takeReports(t.Context(), []parser.Report{imageReport("one:1", "d", time.Now(), "CVE-2026-0001")}, handedBy{who: "Ana"})
	ok(t, err)
	equal(t, "uploaded again", next.asset("one:1") != nil, true)
	(&person{t: t}).v1(next, "DELETE /assets/"+broken, nil, 204)
	equal(t, "removed", len(next.reports.Load().Unreadable()), 0)
	(&person{t: t}).v1(next, "DELETE /assets/"+broken, nil, 404)
}
