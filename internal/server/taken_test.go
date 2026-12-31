package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

const trivyOf = `{"SchemaVersion":2,"ArtifactName":"shop:1","ArtifactType":"container_image","Metadata":{"OS":{"Family":"debian","Name":"12"},"ImageID":"sha256:VERSION"},"Results":[{"Target":"shop","Class":"os-pkgs","Type":"debian","Packages":[{"Name":"openssl","Version":"VERSION"}],"Vulnerabilities":[FOUND]}]}`

func trivyReport(version string, cves ...string) []byte {
	var found []string
	for _, cve := range cves {
		found = append(found, `{"VulnerabilityID":"`+cve+`","PkgName":"openssl","InstalledVersion":"`+version+`","FixedVersion":"9","Severity":"HIGH"}`)
	}
	return []byte(strings.NewReplacer("VERSION", version, "FOUND", strings.Join(found, ",")).Replace(trivyOf))
}

// Who closes or opens findings with a report stands in the audit trail and on the host. A report that changes nothing
// leaves no line.
func TestWhoBroughtAReport(t *testing.T) {
	s, by := withPeople(t, map[string]string{"root": "admin", "ana": "analyst", "rita": "reader"})
	secret := by["root"].v1(s, "POST /tokens", object{"name": "pipeline", "days": 30, "kind": "reports"}, 201)["token"].(string)
	by["pipeline"] = &person{t: t, bearer: secret}
	send := func(who string, report []byte) {
		t.Helper()
		if w := by[who].send(s, http.MethodPost, v1+"/reports", "application/octet-stream", report); w.Code != 200 {
			t.Fatal(who, w.Code, w.Body)
		}
	}
	send("ana", trivyReport("1", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"))
	send("ana", trivyReport("1", "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"))
	send("pipeline", trivyReport("9", "CVE-2026-0004"))
	host := s.reports.Load().All()[0].Host
	about := by["rita"].v1(s, "GET /hosts/"+segment(host)+"/report-changes", nil, 200)["items"].([]any)
	if len(about) != 2 {
		t.Fatalf("%d lines: %v", len(about), about)
	}
	for i, want := range []object{{"actor": "token:pipeline", "new": 1.0, "gone": 3.0, "left": 0.0}, {"actor": "local:ana", "new": 3.0, "gone": 0.0, "left": 0.0}} {
		got := about[i].(map[string]any)
		want["scanner"], want["asset"] = "Trivy", s.reports.Load().All()[0].Name
		for key, value := range want {
			equal(t, key, got[key], value)
		}
	}
	trail := by["rita"].send(s, "GET", v1+"/exports/audit-trail.csv", "", nil).Body.String()
	for _, line := range []string{"Report changed findings,ana,local:ana,,,shop:1,,,,\"Trivy: 3 new, 0 gone from its reports\"", "token:pipeline,,,shop:1,,,,\"Trivy: 1 new, 3 gone from its reports\""} {
		if strings.Count(trail, line) != 1 {
			t.Errorf("the trail has no %s:\n%s", line, trail)
		}
	}
	equal(t, "lines", strings.Count(trail, "Report changed findings"), 2)

	ok(t, s.db.PruneChanges(t.Context(), "2099-01-01"))
	equal(t, "after the history was cleaned", len(by["rita"].v1(s, "GET /hosts/"+segment(host)+"/report-changes", nil, 200)["items"].([]any)), 0)
}

// The history goes along when a host gets another ID.
func TestReportLinesFollowTheHost(t *testing.T) {
	s, _ := withPeople(t, map[string]string{"root": "admin"})
	r := parser.Report{Scanner: "nessus", Asset: parser.Asset{Kind: "host", Name: "srv"}, Scanned: time.Now(), Findings: []parser.Finding{finding("CVE-2026-0001", "High", "1", "2")}}
	_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "x", actor: "local:x"})
	ok(t, err)
	a, web := s.reports.Load().All()[0], ""
	for _, h := range s.fresh().Inv.Hosts {
		if h.Name == "web" {
			web = h.ID
		}
	}
	ok(t, s.changeReports(t.Context(), handedBy{}, func(c *assets.Change, h *assets.Handed) error { return c.Join(c.Get(a.ID), web, h) }))
	rows, err := s.db.TakenOf(t.Context(), web, 10)
	ok(t, err)
	equal(t, "lines", len(rows), 1)
}

// What a connection fetched is brought by the connection, and a round that finds nothing new leaves no line.
func TestAConnectionBringsReports(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, at := on[0], time.Now().Add(-time.Hour)
	of["East"].units["web"] = &toyUnit{1, "p", "", []parser.Report{imageReport("web:1", "d1", at, "CVE-1", "CVE-2")}}
	fetchNow(t, s, "East")
	fetchNow(t, s, "East")
	of["East"].units["web"] = &toyUnit{2, "p", "", []parser.Report{imageReport("web:1", "d2", at.Add(time.Minute), "CVE-1", "CVE-3")}}
	fetchNow(t, s, "East")
	rows, all, err := s.db.LatestTaken(t.Context(), 10)
	ok(t, err)
	if all != 2 || len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
	for i, r := range rows {
		equal(t, "who", []any{r.Name, strings.HasPrefix(r.Actor, "connection:"), r.Scanner, r.Asset, r.New}, []string{"[East true Trivy web:1 1]", "[East true Trivy web:1 2]"}[i])
	}
	rows, all, err = s.db.LatestTaken(t.Context(), 1)
	ok(t, err)
	equal(t, "the newest", []int{len(rows), all, rows[0].New}, "[1 2 1]")
}

// What goes because nothing lists it any more, or because the settings leave it out, says so.
func TestWhatAConnectionTakesAway(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, at := on[0], time.Now().Add(-time.Hour)
	of["East"].units["web"] = &toyUnit{1, "p", "", []parser.Report{imageReport("web:1", "d1", at, "CVE-1", "CVE-2")}}
	of["East"].units["db"] = &toyUnit{1, "p", "", []parser.Report{imageReport("db:1", "d2", at, "CVE-1")}}
	fetchNow(t, s, "East")
	claim, free := s.claim(t.Context(), "trivy")
	if claim == nil {
		t.Fatal("somebody else works on it")
	}
	defer free()
	refused, err := (&taker{s: s, scanner: "trivy", claim: claim}).Apply(t.Context(), []connect.Hand{{Asset: connect.AssetKey("image", "web:1"), Remove: true}, {Asset: connect.AssetKey("image", "db:1"), Out: true}})
	ok(t, err)
	equal(t, "refused", len(refused), 0)
	rows, _, err := s.db.LatestTaken(t.Context(), 10)
	ok(t, err)
	got := map[string]int{}
	for _, r := range rows {
		if r.Gone > 0 {
			got[r.Asset+" "+r.Why+" "+r.Name] = r.Gone
		}
	}
	equal(t, "gone", got, map[string]int{"web:1 not-listed East": 2, "db:1 left-out East": 1})
}

// An image that goes because a report has its right name leaves a line too: its findings go with it.
func TestAWrongNameLeavesALine(t *testing.T) {
	s, _ := withPeople(t, map[string]string{"root": "admin"})
	send := func(actor, name, build string, cves ...string) {
		t.Helper()
		r := imageReport(name, build, time.Now(), cves...)
		r.Asset.Used = []string{"shop/web"}
		_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: actor, actor: actor})
		ok(t, err)
	}
	send("local:ana", "nginx:nginx:1.16.1", "a", "CVE-1", "CVE-2")
	send("token:pipeline", "nginx:1.16.1", "b", "CVE-3")
	rows, _, err := s.db.LatestTaken(t.Context(), 10)
	ok(t, err)
	found := false
	for _, r := range rows {
		found = found || r.Actor == "token:pipeline" && r.Asset == "nginx:nginx:1.16.1" && r.Gone == 2 && r.Why == store.Renamed
	}
	if !found {
		t.Errorf("%+v", rows)
	}
}
