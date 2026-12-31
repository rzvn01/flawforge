package connect

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// tracker plays Dependency-Track. Version 4 answers with all findings at once, version 5 always in pages. Its answers have
// the form of those of a real 4.14.8.
type tracker struct {
	*httptest.Server
	version               string
	projects              []map[string]any
	findings              map[string][]map[string]any
	portfolio, vulnerable bool // the permissions of the key
	closed                map[string]bool
	bad                   *trouble
	asked                 []string
	page                  func(page int)
	most                  int // rows on a page
}

func newTracker(t *testing.T) *tracker {
	d := &tracker{version: "4.14.8", findings: map[string][]map[string]any{}, portfolio: true, vulnerable: true, closed: map[string]bool{}, most: 1 << 30}
	d.Server = httptest.NewTLSServer(d)
	t.Cleanup(d.Close)
	return d
}

func (d *tracker) put(id, name, version string, more map[string]any, vulns ...string) map[string]any {
	at := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).UnixMilli()
	p := map[string]any{"uuid": id, "name": name, "version": version, "classifier": "APPLICATION", "active": true, "isLatest": false, "collectionLogic": "NONE", "lastBomImport": at, "lastVulnerabilityAnalysis": at + 1000, "tags": []any{},
		"metrics": map[string]any{"components": 3, "vulnerabilities": len(vulns), "suppressed": 0, "lastOccurrence": time.Now().UnixMilli()}}
	for k, v := range more {
		p[k] = v
	}
	d.projects = append(d.projects, p)
	d.findings[id] = nil
	for _, v := range vulns {
		d.find(id, v, "", false)
	}
	return p
}

// find adds a finding: "CVE-2026-1", or "GHSA-x=CVE-2026-1" for one with another name.
func (d *tracker) find(project, vuln, state string, suppressed bool) {
	name, alias, _ := strings.Cut(vuln, "=")
	aliases := []map[string]string{}
	if alias != "" {
		aliases = append(aliases, map[string]string{"cveId": alias, "ghsaId": name})
	}
	analysis := map[string]any{"isSuppressed": suppressed}
	if state != "" {
		analysis["state"] = state
	}
	d.findings[project] = append(d.findings[project], map[string]any{
		"component":     map[string]any{"uuid": "c", "name": "core", "group": "org.example", "version": "1.0", "purl": "pkg:maven/org.example/core@1.0", "latestVersion": "9"},
		"vulnerability": map[string]any{"uuid": "v", "source": "GITHUB", "vulnId": name, "title": "A title", "description": "x", "severity": "HIGH", "cvssV3BaseScore": 8.1, "published": 1709161046000, "references": "* [https://example.org/a](https://example.org/a)\n* [https://example.org/b](https://example.org/b)", "aliases": aliases},
		"analysis":      analysis, "attribution": map[string]any{"analyzerIdentity": "INTERNAL_ANALYZER"}, "matrix": project + ":c:v"})
}

func (d *tracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.asked = append(d.asked, r.URL.Path)
	if d.bad.meets(w, r) {
		return
	}
	if r.Method != "GET" {
		w.WriteHeader(405)
		return
	}
	if r.URL.Path == "/api/version" {
		fmt.Fprintf(w, `{"version":%q,"application":"Dependency-Track","framework":{"name":"Alpine","version":"3.11.0"}}`, d.version)
		return
	}
	if r.Header.Get("X-Api-Key") != "secret-of-the-test" {
		w.WriteHeader(401)
		return
	}
	number := func(name string, or int) int {
		n, err := strconv.Atoi(r.URL.Query().Get(name))
		if err != nil {
			return or
		}
		return n
	}
	page, size := number("pageNumber", 1), min(number("pageSize", 100), d.most)
	send := func(all []map[string]any, paged bool) {
		w.Header().Set("X-Total-Count", strconv.Itoa(len(all)))
		if paged {
			from := min((page-1)*size, len(all))
			all = all[from:min(from+size, len(all))]
		}
		if all == nil {
			all = []map[string]any{}
		}
		json.NewEncoder(w).Encode(all)
	}
	id, one := strings.CutPrefix(r.URL.Path, "/api/v1/finding/project/")
	switch {
	case r.URL.Path == "/api/v1/project":
		if !d.portfolio {
			w.WriteHeader(403)
			return
		}
		if d.page != nil {
			d.page(page)
		}
		send(slices.DeleteFunc(slices.Clone(d.projects), func(p map[string]any) bool {
			return r.URL.Query().Get("excludeInactive") == "true" && p["active"] == false || d.closed[p["uuid"].(string)]
		}), true)
	case one:
		if !d.vulnerable || d.closed[id] {
			w.WriteHeader(403)
			w.Write([]byte("INNER TEXT"))
			return
		}
		found, known := d.findings[id]
		if !known {
			w.WriteHeader(404)
			w.Write([]byte("The project could not be found."))
			return
		}
		send(slices.DeleteFunc(slices.Clone(found), func(f map[string]any) bool {
			return r.URL.Query().Get("suppressed") != "true" && f["analysis"].(map[string]any)["isSuppressed"] == true
		}), d.version[0] == '5')
	default:
		w.WriteHeader(404)
	}
}

func (d *tracker) open(t *testing.T, key string, more map[string]any) *track {
	return opened(t, trackKind, d.Server, "", key, more).(*track)
}

func TestTrackNames(t *testing.T) {
	const digest = "sha256:0123"
	for _, c := range []struct {
		name, version, kind, purl string
		latest                    bool
		want                      report.Asset
	}{
		{"shop", "1.2", "APPLICATION", "pkg:maven/x/shop@1.2", false, report.Asset{Kind: "app", Name: "shop 1.2"}},
		{"shop", "1.2", "LIBRARY", "", true, report.Asset{Kind: "app", Name: "shop"}},
		{"shop", "", "", "", false, report.Asset{Kind: "app", Name: "shop"}},
		{"docker.io/library/nginx", "1.25", "CONTAINER", "", false, report.Asset{Kind: "image", Name: "nginx:1.25"}},
		{"registry.example.org:5000/a/b", "", "CONTAINER", "", false, report.Asset{Kind: "image", Name: "registry.example.org:5000/a/b:latest"}},
		{"registry.example.org/a/b:7", digest, "CONTAINER", "", true, report.Asset{Kind: "image", Name: "registry.example.org/a/b:7", ID: digest}},
		{"b", "7", "APPLICATION", "pkg:oci/b@sha256%3A0123?arch=amd64&repository_url=registry.example.org%2Fa%2Fb", false, report.Asset{Kind: "image", Name: "registry.example.org/a/b:7", ID: digest}},
		{"b", digest, "", "pkg:oci/b@sha256%3A0123?repository_url=index.docker.io/library/b&tag=3", false, report.Asset{Kind: "image", Name: "b:3", ID: digest}},
		{"b", digest, "CONTAINER", "", false, report.Asset{Kind: "image", Name: "b@" + digest, ID: digest}},
		{"team/web", "2", "", "pkg:docker/team/web@2?repository_url=gcr.io", false, report.Asset{Kind: "image", Name: "gcr.io/team/web:2"}},
	} {
		got := (&track{latest: c.latest}).asset(&trackProject{Name: c.name, Version: c.version, Classifier: c.kind, Purl: c.purl})
		if got.Kind != c.want.Kind || got.Name != c.want.Name || got.ID != c.want.ID {
			t.Errorf("%s %s: %+v instead of %+v", c.name, c.version, got, c.want)
		}
	}
}

func TestTrackLists(t *testing.T) {
	d := newTracker(t)
	d.put("1", "shop", "1.0", map[string]any{"tags": []any{map[string]string{"name": "prod"}}}, "CVE-2026-0001", "GHSA-aaaa=CVE-2026-0002", "GHSA-bbbb")
	d.put("2", "shop", "2.0", map[string]any{"isLatest": true, "metrics": map[string]any{"components": 1, "suppressed": 1}}, "CVE-2026-0003")
	d.find("2", "CVE-2026-0004", "", true)
	d.find("2", "CVE-2026-0005", "NOT_AFFECTED", false)
	d.find("2", "CVE-2026-0006", "IN_TRIAGE", false)
	d.put("3", "old", "1", map[string]any{"active": false}, "CVE-2026-0001")
	d.put("4", "family", "", map[string]any{"collectionLogic": "AGGREGATE_DIRECT_CHILDREN"})
	d.put("5", "empty", "1", map[string]any{"lastBomImport": nil, "lastVulnerabilityAnalysis": nil, "metrics": nil})
	d.put("6", "new", "1", map[string]any{"lastBomImport": time.Now().UnixMilli()})
	see := func(more map[string]any) (*track, *Listing) {
		x := d.open(t, "secret-of-the-test", more)
		list, err := x.List(t.Context(), "")
		ok(t, err)
		return x, list
	}
	get := func(x *track, list *Listing, key string) *report.Report {
		i := slices.IndexFunc(list.Units, func(u Unit) bool { return u.Key == key })
		got, err := x.Get(t.Context(), &list.Units[i])
		ok(t, err)
		return &got[0]
	}
	ids := func(r *report.Report) string {
		var out []string
		for _, f := range r.Findings {
			out = append(out, strings.TrimPrefix(f.CVE, "GHSA-bbbb")[min(9, len(strings.TrimPrefix(f.CVE, "GHSA-bbbb"))):])
		}
		return strings.Join(out, " ")
	}
	x, list := see(nil)
	if keys(list, false) != "1 2" || keys(list, true) != "5 6" {
		t.Error(keys(list, false), "|", keys(list, true))
	}
	for _, want := range []string{"1 project has no packages", "1 project waits", "1 finding is suppressed in Dependency-Track. It is listed here"} {
		if !strings.Contains(list.Note, want) {
			t.Errorf("%q does not say %q", list.Note, want)
		}
	}
	r := get(x, list, "1")
	f := r.Findings[1]
	if ids(r) != "0001 0002 " || r.Skipped != 0 || r.Asset.Name != "shop 1.0" || r.Scanner != "dependency-track" || r.Version != "4.14.8" || r.Scanned.Year() != 2026 ||
		f.Package != "org.example:core" || f.Installed != "1.0" || f.Fixed != "" || f.Severity != "High" || *f.Score != 8.1 || f.Published.Year() != 2024 || fmt.Sprint(f.Links) != "[https://example.org/a https://example.org/b]" {
		t.Errorf("%+v", r)
	}
	if got := ids(get(x, list, "2")); got != "0003 0004 0005 0006" {
		t.Error("something was dropped:", got)
	}
	x, list = see(map[string]any{"judged": true, "latest": true})
	if r := get(x, list, "latest shop"); ids(r) != "0003 0006" || r.Asset.Name != "shop" {
		t.Error(ids(r), r.Asset)
	}
	if !strings.Contains(list.Note, "is left out, as the settings say: suppressed, not affected, false positive or resolved. 1 of these is suppressed.") || !strings.Contains(list.Note, "2 projects have no version that is marked as latest") {
		t.Error(list.Note)
	}
	d.put("9", "shop", "3.0", map[string]any{"isLatest": true}, "CVE-2026-0009")
	x, list = see(map[string]any{"latest": true})
	if a, b := get(x, list, "2"), get(x, list, "9"); a.Asset.Name != "shop 2.0" || b.Asset.Name != "shop 3.0" || ids(b) != "0009" {
		t.Error("two that are latest:", a.Asset, b.Asset, ids(b))
	}
	if _, list = see(map[string]any{"tags": []string{"PROD"}}); keys(list, false) != "1" {
		t.Error(keys(list, false))
	}
	if _, list = see(map[string]any{"projects": []string{"ne*"}}); keys(list, true) != "6" {
		t.Error(keys(list, false), "|", keys(list, true))
	}
}

func TestTrackVersion5(t *testing.T) {
	d := newTracker(t)
	d.version = "5.2.3"
	p := d.put("1", "shop", "1.0", nil)
	delete(p, "active") // it has inactiveSince instead
	for i := range 250 {
		d.find("1", fmt.Sprintf("CVE-2026-%04d", i), "", false)
	}
	d.put("2", "old", "1", map[string]any{"inactiveSince": "2026-01-01T00:00:00Z"})
	for _, most := range []int{1 << 30, 100} { // the second would be a limit that it does not have yet
		d.most = most
		x := d.open(t, "secret-of-the-test", nil)
		list, err := x.List(t.Context(), "")
		ok(t, err)
		if len(list.Units) != 1 {
			t.Fatal(list.Units)
		}
		got, err := x.Get(t.Context(), &list.Units[0])
		ok(t, err)
		n := 0
		for _, r := range got {
			n += len(r.Findings)
		}
		if n != 250 {
			t.Error(n)
		}
	}
}

// The names of the projects are written into JSON for each unit, where some characters take six bytes.
func TestTrackLongNames(t *testing.T) {
	d := newTracker(t)
	for i := range 75 {
		d.put(fmt.Sprint(i), fmt.Sprint(i)+strings.Repeat("<", 140_000), "1", nil, "CVE-2026-0001")
	}
	if list, err := d.open(t, "secret-of-the-test", nil).List(t.Context(), ""); !errors.Is(err, errTooMany) {
		t.Error(list != nil, err)
	}
}

func TestTrackRounds(t *testing.T) {
	d := newTracker(t)
	shop := d.put("1", "shop", "1.0", map[string]any{"isLatest": true}, "CVE-2026-0001", "CVE-2026-0002")
	for i := range 220 {
		d.put(fmt.Sprint("m", i), fmt.Sprintf("many-%03d", i), "1", map[string]any{"isLatest": true}, "CVE-2026-0009")
	}
	r := newRounds(trackKind, d.open(t, "secret-of-the-test", map[string]any{"latest": true}))
	changed := time.Now().UnixMilli()
	again := func() { changed += 1000; shop["lastVulnerabilityAnalysis"] = changed }
	step := func(what, want string) {
		t.Helper()
		_, err := r.round(t)
		if want == "" {
			ok(t, err)
		} else {
			says(t, err, want)
		}
		if len(r.fixed)+len(r.gone) > 0 || r.cves("app:shop") != "CVE-2026-0001 CVE-2026-0002" || !r.assets["app:shop"].Stopped.IsZero() || r.cves("app:many-219") != "CVE-2026-0009" {
			t.Errorf("%s: fixed %v, gone %v, %s", what, r.fixed, r.gone, r.cves("app:shop"))
		}
		r.now = r.now.Add(100 * time.Hour)
	}
	step("the first", "")
	n := len(d.asked)
	step("nothing new", "")
	if got := len(d.asked) - n; got != 6 { // version, right, and four pages
		t.Error(got, d.asked[n:])
	}
	d.bad = &trouble{status: 500, times: 1}
	step("broken", "problem of its own")
	again()
	d.bad = &trouble{status: 502, times: 1, path: "/finding/project/1"}
	step("one project is broken", "")
	d.bad = &trouble{status: 429, times: 3, path: "/v1/project"}
	step("busy", "")
	again()
	d.bad = &trouble{times: 1, cut: true, path: "/finding/project/1"}
	step("cut", "")
	step("the next round reads it", "")
	d.vulnerable = false
	again()
	step("no right to read findings", "VIEW_VULNERABILITY")
	d.vulnerable, d.portfolio = true, false
	step("no right to read the portfolio", "VIEW_PORTFOLIO")
	d.portfolio = true
	good := r.line.Connector
	r.line.Connector = d.open(t, "wrong", map[string]any{"latest": true})
	step("a wrong key", "refused the API key")
	r.line.Connector = good
	shop["lastBomImport"] = changed + 5000
	d.findings["1"] = nil
	step("a new package list that was not looked at yet", "")
	all := d.projects
	d.projects = nil
	step("no project at all", "suddenly empty")
	d.projects = all

	// The next version takes the place of the one before: what it does not have any more is fixed.
	shop["isLatest"] = false
	d.put("9", "shop", "2.0", map[string]any{"isLatest": true, "lastBomImport": changed, "lastVulnerabilityAnalysis": changed + 9000}, "CVE-2026-0002")
	if _, err := r.round(t); err != nil || fmt.Sprint(r.fixed) != "[app:shop CVE-2026-0001]" || r.cves("app:shop") != "CVE-2026-0002" {
		t.Error(err, r.fixed, r.cves("app:shop"))
	}
	// A project that is not in use any more leaves, which is no fix.
	r.fixed = nil
	d.projects[len(d.projects)-1]["active"] = false
	for range 2 {
		_, err := r.round(t)
		ok(t, err)
		r.now = r.now.Add(100 * time.Hour)
	}
	if len(r.fixed) > 0 || fmt.Sprint(r.gone) != "[app:shop]" {
		t.Error(r.fixed, r.gone)
	}
	// Projects that move to another page while they are read.
	r.gone = nil
	d.page = func(page int) {
		if page == 2 {
			d.projects, d.page = d.projects[1:], nil
		}
	}
	for range 2 {
		_, err := r.round(t)
		ok(t, err)
		r.now = r.now.Add(4 * time.Hour)
	}
	if len(r.fixed)+len(r.gone) > 0 {
		t.Error(r.fixed, r.gone)
	}
}

func TestTrackCheck(t *testing.T) {
	d := newTracker(t)
	check := func(key string) (string, error) { return d.open(t, key, nil).Check(t.Context()) }
	if text, err := check("secret-of-the-test"); err != nil || !strings.Contains(text, "portfolio access control") {
		t.Error(text, err)
	}
	d.put("1", "shop", "1", nil)
	if text, err := check("secret-of-the-test"); err != nil || text != "Works. Dependency-Track 4.14.8, sees 1 active project." {
		t.Error(text, err)
	}
	_, err := check("wrong")
	says(t, err, "refused the API key")
	d.vulnerable = false
	_, err = check("secret-of-the-test")
	says(t, err, "may not read findings")
	d.bad = &trouble{status: 404, times: 1}
	_, err = check("secret-of-the-test")
	says(t, err, "no API of Dependency-Track")
	d.bad = &trouble{status: 200, times: 1} // the web page answers everything with itself
	_, err = check("secret-of-the-test")
	says(t, err, "The web page can have another one")
}

func (t *track) client() *Web { return t.web }
