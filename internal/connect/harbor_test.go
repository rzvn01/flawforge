package connect

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

const harborType = "application/vnd.security.vulnerability.report; version=1.1"

// registry plays Harbor 2.16 as its swagger.yaml and its code say: unknown parameters and pages of over 100 are refused, a
// wrong secret sees the public projects, and a slash in a name is encoded twice.
type registry struct {
	*httptest.Server
	projects []*registryProject
	bad      *trouble
	asked    []string
	page     func(path string, page int) // before a page is answered
	size     int                         // of the pages, when the server gives fewer than it is asked for
}

type registryProject struct {
	name           string
	public         bool
	closed, noAdds bool
	repositories   []*registryRepository
}

type registryRepository struct {
	name   string
	images []*registryImage
}

type registryImage struct {
	kind, digest string
	created      any // instead of an hour before it was pushed
	tags         []string
	pushed       time.Time
	status       string // empty: never scanned
	scanner      string
	end          time.Time
	complete     int
	cves         []string
	noReport     bool
}

func newRegistry(t *testing.T) *registry {
	g := &registry{}
	g.Server = httptest.NewTLSServer(g)
	t.Cleanup(g.Close)
	return g
}

func scanned(digest string, day int, tags string, cves ...string) *registryImage {
	at := time.Date(2026, 1, day, 0, 0, 0, 0, time.UTC)
	return &registryImage{kind: "IMAGE", digest: "sha256:" + digest, tags: strings.Fields(tags), pushed: at, end: at.Add(time.Hour), status: "Success", scanner: "Trivy", complete: 100, cves: cves}
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"errors":[{"code":"%s","message":"INNER TEXT"}]}`, code)
}

func rowsOf[T any](g *registry, w http.ResponseWriter, r *http.Request, all []T) {
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, err := strconv.Atoi(r.URL.Query().Get("page_size"))
	if err != nil || size > 100 || size < 1 || page < 1 {
		refuse(w, 422, "UNPROCESSABLE")
		return
	}
	if g.size > 0 {
		size = min(size, g.size)
	}
	from := min((page-1)*size, len(all))
	out := all[from:min(from+size, len(all))]
	if out == nil {
		out = []T{}
	}
	w.Header().Set("X-Total-Count", strconv.Itoa(len(all)))
	json.NewEncoder(w).Encode(out)
}

func (g *registry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	g.asked = append(g.asked, path)
	if r.Method != "GET" {
		refuse(w, 405, "METHOD")
		return
	}
	if g.bad.meets(w, r) {
		return
	}
	user, secret, _ := r.BasicAuth()
	in := user == "robot$flawforge" && secret == "secret-of-the-test"
	path, found := strings.CutPrefix(path, "/api/v2.0/")
	if !found {
		refuse(w, 404, "NOT_FOUND")
		return
	}
	known := map[string]string{"projects": "page page_size with_detail", "repositories": "page page_size sort", "artifacts": "page page_size sort q with_tag with_scan_overview"}
	part := strings.Split(path, "/")
	for name := range r.URL.Query() {
		if !slices.Contains(strings.Fields(known[part[len(part)-1]]), name) {
			refuse(w, 400, "the parameter is not known")
			return
		}
	}
	if page, _ := strconv.Atoi(r.URL.Query().Get("page")); g.page != nil && page > 0 {
		g.page(part[len(part)-1], page)
	}
	switch {
	case path == "systeminfo":
		if !in {
			w.Write([]byte(`{"auth_mode":"db_auth","harbor_version":null}`))
			return
		}
		fmt.Fprintf(w, `{"auth_mode":"db_auth","harbor_version":"v2.16.0-a1b2c3","registry_url":"harbor.example.org","external_url":"https://harbor.example.org"}`)
		return
	case path == "projects":
		list := []map[string]any{}
		for _, p := range g.projects {
			if in || p.public {
				list = append(list, map[string]any{"name": p.name, "project_id": 1, "metadata": map[string]string{"public": strconv.FormatBool(p.public)}})
			}
		}
		rowsOf(g, w, r, list)
		return
	}
	i := slices.IndexFunc(g.projects, func(p *registryProject) bool { return len(part) > 2 && p.name == part[1] })
	if i < 0 {
		refuse(w, 404, "NOT_FOUND")
		return
	}
	p := g.projects[i]
	if !in || p.closed {
		refuse(w, 403, "FORBIDDEN")
		return
	}
	if len(part) == 3 && part[2] == "repositories" {
		list := []map[string]any{}
		for _, x := range p.repositories {
			list = append(list, map[string]any{"name": p.name + "/" + x.name})
		}
		rowsOf(g, w, r, list)
		return
	}
	once, _ := url.PathUnescape(part[3])
	name, _ := url.PathUnescape(once)
	i = slices.IndexFunc(p.repositories, func(x *registryRepository) bool {
		return x.name == name && (!strings.Contains(name, "/") || once != name)
	})
	if i < 0 {
		refuse(w, 404, "NOT_FOUND")
		return
	}
	x := p.repositories[i]
	if !strings.Contains(r.Header.Get("X-Accept-Vulnerabilities"), harborType) {
		refuse(w, 400, "MIME")
		return
	}
	if len(part) == 5 && part[4] == "artifacts" {
		all := slices.Clone(x.images)
		if q := r.URL.Query().Get("q"); q == "tags=*" {
			all = slices.DeleteFunc(all, func(a *registryImage) bool { return len(a.tags) == 0 })
		} else if q != "" {
			refuse(w, 400, "Q")
			return
		}
		if r.URL.Query().Get("sort") != "-push_time" {
			refuse(w, 400, "SORT")
			return
		}
		slices.SortStableFunc(all, func(a, b *registryImage) int { return b.pushed.Compare(a.pushed) })
		list := []map[string]any{}
		for _, a := range all {
			tags := []map[string]any{}
			for _, t := range a.tags {
				tags = append(tags, map[string]any{"name": t, "push_time": a.pushed})
			}
			one := map[string]any{"type": a.kind, "digest": a.digest, "push_time": a.pushed, "tags": tags, "extra_attrs": map[string]any{"architecture": "amd64", "created": cmp.Or(a.created, any(a.pushed.Add(-time.Hour))), "config": nil}}
			if len(tags) == 0 {
				one["tags"] = nil
			}
			if a.status != "" {
				scan := map[string]any{"report_id": "r-" + a.digest, "scan_status": a.status, "end_time": a.end, "complete_percent": a.complete}
				if a.status == "Success" {
					scan["scanner"] = map[string]string{"name": a.scanner, "vendor": "x", "version": "v0.70.0"}
				}
				one["scan_overview"] = map[string]any{harborType: scan}
			}
			list = append(list, one)
		}
		rowsOf(g, w, r, list)
		return
	}
	if len(part) != 8 || part[6] != "additions" || part[7] != "vulnerabilities" {
		refuse(w, 404, "NOT_FOUND")
		return
	}
	if p.noAdds {
		refuse(w, 403, "FORBIDDEN")
		return
	}
	i = slices.IndexFunc(x.images, func(a *registryImage) bool { return a.digest == part[5] })
	if i < 0 {
		refuse(w, 404, "NOT_FOUND")
		return
	}
	a := x.images[i]
	if a.status != "Success" || a.noReport {
		w.Write([]byte("{}"))
		return
	}
	list := []map[string]any{}
	for _, c := range a.cves {
		list = append(list, map[string]any{"id": c, "package": "openssl", "version": "1.1", "fix_version": "1.2", "severity": "High", "description": "x", "links": []string{"https://avd.aquasec.com/nvd/" + c},
			"preferred_cvss": map[string]any{"score_v3": nil}, "vendor_attributes": map[string]any{"CVSS": map[string]any{"nvd": map[string]any{"V3Score": 7.5, "V3Vector": "x"}}}})
	}
	json.NewEncoder(w).Encode(map[string]any{harborType: map[string]any{"generated_at": a.end, "scanner": map[string]string{"name": "Trivy", "version": "v0.70.0"}, "severity": "High", "vulnerabilities": list}})
}

func (g *registry) open(t *testing.T, secret string, more map[string]any) *harbor {
	if more["registry"] == nil {
		more = maps.Clone(more)
		if more == nil {
			more = map[string]any{}
		}
		more["registry"] = "harbor.example.org" // the server of the test has another address
	}
	return opened(t, harborKind, g.Server, "robot$flawforge", secret, more).(*harbor)
}

func keys(list *Listing, later bool) string {
	var out []string
	for _, u := range list.Units {
		if u.Later == later {
			out = append(out, u.Key)
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestHarborLists(t *testing.T) {
	g := newRegistry(t)
	chart, signed := scanned("c", 20, "1.0"), scanned("d", 21, "sha256-"+strings.Repeat("ab", 32)+".sig")
	chart.kind = "CHART"
	failed, never, running, other := scanned("e1", 9, "failed"), scanned("e2", 9, "never"), scanned("e3", 9, "running"), scanned("e4", 9, "other")
	failed.status, never.status, running.status, other.scanner = "Error", "", "Running", "Clair"
	half := scanned("f", 5, "half", "CVE-2026-0009")
	half.complete = 50
	var many []*registryImage
	for i := range 150 {
		many = append(many, scanned(fmt.Sprint("m", i), i+1, fmt.Sprint("b", i)))
	}
	g.projects = []*registryProject{
		{name: "shop", repositories: []*registryRepository{
			{name: "web/front", images: []*registryImage{scanned("a1", 1, "1.4.1", "CVE-2026-0001"), scanned("a2", 2, "latest 1.4 1.4.2", "CVE-2026-0002"), scanned("a3", 3, "", "CVE-2026-0003"), chart, signed}},
			{name: "state", images: []*registryImage{failed, never, running, other, half}},
		}},
		{name: "ci", repositories: []*registryRepository{{name: "build", images: many}}},
		{name: "library", public: true, closed: true},
		{name: "locked", closed: true},
	}
	x := g.open(t, "secret-of-the-test", map[string]any{"newest": 3})
	list, err := x.List(t.Context(), "")
	ok(t, err)
	if got, want := keys(list, false), "ci/build:b147 ci/build:b148 ci/build:b149 shop/web/front:1.4 shop/web/front:1.4.1 shop/web/front:1.4.2 shop/web/front:latest"; got != want {
		t.Errorf("%s\ninstead of %s", got, want)
	}
	if got, want := keys(list, true), "shop/state:failed shop/state:never shop/state:running"; got != want {
		t.Errorf("%s\ninstead of %s", got, want)
	}
	for _, u := range list.Units { // so that the newer version is known
		if day := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC); u.Key == "shop/web/front:1.4" && (!u.Pushed.Equal(day) || !u.Built.Equal(day.Add(-time.Hour))) {
			t.Error(u.Built, u.Pushed)
		}
	}
	for _, want := range []string{"Of 8 images", "1 was never scanned", "1 could not be scanned", "1 is being scanned", "1 public project"} {
		if !strings.Contains(list.Note, want) {
			t.Errorf("%q does not say %q", list.Note, want)
		}
	}
	if len(list.Unread) != 1 || StatusOf(list.Unread["locked"]) != 403 {
		t.Error(list.Unread)
	}
	// All that there is, over several pages, one name each, also without a tag.
	x = g.open(t, "secret-of-the-test", map[string]any{"newest": 1000, "untagged": true, "oneName": true, "projects": []string{"shop", "c*"}})
	list, err = x.List(t.Context(), "")
	ok(t, err)
	if got := keys(list, false); !strings.Contains(got, "shop/web/front:1.4.2 ") && !strings.HasSuffix(got, "shop/web/front:1.4.2") || strings.Contains(got, "front:latest") || !strings.Contains(got, "shop/web/front@sha256:a3") || strings.Count(got, "ci/build:") != 150 {
		t.Error(got)
	}
	if !strings.Contains(list.Note, "1 was scanned by another scanner") {
		t.Error(list.Note)
	}
	for _, u := range list.Units {
		if u.Later {
			continue
		}
		got, err := x.Get(t.Context(), &u)
		ok(t, err)
		r := got[0]
		switch u.Key {
		case "shop/web/front:1.4.2":
			f := r.Findings[0]
			if r.Scanner != "trivy" || r.Asset.Name != "harbor.example.org/shop/web/front:1.4.2" || r.Asset.ID != "sha256:a2" || r.Partial != "" || f.CVE != "CVE-2026-0002" || f.Fixed != "1.2" || f.Severity != "High" || *f.Score != 7.5 || r.Version != "v0.70.0" || r.Scanned.Day() != 2 {
				t.Errorf("%+v", r)
			}
		case "shop/state:half":
			if r.Partial == "" {
				t.Error("a platform that could not be scanned is not mentioned")
			}
		case "shop/web/front@sha256:a3":
			if r.Asset.Name != "harbor.example.org/shop/web/front@sha256:a3" {
				t.Error(r.Asset)
			}
		}
	}
	// A project that is named but not there.
	x = g.open(t, "secret-of-the-test", map[string]any{"projects": []string{"shop", "nothing"}})
	list, err = x.List(t.Context(), "")
	ok(t, err)
	says(t, list.Unread["nothing"], "does not see this project")
	_, err = x.Check(t.Context())
	says(t, err, "Project nothing")
	_, err = g.open(t, "secret-of-the-test", map[string]any{"projects": []string{"nothing"}}).List(t.Context(), "")
	says(t, err, "none of the projects")
}

func TestHarborSameNameAsTrivy(t *testing.T) {
	g := newRegistry(t)
	g.projects = []*registryProject{{name: "shop", repositories: []*registryRepository{{name: "web", images: []*registryImage{scanned("a", 1, "1", "CVE-2026-0001")}}}}}
	_, err := opened(t, harborKind, g.Server, "robot$flawforge", "secret-of-the-test", nil).List(t.Context(), "")
	says(t, err, "pulled from another registry than")
	unsaid(t, err, "harbor.example.org")
	for name, want := range map[string]string{"harbor.example.org": "harbor.example.org/shop/web:1", "docker.io": "shop/web:1", "r.example.org:5000/": "r.example.org:5000/shop/web:1"} {
		x := g.open(t, "secret-of-the-test", map[string]any{"registry": name})
		list, err := x.List(t.Context(), "")
		ok(t, err)
		got, err := x.Get(t.Context(), &list.Units[0])
		ok(t, err)
		trivy, err := report.Parse(strings.NewReader(`{"SchemaVersion":2,"ArtifactName":"`+strings.TrimPrefix(want, "docker.io/")+`","ArtifactType":"container_image","Metadata":{"RepoDigests":["`+repositoryOf(want)+`@sha256:a"]},"Results":[{"Target":"x","Class":"os-pkgs"}]}`), 1<<20)
		ok(t, err)
		if a, b := got[0].Asset, trivy[0].Asset; a.Name != want || a.Name != b.Name || a.ID != b.ID || a.Kind != b.Kind {
			t.Errorf("%+v and %+v", a, b)
		}
	}
}

func repositoryOf(name string) string { return name[:strings.LastIndexByte(name, ':')] }

// Nothing may count as fixed because Harbor could not say something.
func TestHarborRounds(t *testing.T) {
	g := newRegistry(t)
	a, b := scanned("a", 1, "1 latest", "CVE-2026-0001", "CVE-2026-0002"), scanned("b", 1, "7", "CVE-2026-0003")
	shop, ci := &registryProject{name: "shop", repositories: []*registryRepository{{name: "web", images: []*registryImage{a}}}}, &registryProject{name: "ci", repositories: []*registryRepository{{name: "job", images: []*registryImage{b}}}}
	g.projects = []*registryProject{shop, ci}
	r := newRounds(harborKind, g.open(t, "secret-of-the-test", nil))
	const one, latest, job = "image:harbor.example.org/shop/web:1", "image:harbor.example.org/shop/web:latest", "image:harbor.example.org/ci/job:7"
	step := func(what, want string) {
		t.Helper()
		_, err := r.round(t)
		if want == "" {
			ok(t, err)
		} else {
			says(t, err, want)
		}
		if len(r.fixed) > 0 || len(r.gone) > 0 {
			t.Errorf("%s: fixed %v, gone %v", what, r.fixed, r.gone)
		}
		if r.cves(one) != "CVE-2026-0001 CVE-2026-0002" || r.cves(latest) != r.cves(one) || r.cves(job) != "CVE-2026-0003" {
			t.Errorf("%s: %s, %s, %s", what, r.cves(one), r.cves(latest), r.cves(job))
		}
		if !r.assets[one].Stopped.IsZero() || !r.assets[job].Stopped.IsZero() {
			t.Errorf("%s: something stopped", what)
		}
		r.now = r.now.Add(100 * time.Hour) // longer than something may be missing
	}
	step("the first", "")
	reads := strings.Count(strings.Join(g.asked, "\n"), "/additions/")
	step("nothing new", "")
	if n := strings.Count(strings.Join(g.asked, "\n"), "/additions/"); n != reads || reads != 4 { // two to try the right, and two that are read, because two names are one report
		t.Errorf("%d and %d reports", reads, n)
	}
	a.status = "Running"
	step("scanned again", "")
	a.status = "Error"
	step("the scan failed", "")
	a.status, a.end, a.noReport = "Success", a.end.Add(time.Hour), true
	step("the report is not there yet", "")
	a.noReport = false
	step("it is there", "")
	ci.closed = true
	step("a project is closed", "")
	ci.closed, ci.noAdds, b.end = false, true, b.end.Add(time.Hour)
	r.line.Connector = g.open(t, "secret-of-the-test", nil)
	step("the right to read reports is gone", "")
	ci.noAdds = false
	r.line.Connector = g.open(t, "wrong", nil)
	step("a wrong secret", "refused the robot account")
	r.line.Connector = g.open(t, "secret-of-the-test", nil)
	for _, bad := range []*trouble{{status: 500, times: 1}, {status: 500, times: 1, path: "/artifacts"}, {times: 1, cut: true, path: "/projects"}} {
		g.bad = bad
		a.end = a.end.Add(time.Hour)
		if bad.cut {
			step("cut", "broke off")
		} else {
			step("broken", "problem of its own")
		}
	}
	g.bad = &trouble{status: 429, times: 3}
	step("busy", "")
	g.bad = &trouble{status: 429, times: 4}
	step("very busy", "too many requests")

	// Now really: a new build with one fix, and an image that is deleted.
	c := scanned("c", 3, "1 latest", "CVE-2026-0002")
	a.tags = nil
	shop.repositories[0].images = append(shop.repositories[0].images, c)
	if _, err := r.round(t); err != nil || len(r.fixed) != 2 || r.cves(one) != "CVE-2026-0002" {
		t.Error(err, r.fixed, r.cves(one))
	}
	r.fixed, ci.repositories = nil, nil
	for range 2 {
		_, err := r.round(t)
		ok(t, err)
		r.now = r.now.Add(100 * time.Hour)
	}
	if len(r.fixed) > 0 || fmt.Sprint(r.gone) != "["+job+"]" {
		t.Error("deleted:", r.fixed, r.gone)
	}
}

// Harbor says when an image was built. What is no time is not kept.
func TestHarborLongTime(t *testing.T) {
	g := newRegistry(t)
	a := scanned("d1", 1, "1", "CVE-2026-0001")
	a.created = strings.Repeat("9", 1<<20)
	g.projects = []*registryProject{{name: "shop", repositories: []*registryRepository{{name: "r", images: []*registryImage{a}}}}}
	list, err := g.open(t, "secret-of-the-test", nil).images(t.Context(), "shop", "r")
	if err != nil || len(list) != 1 || list[0].Attrs.Created != "" {
		t.Error(err, len(list))
	}
}

// What moves to another page while the pages are read is there again the next time, and nothing happens until then.
func TestHarborPages(t *testing.T) {
	g := newRegistry(t)
	p := &registryProject{name: "shop"}
	for i := range 250 {
		p.repositories = append(p.repositories, &registryRepository{name: fmt.Sprintf("r%03d", i), images: []*registryImage{scanned(fmt.Sprint("d", i), 1, "1", "CVE-2026-0001")}})
	}
	g.projects = []*registryProject{p}
	r := newRounds(harborKind, g.open(t, "secret-of-the-test", nil))
	result, err := r.round(t)
	if err != nil || result.Assets != 250 {
		t.Fatal(result, err)
	}
	g.page = func(path string, page int) {
		if path == "repositories" && page == 2 {
			p.repositories, g.page = p.repositories[1:], nil // r100 moves to the page that was read already
		}
	}
	result, err = r.round(t)
	if err != nil || result.Units != 248 || len(r.gone)+len(r.fixed) > 0 {
		t.Error(result, err, r.gone, r.fixed)
	}
	r.now = r.now.Add(4 * time.Hour)
	result, err = r.round(t)
	if err != nil || result.Units != 249 {
		t.Error(result, err)
	}
	g.size = 30 // a server that gives less than it is asked for
	r.now = r.now.Add(100 * time.Hour)
	if result, err = r.round(t); err != nil || result.Units != 249 || fmt.Sprint(r.gone) != "[image:harbor.example.org/shop/r000:1]" {
		t.Error(result, err, r.gone)
	}
}

func TestHarborCheck(t *testing.T) {
	g := newRegistry(t)
	p := &registryProject{name: "shop", repositories: []*registryRepository{{name: "a/b", images: []*registryImage{scanned("a", 1, "1")}}}}
	g.projects = []*registryProject{p, {name: "library", public: true, closed: true}}
	check := func(secret string) (string, error) { return g.open(t, secret, nil).Check(t.Context()) }
	text, err := check("secret-of-the-test")
	if err != nil || text != "Works. Harbor v2.16.0, 1 project. Their images are named harbor.example.org/…" {
		t.Error(text, err)
	}
	_, err = check("wrong")
	says(t, err, "refused the robot account")
	p.noAdds = true
	_, err = check("secret-of-the-test")
	says(t, err, "read artifact addition")
	p.closed = true
	_, err = check("secret-of-the-test")
	says(t, err, "One of the projects")
	unsaid(t, err, "shop")
	g.projects = g.projects[1:]
	_, err = check("secret-of-the-test")
	says(t, err, "sees no project")
	g.bad = &trouble{status: 401, times: 1}
	_, err = check("secret-of-the-test")
	says(t, err, "refused the robot account")
	g.bad = &trouble{status: 404, times: 1}
	_, err = check("secret-of-the-test")
	says(t, err, "404")
	g.bad = &trouble{status: 200, times: 1}
	_, err = check("secret-of-the-test")
	says(t, err, "not one of Harbor")

	other := opened(t, harborKind, g.Server, "robot$flawforge", "secret-of-the-test", map[string]any{fieldCA: "", fieldFingerprint: strings.Repeat("ab", 32)})
	_, err = other.Check(t.Context())
	says(t, err, "certificate")
	g.Close()
	_, err = check("secret-of-the-test")
	says(t, err, "refuses the connection")
	if _, wrong := build(harborKind, Values{"name": json.RawMessage(`"A"`), "address": json.RawMessage(`"x"`), "registry": json.RawMessage(`"https://x"`)}, nil); len(wrong) != 1 {
		t.Error(wrong)
	}
}

// A project with a very large report is read as a stream.
func TestHarborLargeReport(t *testing.T) {
	g := newRegistry(t)
	a := scanned("a", 1, "1")
	for i := range 20_000 {
		a.cves = append(a.cves, fmt.Sprintf("CVE-2026-%05d", i))
	}
	g.projects = []*registryProject{{name: "shop", repositories: []*registryRepository{{name: "a", images: []*registryImage{a}}}}}
	x := g.open(t, "secret-of-the-test", nil)
	list, err := x.List(t.Context(), "")
	ok(t, err)
	got, err := x.Get(t.Context(), &list.Units[0])
	if ok(t, err); len(got[0].Findings) != 20_000 {
		t.Error(len(got[0].Findings))
	}
	g.projects[0].repositories = nil
	x.Done()
	if _, err := x.Get(t.Context(), &list.Units[0]); !errors.Is(err, ErrGone) {
		t.Error(err)
	}
}

func (h *harbor) client() *Web { return h.web }

// unsaid is for words of the source, which are in the log and not in what the page shows.
func unsaid(t *testing.T, err error, word string) {
	t.Helper()
	p, ok := errors.AsType[*Problem](err)
	if !ok || strings.Contains(p.Text+p.Do, word) || !strings.Contains(err.Error(), word) {
		t.Errorf("%q is shown, or is not in the log: %v", word, err)
	}
}
