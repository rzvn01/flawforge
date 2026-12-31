package connect

import (
	"context"
	"encoding/json"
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

// hub plays GitHub Enterprise Server, after the public documentation of the REST API: nobody has tried it on GitHub.
type hub struct {
	*httptest.Server
	alerts map[string][]object // by owner/name
	off    map[string]bool     // alerts disabled
	most   int                 // on a page
	bad    *trouble
	limit  int // the next answers are 403 with no requests left
	reset  time.Duration
	asked  []string
	links  string // how the next page is named: by a cursor, "page" or "unknown"
}

func newHub(t *testing.T) *hub {
	h := &hub{alerts: map[string][]object{}, off: map[string]bool{}, most: 100}
	h.Server = httptest.NewTLSServer(h)
	t.Cleanup(h.Close)
	return h
}

func (h *hub) add(repo, state, cve, pkg, severity string) object {
	n := len(h.alerts[repo]) + 1
	a := object{"number": n, "state": state, "updated_at": "2026-01-02T00:00:00Z", "html_url": "https://github.example.org/" + repo + "/security/dependabot/" + strconv.Itoa(n),
		"repository": object{"full_name": repo},
		"dependency": object{"package": object{"ecosystem": "npm", "name": pkg}, "manifest_path": "package-lock.json"},
		"security_advisory": object{"ghsa_id": "GHSA-xxxx", "cve_id": cve, "summary": "A summary", "description": "Text", "severity": severity, "cvss": object{"score": 7.5},
			"references": []object{{"url": "https://example.org/a"}}, "published_at": "2026-01-01T00:00:00Z"},
		"security_vulnerability": object{"severity": severity, "first_patched_version": object{"identifier": "2.0.0"}}}
	if cve == "" {
		a["security_advisory"].(object)["cve_id"] = nil
	}
	h.alerts[repo] = append(h.alerts[repo], a)
	return a
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.asked = append(h.asked, r.URL.Path+"?"+r.URL.RawQuery)
	if h.bad.meets(w, r) {
		return
	}
	if h.limit > 0 {
		h.limit--
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(h.reset).Unix(), 10))
		w.WriteHeader(403)
		fmt.Fprint(w, `{"message":"API rate limit exceeded INNER"}`)
		return
	}
	if r.Header.Get("Authorization") != "Bearer secret-of-the-test" {
		w.WriteHeader(401)
		return
	}
	var list []object
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v3/"), "/")
	switch {
	case r.Method == "GET" && len(parts) == 4 && parts[0] == "orgs" && parts[1] == "acme":
		var names []string
		for repo := range h.alerts {
			names = append(names, repo)
		}
		slices.Sort(names)
		for _, repo := range names {
			list = append(list, h.alerts[repo]...)
		}
	case r.Method == "GET" && len(parts) == 5 && parts[0] == "repos":
		repo := parts[1] + "/" + parts[2]
		if h.off[repo] {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"message":"Dependabot alerts are disabled for this repository."}`)
			return
		}
		if _, ok := h.alerts[repo]; !ok {
			w.WriteHeader(404)
			return
		}
		list = h.alerts[repo]
	default:
		w.WriteHeader(404)
		return
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("after"))
	if page, _ := strconv.Atoi(r.URL.Query().Get("page")); page > 1 {
		from = min((page-1)*h.most, len(list))
	}
	to := min(from+h.most, len(list))
	if to < len(list) {
		// The link names another server: only the cursor may be taken from it.
		next := "after=" + strconv.Itoa(to)
		switch h.links {
		case "page":
			next = "page=" + strconv.Itoa(to/h.most+1)
		case "unknown":
			next = "cursor=" + strconv.Itoa(to)
		}
		w.Header().Set("Link", `<https://elsewhere.invalid/x?per_page=100&`+next+`>; rel="next", <https://elsewhere.invalid/x?after=0>; rel="first"`)
	}
	json.NewEncoder(w).Encode(append([]object{}, list[from:to]...))
}

// An older server numbers its pages. A next page that is named in an unknown way is an error, and never the end of the
// list: what is on the pages behind it would look as if GitHub did not list it any more.
func TestDependabotPages(t *testing.T) {
	h := newHub(t)
	h.most = 2
	for i := range 5 {
		h.add("acme/shop", "open", "CVE-2026-000"+strconv.Itoa(i+1), "p"+strconv.Itoa(i), "high")
	}
	for _, more := range []map[string]any{{"repositories": []string{"acme/shop"}}, {"organization": "acme"}} {
		x := h.open(t, more)
		for _, links := range []string{"", "page"} {
			h.links = links
			if got := firstOf(t, x); len(got.Findings) != 5 {
				t.Error(more, links, "findings:", len(got.Findings))
			}
		}
		h.links = "unknown"
		_, err := x.List(context.Background(), "")
		says(t, err, "next page")
	}
}

// What happens to an alert on GitHub is never a repair here, with and without the switch that leaves out what was
// dismissed there. A new way belongs here.
func TestDependabotNeverFixes(t *testing.T) {
	look := func(judged bool, change func(list []object) []object) report.Report {
		h := newHub(t)
		h.add("acme/shop", "open", "CVE-2026-0001", "tool", "critical")
		h.add("acme/shop", "open", "CVE-2026-0002", "kept", "low")
		if change != nil {
			h.alerts["acme/shop"] = change(h.alerts["acme/shop"])
		}
		return firstOf(t, h.open(t, map[string]any{"repositories": []string{"acme/shop"}, "judged": judged}))
	}
	state := func(of ...string) func([]object) []object {
		return func(list []object) []object {
			for i, s := range of {
				list[i]["state"] = s
			}
			return list
		}
	}
	had := look(false, nil)
	if len(had.Findings) != 2 {
		t.Fatal("had", len(had.Findings))
	}
	for what, change := range map[string]func([]object) []object{
		"fixed":               state("fixed"),
		"all fixed":           state("fixed", "fixed"),
		"dismissed":           state("dismissed"),
		"dismissed by itself": state("auto_dismissed"),
		"a state of tomorrow": state("resolved"),
		"not listed any more": func(list []object) []object { return list[1:] },
		"nothing is listed":   func([]object) []object { return []object{} },
		"fixed, then dismissed": func(list []object) []object {
			return append(state("fixed")(list), object{"number": 3, "state": "dismissed", "dependency": list[0]["dependency"], "security_advisory": list[0]["security_advisory"], "security_vulnerability": list[0]["security_vulnerability"]})
		},
		"fixed, and the package is there with another flaw": func(list []object) []object {
			other := object{"number": 3, "state": "open", "dependency": list[0]["dependency"], "security_vulnerability": object{"severity": "low", "first_patched_version": object{"identifier": "9.0.0"}},
				"security_advisory": object{"cve_id": "CVE-2026-0003", "summary": "Another", "severity": "low"}}
			return append(state("fixed")(list), other)
		},
	} {
		for _, judged := range []bool{false, true} {
			for _, x := range takeBoth(t, had, look(judged, change)) {
				t.Errorf("%s, left out %t: %s counts as fixed: %s", what, judged, x.CVE, x.Proof)
			}
		}
	}
}

func (h *hub) open(t *testing.T, more map[string]any) *dependabot {
	return opened(t, dependabotKind, h.Server, "", "secret-of-the-test", more).(*dependabot)
}

func TestDependabotReads(t *testing.T) {
	h := newHub(t)
	h.most = 1
	h.add("acme/shop", "open", "CVE-2026-0001", "left", "high")
	h.add("acme/shop", "dismissed", "CVE-2026-0002", "right", "low")
	h.add("acme/shop", "open", "", "noname", "low")
	h.add("acme/shop", "fixed", "CVE-2026-0003", "gone", "high")
	h.add("acme/done", "fixed", "CVE-2026-0004", "gone", "high")
	x := h.open(t, map[string]any{"organization": "acme"})
	r := newRounds(dependabotKind, x)
	_, err := r.round(t)
	ok(t, err)
	var shop, done string
	for id, a := range r.last {
		switch a.Asset.Name {
		case "acme/shop":
			shop = id
			if a.Asset.Kind != "app" || a.Skipped != 1 {
				t.Error(a.Asset.Kind, a.Skipped)
			}
			f := a.Findings[0]
			if f.Package != "left" || f.Fixed != "2.0.0" || f.Installed != "" || f.Severity != "High" || f.Where != "package-lock.json" {
				t.Errorf("%+v", f)
			}
		case "acme/done":
			done = id
		}
	}
	if got := r.cves(shop); got != "CVE-2026-0001 CVE-2026-0002" {
		t.Error("shop:", got)
	}
	if done == "" || r.cves(done) != "" {
		t.Error("a repository with fixed alerts only has a report without findings")
	}

	// Left out as dismissed, but never one that GitHub also calls fixed somewhere.
	h.add("acme/shop", "dismissed", "CVE-2026-0003", "gone", "high")
	x = h.open(t, map[string]any{"organization": "acme", "judged": true, "repositories": []string{"sh*"}})
	r = newRounds(dependabotKind, x)
	_, err = r.round(t)
	ok(t, err)
	if len(r.last) != 1 {
		t.Fatal(len(r.last))
	}
	for id, a := range r.last {
		if r.cves(id) != "CVE-2026-0001" || !slices.Equal(a.Ignored, []string{"CVE-2026-0002 right"}) {
			t.Error(r.cves(id), a.Ignored)
		}
	}
}

func TestDependabotNamed(t *testing.T) {
	h := newHub(t)
	h.add("acme/shop", "open", "CVE-2026-0001", "left", "high")
	h.alerts["acme/clean"] = []object{}
	h.alerts["acme/off"], h.off["acme/off"] = []object{}, true
	x := h.open(t, map[string]any{"repositories": []string{"acme/shop", "acme/clean", "acme/off", "acme/nothing"}})
	l, err := x.List(context.Background(), "")
	ok(t, err)
	var names []string
	for _, u := range l.Units {
		names = append(names, u.Name)
	}
	if !slices.Equal(names, []string{"acme/clean", "acme/shop"}) || len(l.Unread) != 2 || !strings.Contains(l.Note, "acme/off") || strings.Contains(l.Note, "INNER") {
		t.Error(names, l.Unread, l.Note)
	}
	// Switched off between the list and the read: nothing is said about the repository.
	h.off["acme/shop"] = true
	if _, err := x.Get(context.Background(), &l.Units[1]); err != ErrLater {
		t.Error(err)
	}
}

func TestDependabotLimits(t *testing.T) {
	h := newHub(t)
	h.add("acme/shop", "open", "CVE-2026-0001", "left", "high")
	x := h.open(t, map[string]any{"organization": "acme"})
	h.limit, h.reset = 1, 30*time.Second
	_, err := x.List(context.Background(), "")
	ok(t, err)
	if len(h.asked) != 2 {
		t.Error("asked again after the wait:", len(h.asked))
	}
	h.asked, h.limit, h.reset = nil, 9, time.Hour
	_, err = x.List(context.Background(), "")
	says(t, err, "too many requests")
	if len(h.asked) != 1 {
		t.Error("an hour is not waited for, nor asked again:", len(h.asked))
	}
	// With named repositories a limit is no "cannot read this one": nothing else is asked.
	h.asked, h.limit = nil, 9
	named := h.open(t, map[string]any{"repositories": []string{"acme/shop", "acme/other"}})
	_, err = named.List(context.Background(), "")
	says(t, err, "too many requests")
	if len(h.asked) != 1 {
		t.Error("asked on:", len(h.asked))
	}
	h.limit, h.bad = 0, &trouble{status: 429, times: 1}
	_, err = x.List(context.Background(), "")
	ok(t, err)
	h.bad = &trouble{status: 403, times: 9}
	_, err = x.List(context.Background(), "")
	says(t, err, "may not read")
}

func TestDependabotSettings(t *testing.T) {
	for address, want := range map[string]string{"https://github.com": "https://api.github.com", "https://api.github.com/": "https://api.github.com", "https://github.example.org": "https://github.example.org/api/v3",
		"https://github.example.org/api/v3/": "https://github.example.org/api/v3", "https://api.acme.ghe.com": "https://api.acme.ghe.com"} {
		if got := githubAPI(address); got != want {
			t.Error(address, got)
		}
	}
	for _, v := range []map[string]any{{}, {"organization": "https://github.com/acme"}, {"organization": ".."}, {"repositories": []string{"shop"}}, {"repositories": []string{"acme/*"}}, {"repositories": []string{"../x"}}} {
		values := Values{}
		for id, x := range v {
			values[id], _ = json.Marshal(x)
		}
		values[fieldName], values[fieldAddress] = json.RawMessage(`"A"`), json.RawMessage(`"https://api.github.com"`)
		if _, wrong := build(dependabotKind, values, nil); len(wrong) == 0 {
			t.Error("accepted", v)
		}
	}
}
