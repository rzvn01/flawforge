package server

import (
	"cmp"
	"encoding/json"
	"net/url"
	"os"
	"testing"

	"github.com/rzvn01/flawforge/internal/store"
)

// An ID in an address leads back to the same ID, in the form for proxies and as it is encoded in the usual way.
func TestIDsInAddresses(t *testing.T) {
	for _, id := range []string{"image:a/b~1c:1", "~", "~~01/", "app:https://example.org/x?y#z", "001@web 1"} {
		if got := idIn(must(url.PathUnescape(segment(id))), func(x string) bool { return x == id }); got != id {
			t.Errorf("%q became %q", id, got)
		}
	}
	// Two IDs that differ only in how a slash is written have an address each.
	both := func(x string) bool { return x == "image:a~1b:1" || x == "image:a/b:1" }
	for _, id := range []string{"image:a~1b:1", "image:a/b:1"} {
		equal(t, id, idIn(must(url.PathUnescape(segment(id))), both), id)
	}
}

// A view is the address of a page. One in the database that names no page leads to the overview, and stays as it is.
func TestSavedViews(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	actor := me.v1(s, "GET /me", nil, 200)["actor"].(string)
	ok(t, s.db.SaveView(t.Context(), actor, store.View{Name: "lost", Page: "Nowhere", Query: "x=1", Start: true}))
	made := me.v1(s, "POST /views", object{"name": "new", "path": "/hosts?agent=stale"}, 201)
	paths := func() (out []string) {
		for _, v := range me.v1(s, "GET /views", nil, 200)["items"].([]any) {
			v := v.(map[string]any)
			out = append(out, v["name"].(string)+" "+v["path"].(string))
		}
		return
	}
	equal(t, "views", paths(), "[lost /overview new /hosts?agent=stale]")
	me.v1(s, "POST /views", object{"name": "new", "path": "/hosts"}, 409)
	for _, path := range []string{"", "/", "hosts", "//evil.example", "https://evil.example/hosts", "/nothing", "/hosts#x", "/api/v1/hosts", "/login"} {
		me.v1(s, "POST /views", object{"name": "bad", "path": path}, 400)
	}
	me.v1(s, "PATCH /views/"+made["id"].(string), object{"start": true}, 200)
	starts := 0
	for _, v := range me.v1(s, "GET /views", nil, 200)["items"].([]any) {
		if v.(map[string]any)["start"] == true {
			starts++
		}
	}
	equal(t, "one opens first", starts, 1)
	me.v1(s, "PUT /me/start-page", object{"path": "/teams"}, 204)
	list := me.v1(s, "GET /views", nil, 200)
	equal(t, "the page that opens first", []any{list["startPage"], list["total"]}, "[/teams 2]")
	me.v1(s, "PUT /me/start-page", object{"path": "/overview"}, 204)
	equal(t, "none", me.v1(s, "GET /views", nil, 200)["startPage"], nil)
}

func must(text string, err error) string {
	if err != nil {
		panic(err)
	}
	return text
}

// The pages leave out filters that the API would refuse, for example from a link that somebody typed. What each list
// takes is in ui/src/filters.json, which has to be what the table says. WRITE=1 writes it anew.
func TestFiltersOfThePages(t *testing.T) {
	const file = "../../ui/src/filters.json"
	want := map[string]map[string][]string{}
	for page, list := range map[string]string{"/vulnerabilities": "", "/hosts": "", "/packages": "", "/configuration": "/checks", "/other-results": "", "/tickets": "", "/scanners/reports": "/assets", "/reports/fixes": "/remediation/changes", "/decisions": "", "/decisions/rules": "/decisions", "/decisions/expiring": "/decisions", "/decisions/approvals": "/decisions", "/decisions/my-teams": "/decisions", "/decisions/many": "/decision-sets", "/decisions/requests": "/requests"} {
		filters := map[string][]string{}
		for _, p := range api[v1+cmp.Or(list, page)]["GET"].params {
			switch {
			case p.name == "limit", p.name == "offset", p.name == "list": // the page says these itself
			case p.columns != nil:
				filters[p.name] = append([]string{"columns"}, p.columns...)
			case p.yes:
				filters[p.name] = []string{"yes"}
			case p.to > 0:
				filters[p.name] = []string{"number"}
			default:
				filters[p.name] = append([]string{}, p.words...)
			}
		}
		want[page] = filters
	}
	if os.Getenv("WRITE") != "" {
		text, err := json.MarshalIndent(want, "", "  ")
		ok(t, err)
		ok(t, os.WriteFile(file, append(text, '\n'), 0o644))
	}
	got := map[string]map[string][]string{}
	text, err := os.ReadFile(file)
	ok(t, err)
	ok(t, json.Unmarshal(text, &got))
	equal(t, "filters.json", got, want)
}
