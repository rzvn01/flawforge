package server

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The description as somebody reads it who gets it from the server.
var published = sync.OnceValue(func() map[string]any {
	data, err := encoded(described())
	if err != nil {
		panic(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(data, &out); err != nil {
		panic(err)
	}
	return out
})

func dig(v any, names ...string) any {
	for _, name := range names {
		m, _ := v.(map[string]any)
		v = m[name]
	}
	return v
}

// operationAt finds what the description says about a request.
func operationAt(method, path string) (operation any, template string) {
	parts := strings.Split(path, "/")
	for at, methods := range published()["paths"].(map[string]any) {
		if !slices.EqualFunc(strings.Split(at, "/"), parts, func(want, part string) bool { return want == part || strings.HasPrefix(want, "{") }) {
			continue
		}
		// An address without a part that stands for something comes first, as in the router.
		if o := dig(methods, strings.ToLower(method)); o != nil && (template == "" || strings.Count(at, "{") < strings.Count(template, "{")) {
			operation, template = o, at
		}
	}
	return
}

// asDescribed compares a request to the API and its answer with the description: parameters, body, status, and every
// field. All tests that use the API go through it.
func asDescribed(t *testing.T, method, address string, body []byte, w *httptest.ResponseRecorder) {
	t.Helper()
	at, query, _ := strings.Cut(address, "?")
	if !strings.HasPrefix(at, v1+"/") || w.Code == http.StatusNotFound && strings.Contains(w.Body.String(), "Missing route") || w.Code == http.StatusMethodNotAllowed {
		return
	}
	operation, _ := operationAt(method, at)
	if operation == nil {
		t.Errorf("%s %s is not in the description", method, at)
		return
	}
	// In the public demo, a change can also find that the copy is gone or full.
	if w.Code == http.StatusGone || w.Code == http.StatusInsufficientStorage {
		return
	}
	answer := dig(operation, "responses", strconv.Itoa(w.Code))
	if answer == nil {
		t.Errorf("%s %s: the description does not know status %d: %s", method, at, w.Code, w.Body)
		return
	}
	if w.Code < 300 {
		q, _ := url.ParseQuery(query)
		for name, values := range q {
			known := false
			for _, p := range list(dig(operation, "parameters")) {
				if dig(p, "name") == name && dig(p, "in") == "query" {
					known = true
					if problem := fitsParameter(p, values[0]); problem != "" {
						t.Errorf("%s: %s is %s", address, name, problem)
					}
				}
			}
			if !known {
				t.Errorf("%s: the description does not know the parameter %s", address, name)
			}
		}
		if schema := dig(operation, "requestBody", "content", "application/json", "schema"); schema != nil {
			var v any
			json.Unmarshal(body, &v)
			if problem := fitsSchema(schema, v, "body"); problem != "" {
				t.Errorf("%s %s: %s", method, at, problem)
			}
		}
	} else {
		answer = dig(published(), "components", "responses", "Problem")
	}
	content, _ := dig(answer, "content").(map[string]any)
	kind, _, _ := strings.Cut(w.Header().Get("Content-Type"), ";")
	if content == nil {
		if w.Body.Len() > 0 || kind != "" {
			t.Errorf("%s %s: an answer where there is none", method, at)
		}
		return
	}
	if content[kind] == nil {
		t.Errorf("%s %s: %s is not described", method, at, kind)
		return
	}
	if strings.HasSuffix(kind, "json") {
		var v any
		ok(t, json.Unmarshal(w.Body.Bytes(), &v))
		if problem := fitsSchema(dig(content, kind, "schema"), v, ""); problem != "" {
			t.Errorf("%s %s: %s", method, address, problem)
		}
	}
	if location := w.Header().Get("Location"); location != "" {
		if o, _ := operationAt(http.MethodGet, location); o == nil {
			t.Errorf("%s %s: nothing is at %s", method, at, location)
		}
	}
}

func list(v any) []any { out, _ := v.([]any); return out }

func fitsParameter(p any, value string) string {
	schema := dig(p, "schema")
	var v any = value
	switch dig(schema, "type") {
	case "boolean":
		v = value == "true"
		if value != "true" && value != "false" {
			v = value
		}
	case "integer":
		if n, err := strconv.Atoi(value); err == nil {
			v = float64(n)
		}
	case "array":
		parts := []any{}
		for part := range strings.SplitSeq(value, ",") {
			parts = append(parts, part)
		}
		v = parts
	}
	return fitsSchema(schema, v, "")
}

// Texts with these names are moments. The description says so only where the type does.
var moments = []string{"at", "updated", "checked", "again", "next", "started", "made", "lastLogin", "lastSeen", "created", "used", "scanned", "received"}

// fitsSchema checks a value. Fields that the description does not know are a mistake here, although clients should
// accept them.
func fitsSchema(schema, v any, at string) string {
	if ref, _ := dig(schema, "$ref").(string); ref != "" {
		return fitsSchema(dig(published(), "components", "schemas", ref[strings.LastIndex(ref, "/")+1:]), v, at)
	}
	if schema == nil {
		return at + " has no schema"
	}
	if len(schema.(map[string]any)) == 0 { // anything
		return ""
	}
	if options := list(dig(schema, "anyOf")); options != nil {
		problem := ""
		for _, option := range options {
			if problem = fitsSchema(option, v, at); problem == "" {
				return ""
			}
		}
		if v == nil {
			return at + " is null"
		}
		return fitsSchema(options[0], v, at)
	}
	kinds := list(dig(schema, "type"))
	if one, ok := dig(schema, "type").(string); ok {
		kinds = []any{one}
	}
	is := map[bool]string{true: "null"}[v == nil]
	switch v := v.(type) {
	case string:
		is = "string"
		if dig(schema, "format") == "date-time" || slices.Contains(moments, at[strings.LastIndex(at, ".")+1:]) && at != "body.next" && v != "" { // body.next is a password
			if _, err := time.Parse(time.RFC3339, v); err != nil && !regexp.MustCompile(`^\d{4}-\d\d-\d\d$`).MatchString(v) {
				return fmt.Sprintf("%s is no time: %s", at, v)
			}
		}
	case bool:
		is = "boolean"
	case float64:
		if is = "number"; v == math.Trunc(v) && !slices.Contains(kinds, any("number")) {
			is = "integer"
		}
	case []any:
		is = "array"
		if n, ok := dig(schema, "minItems").(float64); ok && len(v) != int(n) {
			return fmt.Sprintf("%s has %d items", at, len(v))
		}
		for i, x := range v {
			if problem := fitsSchema(dig(schema, "items"), x, at+"."+strconv.Itoa(i)); problem != "" {
				return problem
			}
		}
	case map[string]any:
		is = "object"
		properties, _ := dig(schema, "properties").(map[string]any)
		more := dig(schema, "additionalProperties")
		for name, x := range v {
			inner := properties[name]
			if inner == nil {
				if inner = more; inner == nil {
					return at + "." + name + " is not described"
				}
			}
			if problem := fitsSchema(inner, x, at+"."+name); problem != "" {
				return problem
			}
		}
		for _, name := range list(dig(schema, "required")) {
			if _, ok := v[name.(string)]; !ok {
				return at + "." + name.(string) + " is missing"
			}
		}
	}
	if !slices.Contains(kinds, any(is)) {
		return fmt.Sprintf("%s is %s, not %v", at, is, kinds)
	}
	if words := list(dig(schema, "enum")); words != nil && !slices.Contains(words, v) {
		return fmt.Sprintf("%s is %v, which is none of %v", at, v, words)
	}
	return ""
}

// The description has every route and nothing else, and it can be read: every part that it points to is there.
func TestDescription(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader"})
	got := by["nobody"].v1(s, "GET /openapi.json", nil, 200)
	equal(t, "version", []any{got["openapi"], dig(got, "info", "version")}, []any{"3.1.0", "1"})
	n, ids := 0, map[any]bool{}
	for path, methods := range got["paths"].(map[string]any) {
		for method, o := range methods.(map[string]any) {
			n++
			e := api[path][strings.ToUpper(method)]
			if e == nil {
				t.Errorf("%s %s does not exist", method, path)
				continue
			}
			if ids[dig(o, "operationId")] {
				t.Errorf("%v twice", dig(o, "operationId"))
			}
			ids[dig(o, "operationId")] = true
			if dig(o, "summary") == "" {
				t.Errorf("%s says nothing about itself", e.at)
			}
			if e.gives == nil && e.kind == "" && e.status != http.StatusNoContent {
				t.Errorf("%s: say what it answers", e.at)
			}
			for _, p := range list(dig(o, "parameters")) {
				if dig(p, "description") == "" {
					t.Errorf("%s: say what %v is", e.at, dig(p, "name"))
				}
			}
		}
	}
	for path, methods := range api {
		if strings.HasPrefix(path, v1) {
			n -= len(methods)
		}
	}
	equal(t, "more in the description than in the program", n, 0)
	text, err := encoded(described())
	ok(t, err)
	for _, m := range regexp.MustCompile(`"\$ref":"#/components/(\w+)/(\w+)"`).FindAllStringSubmatch(string(text), -1) {
		if dig(got, "components", m[1], m[2]) == nil {
			t.Errorf("nothing is at %s", m[0])
		}
	}
	t.Logf("%d KB, %d schemas", len(text)>>10, len(dig(got, "components", "schemas").(map[string]any)))
}

// Parameters are refused when they are wrong, and never without a word: a typing error must not list everything.
func TestParametersAreChecked(t *testing.T) {
	s, by := withPeople(t, map[string]string{"reader": "reader"})
	for query, want := range map[string]string{
		"serverity=high": "Unknown parameter", "state=Needs+review": "state is one of", "state=open,done": "state is one of", "severity=critical&severity=high": "more than once", "limit=0": "from 1 to 500", "limit=501": "from 1 to 500", "limit=x": "whole number", "offset=-1": "from 0", "kev=maybe": "true or false", "sort=name": "sort is one of", "kind=car": "kind is one of",
		"limit=1": "", "limit=500&offset=9999": "", "state=": "", "kev=true": "", "kev=yes": "", "kev=false": "", "severity=critical,high&state=open": "",
	} {
		w := by["reader"].send(s, "GET", "/api/v1/vulnerabilities?"+query, "", nil)
		if (w.Code == 400) != (want != "") || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", query, w.Code, w.Body)
		}
	}
	for _, path := range []string{"/hosts?state=open", "/summary?x=1", "/plan/hosts", "/comparison?period=dates&from=2027-02-31&to=2027-03-01", "/decisions?days=400"} {
		by["reader"].v1(s, "GET "+path, nil, 400)
	}
	first := by["reader"].v1(s, "GET /vulnerabilities?limit=1&offset=1&sort=id&direction=asc", nil, 200)
	equal(t, "one page", []any{first["total"], first["limit"], first["offset"], dig(first["items"].([]any)[0], "id")}, "[2 1 1 CVE-2]")
	equal(t, "everything", by["reader"].v1(s, "GET /teams", nil, 200)["limit"], nil)
}

// Bodies too: what is wrong is named.
func TestBodiesAreChecked(t *testing.T) {
	s, by := withPeople(t, map[string]string{"analyst": "analyst"})
	for body, want := range map[string]string{
		"": "JSON object", "[]": "JSON object", "null": "JSON object", `{"cve":`: "Invalid JSON", `{"cve":1}`: `The value of \"cve\" has the wrong type`, `{"CVE":"x"}`: `Unknown field: \"CVE\"`, `{"state":"Needs review"}`: "state is one of", `{"severity":"worst"}`: "severity is one of all, unknown", `{"cve":"a","cve":"b"}`: "Invalid JSON", `{"hosts":[1]}`: `The value of \"hosts.0\" has the wrong type`,
	} {
		w := by["analyst"].send(s, "POST", "/api/v1/decisions/preview", "application/json; charset=utf-8", []byte(body))
		if w.Code != 400 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	by["analyst"].v1(s, "POST /hosts/web@web/decisions", object{"cves": []string{"CVE-1"}, "state": "duplicate"}, 400) // no revision
}
