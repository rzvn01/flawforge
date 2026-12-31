package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// The VEX file of a maker changes nothing by itself, and what nobody can tell the versions of is not matched.
func TestReadVEXFile(t *testing.T) {
	s, by := withPeople(t, map[string]string{"analyst": "analyst", "reader": "reader"})
	file := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","author":"Maker","statements":[{"vulnerability":{"name":"CVE-1"},"products":[{"@id":"pkg:deb/debian/none"}],"status":"not_affected"},{"vulnerability":{"name":"CVE-9999"},"status":"fixed"}]}`)
	read := func(who string, data []byte) (int, string) {
		r := by[who].request(http.MethodPost, "/api/v1/vex", "application/octet-stream", data)
		r.Header.Set("X-File-Name", "vendor%20file.json")
		w := by[who].do(s, r)
		return w.Code, w.Body.String()
	}
	before := s.now.Load().Events.Len()
	code, body := read("analyst", file)
	var got struct {
		File, Checksum string
		Statements     []struct {
			Hosts []any
			Left  []struct{ Why string }
		}
	}
	if code != 200 || json.Unmarshal([]byte(body), &got) != nil || got.File != "vendor file.json" || len(got.Checksum) != 64 || len(got.Statements) != 2 || len(got.Statements[0].Hosts) != 0 || len(got.Statements[0].Left) == 0 {
		t.Fatal(code, body)
	}
	if s.now.Load().Events.Len() != before {
		t.Error("reading a file saved something")
	}
	if code, body := read("analyst", []byte("{}")); code != 400 || !strings.Contains(body, "neither") {
		t.Error(code, body)
	}
	if code, _ := read("analyst", []byte(strings.Repeat(" ", 6<<20))); code != 413 {
		t.Error(code)
	}
	if code, _ := read("reader", file); code != 403 {
		t.Error("a reader may upload", code)
	}
}

// A statement about a package that a host really has fits its open finding, and the upload counts for the limit of
// changes in a minute: each one asks the scanners about up to 200 vulnerabilities.
func TestAVEXStatementFitsAnOpenFinding(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: "web", OS: "Debian GNU/Linux 12"}, Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
	r.Findings = []parser.Finding{finding("CVE-2026-1", "High", "3.0.1-1", "3.0.9-1")}
	r.Packages.Put("deb", "openssl", "3.0.1-1")
	got, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test"})
	ok(t, err)
	equal(t, "taken", got[0].Refused, "")
	file := []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","author":"Vendor","statements":[{"vulnerability":{"name":"CVE-2026-1"},"products":[{"@id":"pkg:deb/debian/openssl@3.0.1-1"}],"status":"not_affected","justification":"vulnerable_code_not_present"}]}`)
	read := func() (int, string) {
		w := me.send(s, http.MethodPost, "/api/v1/vex", "application/octet-stream", file)
		return w.Code, w.Body.String()
	}
	code, body := read()
	var answer struct {
		File       string
		Statements []struct {
			Hosts []any
			Left  []struct{ Why string }
		}
	}
	if code != 200 || json.Unmarshal([]byte(body), &answer) != nil || len(answer.Statements) != 1 || len(answer.Statements[0].Hosts) != 1 || answer.File != "without a name" {
		t.Fatal(code, body)
	}
	for i := 1; i < changesAMinute; i++ {
		if code, body := read(); code != 200 {
			t.Fatal(i, code, body)
		}
	}
	if code, _ := read(); code != http.StatusTooManyRequests {
		t.Error("the upload is not counted by the limit of changes", code)
	}
}
