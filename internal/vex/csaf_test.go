package vex

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
)

// The rules of the profile VEX that a program could break: a CVE is there once, a host has one status for it, and each status
// that needs words has them. WRITE=<file> keeps the document for the validator of the standard.
func TestCSAF(t *testing.T) {
	host := func(names ...string) (out []app.HostName) {
		for _, n := range names {
			out = append(out, app.HostName{ID: n, Name: "name of " + n})
		}
		return
	}
	const at = "2026-12-20T10:00:00.000Z"
	items := []app.Ruling{
		{CVE: "CVE-2026-1000", State: "Not affected", Justification: "component_not_present", At: at, Hosts: host("001", "002")},
		{CVE: "CVE-2026-1000", State: "Risk accepted", Reason: "Isolated", At: at, Hosts: host("002", "003")},
		{CVE: "CVE-2026-1000", State: "Investigating", At: at, Hosts: host("004")},
		{CVE: "CVE-2026-1001", State: "False positive", At: at, Hosts: host("001")},
		{CVE: "CVE-2026-1001", State: "Fixed", At: at, Hosts: host("002")},
		{CVE: "GHSA-abcd-efgh-ijkl", State: "Remediation required", At: at, Hosts: host("001@web 1")},
		{CVE: "CVE-2026-1002", State: "Duplicate", At: at, Hosts: host("001")},
		{CVE: "CVE-2026-1003", State: "Risk accepted", At: at},
	}
	data, name, err := CSAF(items, "https://ff.example.org", time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if file := os.Getenv("WRITE"); file != "" {
		if err := os.WriteFile(file, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var doc csafDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if name != doc.Document.Tracking.ID+".json" || doc.Document.Publisher.Namespace != "https://ff.example.org" {
		t.Error(name, doc.Document)
	}
	known := map[string]bool{}
	for _, p := range doc.Products.Names {
		if known[p.ID] {
			t.Error("twice:", p.ID)
		}
		known[p.ID] = true
	}
	if len(known) != 5 || len(doc.Vulnerabilities) != 3 {
		t.Fatalf("%s", data)
	}
	first := doc.Vulnerabilities[0].Status
	if !slices.Equal(first["known_not_affected"], []string{"host:001", "host:002"}) || !slices.Equal(first["known_affected"], []string{"host:003"}) || !slices.Equal(first["under_investigation"], []string{"host:004"}) {
		t.Error(first)
	}
	for _, v := range doc.Vulnerabilities {
		if (v.CVE == "") == (len(v.IDs) == 0) {
			t.Error("no name, or two:", v)
		}
		said := map[string]bool{}
		for _, f := range v.Flags {
			for _, id := range f.Products {
				said["known_not_affected "+id] = true
			}
		}
		for _, f := range v.Threats {
			for _, id := range f.Products {
				said["known_not_affected "+id] = true
			}
		}
		for _, f := range v.Remediations {
			for _, id := range f.Products {
				said["known_affected "+id] = true
			}
		}
		for status, on := range v.Status {
			for _, id := range on {
				if !known[id] || status != "under_investigation" && !said[status+" "+id] {
					t.Errorf("%s%v: %s is %s without a word", v.CVE, v.IDs, id, status)
				}
			}
		}
	}
	if _, _, err := CSAF(items[6:], "", time.Now()); err == nil {
		t.Error("a document about nothing")
	}
}
