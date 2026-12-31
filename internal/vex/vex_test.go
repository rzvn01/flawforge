package vex

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
)

var id = regexp.MustCompile(`urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`)

// golden.json holds the expected documents. Only the random identifier differs.
func TestSameDocuments(t *testing.T) {
	raw, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var golden []struct {
		Items              []app.Ruling
		OpenVEX, CycloneDX string
	}
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	same := func(got []byte, err error, want string) {
		t.Helper()
		if err != nil || !id.Match(got) {
			t.Fatal("no document or no identifier", err)
		}
		a, b := strings.Split(id.ReplaceAllString(string(got), "id"), "\n"), strings.Split(id.ReplaceAllString(want, "id"), "\n")
		for i := range min(len(a), len(b)) {
			if a[i] != b[i] {
				t.Fatalf("line %d: got %s, want %s", i+1, a[i], b[i])
			}
		}
		if len(a) != len(b) {
			t.Errorf("%d lines, want %d", len(a), len(b))
		}
	}
	for _, g := range golden {
		got, err := OpenVEX(g.Items, now)
		same(got, err, g.OpenVEX)
		got, err = CycloneDX(g.Items, now)
		same(got, err, g.CycloneDX)
	}
}

func TestReferences(t *testing.T) {
	hosts := []app.HostName{{ID: "001@web 1", Name: "web 1"}, {ID: "002", Name: "db"}}
	raw, err := CycloneDX([]app.Ruling{{CVE: "CVE-1", State: "Not affected", Hosts: hosts}, {CVE: "CVE-2", State: "Fixed", Hosts: hosts[1:]}, {CVE: "CVE-3", State: "Duplicate", Hosts: hosts}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var doc cycloneDocument
	json.Unmarshal(raw, &doc)
	known := map[string]bool{}
	for _, c := range doc.Components {
		known[c.Ref] = true
	}
	if len(doc.Components) != 2 || len(doc.Vulnerabilities) != 2 {
		t.Errorf("%s", raw)
	}
	for _, v := range doc.Vulnerabilities {
		for _, a := range v.Affects {
			if !known[a.Ref] {
				t.Error("nothing is called", a.Ref)
			}
		}
	}
}
