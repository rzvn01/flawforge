package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/scan"
)

// silentWitness is a Wazuh that does not answer questions about a finding.
type silentWitness struct{ scan.Scanner }

func (silentWitness) Behind(context.Context, string, string) ([]scan.Evidence, error) {
	return nil, errors.New("https://indexer.internal:9200 is away")
}

// emptyWitness answers, and has nothing.
type emptyWitness struct{ scan.Scanner }

func (emptyWitness) Behind(context.Context, string, string) ([]scan.Evidence, error) { return nil, nil }

// halfWitness knows one package, and that there can be more.
type halfWitness struct{ scan.Scanner }

func (halfWitness) Behind(context.Context, string, string) ([]scan.Evidence, error) {
	return []scan.Evidence{{Installed: scan.Installed{Pkg: "openssl", Version: "3.0.1"}}}, errors.New("a server is away")
}

func said(t *testing.T, list any, text string) {
	t.Helper()
	all, _ := json.Marshal(list)
	if !strings.Contains(string(all), text) {
		t.Errorf("%q is not in %s", text, all)
	}
}

func TestWhyAHostHasIt(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader"})
	me := by["ana"]
	const at = "GET /vulnerabilities/CVE-1/hosts/web@web"
	why := me.v1(s, at, nil, 200)
	one := why["packages"].([]any)
	equal(t, "packages", len(one), 1)
	p := one[0].(map[string]any)
	equal(t, "package", []any{p["scanner"], p["pkg"], p["version"], p["rule"], p["fix"]}, "[Wazuh openssl 3.0.1 Package less than 3.0.9 map[exact:true version:3.0.9]]")
	equal(t, "first seen", why["seen"], daysAgo(40))
	look := why["looks"].([]any)[0].(map[string]any)
	if look["scanner"] != "Wazuh" || look["at"] == nil || look["agentSeen"] == nil {
		t.Error("the last look:", look)
	}
	said(t, why["closes"], "Install openssl 3.0.9 or later.")
	said(t, why["closes"], "has not reported it for 24 hours")
	said(t, why["unknown"], "No scanner says where")

	// Wazuh does not answer: what is in the inventory stays, and the rest is not known. No address of a server gets out.
	real := s.scanner
	s.scanner = silentWitness{real}
	why = me.v1(s, at, nil, 200)
	p = why["packages"].([]any)[0].(map[string]any)
	equal(t, "package from the inventory", []any{p["pkg"], p["version"], p["fix"]}, "[openssl  map[exact:true version:3.0.9]]")
	said(t, why["unknown"], "Wazuh does not answer at the moment")
	if text, _ := json.Marshal(why); strings.Contains(string(text), "indexer.internal") {
		t.Error("an address in the answer:", string(text))
	}
	s.scanner = emptyWitness{real}
	said(t, me.v1(s, at, nil, 200)["unknown"], "has no record of this finding at the moment")
	s.scanner = halfWitness{real}
	why = me.v1(s, at, nil, 200)
	equal(t, "what is known", why["packages"].([]any)[0].(map[string]any)["version"], "3.0.1")
	said(t, why["unknown"], "there can be more packages than here")
	s.scanner = real

	me.v1(s, "GET /vulnerabilities/CVE-1/hosts/nothing", nil, 404)
	me.v1(s, "GET /vulnerabilities/CVE-9/hosts/web@web", nil, 404)
	by["nobody"].v1(s, at, nil, 401)
}

// A package that is there in two versions stands there twice, and a place that can be of either is given to none.
func TestWhyWithTwoVersions(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	flaw := func(pkg, version, path string) object {
		return object{"VulnerabilityID": "CVE-2026-0001", "PkgName": pkg, "InstalledVersion": version, "FixedVersion": "2.17.1", "Severity": "HIGH", "PkgPath": path}
	}
	file := func(list ...object) []byte {
		data, _ := json.Marshal(object{"SchemaVersion": 2, "ArtifactName": "shop/web:3", "ArtifactType": "container_image", "CreatedAt": "2026-12-20T10:00:00Z",
			"Metadata": object{"ImageID": "sha256:" + strings.Repeat("a", 64), "RepoTags": []string{"shop/web:3"}},
			"Results":  []object{{"Target": "Java", "Class": "lang-pkgs", "Type": "jar", "Vulnerabilities": list}}})
		return data
	}
	hand := func(data []byte) {
		t.Helper()
		if w := me.send(s, http.MethodPost, v1+"/reports", "application/octet-stream", data); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	hand(file(flaw("log4j-core", "2.14.0", "app/a.jar"), flaw("log4j-core", "2.16.0", "app/b.jar"), flaw("log4j-api", "2.16.0", "app/c.jar")))
	at := "GET /vulnerabilities/CVE-2026-0001/hosts/image:shop~1web:3"
	why := me.v1(s, at, nil, 200)
	var got []any
	for _, x := range why["packages"].([]any) {
		p := x.(map[string]any)
		got = append(got, p["pkg"], p["version"], p["where"])
	}
	equal(t, "both versions", got, "[log4j-api 2.16.0 [app/c.jar] log4j-core 2.14.0 [app/a.jar app/b.jar] log4j-core 2.16.0 [app/a.jar app/b.jar]]")
	said(t, why["unknown"], "Trivy found several versions of log4j-core and does not say which one is in which of these places.")
	said(t, why["closes"], "Build the image with log4j-core 2.17.1 or later.")
	equal(t, "when", why["looks"].([]any)[0].(map[string]any)["at"], "2026-12-20T10:00:00.000Z")

	// A report without it, which proves nothing: it stays open and says why.
	hand(file())
	why = me.v1(s, at, nil, 200)
	if why["lost"] == nil {
		t.Fatal("it left without a proof:", why)
	}
	said(t, why["closes"], "No scanner reports it any more, but that is no proof of a fix.")
	equal(t, "not in the last report", why["packages"].([]any)[0].(map[string]any)["kept"], true)
}

// What would close it depends on whether the scanner says that it has looked again.
func TestWhyByScanner(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	hand(t, s, "nessus", "host", "a", finding("CVE-2026-0001", "High", "1", "2"))
	hand(t, s, "insightvm", "host", "b", finding("CVE-2026-0001", "High", "1", "2"))
	hand(t, s, "defender", "host", "c", finding("CVE-2026-0001", "High", "1", "2"))
	for host, want := range map[string]string{"a": "when Nessus has looked again in the same way", "b": "What InsightVM does not list any more never counts as fixed", "c": "What Microsoft Defender does not list any more never counts as fixed"} {
		closes := me.v1(s, "GET /vulnerabilities/CVE-2026-0001/hosts/host:"+host, nil, 200)["closes"]
		said(t, closes, want)
		if text, _ := json.Marshal(closes); host != "a" && strings.Contains(string(text), "FlawForge closes it when") {
			t.Errorf("%s promises too much: %s", host, text)
		}
	}
}
