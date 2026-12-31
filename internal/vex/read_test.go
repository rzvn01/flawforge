package vex

import (
	"fmt"
	"strings"
	"testing"
)

func open(statements string) []byte {
	return []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","author":"Maker","statements":[` + statements + `]}`)
}

func TestReadVEX(t *testing.T) {
	got, err := Parse(open(`{"vulnerability":{"name":"cve-2026-1"},"products":[{"@id":"pkg:deb/debian/openssl@3.0.1-1"},{"@id":"x","subcomponents":[{}]}],"status":"not_affected","justification":"component_not_present","impact_statement":"a\u0007b"}`))
	if err != nil || got.Author != "Maker" || got.Statements[0].CVE != "CVE-2026-1" || got.Statements[0].Note != "a b" || got.Statements[0].Products[1].Why == "" {
		t.Fatal(got, err)
	}
	got, err = Parse([]byte(`{"bomFormat":"CycloneDX","components":[{"bom-ref":"a","purl":"pkg:rpm/redhat/curl@7.1-2.el9"}],"vulnerabilities":[{"id":"CVE-2026-2","analysis":{"state":"not_affected","justification":"code_not_reachable"},"affects":[{"ref":"a"},{"ref":"urn:cdx:x/1#a"},{"ref":"a","versions":[{}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	c := got.Statements[0]
	if c.Status != NotAffected || c.Justification != "vulnerable_code_not_in_execute_path" || c.Products[0].Purl != c.Products[1].Purl || c.Products[2].Why == "" {
		t.Error(c)
	}
}

func TestHostileVEX(t *testing.T) {
	one := `{"vulnerability":{"name":"CVE-1"},"status":"affected"}`
	for want, data := range map[string][]byte{
		"larger than 5 MB":      []byte(strings.Repeat(" ", MostFile+1)),
		"nested too deeply":     []byte(strings.Repeat("[", 100000)),
		"not a JSON":            []byte("<xml/>"),
		"neither":               []byte(`{}`),
		"no statement":          open(""),
		"longer than":           open(`{"vulnerability":{"name":"CVE-1"},"status":"affected","products":[{"@id":"` + strings.Repeat("a", 3000) + `"}]}`),
		"more than 2000":        open(strings.Repeat(one+",", 2000) + one),
		"or 10000 products":     open(`{"vulnerability":{"name":"CVE-1"},"status":"affected","products":[` + strings.Repeat(`{},`, 10000) + `{}]}`),
		"not a valid OpenVEX":   []byte(`{"@context":"https://openvex.dev/ns","statements":7}`),
		"not a valid CycloneDX": []byte(`{"bomFormat":"CycloneDX","vulnerabilities":{}}`),
	} {
		if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(want, err)
		}
	}
}

// A statement "not affected" hides a flaw, so everything that leaves a doubt must not fit.
func TestOnlyTheSamePackageFits(t *testing.T) {
	const deb = "pkg:deb/debian/openssl"
	have := func(version string, more ...string) []Package {
		out := []Package{{Name: "openssl", Version: version}}
		for _, name := range more {
			out = append(out, Package{Name: name, Version: version})
		}
		return out
	}
	for i, c := range []struct {
		purl, os  string
		installed []Package
		fit       bool
	}{
		{deb, "Debian GNU/Linux 12", have("3.0.1-1"), true},
		{deb + "@3.0.1-1", "Debian 12", have("3.0.1-1"), true},
		{deb + "@3.0.1-1?epoch=1&distro=debian-12", "Debian 12.5", have("1:3.0.1-1"), true},
		{deb + "@3.0.1-1%2Bdeb12u1", "Debian 12", have("3.0.1-1+deb12u1"), true},
		{deb + "@3.0.1-1", "Debian 12", have("3.0.1-2"), false},
		{deb + "@3.0.1", "Debian 12", have("3.0.1-1"), false},
		{deb + "?distro=debian-12", "Debian 11", have("3.0.1-1"), false},
		{deb + "?distro=bookworm", "Debian 12", have("3.0.1-1"), false},
		{deb + "?arch=arm64", "Debian 12", have("3.0.1-1"), false},
		{deb, "Ubuntu 22.04", have("3.0.1-1"), false},
		{deb, "Windows 11", have("3.0.1-1"), false},
		{deb, "Debian 12", have("3.0.1"), false}, // like a library of a language with the same name
		{deb, "Debian 12", have("3.0.1-1", "libssl3"), false},
		{deb, "Debian 12", nil, false},
		{"pkg:npm/openssl@1.0.0", "Debian 12", have("1.0.0"), false},
		{"pkg:deb/debian/libssl3", "Debian 12", have("3.0.1-1"), false},
		{"cpe:/a:openssl", "Debian 12", have("3.0.1-1"), false},
	} {
		p := purlOf(Product{Purl: c.purl})
		why := p.why
		if why == "" {
			why = unfit([]pack{p}, c.os, []string{"openssl"}, c.installed)
		}
		if (why == "") != c.fit {
			t.Error(fmt.Sprint(i, " ", c.purl, ": ", why))
		}
	}
	p := []pack{purlOf(Product{Purl: deb})}
	if unfit(p, "Debian 12", []string{"openssl", "libssl3"}, have("3.0.1-1")) == "" {
		t.Error("a package of the finding without a version was passed over")
	}
}
