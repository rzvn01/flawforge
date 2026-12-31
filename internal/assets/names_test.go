package assets

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// The parser, the book of the connections and the stored reports have to agree on the name of an asset. Otherwise one of
// two names for the same image could replace what the other one brought.
func TestOneNameEverywhere(t *testing.T) {
	letters := []rune{'a', 'b', '/', ':', ' ', ' ', '\u0001', '\t', '\n', '\u0000', '\u0085', '\u00a0', '\u2003', 'é', '\u202e', '\ufeff', '�', '😀'}
	r := rand.New(rand.NewPCG(1, 2))
	read := 0
	for range 20_000 {
		name := []rune("x")
		for range r.IntN(12) + r.IntN(2)*290 {
			name = append(name, letters[r.IntN(len(letters))])
		}
		file, err := json.Marshal(map[string]any{"ArtifactName": string(name), "ArtifactType": "container_image", "SchemaVersion": 2,
			"Results": []any{map[string]any{"Target": "t", "Vulnerabilities": []any{map[string]any{"VulnerabilityID": "CVE-2026-0001", "PkgName": "p", "Severity": "HIGH"}}}}})
		if err != nil {
			t.Fatal(err)
		}
		list, err := report.Parse(bytes.NewReader(file), 1<<20)
		if err != nil {
			continue
		}
		read++
		for _, x := range list {
			if got := clean(x.Asset.Name, 300); got != x.Asset.Name {
				t.Fatalf("%q is stored as %q", x.Asset.Name, got)
			}
		}
	}
	if read < 15_000 {
		t.Error("only", read)
	}
}

// Many small reports with long names of their own stop at a limit, refused ones leave nothing behind, and removing
// assets makes room again.
func TestNamesOfAllReports(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(870 << 20)) // a container with 1 GB
	b := newBench(t)
	long := func(asset, n int) report.Report {
		r := image("trivy", fmt.Sprint("a", asset))
		for i := range n {
			own := fmt.Sprint(asset, "-", i, strings.Repeat("x", 150))
			r.Findings = append(r.Findings, report.Finding{CVE: fmt.Sprint("CVE-2026-", i), Package: own, Installed: own, Fixed: own, Severity: "Low"})
		}
		return r
	}
	taken, size := 0, 0
	for i := range 40 {
		_, err := b.try(long(i, 20_000), b.handed())
		if err == nil {
			taken++
			continue
		}
		if !strings.Contains(err.Error(), "of all findings together") {
			t.Fatal(err)
		}
		if size == 0 {
			size = b.set.book.size
		} else if b.set.book.size != size {
			t.Fatal("a refused report left something:", b.set.book.size-size)
		}
	}
	if taken < 5 || taken > 12 || b.set.book.size > mostBook() {
		t.Error(taken, b.set.book.size)
	}
	c := b.set.Change()
	for _, a := range slices.Clone(c.now[:taken-1]) {
		c.Remove(a, b.handed())
	}
	b.save(c)
	if b.set.book.size > mostBook()/2 {
		t.Error("removed assets still take", b.set.book.size)
	}
	if _, err := b.try(long(99, 20_000), b.handed()); err != nil {
		t.Error(err)
	}
}

// A list that somebody hands in from a cluster again brings the right names, and the wrong ones of before go.
func TestWrongNamesThatWereHandedIn(t *testing.T) {
	b := newBench(t)
	pod := func(name, build string, cves ...string) report.Report {
		r := image("trivy", name)
		r.Asset.ID, r.Asset.Used = build, []string{"shop/ReplicaSet/x/x"}
		for _, cve := range cves {
			r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High"})
		}
		return r
	}
	first := b.take(pod("nginx:nginx:1.16.1", "sha256:a", "CVE-2026-1"))
	b.take(pod("redis:redis", "sha256:b", "CVE-2026-2"))
	own := image("trivy", "mongo:mongo") // of Trivy itself, which knows the name
	own.Asset.ID = "sha256:c"
	b.take(own)
	day := b.set.all[0].hits[0].Seen
	b.take(pod("nginx:1.16.1", "sha256:a", "CVE-2026-1"))
	if a := b.set.all[len(b.set.all)-1]; len(b.last.Fixed) != 0 || a.hits[0].Seen != day || b.set.Former[first.Host] != a.Host {
		t.Error("nginx", b.last.Fixed, a.hits, b.set.Former)
	}
	b.take(pod("redis@sha256:other", "sha256:other"))
	b.take(pod("mongo@sha256:c", "sha256:c"))
	b.take(pod("redis@sha256:b", "sha256:b", "CVE-2026-2"))
	var names []string
	for _, a := range b.set.all {
		names = append(names, a.Name)
	}
	if got := strings.Join(names, " "); got != "mongo:mongo nginx:1.16.1 redis@sha256:other mongo@sha256:c redis@sha256:b" || len(b.last.Fixed) != 0 {
		t.Error(got, b.last.Fixed)
	}
}
