package assets

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Whoever is found among those with the same name or address is found among all, also after hosts were joined,
// separated and removed.
func TestNearbyIsEnough(t *testing.T) {
	matched, moved := 0, 0
	for seed := range uint64(150) {
		r := rand.New(rand.NewPCG(seed, 5))
		name := func() string {
			return fmt.Sprintf([]string{"web%d", "WEB%d.a.example.org", "web%d.b.example.org", "10.0.0.%d", ""}[r.IntN(5)], r.IntN(12))
		}
		at := func() string { return []string{"", fmt.Sprintf("10.0.0.%d", r.IntN(12))}[r.IntN(2)] }
		var hosts []triage.Host
		for i := range r.IntN(12) {
			h := triage.Host{ID: fmt.Sprintf("%03d@w%d", i, i), Name: name(), Agent: &triage.Agent{IP: at(), Status: []triage.AgentStatus{"active", "removed"}[r.IntN(2)]}}
			hosts = append(hosts, h)
		}
		if len(hosts) == 0 {
			hosts = nil
		}
		b := newBench(t, hosts...)
		c, h := b.set.Change(), b.handed()
		for range 60 {
			if some := c.now; len(some) > 0 && r.IntN(3) == 0 {
				a := some[r.IntN(len(some))]
				switch r.IntN(3) {
				case 0:
					c.Remove(a, h)
				case 1:
					if c.Join(a, some[r.IntN(len(some))].Host, h) == nil {
						moved++
					}
				default:
					if c.Separate(a, h) == nil {
						moved++
					}
				}
				continue
			}
			c.Take(&report.Report{Scanner: []string{"greenbone", "nessus", "trivy"}[r.IntN(3)], Scanned: b.now.Add(time.Duration(r.IntN(100)) * -time.Hour), Asset: report.Asset{Kind: "host", Name: name(), Address: at()},
				Findings: []report.Finding{{CVE: "CVE-2026-0001", Package: "p", Severity: "High"}}}, h)
			for range 4 {
				p := &spot{scanners: []string{[]string{"Greenbone", "Nessus", "Trivy", "Grype"}[r.IntN(4)]}}
				p.learn(name(), at())
				got, want := "", ""
				if o, but := p.match(c.nearby(p, b.wazuh)); o != nil {
					got = o.id + but
				}
				if o, but := p.match(spots(b.wazuh, c.now)); o != nil {
					want = o.id + but
					matched++
				}
				if got != want {
					t.Fatalf("seed %d: %+v is %q, among all it is %q", seed, p, got, want)
				}
			}
		}
	}
	if matched < 1000 || moved < 100 {
		t.Errorf("%d matches, %d moves", matched, moved)
	}
}

// One host under many names in one file is one report, so nothing is counted again for each of them.
func TestOneHostManyTimes(t *testing.T) {
	var list []report.Report
	for i := range 20000 {
		list = append(list, report.Report{Scanner: "greenbone", Partial: "The scan did not finish", Asset: report.Asset{Kind: "host", Name: fmt.Sprint("name-", i), ID: "the-same"}, Findings: []report.Finding{{CVE: fmt.Sprintf("CVE-2026-%06d", i), Package: "p", Severity: "High"}}})
	}
	list = append(list, report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Name: "WEB"}}, report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Name: "web"}})
	pooled := Pool(list)
	if len(pooled) != 2 || pooled[0].Asset.Name != "name-0" || len(pooled[0].Findings) != 20000 || pooled[1].Asset.Name != "WEB" {
		t.Fatal(len(pooled), pooled[0].Asset)
	}
	b := newBench(t)
	if got, err := b.set.Change().Take(pooled[0], b.handed()); err != nil || got.Findings != 20000 {
		t.Error(got.Findings, err)
	}
}

// Another machine that shows the ID of a host cannot close anything there, wherever it stands in the file.
func TestTwoAddressesWithOneID(t *testing.T) {
	entry := func(at string, cves ...string) report.Report {
		r := report.Report{Scanner: "greenbone", Method: "a task", Look: report.Look{Host: "answered", Finished: "yes", Feed: "1"}, Asset: report.Asset{Kind: "host", Name: "web", ID: "the-same", Address: at}}
		for _, cve := range cves {
			r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High"})
		}
		return r
	}
	for name, file := range map[string][]report.Report{
		"the other one first": {entry("10.0.0.9"), entry("10.0.0.1", "CVE-2026-0001")},
		"the other one last":  {entry("10.0.0.1", "CVE-2026-0001"), entry("10.0.0.9")},
		"one without":         {entry("10.0.0.1", "CVE-2026-0001"), entry(""), entry("10.0.0.9")},
	} {
		b := newBench(t)
		take := func(list []report.Report) (*Change, Result) {
			c := b.set.Change()
			pooled := Pool(list)
			if len(pooled) != 1 {
				t.Fatal(name, len(pooled))
			}
			got, err := c.Take(pooled[0], b.handed())
			if err != nil {
				t.Fatal(name, err)
			}
			b.save(c)
			return c, got
		}
		take([]report.Report{entry("10.0.0.1", "CVE-2026-0001", "CVE-2026-0002")})
		b.now = b.now.Add(24 * time.Hour)
		c, got := take(file)
		if a := b.set.all[0]; len(b.set.all) != 1 || a.Findings != 2 || got.Gone != 0 || len(c.Fixed) != 0 || a.Partial == "" {
			t.Errorf("%s: %d findings, %d gone, %d fixed, %q", name, a.Findings, got.Gone, len(c.Fixed), a.Partial)
		}
		// With one address, a file that is complete closes what it does not have.
		b.now = b.now.Add(24 * time.Hour)
		if c, _ := take([]report.Report{entry("10.0.0.1"), entry("10.0.0.1", "CVE-2026-0001")}); len(c.Fixed) != 1 {
			t.Errorf("%s: %d fixed afterwards", name, len(c.Fixed))
		}
	}
}
