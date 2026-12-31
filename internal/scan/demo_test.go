package scan

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

func TestDemoKnowsTheRealFlaws(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	inv := DemoFleet(now)
	made := DemoFeeds(inv, now)
	log4j := made.KEV["CVE-2021-44228"]
	if log4j.Added != "2021-12-10" || log4j.Due != "2021-12-24" || !log4j.Ransomware {
		t.Errorf("Log4Shell on the KEV list: %+v", log4j)
	}
	if chance := made.EPSS["CVE-2021-44228"] / 100000; chance < 9900 {
		t.Errorf("EPSS of Log4Shell is %d of 10000", chance)
	}
	if _, listed := made.KEV["CVE-2024-6387"]; listed {
		t.Error("CVE-2024-6387 is not on the KEV list")
	}
	d := DemoDetail("CVE-2021-44228", inv.Hosts[:3])
	if !strings.HasPrefix(d.Published, "2021-12-10") || strings.HasPrefix(d.Description, "Example") {
		t.Errorf("%s: %s", d.Published, d.Description)
	}
}

func TestDemoVersionsAreOlderThanTheFix(t *testing.T) {
	inv := DemoFleet(time.Now())
	for i := range inv.CVEs {
		c := &inv.CVEs[i]
		pkg, condition, older := demoFlaw(c.ID)
		if pkg != c.Pkg {
			t.Errorf("%s: %s in the list, %s in the details", c.ID, c.Pkg, pkg)
		}
		fix := condition[strings.LastIndexByte(condition, ' ')+1:]
		for _, v := range older {
			if newer(v, fix) {
				t.Errorf("%s: %s %s is not older than %s", c.ID, pkg, v, fix)
			}
		}
	}
}

func newer(a, b string) bool {
	parts := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r < '0' || r > '9' })
	}
	x, y := parts(a), parts(b)
	for i := range min(len(x), len(y)) {
		if x[i] != y[i] {
			return len(x[i]) > len(y[i]) || len(x[i]) == len(y[i]) && x[i] > y[i]
		}
	}
	return len(x) >= len(y)
}

// The first advice of the demo has to be one that an expert would give: 2.15.0 was not enough.
func TestDemoAdviceForLog4j(t *testing.T) {
	inv := DemoFleet(time.Now())
	hosts, best := map[string]int{}, ""
	for i := range inv.CVEs {
		if c := &inv.CVEs[i]; c.Pkg == "Log4j Core" {
			hosts[c.ID] = int(inv.First[i+1] - inv.First[i])
			for _, f := range c.Fixes {
				if newer(f.Version, best) {
					best = f.Version
				}
			}
		}
	}
	if best != "2.17.1" || len(hosts) != 4 || hosts["CVE-2021-45046"] != hosts["CVE-2021-44228"] {
		t.Errorf("install %s for %v", best, hosts)
	}
}

// An expert sees at once when a product is on a system where it cannot run.
func TestDemoFlawsFitTheirHosts(t *testing.T) {
	now := time.Now()
	inv := DemoFleet(now)
	// Written down here once more, so that a new package has to be thought about.
	windows := []string{"Edge", "WebView2", "Visual Studio 2022", "MOVEit Transfer"}
	linux := []string{"Linux kernel", "glibc", "BusyBox", "zlib", "libxml2", "libarchive", "libwebp", "sudo"}
	desktop := []string{"Chromium", "Firefox", "Firefox ESR", "Git", "PostgreSQL", "Node.js", "OpenJDK"}
	suits := func(pkg, os string) bool {
		switch {
		case strings.HasPrefix(os, "Windows"):
			return !slices.Contains(linux, pkg)
		case strings.HasPrefix(os, "Cisco"), strings.HasPrefix(os, "HP"):
			return !slices.Contains(windows, pkg) && !slices.Contains(desktop, pkg)
		}
		return !slices.Contains(windows, pkg)
	}
	device := func(pkg string) bool { return pkg == "PAN-OS" || pkg == "NetScaler ADC" || pkg == "MOVEit Transfer" }
	for i := range inv.CVEs {
		p := inv.CVEs[i].Pkg
		if device(p) {
			t.Errorf("%s is on %d hosts of the fleet", p, inv.First[i+1]-inv.First[i])
		}
		for _, n := range inv.On[inv.First[i]:inv.First[i+1]] {
			if h := &inv.Hosts[n]; !suits(p, h.OS) {
				t.Errorf("%s is on %s with %s", p, h.Name, h.OS)
			}
		}
	}
	on := map[string]string{}
	for _, r := range DemoReports(inv, now) {
		for _, f := range r.Findings {
			if r.Asset.Kind == "host" && !suits(f.Package, r.Asset.OS) {
				t.Errorf("%s is on %s with %s", f.Package, r.Asset.Name, r.Asset.OS)
			}
			if device(f.Package) {
				on[strings.TrimSuffix(r.Asset.Name, ".example.org")] = f.Package + " on " + r.Asset.OS
			}
		}
	}
	want := map[string]string{"firewall-1": "PAN-OS on PAN-OS 11.1", "firewall-2": "PAN-OS on PAN-OS 11.1", "load-balancer-1": "NetScaler ADC on NetScaler 14.1",
		"transfer-1": "MOVEit Transfer on Windows Server 2022"}
	if !maps.Equal(on, want) {
		t.Errorf("devices: %v", on)
	}
	limits := triage.Deadlines{Days: [5]int{365, 180, 90, 30, 15}}
	changes := DemoChanges(inv, now, limits)
	for _, d := range append(changes, DemoFixes(inv, now, limits, changes)...) {
		for _, c := range d.Rows {
			if pkg, os := inv.CVEs[inv.CVE(c.CVE)].Pkg, inv.Hosts[inv.Host(c.Host)].OS; !suits(pkg, os) {
				t.Fatalf("%s was %s on %s with %s", pkg, d.Kind, c.Name, os)
			}
		}
	}
}
