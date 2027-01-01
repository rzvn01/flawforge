package scan

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

var demoImages = []struct {
	name, os string
	used     []string
	packages []string
	days     int // since the scan
}{
	{"registry.example.org/shop/web:3.4.1", "debian 12.8", []string{"shop/Deployment/web (nginx)", "shop-test/Deployment/web (nginx)"}, []string{"OpenSSL", "zlib", "glibc", "curl", "libxml2"}, 0},
	{"registry.example.org/shop/api:3.4.1", "alpine 3.20.3", []string{"shop/Deployment/api (app)"}, []string{"Node.js", "OpenSSL", "BusyBox"}, 0},
	{"registry.example.org/shop/worker:3.3.0", "alpine 3.19.1", []string{"shop/StatefulSet/worker (app)"}, []string{"Python", "zlib", "BusyBox", "libxml2"}, 1},
	{"registry.example.org/billing/invoices:1.18", "ubuntu 22.04", []string{"billing/Deployment/invoices (app)", "billing/CronJob/reminders (job)"}, []string{"OpenJDK", "Log4j Core", "Spring Framework", "glibc"}, 1},
	{"registry.example.org/tools/backup:2.0", "debian 11.11", []string{"operations/CronJob/backup (backup)"}, []string{"PostgreSQL", "OpenSSH", "libarchive", "XZ Utils", "curl"}, 2},
	{"registry.example.org/tools/git-mirror:0.9", "alpine 3.17.0", nil, []string{"Git", "curl", "OpenSSH"}, 45},
}

// DemoReports makes up what two other scanners know: Trivy some images, and Greenbone a few hosts of the fleet, some
// devices that cannot have an agent, and a server without one.
func DemoReports(inv *triage.Inventory, now time.Time) (out []report.Report) {
	finding := func(id string, score float64, where string) report.Finding {
		pkg, condition, older := demoFlaw(id)
		about := "Example description for " + id + ": a flaw in input handling allows a remote attacker to run code."
		published, _ := time.Parse("2006", strings.Split(id, "-")[1])
		if k := realFlaw(id); k != nil {
			about = k.about
			published, _ = time.Parse(time.DateOnly, k.published)
		}
		fixed, noFix := "", ""
		if fix := triage.FixedIn(condition); fix != nil && fix.Exact {
			fixed = fix.Version
		} else {
			noFix = []string{"not-yet", "will-not-fix", "deferred", "not-yet"}[demoHash(id)/9%4]
		}
		return report.Finding{CVE: id, Package: pkg, Installed: older[0], Fixed: fixed, NoFix: noFix, Severity: string(demoSeverity(score)), Score: &score, Description: about, Published: published,
			Links: []string{"https://nvd.nist.gov/vuln/detail/" + id}, Where: where}
	}
	scoreOf := func(i int) float64 { return float64(inv.Code[inv.First[i]]&127-1) / 10 }
	only := func(k int) string { return fmt.Sprintf("CVE-%d-%d", 2024+k%3, madeUp+400+k) } // the fleet does not have it

	for n, m := range demoImages {
		r := report.Report{Scanner: "Trivy", Version: "0.68.1", Scanned: now.Add(-time.Duration(m.days)*day - 40*time.Minute), Asset: report.Asset{Kind: "image", Name: m.name, OS: m.os, Used: m.used}}
		for i := range inv.CVEs {
			if c := &inv.CVEs[i]; slices.Contains(m.packages, c.Pkg) && (realFlaw(c.ID) != nil || (i+n)%7 == 0) {
				r.Findings = append(r.Findings, finding(c.ID, scoreOf(i), m.name))
			}
		}
		for k := range 60 {
			if pkg, _, _ := demoFlaw(only(k)); slices.Contains(m.packages, pkg) {
				r.Findings = append(r.Findings, finding(only(k), float64(30+(k*13)%65)/10, m.name))
			}
		}
		if n == 0 { // a flaw of a library that has no CVE yet
			score := 7.5
			r.Findings = append(r.Findings, report.Finding{CVE: "GHSA-demo-7xq2-m4vw", Package: "image-tools", Installed: "2.3.1", Fixed: "2.3.4", Severity: "High", Score: &score,
				Title: "Reading a crafted image takes all memory", Description: "Example of a flaw that has no CVE number yet: a crafted image makes image-tools use all memory.", Published: now.Add(-12 * day), Where: "app/package-lock.json"})
		}
		out = append(out, r)
	}

	scan := func(name, address, os string) report.Report {
		return report.Report{Scanner: "Greenbone", Version: "26.4", Scanned: now.Add(-9 * time.Hour), Asset: report.Asset{Kind: "host", Name: name, Address: address, OS: os, ID: "demo-asset-" + strings.ToLower(name)}, Skipped: 3, NoCVE: []string{"1.3.6.1.4.1.25623.1.0.105610", "1.3.6.1.4.1.25623.1.0.108718", "1.3.6.1.4.1.25623.1.0.117274"}, Other: []report.Other{
			{Check: "1.3.6.1.4.1.25623.1.0.105610", Title: "SSH: weak MAC algorithms", Severity: "Low", Where: "22/tcp"},
			{Check: "1.3.6.1.4.1.25623.1.0.108718", Title: "TLS certificate expires soon", Severity: "Medium", Where: "443/tcp"},
			{Check: "1.3.6.1.4.1.25623.1.0.117274", Title: "TLS 1.0 and 1.1 are accepted", Severity: "Medium", Where: "443/tcp"}}}
	}
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		if n%24 != 5 || h.Agent == nil || h.Agent.Status != "active" {
			continue
		}
		r := scan(strings.ToLower(h.Name)+".example.org", h.Agent.IP, h.OS)
		for i := range inv.CVEs {
			if inv.Finding(i, n) >= 0 && i%3 == 0 {
				r.Findings = append(r.Findings, finding(inv.CVEs[i].ID, scoreOf(i), "443/tcp"))
			}
		}
		more := func(k int) string { // the next one that can be there
			for pkg, _, _ := demoFlaw(only(k)); !fits(pkg, h.OS); pkg, _, _ = demoFlaw(only(k)) {
				k = (k + 1) % 60
			}
			return only(k)
		}
		r.Findings = append(r.Findings, finding(more(n%60), 7.2, "22/tcp"), finding(more((n+7)%60), 5.3, "443/tcp"))
		out = append(out, r)
	}
	for k, d := range []struct {
		name, os string
		flaws    [4]int
	}{
		{"switch-core-1", "Cisco IOS XE 17.9", [4]int{18, 7, 3, 6}},   // OpenSSL, OpenSSH, curl, libxml2
		{"printer-hall-3", "HP FutureSmart 5", [4]int{37, 17, 1, 21}}, // OpenSSL, BusyBox, Linux kernel, zlib
	} {
		r := scan(d.name+".example.org", "10.1.0."+strconv.Itoa(k+2), d.os)
		for i, x := range d.flaws {
			r.Findings = append(r.Findings, finding(only(x), float64(95-13*i)/10, "443/tcp"))
		}
		out = append(out, r)
	}
	for k, d := range []struct{ name, os, flaw string }{
		{"firewall-1", "PAN-OS 11.1", "CVE-2024-3400"}, {"firewall-2", "PAN-OS 11.1", "CVE-2024-3400"}, {"load-balancer-1", "NetScaler 14.1", "CVE-2023-4966"},
		{"transfer-1", "Windows Server 2022", "CVE-2023-34362"},
	} {
		r := scan(d.name+".example.org", "10.1.0."+strconv.Itoa(k+4), d.os)
		r.Findings = append(r.Findings, finding(d.flaw, realFlaw(d.flaw).score, "443/tcp"))
		out = append(out, r)
	}
	for _, r := range out {
		for i := range r.Findings {
			if r.Scanner == "Greenbone" { // it gives no reasons
				r.Findings[i].NoFix = ""
			}
		}
	}
	return out
}
