package assets

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// The process has 1 GiB for everything. One report may take this much of it, whatever is in the file.
const mostMemory = 400 << 20

// noise is text that no compression makes smaller and that is another one each time.
func noise(size int) string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	b := make([]byte, size)
	for i := range b {
		b[i] = letters[rand.IntN(len(letters))]
	}
	return string(b)
}

// Reports that are made to take as much memory or time as they can. Each stops when the reader has had enough.
var crafted = map[string]func(w *bufio.Writer){
	"nessus: one text for many CVEs": func(w *bufio.Writer) {
		fmt.Fprintf(w, `<NessusClientData_v2><Report><ReportHost name="web"><ReportItem severity="3" pluginID="1"><description>%s</description>`, strings.Repeat("&lt;", 4000))
		for i := range 8 {
			fmt.Fprintf(w, "<see_also>https://example.org/%d%s</see_also>", i, strings.Repeat("&amp;", 470))
		}
		for i := range 99_000 {
			fmt.Fprintf(w, "<cve>CVE-2026-%06d</cve>", i)
		}
		w.WriteString(`</ReportItem></ReportHost></Report></NessusClientData_v2>`)
	},
	"nessus: long names of packages for many CVEs": func(w *bufio.Writer) {
		w.WriteString(`<NessusClientData_v2><Report><ReportHost name="web"><ReportItem severity="3" pluginID="1"><plugin_output>`)
		for i := range 200 {
			fmt.Fprintf(w, "vulnerable package: %d%s\ninstalled version: 1%s\nfixed version: 2%s\npath: /%s\n", i, strings.Repeat("a", 70), strings.Repeat("b", 70), strings.Repeat("c", 70), strings.Repeat("d", 60))
		}
		w.WriteString("</plugin_output>")
		for i := range 499 {
			fmt.Fprintf(w, "<cve>CVE-2026-%06d</cve>", i)
		}
		w.WriteString(`</ReportItem></ReportHost></Report></NessusClientData_v2>`)
	},
	"greenbone: commas": func(w *bufio.Writer) {
		w.WriteString(`<report><results><result><host>192.0.2.1</host><nvt oid="1">`)
		for range 3900 {
			fmt.Fprintf(w, "<cve>%s</cve>", strings.Repeat(",", 64<<10))
		}
		w.WriteString(`</nvt></result></results></report>`)
	},
	"greenbone: references": func(w *bufio.Writer) {
		w.WriteString(`<report><results><result><host>192.0.2.1</host><nvt oid="1"><refs>`)
		for i := range 5_000_000 {
			fmt.Fprintf(w, `<ref type="url" id="https://example.org/%d"/>`, i)
		}
		w.WriteString(`</refs></nvt></result></results></report>`)
	},
	"greenbone: attributes": func(w *bufio.Writer) {
		w.WriteString(`<report><results><result`)
		for range 1_500_000 {
			w.WriteString(` a=""`)
		}
		w.WriteString(`><host>192.0.2.1</host></result></results></report>`)
	},
	"greenbone: long addresses": func(w *bufio.Writer) {
		w.WriteString(`<report><results>`)
		for i := range 4000 {
			fmt.Fprintf(w, "<result><host>%d%s</host></result>", i, noise(60<<10))
		}
		w.WriteString(`</results></report>`)
	},
	"trivy: long texts": func(w *bufio.Writer) {
		w.WriteString(`{"ArtifactName":"shop:1","ArtifactType":"container_image","Results":[{"Class":"os-pkgs","Vulnerabilities":[`)
		for i := range 60_000 {
			fmt.Fprintf(w, `%s{"VulnerabilityID":"CVE-2026-%06d","PkgName":"p","Description":"%s"}`, map[bool]string{true: ","}[i > 0], i, noise(4000))
		}
		w.WriteString(`]}]}`)
	},
	"trivy: many images with long texts": func(w *bufio.Writer) {
		w.WriteString(`{"ClusterName":"c","Resources":[`)
		text := make([]string, 5000)
		for i := range text {
			text[i] = noise(4000)
		}
		for i := range 60_000 {
			if i%15 == 0 {
				fmt.Fprintf(w, `%s{"Namespace":"n","Kind":"Pod","Name":"p%d","Results":[{"Class":"os-pkgs","Vulnerabilities":[`, map[bool]string{true: "]}]},"}[i > 0], i)
			} else {
				w.WriteByte(',')
			}
			fmt.Fprintf(w, `{"VulnerabilityID":"CVE-2026-%06d","PkgName":"p","Description":"%s"}`, i%5000, text[i%5000])
		}
		w.WriteString(`]}]}]}`)
	},
	"trivy: many findings": func(w *bufio.Writer) {
		w.WriteString(`{"ClusterName":"c","Resources":[`)
		for i := range 499_000 {
			if i%99_800 == 0 {
				fmt.Fprintf(w, `%s{"Namespace":"n","Kind":"Pod","Name":"p%d","Results":[{"Class":"os-pkgs","Vulnerabilities":[`, map[bool]string{true: "]}]},"}[i > 0], i)
			} else {
				w.WriteByte(',')
			}
			fmt.Fprintf(w, `{"VulnerabilityID":"CVE-2026-%06d","PkgName":"%x","References":["https://a/%d","https://b","https://c","https://d","https://e","https://f"]}`, i%99_800, i%250_000, i%99_800)
		}
		w.WriteString(`]}]}]}`)
	},
	"grype: related": func(w *bufio.Writer) {
		w.WriteString(`{"matches":[{"vulnerability":{"id":"GHSA-1"},"relatedVulnerabilities":[0`)
		for range 500_000 {
			w.WriteString(",0")
		}
		w.WriteString(`]}],"source":{"type":"image","target":{"userInput":"shop:1"}}}`)
	},
	"cyclonedx: affects": func(w *bufio.Writer) {
		w.WriteString(`{"bomFormat":"CycloneDX","vulnerabilities":[{"id":"GHSA-1","references":[{"id":"CVE-2026-0001"}`)
		for i := range 99 {
			fmt.Fprintf(w, `,{"id":"CVE-2026-1%03d"}`, i)
		}
		fmt.Fprintf(w, `],"recommendation":"%s","affects":[{}`, strings.Repeat("a; ", 100_000))
		for range 150_000 {
			w.WriteString(",{}")
		}
		w.WriteString(`]}],"metadata":{"component":{"type":"container","name":"shop:1"}}}`)
	},
	"cyclonedx: components": func(w *bufio.Writer) {
		w.WriteString(`{"bomFormat":"CycloneDX","components":[{}`)
		for i := range 199_000 {
			fmt.Fprintf(w, `,{"type":"library","name":"%d%s","bom-ref":"%d%s","version":"%s","purl":"pkg:npm/%s","properties":[{"name":"aquasecurity:trivy:RepoTag","value":"%s"}]}`, i, noise(200), i, noise(200), noise(200), noise(200), noise(200))
		}
		w.WriteString(`],"vulnerabilities":[],"metadata":{"component":{"type":"container","name":"shop:1"}}}`)
	},
	"osv: records that wait for their groups": func(w *bufio.Writer) {
		w.WriteString(`{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[{"package":{"name":"a","ecosystem":"Go"},"vulnerabilities":[{}`)
		for i := range 400_000 {
			fmt.Fprintf(w, `,{"id":"GHSA-%d%s","aliases":["CVE-2026-%06d"],"summary":"%s","references":[{"url":"https://a/%d"}]}`, i, noise(60), i, noise(290), i)
		}
		w.WriteString(`]}]}]}`)
	},
	"osv: groups": func(w *bufio.Writer) {
		w.WriteString(`{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[{"package":{"name":"a"},"groups":[{}`)
		for i := range 2000 {
			fmt.Fprintf(w, `,{"ids":["%d"`, i)
			for range 40_000 {
				w.WriteString(`,""`)
			}
			w.WriteString(`]}`)
		}
		w.WriteString(`]}]}]}`)
	},
	"osv: many packages": func(w *bufio.Writer) {
		w.WriteString(`{"results":[{"source":{"path":"/a","type":"lockfile"},"packages":[{}`)
		for i := range 99_000 {
			fmt.Fprintf(w, `,{"package":{"name":"%d%s","version":"%s"},"groups":[{"ids":["CVE-2026-%06d"],"max_severity":"7.5"}],"vulnerabilities":[{"id":"CVE-2026-%06d","details":"%s"}]}`, i, noise(200), noise(200), i, i, noise(1500))
		}
		w.WriteString(`]}],"experimental_config":{}}`)
	},
	// As a cluster has it: the images share their packages, a CVE belongs to one of these, and most have the same versions.
	"real: operator, 2,000 images with 250 findings": func(w *bufio.Writer) {
		w.WriteString(`{"apiVersion":"v1","kind":"List","items":[{}`)
		for i := range 1999 {
			fmt.Fprintf(w, `,{"kind":"VulnerabilityReport","metadata":{"name":"replicaset-%d-app","namespace":"team-%d","labels":{"trivy-operator.resource.kind":"ReplicaSet","trivy-operator.resource.name":"app-%d","trivy-operator.resource.namespace":"team-%d","trivy-operator.container.name":"app"}},"report":{"updateTimestamp":"2026-12-01T00:00:00Z","scanner":{"name":"Trivy","version":"0.67.2"},"registry":{"server":"registry.example.org"},"os":{"family":"debian","name":"12.%d"},"artifact":{"repository":"team-%d/app-%d","tag":"1.%d.0","digest":"sha256:%064x"},"vulnerabilities":[`, i, i%40, i, i%40, i%12, i%40, i, i%30, i)
			for k := range 250 {
				n := (i*37 + k*k + 11*k) % 9000 // of 9,000 CVEs in 3,000 packages
				p, version := n%3000, (i%12+n)%4
				fmt.Fprintf(w, `%s{"vulnerabilityID":"CVE-%d-%05d","resource":"lib-package-%d","installedVersion":"%d.%d.%d-%d+deb12u%d","fixedVersion":"%d.%d.%d-%d+deb12u9","publishedDate":"2026-0%d-11T10:15:00Z","severity":"%s","score":%d.5,"title":"lib-package-%d: a flaw in the handling of number %d","primaryLink":"https://avd.aquasec.com/nvd/cve-%d","links":[],"target":"registry.example.org (debian 12)","class":"os-pkgs"}`,
					map[bool]string{true: ","}[k > 0], 2018+n%9, n, p, p%9, p%30, p%7, version, version, p%9, p%30, p%7, version, 1+n%9, []string{"LOW", "MEDIUM", "HIGH", "CRITICAL"}[n%4], 2+n%8, p, n, n)
			}
			w.WriteString("]}}")
		}
		w.WriteString(`]}`)
	},
	"real: greenbone, 1,000 hosts with 200 results": func(w *bufio.Writer) {
		w.WriteString(`<report><scan_run_status>Done</scan_run_status><results>`)
		for i := range 200_000 {
			host, n := i/200, (i/200*37+i%200*(i%200+11))%4000
			fmt.Fprintf(w, `<result><name>Test %d</name><host>10.1.%d.%d<hostname>server-%d.example.org</hostname></host><port>%d/tcp</port><nvt oid="1.3.6.1.4.1.25623.1.0.%d"><name>Product %d: a flaw</name><cvss_base>7.5</cvss_base><tags>summary=Product %d has a flaw in version %d.|insight=The handling of something is wrong.</tags><refs><ref type="cve" id="CVE-%d-%05d"/><ref type="url" id="https://example.org/advisory/%d"/></refs></nvt><threat>High</threat><severity>7.5</severity><qod><value>80</value></qod><description>Installed version: %d.%d\nFixed version:     %d.9\nInstallation path: /opt/product-%d</description></result>`,
				n, host/250, host%250, host, []int{22, 80, 443, 8443}[n%4], n, n%600, n%600, n%9, 2018+n%9, n, n, n%9, host%4, n%9, n%600)
		}
		w.WriteString(`</results></report>`)
	},
	"operator: one image again and again": func(w *bufio.Writer) {
		w.WriteString(`{"apiVersion":"v1","kind":"List","items":[{}`)
		for i := range 45_000 {
			fmt.Fprintf(w, `,{"kind":"VulnerabilityReport","metadata":{"name":"r%d","namespace":"n"},"report":{"updateTimestamp":"2026-12-01T00:00:00Z","artifact":{"repository":"shop","tag":"1"},"vulnerabilities":[`, i)
			for k := range 10 {
				fmt.Fprintf(w, `%s{"vulnerabilityID":"CVE-2026-%06d","resource":"p"}`, map[bool]string{true: ","}[k > 0], i*10+k)
			}
			w.WriteString("]}}")
		}
		w.WriteString(`]}`)
	},
}

// TestCraftedReport takes one of them over. It runs in a process of its own: see TestMemoryOfOneReport.
func TestCraftedReport(t *testing.T) {
	name := os.Getenv("CRAFTED")
	if name == "" {
		t.Skip("only for TestMemoryOfOneReport")
	}
	debug.SetGCPercent(25) // so that it is mostly what is needed, and not what nobody has cleaned up yet
	debug.SetMemoryLimit(870 << 20)
	var peak, alive atomic.Uint64
	began := time.Now()
	say := func(what string) {
		fmt.Printf("\n%s: %d MB, %d MB of them alive, %.1f s, %s\n", name, peak.Load()>>20, alive.Load()>>20, time.Since(began).Seconds(), what)
	}
	go func() {
		var m runtime.MemStats
		live := []metrics.Sample{{Name: "/gc/heap/live:bytes"}} // what the last collection left
		for {
			metrics.Read(live)
			alive.Store(max(alive.Load(), live[0].Value.Uint64()))
			runtime.ReadMemStats(&m)
			if peak.Store(max(peak.Load(), m.HeapAlloc)); peak.Load() > 1200<<20 || time.Since(began) > 90*time.Second {
				say("stopped")
				os.Exit(1)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	r, w := io.Pipe()
	go func() {
		out := bufio.NewWriterSize(w, 64<<10)
		crafted[name](out)
		out.Flush()
		w.Close()
	}()
	refused := ""
	list, err := report.Parse(r, 256<<20)
	r.Close()
	if err != nil {
		refused = err.Error()
		say("refused: " + err.Error())
	} else {

		b := newBench(t)
		c := b.set.Change()
		h, findings := b.handed(), 0
		for i := range list {
			list[i].Asset.Name = cmp.Or(list[i].Asset.Name, "shop")
		}
		for _, one := range Pool(list) {
			got, err := c.Take(one, h)
			if findings += got.Findings; err != nil {
				refused = cmp.Or(refused, err.Error())
			}
		}
		b.save(c)
		b.set.Inventory(nil, groupOf)
		say(fmt.Sprintf("%d findings %s", findings, refused))
	}
	if strings.HasPrefix(name, "real") && refused != "" {
		t.Error("not taken:", refused)
	}
	if peak.Load() > mostMemory {
		t.Errorf("%s takes %d MB", name, peak.Load()>>20)
	}
}

func TestMemoryOfOneReport(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a minute")
	}
	for name := range crafted {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCraftedReport$", "-test.v")
		cmd.Env = append(os.Environ(), "CRAFTED="+name)
		out, err := cmd.CombinedOutput()
		for line := range strings.Lines(string(out)) {
			if strings.HasPrefix(line, name) {
				t.Log(strings.TrimSpace(line))
			}
		}
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
