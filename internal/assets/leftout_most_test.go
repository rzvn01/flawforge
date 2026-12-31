package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

// Somebody made more flaws an information than a report keeps of them. The finding that is gone can be among those that
// did not fit into the list, so it does not count as fixed.
func TestLeftOutBeyondTheList(t *testing.T) {
	file := func(items string) report.Report {
		text := `<NessusClientData_v2><Policy><policyName>Full</policyName></Policy><Report name="r"><ReportHost name="db"><HostProperties><tag name="host-ip">10.0.0.1</tag><tag name="host-fqdn">db</tag><tag name="Credentialed_Scan">true</tag><tag name="HOST_END">Thu Dec  3 10:00:00 2026</tag></HostProperties>` + items +
			`<ReportItem port="0" severity="0" pluginID="19506" pluginName="Nessus Scan Information"><plugin_output>Credentialed checks : yes</plugin_output></ReportItem></ReportHost></Report></NessusClientData_v2>`
		list, err := report.Parse(strings.NewReader(text), 64<<20)
		if err != nil || len(list) != 1 {
			t.Fatal(err, len(list))
		}
		return parsedLook(list[0])
	}
	found := `<ReportItem port="0" severity="3" pluginID="1" pluginName="n"><cve>CVE-2026-0001</cve><cvss3_base_score>8.0</cvss3_base_score></ReportItem>`
	other := `<ReportItem port="0" severity="3" pluginID="2" pluginName="n"><cve>CVE-2026-0002</cve><cvss3_base_score>8.0</cvss3_base_score></ReportItem>`
	asInformation := func(plugin int, cves ...string) string {
		return fmt.Sprintf(`<ReportItem port="0" severity="0" pluginID="%d" pluginName="n"><cve>%s</cve><risk_factor>High</risk_factor></ReportItem>`, plugin, strings.Join(cves, "</cve><cve>"))
	}
	var many strings.Builder
	for plugin := range 1000 {
		cves := make([]string, 50)
		for i := range cves {
			cves[i] = fmt.Sprintf("CVE-2020-%d", 100000+50*plugin+i)
		}
		many.WriteString(asInformation(1000+plugin, cves...))
	}
	for what, items := range map[string]string{"all of them fit": asInformation(1, "CVE-2026-0001"), "one more than fit": many.String() + asInformation(1, "CVE-2026-0001")} {
		b := newBench(t)
		b.take(file(found + other))
		got := b.take(file(other + items))
		b.noFix(what)
		if what == "one more than fit" && (got.Kept != 1 || !strings.Contains(got.Partial, "leave out")) {
			t.Errorf("%s: kept %d, partial %q", what, got.Kept, got.Partial)
		}
	}
}

// parsedLook is what parsed adds to a report of a scanner that looks from the network.
func parsedLook(r report.Report) report.Report {
	if r.Look.Host == "" {
		r.Look, r.Method = report.Look{Host: "answered", Finished: "yes"}, "a task"
	}
	r.Look.Feed = "1"
	return r
}
