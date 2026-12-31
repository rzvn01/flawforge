package assets

import (
	"fmt"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

func greenboneOn(day int, status, results string) string {
	return fmt.Sprintf(`<report id="1"><scan_run_status>%s</scan_run_status><task id="t"><target id="g"/></task><filters><term>apply_overrides=0 levels=chmlgf min_qod=70 rows=-1</term></filters><results>%s</results><host><ip>10.0.0.5</ip><end>2026-12-0%dT01:00:00Z</end><detail><name>best_os_txt</name><value>Debian 12</value></detail><detail><name>hostname</name><value>web</value></detail><detail><name>scanned_with_feedversion</name><value>1</value></detail></host></report>`, status, results, day)
}
func resultOf(oid, port, threat, severity string) string {
	return fmt.Sprintf(`<result><host>10.0.0.5<hostname>web</hostname></host><port>%s</port><nvt oid="%s"><name>n</name><refs><ref type="cve" id="CVE-2026-1001"/></refs></nvt><threat>%s</threat><severity>%s</severity></result>`, port, oid, threat, severity)
}

// Another check only writes a log message that names the CVE. Nobody made the finding a log message.
func TestLogOfAnotherCheck(t *testing.T) {
	b := newBench(t)
	b.file(greenboneOn(1, "Done", resultOf("1.1", "443/tcp", "High", "7.5")+resultOf("1.2", "general/tcp", "Log", "0.0")))
	b.file(greenboneOn(2, "Stopped", resultOf("1.2", "general/tcp", "Log", "0.0")))
	b.noFix("the scan was stopped")
	if len(b.last.Left) > 0 {
		t.Error("it left as", b.last.Left[0].Why)
	}
}

// The port answers, with something else in front of it.
func TestNothingAboutThePort(t *testing.T) {
	b := newBench(t)
	b.file(greenboneOn(1, "Done", resultOf("1.1", "443/tcp", "High", "7.5")))
	b.file(greenboneOn(2, "Done", ""))
	b.noFix("nothing is known about port 443")
}

func (b *bench) noFix(what string) {
	b.Helper()
	for _, x := range b.last.Fixed {
		b.Errorf("%s: %s counts as fixed: %s", what, x.CVE, x.Proof)
	}
}

// The check that had found it is made a log message: that is what somebody wanted.
func TestLogOfTheSameCheck(t *testing.T) {
	b := newBench(t)
	b.file(greenboneOn(1, "Done", resultOf("1.1", "443/tcp", "High", "7.5")))
	b.file(greenboneOn(2, "Done", resultOf("1.1", "443/tcp", "Log", "0.0")))
	if len(b.last.Fixed) != 0 || len(b.last.Left) != 1 || b.last.Left[0].Why != triage.WhyIgnored {
		t.Errorf("%+v %+v", b.last.Fixed, b.last.Left)
	}
}

// Several tools write CycloneDX. What one of them does not find is not gone because another one looked.
func TestTwoToolsOfOneFormat(t *testing.T) {
	file := func(tool, curl string, cves ...string) report.Report {
		v := ""
		for i, cve := range cves {
			if i > 0 {
				v += ","
			}
			v += `{"id":"` + cve + `","affects":[{"ref":"a"}]}`
		}
		return parsed(t, `{"bomFormat":"CycloneDX","specVersion":"1.5","metadata":{"tools":[{"name":"`+tool+`","version":"1"}],"component":{"type":"application","name":"shop"}},"components":[{"type":"library","name":"curl","version":"`+curl+`","purl":"pkg:deb/debian/curl@`+curl+`","bom-ref":"a"}],"vulnerabilities":[`+v+`]}`)
	}
	b := newBench(t)
	b.take(file("tool-a", "8.1-1", "CVE-2026-1001", "CVE-2026-1002"))
	b.take(file("tool-b", "8.2-1", "CVE-2026-1002"))
	b.noFix("another tool")
	if len(b.last.Left) > 0 || b.set.all[0].Kept != 1 || b.set.all[0].Lost["CVE-2026-1001"].Why != triage.WhyMethod {
		t.Errorf("left %+v, kept %d", b.last.Left, b.set.all[0].Kept)
	}
}
