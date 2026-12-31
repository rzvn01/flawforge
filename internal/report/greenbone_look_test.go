package report

import (
	"fmt"
	"strings"
	"testing"
)

func greenboneFile(filter, status, results, more string) string {
	return `<report id="1"><filters><term>` + filter + `</term></filters><scan_run_status>` + status + `</scan_run_status><task id="t1"><name>Office</name><target id="g1"><name>All</name></target></task><results>` + results + `</results>` + more + `<scan_end>2026-12-01T09:00:00Z</scan_end></report>`
}

func greenboneHost(end string, details ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(details); i += 2 {
		fmt.Fprintf(&b, "<detail><name>%s</name><value>%s</value></detail>", details[i], details[i+1])
	}
	return "<host><ip>192.0.2.1</ip><start>2026-12-01T08:00:00Z</start><end>" + end + "</end>" + b.String() + "</host>"
}

func TestGreenboneLook(t *testing.T) {
	const usual, end = "apply_overrides=0 levels=chmlg min_qod=70 rows=-1", "2026-12-01T08:30:00Z"
	result := func(oid, port, severity string) string {
		return `<result><host>192.0.2.1</host><port>` + port + `</port><nvt oid="` + oid + `"><cve>CVE-2026-0001</cve></nvt><severity>` + severity + `</severity></result>`
	}
	trouble := `<errors><error><host>%s</host><description>x</description></error></errors>`
	for _, c := range []struct{ what, status, results, more, want, partial string }{
		{"answered", "Done", "", greenboneHost(end, "best_os_txt", "Debian 12", "Auth-SSH-Success", "x"), `"answered" "yes" [ssh] true ""`, ""},
		{"one of two protocols", "Done", "", greenboneHost(end, "Auth-SSH-Success", "x", "Auth-SMB-Failure", "x"), `"answered" "yes" [ssh] true ""`, ""},
		{"scanned although nothing answered", "Done", "", greenboneHost(end, "traceroute", "192.0.2.9,192.0.2.1"), `"" "yes" [] true ""`, ""},
		{"no details", "Done", "", greenboneHost(end), `"" "yes" [] false ""`, ""},
		{"an open port", "Done", result("1.3.6", "443/tcp", "0.0"), greenboneHost(end), `"answered" "yes" [] false ""`, ""},
		{"a scan for CVEs", "Done", result("CVE-2026-0001", "general/tcp", "5.0"), greenboneHost(end, "App", "cpe:/a:example:tool"), `"" "yes" [] false ""`, ""},
		{"went away", "Done", result("1.3.6", "443/tcp", "5.0"), greenboneHost(end, "Host dead", "1"), `"silent" "" [] false ""`, "did not answer"},
		{"stopped", "Stopped", "", greenboneHost(end, "ports", "443"), `"answered" "no" [] true ""`, "Stopped"},
		{"interrupted", "Interrupted", "", greenboneHost("", "ports", "443"), `"answered" "no" [] true ""`, "Interrupted"},
		{"this host did not end", "Done", "", greenboneHost("", "ports", "443"), `"answered" "no" [] true ""`, "did not finish"},
		{"a test took too long", "Done", "", greenboneHost(end, "ports", "443") + fmt.Sprintf(trouble, "192.0.2.1"), `"answered" "no" [] true ""`, "problem"},
		{"trouble with the whole scan", "Done", "", greenboneHost(end, "ports", "443") + fmt.Sprintf(trouble, ""), `"answered" "no" [] true ""`, "problem"},
		{"the scan could not start", "Done", `<result><host/><threat>Error</threat><severity>-3.0</severity><description>x</description></result>`, greenboneHost(end), `"" "no" [] false ""`, "problem"},
		{"the host is not described", "Done", result("1.3.6", "443/tcp", "5.0"), "", `"answered" "" [] false ""`, ""},
	} {
		r := only(t, greenboneFile(usual, c.status, c.results, c.more))
		if got := said(r); got != c.want || (r.Partial == "") != (c.partial == "") || !strings.Contains(r.Partial, c.partial) {
			t.Errorf("%s: %s, partial %q", c.what, got, r.Partial)
		}
	}
	r := only(t, greenboneFile(usual, "Done", "", greenboneHost(end, "scanned_with_feedversion", "202612010530", "MAC", "00:50:56:00:00:01", "MAC-Ifaces", "eth1|00:50:56:00:00:02|192.0.2.2", "ssh-key", "22 ssh-ed25519 AAAA", "SSLInfo", "443:web:0D0A", "best_os_txt", "Microsoft Windows 11")))
	want := "[cert:0d0a mac:00:50:56:00:00:01 mac:00:50:56:00:00:02 os:windows ssh:" + methodOf("AAAA") + "]"
	if got := fmt.Sprint(r.Look.Machine); got != want || r.Look.Feed != "202612010530" {
		t.Error(got, r.Look.Feed)
	}
	if r.Method != "task t1; min_qod=70 target g1" {
		t.Error(r.Method)
	}
}

// An override is no repair. With the usual levels, what it changed is not even in the file.
func TestGreenboneOverride(t *testing.T) {
	result := func(cve, threat, severity string) string {
		return `<result><host>192.0.2.1</host><nvt oid="1"><refs><ref type="cve" id="` + cve + `"/></refs></nvt><threat>` + threat + `</threat><severity>` + severity + `</severity></result>`
	}
	results := result("CVE-2026-0001", "False Positive", "-1.0") + result("CVE-2026-0002", "Log", "0.0") + result("CVE-2026-0003", "Error", "-3.0") + result("CVE-2026-0004", "High", "7.5")
	for filter, partial := range map[string]string{"apply_overrides=1 levels=chmlgf": "problem", "apply_overrides=1 levels=chml": "apply_overrides=1"} {
		r := only(t, greenboneFile(filter, "Done", results, ""))
		if fmt.Sprint(r.Ignored) != "[CVE-2026-0001 check 1 CVE-2026-0002 check 1]" || len(r.Findings) != 1 || !strings.Contains(r.Partial, partial) {
			t.Errorf("%s: %v %v %q", filter, r.Ignored, r.Findings, r.Partial)
		}
	}
}

// An image has no address, so an error can be about each image of the report. When there are more errors than are kept,
// nobody can tell any more which host had none.
func TestGreenboneErrorsThatNameNobody(t *testing.T) {
	img := `<result><host/><oci_image><name>shop:1</name></oci_image><nvt oid="1"><cve>CVE-2026-0001</cve></nvt><severity>5.0</severity></result>`
	errs := func(hosts ...string) string {
		return "<errors><error><host>" + strings.Join(hosts, "</host><description>x</description></error><error><host>") + "</host><description>x</description></error></errors>"
	}
	var many []string
	for i := range mostAssets + 5 {
		many = append(many, fmt.Sprint("h", i))
	}
	const usual = "apply_overrides=0 levels=chmlg min_qod=70 rows=-1"
	for _, c := range []struct {
		what, results, more string
		partial             bool
	}{
		{"an image without errors", img, "", false},
		{"an error that names no host", img, errs(""), true},
		{"an error that names a host nobody listed", img, errs("shop"), true},
		{"a host, and errors of others", "", greenboneHost("2026-12-01T08:30:00Z", "ports", "443") + errs("192.0.2.2"), false},
		{"a host, and more errors than are kept", "", greenboneHost("2026-12-01T08:30:00Z", "ports", "443") + errs(many...), true},
	} {
		list, err := Parse(strings.NewReader(greenboneFile(usual, "Done", c.results, c.more)), 16<<20)
		if err != nil || len(list) != 1 {
			t.Errorf("%s: %d reports, %v", c.what, len(list), err)
			continue
		}
		if r := list[0]; (r.Partial != "") != c.partial || r.Asset.Kind == "host" && (r.Look.Finished == "yes") == c.partial {
			t.Errorf("%s: partial %q, finished %q", c.what, r.Partial, r.Look.Finished)
		}
	}
}

// One large host among many tiny ones has its own size and not the average of the file.
func TestSizeIsThatOfTheReport(t *testing.T) {
	var results, hosts strings.Builder
	for i := range 2000 {
		fmt.Fprintf(&results, `<result><host>192.0.2.1</host><port>443/tcp</port><nvt oid="1.%d"><name>%s</name><cve>CVE-2026-%04d</cve></nvt><severity>5.0</severity></result>`, i, strings.Repeat("x", 100), i)
		fmt.Fprintf(&hosts, "<host><ip>198.51.%d.%d</ip><start>2026-12-01T08:00:00Z</start><end>2026-12-01T08:30:00Z</end></host>", i/250, i%250)
	}
	list, err := Parse(strings.NewReader(greenboneFile("min_qod=70 rows=-1", "Done", results.String(), hosts.String())), 64<<20)
	if err != nil || len(list) < 2000 {
		t.Fatal(len(list), err)
	}
	for i := range list {
		switch r := &list[i]; {
		case r.Asset.Address == "192.0.2.1" && r.Size < 2000*100:
			t.Errorf("the large one has %d bytes", r.Size)
		case r.Asset.Address != "192.0.2.1" && r.Size > 2000:
			t.Fatalf("a tiny one has %d bytes", r.Size)
		}
	}
}
