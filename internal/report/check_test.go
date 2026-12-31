package report

import (
	"strings"
	"testing"
)

// Findings of scanners from the network say which check found them, and all of them when two found the same.
func TestWhichCheckFoundIt(t *testing.T) {
	item := func(id string) string {
		return `<ReportItem port="0" severity="3" ` + id + ` pluginName="n"><cve>CVE-2026-0001</cve></ReportItem>`
	}
	result := func(oid string) string {
		return `<result><host>192.0.2.1</host><port>443/tcp</port><nvt` + oid + `><cve>CVE-2026-0001</cve></nvt><severity>5.0</severity></result>`
	}
	nessus := func(items string) string {
		return `<NessusClientData_v2><Report name="r"><ReportHost name="db"><HostProperties><tag name="host-ip">192.0.2.1</tag></HostProperties>` + items + `</ReportHost></Report></NessusClientData_v2>`
	}
	greenbone := func(results string) string { return greenboneFile("min_qod=70 rows=-1", "Done", results, "") }
	for file, want := range map[string]string{
		nessus(item(`pluginID="11"`)): "11",
		nessus(item(`pluginID="11"`) + item(`pluginID="12"`) + item(`pluginID="11"`)): "11, 12",
		nessus(item(``) + item(`pluginID="12"`)):                                      NoCheck + ", 12",
		greenbone(result(` oid="1.3.6"`) + result(` oid="1.3.7"`)):                    "1.3.6, 1.3.7",
		greenbone(result(``)): NoCheck,
	} {
		list, err := Parse(strings.NewReader(file), 1<<20)
		if err != nil || len(list) != 1 || len(list[0].Findings) != 1 {
			t.Errorf("%s: %d reports, %v", want, len(list), err)
			continue
		}
		if got := list[0].Findings[0].Check; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// The ports that answered are known from all that a scanner says about them, also when it is no flaw.
func TestPortsThatAnswered(t *testing.T) {
	info := func(port, protocol string) string {
		return `<ReportItem port="` + port + `" protocol="` + protocol + `" severity="0" pluginID="11219" pluginName="n"/>`
	}
	for file, want := range map[string]string{
		`<NessusClientData_v2><Report name="r"><ReportHost name="db"><HostProperties><tag name="host-ip">192.0.2.1</tag></HostProperties>` + info("443", "tcp") + info("0", "tcp") + info("53", "udp") + info("443", "tcp") + info("99999", "tcp") + `</ReportHost></Report></NessusClientData_v2>`:                                                      "443/tcp 53/udp",
		greenboneFile("min_qod=70 rows=-1", "Done", `<result><host>192.0.2.1</host><port>8443/tcp</port><nvt oid="1.3.6"/><severity>0.0</severity></result><result><host>192.0.2.1</host><port>general/tcp</port><nvt oid="1.3.6"/><severity>0.0</severity></result>`, greenboneHost("2026-12-01T08:30:00Z", "ports", "22,443", "tcp_ports", "443/tcp")): "8443/tcp 22/tcp 443/tcp",
	} {
		list, err := Parse(strings.NewReader(file), 1<<20)
		if err != nil || len(list) != 1 || strings.Join(list[0].Look.Ports, " ") != want {
			t.Errorf("want %s: %+v, %v", want, list, err)
		}
	}
}

// Trivy says of each package where it was found. One with a path of its own has no list that shows what was looked at.
func TestPlacesOfPackages(t *testing.T) {
	result := func(target, class, kind, packages string) string {
		return `{"Target":"` + target + `","Class":"` + class + `","Type":"` + kind + `","Packages":[` + packages + `]}`
	}
	list, err := Parse(strings.NewReader(`{"SchemaVersion":2,"ArtifactName":"web:1","ArtifactType":"container_image","Results":[`+strings.Join([]string{
		result("web:1 (debian 12.8)", "os-pkgs", "debian", `{"Name":"curl","Version":"8"}`),
		result("one/package-lock.json", "lang-pkgs", "npm", `{"Name":"lodash","Version":"4"}`),
		result("two/package-lock.json", "lang-pkgs", "npm", `{"Name":"lodash","Version":"5"}`),
		result("Node.js", "lang-pkgs", "node-pkg", `{"Name":"react","Version":"18","FilePath":"app/node_modules/react/package.json"}`)}, ",")+`]}`), 1<<20)
	if err != nil || len(list) != 1 {
		t.Fatal(list, err)
	}
	p := list[0].Packages
	for name, want := range map[string]string{"curl": "debian", "lodash": "npm one/package-lock.json+npm two/package-lock.json", "react": "node-pkg app/node_modules", "none": ""} {
		if got := strings.Join(p.Places(name), "+"); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if !p.Lacks("bash", []string{"debian"}) || p.Lacks("bash", nil) || p.Lacks("vue", []string{"npm three/package-lock.json"}) || p.Lacks("vue", []string{"node-pkg ?"}) || !p.Lacks("vue", []string{"npm one/package-lock.json"}) {
		t.Error("what is gone")
	}
	if !p.OtherKind("curl", []string{"redhat"}) || p.OtherKind("curl", []string{"debian"}) || p.OtherKind("lodash", []string{"npm three/package-lock.json"}) || p.OtherKind("none", []string{"debian"}) || p.OtherKind("curl", nil) {
		t.Error("other kinds")
	}
	// Two parts together keep their places, whatever the order of the kinds is.
	other := &Packages{Worth: Complete}
	other.Put("redhat", "curl", "7")
	other.Put("npm one/package-lock.json", "vue", "3")
	both := p.with(other, &joined{})
	if strings.Join(both.Places("curl"), "+") != "debian+redhat" || strings.Join(both.Places("vue"), "") != "npm one/package-lock.json" {
		t.Errorf("%+v", both)
	}
}
