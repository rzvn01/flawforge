package report

import (
	"fmt"
	"strings"
	"testing"
)

func only(t *testing.T, file string) *Report {
	t.Helper()
	list, err := parse(file)
	if err != nil || len(list) != 1 {
		t.Fatal(len(list), err)
	}
	return &list[0]
}

func said(r *Report) string {
	l := r.Look
	return fmt.Sprintf("%q %q %v %v %q", l.Host, l.Finished, l.Rights, l.RightsKnown, l.Limited)
}

const nessusInfo = "Nessus version : 10.8.3\nPlugin feed version : 202612010700\nScan type : Normal\nScan policy used : Weekly\nPort range : default\nParanoia level : 1\nSafe checks : yes\nDisplay superseded patches : yes (supersedence plugin launched)\nCredentialed checks : no\n"

func nessusItem(plugin, port, more string) string {
	return fmt.Sprintf(`<ReportItem port="%s" protocol="tcp" severity="0" pluginID="%s" pluginName="x">%s</ReportItem>`, port, plugin, more)
}

func nessusOutput(plugin, output string) string {
	return nessusItem(plugin, "0", "<plugin_output>"+output+"</plugin_output>")
}

func nessusFile(policy, tags, items string) string {
	return `<NessusClientData_v2><Policy><policyName>Weekly</policyName>` + policy + `</Policy><Report name="Office"><ReportHost name="192.0.2.1"><HostProperties><tag name="host-ip">192.0.2.1</tag>` + tags + `</HostProperties>` + items + `</ReportHost></Report></NessusClientData_v2>`
}

func TestNessusLook(t *testing.T) {
	const end, yes = `<tag name="HOST_END_TIMESTAMP">1796112000</tag>`, `<tag name="Credentialed_Scan">true</tag>`
	no := nessusOutput("19506", nessusInfo)
	in := nessusOutput("19506", strings.Replace(nessusInfo, "checks : no", "checks : yes", 1))
	ssh := `<tag name="local-checks-proto">ssh</tag>`
	flaw := strings.Replace(nessusItem("100", "0", "<cve>CVE-2026-0001</cve>"), `severity="0"`, `severity="3"`, 1)
	for _, c := range []struct{ what, tags, items, want, partial string }{
		{"off", end, nessusOutput("10180", "The remote host (192.0.2.1) is considered as dead - not scanning"), `"silent" "" [] false ""`, "did not answer"},
		{"off, with the note at the end", end, nessusOutput("10180", "The remote host (192.0.2.1) is considered as dead - not scanning") + no, `"silent" "" [] true ""`, "did not answer"},
		{"up", end, nessusOutput("10180", "The remote host is up\nThe remote host replied to an ICMP echo packet") + no, `"answered" "yes" [] true ""`, ""},
		{"an open port", end, nessusItem("11219", "443", "") + no, `"answered" "yes" [] true ""`, ""},
		{"no ping, and nothing answered", end, no, `"" "yes" [] true ""`, ""},
		{"a flaw", end, flaw + no, `"answered" "yes" [] true ""`, ""},
		{"an old Nessus", end, strings.Replace(no, `severity="0"`, `severity="1"`, 1), `"" "yes" [] true ""`, ""},
		{"a printer", end, nessusOutput("11933", "") + no, `"" "no" [] true ""`, "fragile"},
		{"stopped", "", nessusItem("11219", "443", ""), `"answered" "no" [] false ""`, "did not finish"},
		{"an export with a filter", end, flaw, `"answered" "" [] false ""`, "plugin 19506 is missing"},
		{"signed in", end + yes + ssh, in + nessusOutput("117887", "Account : scan\nProtocol : SSH"), `"answered" "yes" [local checks ssh] true ""`, ""},
		{"one says so and the other does not", end + yes, no, `"" "yes" [] true ""`, ""},
		{"no tag", end, strings.Replace(in, "Credentialed checks : yes", "Credentialed checks : yes, as 'scan' via ssh", 1), `"answered" "yes" [local checks ssh] true ""`, ""},
		{"fewer rights", end + yes + ssh, in + nessusOutput("110385", "x"), `"answered" "yes" [local checks ssh] true "the account has too few rights"`, ""},
		{"one of two protocols", end + yes, in + nessusOutput("141118", "Protocol : SMB") + nessusOutput("104410", "  Protocol        : SSH\n  Port : 22\n  - Plugin : x"), `"answered" "yes" [local checks smb] true "signing in failed ssh"`, ""},
		{"no administrator", end + yes, in + nessusOutput("24786", "x") + nessusOutput("26917", "x"), `"answered" "yes" [local checks] true "the account is no administrator, the registry cannot be read"`, ""},
		{"patches not looked at", end + yes, in + nessusOutput("117886", "x"), `"answered" "yes" [] true ""`, ""},
		{"never signed in", end, no + nessusOutput("104410", "Protocol : SSH"), `"" "yes" [] true ""`, ""},
	} {
		r := only(t, nessusFile("", c.tags, c.items))
		if got := said(r); got != c.want || (r.Partial == "") != (c.partial == "") || !strings.Contains(r.Partial, c.partial) {
			t.Errorf("%s: %s, partial %q", c.what, got, r.Partial)
		}
	}
	if r := only(t, nessusFile("", end, no)); r.Look.Feed != "202612010700" || r.Version != "10.8.3" {
		t.Error(r.Look.Feed, r.Version)
	}
}

func TestNessusMethod(t *testing.T) {
	const end = `<tag name="HOST_END_TIMESTAMP">1796112000</tag>`
	policy := `<Preferences><ServerPreferences><preference><name>plugin_set</name><value>1;2</value></preference><preference><name>port_range</name><value>default</value></preference></ServerPreferences><PluginsPreferences><item><pluginName>Global</pluginName><fullName>Global variable settings[radio]:Report paranoia</fullName><selectedValue>Normal</selectedValue></item><item><fullName>Login configurations[password]:SMB password</fullName><selectedValue>a</selectedValue></item></PluginsPreferences></Preferences><FamilySelection><FamilyItem><FamilyName>DNS</FamilyName><Status>enabled</Status></FamilyItem></FamilySelection><IndividualPluginSelection><PluginItem><PluginId>7</PluginId><Status>enabled</Status></PluginItem></IndividualPluginSelection>`
	whole := nessusFile(policy, end, nessusOutput("19506", nessusInfo))
	first := only(t, whole).Method
	if !strings.HasPrefix(first, "task Office; ") {
		t.Error(first)
	}
	for _, c := range []struct {
		old, new string
		same     bool
	}{
		{"1;2", "1;2;3", true}, // new plugins
		{"<selectedValue>a<", "<selectedValue>b<", true},
		{"202612010700", "202612020700", true},
		{"(supersedence plugin launched)", "(supersedence plugin did not launch)", true},
		{"<value>default<", "<value>1-100<", false},
		{"Normal<", "Avoid false alarms<", false},
		{"DNS</FamilyName><Status>enabled", "DNS</FamilyName><Status>disabled", false},
		{"<PluginId>7</PluginId><Status>enabled", "<PluginId>7</PluginId><Status>disabled", false},
		{"Safe checks : yes", "Safe checks : no", false},
		{"Port range : default", "Port range : 1-100", false},
		{"Paranoia level : 1", "Paranoia level : 0", false},
		{"Scan type : Normal", "Scan type : Unix Agent", false},
		{`name="Office"`, `name="Factory"`, false},
	} {
		if !strings.Contains(whole, c.old) {
			t.Fatal(c.old)
		}
		if got := only(t, strings.Replace(whole, c.old, c.new, 1)).Method; (got == first) != c.same || got == "" {
			t.Errorf("%s: %s, before %s", c.new, got, first)
		}
	}
	if r := only(t, nessusFile(policy, end, "")); r.Method != "" {
		t.Error("nothing says how this host was scanned: ", r.Method)
	}
}

func TestNessusMachine(t *testing.T) {
	tags := `<tag name="mac-address">00:50:56:00:00:01
02:42:0E:7A:F2:27</tag><tag name="bios-uuid">CE162642-0000-4000-8000-000000000001</tag><tag name="host-uuid">22222222-0000-4000-8000-000000000010</tag><tag name="host-fqdn">dhcp-1.example.org</tag><tag name="netbios-name">WEB-01</tag><tag name="ssh-fingerprint">SSH-2.0-OpenSSH_9.6</tag><tag name="operating-system">Linux Kernel 6.1 on Debian 12</tag>`
	items := nessusOutput("10881", "The remote SSH daemon supports :\n  - 2.0\n\nSSHv2 host key fingerprint : 82:dd:01") + nessusOutput("10863", "SHA-256 Fingerprint: 01 02 \n   03\nSHA-1 Fingerprint: 0D 0A AA \nMD5 Fingerprint: 01")
	const want = "[agent:22222222-0000-4000-8000-000000000010 bios:ce162642-0000-4000-8000-000000000001 cert:0d0aaa mac:00:50:56:00:00:01 name:web-01 os:linux ssh:82:dd:01]"
	if got := fmt.Sprint(only(t, nessusFile("", tags, items)).Look.Machine); got != want {
		t.Error(got)
	}
	if got := only(t, nessusFile("", `<tag name="operating-system-conf">65</tag><tag name="operating-system">Linux Kernel 2.6</tag><tag name="bios-uuid">00000000-0000-0000-0000-000000000000</tag>`, "")).Look.Machine; len(got) > 0 {
		t.Error("a guess, and an ID that is none: ", got)
	}
	for system, want := range map[string]string{"Microsoft Windows 11": "windows", "Ubuntu 24.04": "linux", "FreeBSD 14": "bsd", "Microsoft Windows 10\nLinux Kernel 2.6": "", "HP LaserJet": ""} {
		if got := systemFamily(system); got != want {
			t.Errorf("%s: %q", system, got)
		}
	}
}

// Nessus lets people make a flaw an information. The plugin still names its risk.
func TestNessusIgnored(t *testing.T) {
	r := only(t, nessusFile("", "", nessusItem("100", "443", "<cve>CVE-2026-0001</cve><risk_factor>High</risk_factor>")+nessusItem("101", "0", "<cve>CVE-1999-0524</cve><risk_factor>None</risk_factor>")))
	if fmt.Sprint(r.Ignored) != "[CVE-2026-0001 check 100]" || len(r.Findings) != 0 {
		t.Errorf("%v %v", r.Ignored, r.Findings)
	}
}
