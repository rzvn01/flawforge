package assets

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

func (b *bench) file(text string) Result {
	b.Helper()
	list, err := report.Parse(strings.NewReader(text), 1<<20)
	if err != nil || len(list) != 1 {
		b.Fatal(len(list), err)
	}
	out := b.take(list[0])
	b.Logf("%+v kind %s fixed %q", out, list[0].Asset.Kind, fixed(b.last))
	return out
}

func (b *bench) none(why string) {
	b.Helper()
	if got := fixed(b.last); got != "" {
		b.Errorf("WRONG: %s: fixed %s", why, got)
	}
}

const truthNessus = `<NessusClientData_v2><Policy><policyName>weekly</policyName></Policy><Report name="r"><ReportHost name="10.0.0.5"><HostProperties><tag name="host-ip">10.0.0.5</tag><tag name="host-fqdn">web.example.org</tag><tag name="Credentialed_Scan">%s</tag><tag name="HOST_END_TIMESTAMP">%d</tag></HostProperties>%s</ReportHost></Report></NessusClientData_v2>`

const truthItem = `<ReportItem port="443" svc_name="www" protocol="tcp" severity="3" pluginID="100" pluginName="Old OpenSSL" pluginFamily="Web"><cve>CVE-2026-1001</cve><risk_factor>High</risk_factor></ReportItem>`

const truthInfo = `<ReportItem port="0" protocol="tcp" severity="0" pluginID="%d" pluginName="%s" pluginFamily="General"><plugin_output>%s</plugin_output></ReportItem>`

func TestTruthNessusDeadHost(t *testing.T) {
	b := newBench(t)
	b.file(fmt.Sprintf(truthNessus, "false", start.Unix(), truthItem))
	b.file(fmt.Sprintf(truthNessus, "false", start.Unix()+3600, fmt.Sprintf(truthInfo, 10180, "Ping the remote host", "The remote host (10.0.0.5) is considered as dead - not scanning")))
	b.none("the host did not answer")
}

func TestTruthNessusFewerRights(t *testing.T) {
	b := newBench(t)
	b.file(fmt.Sprintf(truthNessus, "true", start.Unix(), truthItem))
	b.file(fmt.Sprintf(truthNessus, "true", start.Unix()+3600, fmt.Sprintf(truthInfo, 110385, "Target Credential Issues by Authentication Protocol - Insufficient Privilege", "the account may not run the commands")))
	b.none("the account has fewer rights than before")
}

func TestTruthGreenboneOverride(t *testing.T) {
	file := func(day int, severity, threat string) string {
		return fmt.Sprintf(`<report id="1"><scan_run_status>Done</scan_run_status><filters><term>apply_overrides=1 levels=chml min_qod=70 rows=-1</term></filters><results><result><host>10.0.0.5<hostname>web</hostname></host><port>443/tcp</port><nvt oid="1"><name>Old</name><refs><ref type="cve" id="CVE-2026-1001"/></refs></nvt><threat>%s</threat><severity>%s</severity></result></results><host><ip>10.0.0.5</ip><end>2026-12-0%dT01:00:00Z</end></host></report>`, threat, severity, day)
	}
	b := newBench(t)
	b.file(file(1, "7.5", "High"))
	b.file(file(2, "-1.0", "False Positive"))
	b.none("somebody called it a false positive in Greenbone")
}

func truthTrivy(digest, when, results string) string {
	return fmt.Sprintf(`{"SchemaVersion":2,%s"ArtifactName":"shop/web:3","ArtifactType":"container_image","Metadata":{"ImageID":"sha256:%s","RepoTags":["shop/web:3"],"RepoDigests":["shop/web@sha256:%s"]},"Results":[%s]}`, when, digest, digest, results)
}

func truthResult(class string, cves ...string) string {
	var list []string
	for _, c := range cves {
		cve, severity, _ := strings.Cut(c, " ")
		list = append(list, fmt.Sprintf(`{"VulnerabilityID":"%s","PkgName":"p%s","InstalledVersion":"1","FixedVersion":"2","Severity":"%s"}`, cve, cve, severity))
	}
	return fmt.Sprintf(`{"Target":"%s","Class":"%s","Vulnerabilities":[%s]}`, class, class, strings.Join(list, ","))
}

const truthCreated = `"CreatedAt":"%s",`

func at(day int) string {
	return fmt.Sprintf(truthCreated, start.AddDate(0, 0, day).Format(time.RFC3339))
}

func TestTruthTrivyWithoutLibraries(t *testing.T) {
	b := newBench(t)
	b.file(truthTrivy("aa", at(0), truthResult("os-pkgs", "CVE-2026-1001 HIGH")+","+truthResult("lang-pkgs", "CVE-2026-1002 CRITICAL")))
	b.file(truthTrivy("bb", at(1), truthResult("os-pkgs", "CVE-2026-1001 HIGH")))
	b.none("a new build, scanned with --pkg-types os")
}

func TestTruthTrivySmallImage(t *testing.T) {
	var all []string
	for i := range 19 {
		all = append(all, fmt.Sprintf("CVE-2026-%d LOW", 2000+i))
	}
	b := newBench(t)
	b.file(truthTrivy("aa", at(0), truthResult("os-pkgs", append(all, "CVE-2026-1001 HIGH")...)))
	b.file(truthTrivy("bb", at(1), truthResult("os-pkgs", "CVE-2026-1001 HIGH")))
	b.none("a new build, scanned with --severity HIGH, and fewer than 20 low ones")
}

func TestTruthOldFileWithoutDate(t *testing.T) {
	b := newBench(t)
	b.file(truthTrivy("bb", "", truthResult("os-pkgs", "CVE-2026-1001 HIGH", "CVE-2026-1002 HIGH")))
	b.file(truthTrivy("aa", "", truthResult("os-pkgs", "CVE-2026-1001 HIGH"))) // of last week, handed in late
	b.none("a file without a date can be older than the one before")
}

// Two machines get the same address one after the other. The scanner does not sign in and knows no name.
func TestTruthSameAddress(t *testing.T) {
	b := newBench(t)
	one := host("greenbone", "10.0.0.5", "10.0.0.5", "", "CVE-2026-1001")
	one.Asset.OS, one.NoSignIn = "Debian 12", "no sign-in"
	b.take(one)
	two := host("greenbone", "10.0.0.5", "10.0.0.5", "", "CVE-2026-1002")
	two.Asset.OS, two.NoSignIn = "Microsoft Windows 11", "no sign-in"
	b.take(two)
	b.none("another system answers at this address")
}
