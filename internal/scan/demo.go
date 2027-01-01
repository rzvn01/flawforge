package scan

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The demo fleet is made up, but the same every day: pseudo-random numbers with a fixed start decide everything, and
// dates are counted from today.

type dice uint32

func (d *dice) roll() float64 {
	*d = *d*1664525 + 1013904223
	return float64(*d) / 4294967296
}

func (d *dice) below(n int) int { return int(d.roll() * float64(n)) }

const isoTime = "2006-01-02T15:04:05.000Z"

func iso(t time.Time) string { return t.UTC().Format(isoTime) }

func isoDay(t time.Time) string { return t.UTC().Format(time.DateOnly) }

const day = 24 * time.Hour

// A flaw is real. Its facts come from the CVE records (NVD), the KEV list of CISA and EPSS, read from 22 to 24 December
// 2026. Only the hosts are made up.
type flaw struct {
	id, pkg    string
	score      float64
	hosts      int
	fixed      string   // the version that fixes it
	older      []string // versions with the flaw
	published  string
	chance     float64 // EPSS, and its percentile
	percentile float64
	exploit    Exploit // empty when it is not on the KEV list
	about      string
}

var knownFlaws = []flaw{
	{"CVE-2021-44228", "Log4j Core", 10, 63, "2.15.0", []string{"2.14.1", "2.13.3", "2.11.2"}, "2021-12-10", 0.9999, 0.9999,
		Exploit{"2021-12-10", "2021-12-24", true, "Apache Log4j2 Remote Code Execution Vulnerability"},
		"Apache Log4j2 looks up addresses that appear in log messages. An attacker who can control a log message can run code on the server."},
	{"CVE-2024-9680", "Firefox", 9.8, 42, "131.0.2", []string{"131.0", "130.0.1", "130.0"}, "2024-10-09", 0.2318, 0.9788,
		Exploit{"2024-10-15", "2024-11-05", true, "Mozilla Firefox Use-After-Free Vulnerability"},
		"Firefox uses memory of animation timelines after it is freed. A crafted page can run code in the process that shows it."},
	{"CVE-2023-46604", "ActiveMQ", 9.8, 36, "5.18.3", []string{"5.18.2", "5.18.1", "5.18.0"}, "2023-10-27", 0.9999, 0.9999,
		Exploit{"2023-11-02", "2023-11-23", true, "Apache ActiveMQ Deserialization of Untrusted Data Vulnerability"},
		"The OpenWire protocol of ActiveMQ creates objects of any class that a message names. An attacker who reaches the broker can run commands on the server."},
	{"CVE-2024-6387", "OpenSSH", 8.1, 81, "9.8", []string{"9.7p1", "9.6p1", "8.7p1"}, "2024-07-01", 0.9951, 0.9995, Exploit{},
		"A race condition in the OpenSSH server handles signals in an unsafe way. A remote attacker may trigger it by not signing in within the time limit."},
	{"CVE-2026-7210", "Python", 7.5, 54, "3.14.6", []string{"3.14.5", "3.14.4", "3.14.2"}, "2026-05-11", 0.0068, 0.5428, Exploit{},
		"The XML parsers of Python protect Expat against hash flooding with too little randomness. A crafted XML document can overload the application."},
	{"CVE-2025-24813", "Apache Tomcat", 9.8, 24, "10.1.35", []string{"10.1.34", "10.1.31", "10.1.28"}, "2025-03-10", 0.9975, 0.9995,
		Exploit{"2025-04-01", "2025-04-22", false, "Apache Tomcat Path Equivalence Vulnerability"},
		"Partial PUT requests let an attacker read or change files, and with some settings run code, when the default servlet of Tomcat may write."},
	{"CVE-2022-22965", "Spring Framework", 9.8, 20, "5.3.18", []string{"5.3.17", "5.3.16", "5.3.12"}, "2022-04-01", 0.9964, 0.9995,
		Exploit{"2022-04-04", "2022-04-25", false, "Spring Framework JDK 9+ Remote Code Execution Vulnerability"},
		"Data binding in Spring MVC and Spring WebFlux can lead to remote code execution on JDK 9 or later when the application runs on Tomcat as a WAR."},
	{"CVE-2023-4863", "libwebp", 8.8, 52, "1.3.2", []string{"1.3.1", "1.3.0", "1.2.4"}, "2023-09-12", 0.9998, 0.9998,
		Exploit{"2023-09-13", "2023-10-04", false, "Google Chromium WebP Heap-Based Buffer Overflow Vulnerability"},
		"A heap buffer overflow in libwebp lets a remote attacker write outside the memory of a picture with a crafted file."},
	{"CVE-2024-43590", "Visual Studio 2022", 7.8, 73, "17.11.5", []string{"17.11.4", "17.11.3", "17.11.1"}, "2024-10-08", 0.0043, 0.3889, Exploit{},
		"The installer of the Visual C++ Redistributable lets a local user gain higher rights."},
	{"CVE-2023-38545", "curl", 9.8, 17, "8.4.0", []string{"8.3.0", "8.2.1", "8.1.2"}, "2023-10-18", 0.7832, 0.9960, Exploit{},
		"curl writes past the end of a buffer when it hands a very long host name to a SOCKS5 proxy. A server that redirects to such a name can cause it."},
}

// laterFlaws were found in Log4j after its first fix. They are on the same hosts, so the version to install is the one
// that experts name, 2.17.1, and not the 2.15.0 of the first CVE.
var laterFlaws = []flaw{
	{"CVE-2021-45046", "Log4j Core", 9, 63, "2.16.0", knownFlaws[0].older, "2021-12-14", 0.9998, 0.9998,
		Exploit{"2023-05-01", "2023-05-22", true, "Apache Log4j2 Deserialization of Untrusted Data Vulnerability"},
		"The fix for CVE-2021-44228 in Log4j 2.15.0 was incomplete. With some settings that are not the default, an attacker can still run code on the server."},
	{"CVE-2021-45105", "Log4j Core", 5.9, 63, "2.17.0", knownFlaws[0].older, "2021-12-18", 0.9999, 0.9999, Exploit{},
		"Log4j does not stop lookups that refer to themselves. An attacker with control over some data of the context can bring the application down with a crafted text."},
	{"CVE-2021-44832", "Log4j Core", 6.6, 63, "2.17.1", knownFlaws[0].older, "2021-12-28", 0.9791, 0.9991, Exploit{},
		"Log4j runs code of an attacker who can change its configuration, when that uses a JDBC Appender with an address of JNDI."},
}

// windowsOnly is the CVE of a program for Windows. The Linux hosts in its place have sudoFlaw instead.
const windowsOnly = "CVE-2024-43590"

var sudoFlaw = flaw{"CVE-2023-22809", "sudo", 7.8, 0, "1.9.12p2", []string{"1.9.12p1", "1.9.12", "1.9.11p3"}, "2023-01-18", 0.5537, 0.9908, Exploit{},
	"The command sudoedit accepts more arguments in the variables for the editor. A user who may edit one file can change others."}

// deviceFlaws are in the software of network devices and of a server for file transfer. No agent runs there, so only
// the reports of a scanner have them.
var deviceFlaws = []flaw{
	{"CVE-2023-34362", "MOVEit Transfer", 9.8, 1, "2023.0.2", []string{"2023.0.1", "2022.1.4", "2022.0.3"}, "2023-06-02", 0.9993, 0.9997,
		Exploit{"2023-06-02", "2023-06-23", true, "Progress MOVEit Transfer SQL Injection Vulnerability"},
		"A SQL injection in the web application of MOVEit Transfer lets an attacker without an account reach its database."},
	{"CVE-2024-3400", "PAN-OS", 10, 2, "11.1.2-h3", []string{"11.1.2", "11.1.1", "11.1.0"}, "2024-04-12", 0.9999, 0.9999,
		Exploit{"2024-04-12", "2024-04-19", true, "Palo Alto Networks PAN-OS Command Injection Vulnerability"},
		"A command injection in the GlobalProtect feature of PAN-OS lets an attacker without an account run code as root on the firewall."},
	{"CVE-2023-4966", "NetScaler ADC", 9.4, 1, "14.1-8.50", []string{"14.1-4.42"}, "2023-10-10", 0.9999, 0.9999,
		Exploit{"2023-10-18", "2023-11-08", true, "Citrix NetScaler ADC and NetScaler Gateway Buffer Overflow Vulnerability"},
		"NetScaler ADC and NetScaler Gateway disclose sensitive information when they work as a gateway or an AAA virtual server."},
}

// realFlaw finds one of them, or nil for a CVE that is made up.
func realFlaw(id string) *flaw {
	for _, list := range [][]flaw{knownFlaws, laterFlaws, {sudoFlaw}, deviceFlaws} {
		for i := range list {
			if list[i].id == id {
				return &list[i]
			}
		}
	}
	return nil
}

// demoPackages have a version with one number that counts up from low.
var demoPackages = []struct {
	name, before, after string
	low, span           int
}{
	{"OpenSSL", "3.0.", "", 9, 9}, {"Chromium", "142.0.7444.", "", 60, 110}, {"Linux kernel", "6.12.", "", 20, 40}, {"zlib", "1.2.", "", 9, 5},
	{"curl", "8.", ".0", 6, 11}, {"Node.js", "22.", ".0", 8, 14}, {"Python", "3.13.", "", 4, 8}, {"libxml2", "2.13.", "", 4, 5}, {"OpenSSH", "9.", "", 4, 6},
	{"PostgreSQL", "16.", "", 4, 7}, {"libarchive", "3.7.", "", 4, 6}, {"Firefox ESR", "140.", ".0", 4, 4}, {"glibc", "2.", "", 34, 9}, {"Edge", "142.0.3595.", "", 50, 45},
	{"Apache HTTP Server", "2.4.", "", 55, 11}, {"Git", "2.", ".0", 40, 12}, {"OpenJDK", "21.0.", "", 4, 6}, {"WebView2", "142.0.3595.", "", 50, 45}, {"BusyBox", "1.", ".0", 32, 6},
}

// Some packages exist on one kind of system only, or are only listed there: programs for Windows bring their libraries
// along without a word.
var (
	onlyLinux   = []string{"Linux kernel", "glibc", "BusyBox", "zlib", "libxml2", "libarchive", "libwebp", "sudo"}
	onlyWindows = []string{"Edge", "WebView2", "Visual Studio 2022", "MOVEit Transfer"}
)

// fits tells whether a package can be on a system.
func fits(pkg, os string) bool {
	windows := strings.HasPrefix(os, "Windows")
	return !slices.Contains(onlyLinux, pkg) && !slices.Contains(onlyWindows, pkg) || slices.Contains(onlyWindows, pkg) == windows
}

// packaged are programs that a Linux brings itself, with the revision of its package. So the demo has commands to show.
var packaged = []string{"sudo", "zlib", "libxml2", "libarchive"}

// asPackaged writes a version, or a text that ends with one, as the system of a host has it.
func asPackaged(pkg, os, version string) string {
	switch {
	case version == "" || !slices.Contains(packaged, pkg):
		return version
	case strings.HasPrefix(os, "Ubuntu"):
		return version + "-1ubuntu1"
	case strings.HasPrefix(os, "Red Hat"):
		return version + "-1.el9"
	}
	return version
}

// demoFlaw describes a CVE of the demo: its package, the text about the versions that have it, and some of these versions.
func demoFlaw(id string) (pkg, condition string, older []string) {
	if k := realFlaw(id); k != nil {
		return k.pkg, "Package less than " + k.fixed, k.older
	}
	number, _ := strconv.Atoi(id[strings.LastIndexByte(id, '-')+1:])
	p := demoPackages[max(0, number-madeUp)%len(demoPackages)]
	// Every ninth names only the last version with the flaw.
	n, or := demoHash(id), ""
	if n%9 == 0 {
		or = "or equal to "
	}
	last := p.low + n%p.span
	version := func(i int) string { return p.before + strconv.Itoa(i) + p.after }
	for i := 1; i <= 3; i++ {
		older = append(older, version(last-i))
	}
	return p.name, "Package less than " + or + version(last), older
}

// demoInstalled is the version of a package on a host of the demo. All flaws of the package are in it.
func demoInstalled(pkg, host string) string {
	n := demoHash(host) % 3
	for _, p := range demoPackages {
		if p.name == pkg {
			return p.before + strconv.Itoa(p.low-1-n) + p.after
		}
	}
	for _, k := range slices.Concat(knownFlaws, laterFlaws, []flaw{sudoFlaw}) {
		if k.pkg == pkg {
			return k.older[n%len(k.older)]
		}
	}
	return ""
}

// demoUnsupported are programs that some Windows hosts of the demo have, although nobody repairs them any more.
var demoUnsupported = []triage.ProgramVersion{{Name: "Python 3.7.9 (64-bit)", Version: "3.7.9150.0"}, {Name: "Adobe Flash Player 32 NPAPI", Version: "32.0.0.371"}, {Name: "Microsoft SQL Server 2014 (64-bit)", Version: "12.0.6024.0"}}

// madeUp is the number of the first CVE that does not exist.
const madeUp = 60000

var demoFleets = []struct{ prefix, group, os string }{
	{"APP", "Application servers", "Red Hat Enterprise Linux 9"},
	{"DB", "Database servers", "Ubuntu 22.04"},
	{"WS", "Workstations", "Windows 11"},
	{"KIOSK", "Kiosks", "Windows 10 Pro"},
}

const demoVersion = "Wazuh v4.14.12"

// DemoFleet returns the fleet that the demo shows.
func DemoFleet(now time.Time) *triage.Inventory { return SizedFleet(now, 144, 384, 0) }

// SizedFleet returns a fleet of another size, for measurements. With pairs, it has exactly that many findings.
func SizedFleet(now time.Time, hostCount, cveCount, pairs int) *triage.Inventory {
	b := triage.NewBuilder()
	hosts := make([]*triage.Host, hostCount)
	for i := range hosts {
		f := demoFleets[i%len(demoFleets)]
		agent := &triage.Agent{Status: "active", LastSeen: iso(now.Add(-day / 100)), Groups: []string{f.group}, Version: demoVersion, IP: fmt.Sprintf("10.0.%d.%d", i%250, i*7%250)}
		if i%41 == 7 {
			agent.Status, agent.LastSeen = "disconnected", iso(now.Add(-9*day))
		}
		hosts[i] = &triage.Host{ID: "demo-" + strconv.Itoa(i), Name: fmt.Sprintf("%s-%04d", f.prefix, i+1), Group: f.group, OS: f.os, Agent: agent}
	}
	random := dice(93)
	today := int(now.Unix() / 86400)
	var later []func()
	for i := range cveCount {
		known := i < len(knownFlaws)
		var id, pkg string
		var base float64
		if known {
			id, pkg, base = knownFlaws[i].id, knownFlaws[i].pkg, knownFlaws[i].score
		} else {
			id, pkg = fmt.Sprintf("CVE-%d-%d", 2020+i%7, madeUp+i), demoPackages[i%len(demoPackages)].name
			base = math.Round((1.6+random.roll()*7.65)*10) / 10
		}
		n := 0
		switch {
		case pairs > 0:
			n = pairs/cveCount + uneven(i, hostCount, cveCount, pairs)
			if i < pairs%cveCount {
				n++
			}
		case known:
			n = knownFlaws[i].hosts
		default:
			n = 2 + random.below(54)
		}
		start := random.below(hostCount)
		// Mostly recent detections with a long tail, so that each severity has some findings past their deadline.
		age := int(math.Pow(random.roll(), 2.2) * 420)
		_, condition, _ := demoFlaw(id)
		on := make([]*triage.Host, 0, n)
		for j := range n {
			b.AddHost(hosts[(start+j)%hostCount]) // hosts have the order in which a flaw first comes by
		}
		for j := 0; len(on) < n && (pairs > 0 || j < hostCount); j++ {
			if h := hosts[(start+j)%hostCount]; pairs > 0 || id == windowsOnly || fits(pkg, h.OS) {
				on = append(on, h)
			}
		}
		if i == 0 && pairs == 0 {
			later = append(later, func() {
				for _, k := range laterFlaws {
					for j, h := range on {
						score := demoScore(i, j, k.score, h)
						b.Add(h, &Record{CVE: k.id, Severity: demoSeverity(score), Score: &score, Package: k.pkg, Condition: "Package less than " + k.fixed, Seen: time.Unix(int64(today-max(1, age-j*7%60))*86400, 0)})
					}
				}
			})
		}
		for j, h := range on {
			score := demoScore(i, j, base, h)
			r := &Record{CVE: id, Severity: demoSeverity(score), Score: &score, Package: pkg, Condition: asPackaged(pkg, h.OS, condition), Seen: time.Unix(int64(today-max(1, age-j*7%60))*86400, 0)}
			if id == windowsOnly && pairs == 0 && !strings.HasPrefix(h.OS, "Windows") {
				r.CVE, r.Package, r.Condition = sudoFlaw.id, sudoFlaw.pkg, asPackaged(sudoFlaw.pkg, h.OS, "Package less than "+sudoFlaw.fixed)
				later = append(later, func() { b.Add(h, r) })
				continue
			}
			b.Add(h, r)
		}
	}
	for _, add := range later {
		add()
	}
	// Hosts appear in the order of their findings, then those without any.
	for i := range max(4, int(math.Round(float64(hostCount)/25))) {
		agent := &triage.Agent{Status: "active", LastSeen: iso(now), Groups: []string{"default"}, Version: demoVersion}
		if i%2 == 1 {
			agent.Status, agent.LastSeen = "never_connected", ""
		}
		b.AddHost(&triage.Host{ID: "demo-x" + strconv.Itoa(i), Name: fmt.Sprintf("NEW-%04d", i+1), Group: "Workstations", OS: "Windows 11", Agent: agent})
	}
	inv := b.Finish(now)
	count := len(inv.Hosts)
	inv.Agents, inv.Records = &count, 0
	affected := triage.NewAffected(now)
	for i := range inv.CVEs {
		for _, n := range inv.On[inv.First[i]:inv.First[i+1]] {
			id := inv.Hosts[n].ID
			affected.Add(triage.Version{Agent: triage.AgentID(id), Name: inv.CVEs[i].Pkg, Version: asPackaged(inv.CVEs[i].Pkg, inv.Hosts[n].OS, demoInstalled(inv.CVEs[i].Pkg, id))})
		}
	}
	dated := triage.NewAffected(now)
	for i := range inv.Hosts {
		if h := &inv.Hosts[i]; h.Windows() {
			for k, p := range demoUnsupported {
				if demoHash(h.ID)%(5+4*k) == 1 {
					dated.Add(triage.Version{Agent: triage.AgentID(h.ID), Name: p.Name, Version: p.Version})
				}
			}
		}
	}
	inv.Checks = &triage.Checks{At: now.Unix(), Affected: affected.Done(), Dated: dated.Done()}
	return inv
}

// uneven moves findings to the first CVE of every twenty, as in a real fleet, without changing their sum.
func uneven(i, hostCount, cveCount, pairs int) int {
	position := i % 20
	if i-position+20 > cveCount || pairs/cveCount < 60 || hostCount < 1100 {
		return 0
	}
	shift := 150 + (i/20*317+800)%870
	if position == 0 {
		return shift
	}
	if position <= shift%19 {
		return -shift/19 - 1
	}
	return -shift / 19
}

func demoScore(i, j int, base float64, h *triage.Host) float64 {
	if i == 4 {
		// One CVE is rated differently on each system.
		if strings.HasPrefix(h.OS, "Win") {
			return 7.5
		}
		return 5.3
	}
	share := 12 + i%49
	if i == 0 {
		share = 17
	}
	if (j*17+i)%100 < share {
		if j%5 == 1 {
			base -= 3.5
		} else {
			base -= 2
		}
	}
	return max(1, base)
}

func demoSeverity(score float64) triage.Level {
	switch {
	case score >= 9:
		return "Critical"
	case score >= 7:
		return "High"
	case score >= 4:
		return "Medium"
	}
	return "Low"
}

func demoHash(id string) int {
	h := uint32(7)
	for _, c := range []byte(id) {
		h = h*31 + uint32(c)
	}
	return int(h)
}

var (
	DemoOwners     = map[string]string{"g-platform": "Platform team", "g-ot": "OT engineering", "g-secops": "Security operations"}
	DemoHostOwners = []triage.TeamRule{
		{Match: "Kiosks", Team: "g-ot"},
		{Match: "Application servers", Team: "g-platform"},
		{Match: "Database servers", Team: "g-platform"},
		{Match: "WS-*", Team: "g-secops"},
	}
	DemoHostContext = []triage.FactRule{
		{Match: "Database servers", Critical: true, Window: "2nd Sunday"},
		{Match: "Application servers", Exposed: true},
		{Match: "Kiosks", Control: "Isolated network segment, application allow-listing", Window: "last Friday"},
	}
)

// DemoEvents returns decisions for the demo fleet, oldest first. With approval, the first closing decisions come from a
// colleague and wait for the person who tries the demo.
func DemoEvents(inv *triage.Inventory, now time.Time, approval bool) (out []triage.Event) {
	owners := []string{"g-platform", "g-ot", "g-secops"}
	states := []triage.State{"Investigating", "Remediation required", "Risk accepted", "Not affected", "False positive", "Remediation required"}
	asked := 0
	for i := range inv.CVEs {
		s := i % 10
		if realFlaw(inv.CVEs[i].ID) != nil || s >= len(states) {
			continue
		}
		first := inv.First[i]
		level := inv.Code[first] >> 7
		var hosts []string
		for p := first; p < inv.First[i+1]; p++ {
			if n := inv.On[p]; n%4 != 0 && inv.Code[p]>>7 == level {
				hosts = append(hosts, inv.Hosts[n].ID)
			}
		}
		if len(hosts) == 0 {
			continue
		}
		count := len(hosts)
		e := triage.Event{ID: "demo-" + strconv.Itoa(len(out)), CVE: inv.CVEs[i].ID, Scope: "all", Value: "*", Severity: triage.Levels[level], State: states[s],
			Owner: DemoOwners[owners[i%3]], OwnerGroup: owners[i%3], Actor: "Demo analyst", At: iso(now.Add(-time.Duration(i%28+1) * day)),
			Reason: "Example assessment for the training fleet.", Hosts: hosts, Count: &count}
		if s >= 2 && s <= 4 {
			e.Expires = isoDay(now.Add(time.Duration(i%75+1) * day))
			if approval && asked < 5 {
				asked++
				e.Waiting, e.Actor = true, "Demo colleague"
			}
		}
		out = append(out, e)
	}
	slices.SortStableFunc(out, func(a, b triage.Event) int { return strings.Compare(a.At, b.At) })
	return out
}

// Feeds is data about the exploitation of CVEs.
type Feeds struct {
	KEV     map[string]Exploit
	EU      map[string]string // the day, for some that do not exist: nothing is made up about real ones
	EPSS    map[string]int64  // score * 10,000 * 100,000 + percentile * 10,000
	Updated time.Time
	Source  string
	Version string // of the KEV list
}

// Exploit is an entry of the list of known exploited vulnerabilities.
type Exploit struct {
	Added      string `json:"added"`
	Due        string `json:"due"`
	Ransomware bool   `json:"ransomware"`
	Name       string `json:"name"`
}

// DemoFeeds has the real data of the known flaws. Some others are exploited too, in this demo only.
func DemoFeeds(inv *triage.Inventory, now time.Time) *Feeds {
	f := &Feeds{KEV: map[string]Exploit{}, EU: map[string]string{}, EPSS: map[string]int64{}, Updated: now, Source: "Demo data", Version: "demo"}
	random := dice(17)
	for i := range inv.CVEs {
		id := inv.CVEs[i].ID
		p := random.roll()
		if k := realFlaw(id); k != nil {
			if k.exploit.Added != "" {
				f.KEV[id] = k.exploit
			}
			f.EPSS[id] = probability(k.chance, k.percentile)
			continue
		}
		if i%37 == 11 {
			added := now.Add(-time.Duration(30+i%200) * day)
			f.KEV[id] = Exploit{Added: isoDay(added), Due: isoDay(added.Add(21 * day)), Name: "Demo exploited vulnerability"}
			p = 0.35 + p*0.6
			if i%2 == 0 {
				f.EU[id] = isoDay(added.Add(3 * day))
			}
		} else {
			if i%97 == 20 {
				f.EU[id] = isoDay(now.Add(-time.Duration(5+i%60) * day))
			}
			p = math.Pow(p, 6)
		}
		if !strings.HasPrefix(id, "CVE-") {
			continue // the lists only know numbers
		}
		f.EPSS[id] = probability(p, min(0.9999, 0.3+p*0.7))
	}
	return f
}

func probability(score, percentile float64) int64 {
	return int64(math.Round(score*10000))*100000 + int64(math.Round(percentile*10000))
}

// Figures are the findings by severity on one day.
type Figures struct {
	Date   string `json:"date"`
	Values []int  `json:"values"`
}

// DemoHistory makes up the 29 days before today, leading to today's figures.
func DemoHistory(severities []int, now time.Time) []Figures {
	out := make([]Figures, 29)
	for i := range out {
		out[i] = Figures{isoDay(now.Add(-time.Duration(29-i) * day)), DemoPast(severities, 29-i)}
	}
	return out
}

// DemoPast makes up the figures of one day, so many days ago.
func DemoPast(severities []int, ago int) []int {
	out, x := make([]int, len(severities)), float64(29-ago)
	for j, n := range severities {
		factor := 1.16 - 0.007*x + 0.07*math.Sin(x*0.47+float64(j)*0.2) + 0.028*math.Cos(x*1.41+float64(j))
		if ago > 8 && ago < 15 {
			factor += 0.09
		}
		out[j] = int(math.Floor(float64(n)*factor + 0.5))
	}
	return out
}

// DayChanges are the findings that were "fixed" or "reopened" on one day.
type DayChanges struct {
	Day, Kind string
	Rows      []triage.Change
}

// DemoChanges makes up fixed and reopened findings for the last 120 days.
func DemoChanges(inv *triage.Inventory, now time.Time, limits triage.Deadlines) []*DayChanges {
	feeds := DemoFeeds(inv, now)
	random := dice(41)
	today := int64(now.Unix() / 86400)
	var out []*DayChanges
	groups, known := map[string]*DayChanges{}, map[[4]string]bool{}
	add := func(kind, on string, c triage.Change) {
		key := [4]string{kind, c.CVE, c.Host, on}
		if known[key] {
			return
		}
		known[key] = true
		g := groups[on+kind]
		if g == nil {
			g = &DayChanges{Day: on, Kind: kind}
			groups[on+kind] = g
			out = append(out, g)
		}
		g.Rows = append(g.Rows, c)
	}
	for range max(600, min(40000, int(math.Round(float64(inv.Count())*0.02)))) {
		cve, n := &inv.CVEs[random.below(len(inv.CVEs))], random.below(len(inv.Hosts))
		for !fits(cve.Pkg, inv.Hosts[n].OS) {
			n = (n + 1) % len(inv.Hosts)
		}
		h := &inv.Hosts[n]
		level := []int{4, 3, 3, 2, 2, 2, 1, 1}[random.below(8)]
		days := int(math.Pow(random.roll(), 1.6) * 260)
		on := time.Unix((today-int64(math.Pow(random.roll(), 0.8)*120))*86400, 0)
		c := triage.Change{CVE: cve.ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: level, Pkg: cve.Pkg}
		fixed := c
		fixed.Proof = demoProof(isoDay(on))
		_, exploited := feeds.KEV[cve.ID]
		if fixed.Days = days; days <= limits.Allowed(level, exploited, false) {
			fixed.OnTime = 1
		}
		add("fixed", isoDay(on), fixed)
		if random.roll() < 0.06 {
			if back := on.Add(time.Duration(random.below(20)+1) * day); !back.After(now) {
				add("reopened", isoDay(back), c)
			}
		}
	}
	return out
}

// DemoDetail returns the details of a CVE for the hosts that have it.
func DemoDetail(id string, hosts []triage.Host) *Detail {
	n := demoHash(id)
	pkg, condition, _ := demoFlaw(id)
	d := &Detail{
		Description: "Example description for " + id + ": a flaw in input handling allows a remote attacker to run code.",
		CVSS:        &CVSS{7.5, "3.1"},
		Source:      "National Vulnerability Database",
		Links:       []string{"https://nvd.nist.gov/vuln/detail/" + id, "https://cti.wazuh.com/vulnerabilities/cves/" + id},
		Hosts:       map[string][]Installed{},
	}
	if parts := strings.Split(id, "-"); len(parts) == 3 {
		d.Published = fmt.Sprintf("%s-0%d-1%dT10:00:00Z", parts[1], 1+n%9, n%9)
	}
	if k := realFlaw(id); k != nil {
		d.Description, d.Published, d.CVSS = k.about, k.published+"T10:00:00Z", &CVSS{k.score, "3.1"}
	}
	for i := range hosts {
		d.Hosts[hosts[i].ID] = []Installed{{pkg, asPackaged(pkg, hosts[i].OS, demoInstalled(pkg, hosts[i].ID)), asPackaged(pkg, hosts[i].OS, condition)}}
	}
	return d
}

var demoPolicies = []struct {
	id, name string
	os       *regexp.Regexp
}{
	{"cis_win11_enterprise", "CIS Microsoft Windows 11 Enterprise Benchmark", regexp.MustCompile(`(?i)windows 11`)},
	{"cis_win10_enterprise", "CIS Microsoft Windows 10 Enterprise Benchmark", regexp.MustCompile(`(?i)windows 10`)},
	{"cis_ubuntu22-04", "CIS Ubuntu Linux 22.04 LTS Benchmark", regexp.MustCompile(`(?i)ubuntu`)},
	{"cis_rhel9_linux", "CIS Red Hat Enterprise Linux 9 Benchmark", regexp.MustCompile(`(?i)red hat`)},
}

// demoChecks are for Windows or for Linux. One of so many hosts fails each.
var demoChecks = []struct {
	windows               bool
	oneOf                 int
	title, why, fix, rule string
}{
	{true, 5, "Ensure password history is set to 24 or more passwords", "Prevents users from reusing recent passwords.", "Set the password history policy to 24.", "cis: 1.1.1"},
	{true, 7, "Ensure SMBv1 is disabled", "SMBv1 has known remote code execution flaws.", "Disable the SMBv1 client and server.", "cis: 18.3.2"},
	{true, 9, "Ensure the firewall is enabled for all profiles", "A host without a firewall exposes every listening service.", "Turn the firewall on for domain, private and public profiles.", "cis: 9.1.1"},
	{true, 3, "Ensure audit logging of logon events is enabled", "Logon events are needed to investigate incidents.", "Enable success and failure auditing for logon events.", "cis: 17.5.1"},
	{false, 4, "Ensure SSH root login is disabled", "Direct root logins cannot be traced to a person.", "Set PermitRootLogin no in sshd_config.", "cis: 5.2.10"},
	{false, 6, "Ensure a firewall is enabled", "A host without a firewall exposes every listening service.", "Install a firewall, allow what is needed, and turn it on.", "cis: 3.5.1"},
	{false, 3, "Ensure auditd is installed and running", "Without it nothing records who changed the system.", "Install auditd and enable its service.", "cis: 4.1.1"},
}

// DemoAssessment makes up configuration checks for the hosts that have reported once.
func DemoAssessment(inv *triage.Inventory, now time.Time) *Assessment {
	out := &Assessment{Updated: now.UTC().Truncate(time.Millisecond), Checks: map[string]Check{}, Agents: map[string][]Policy{}, Failed: []string{}}
	const total = 40
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		if h.Agent == nil || h.Agent.Status == "never_connected" {
			continue
		}
		for _, p := range demoPolicies {
			if !p.os.MatchString(h.OS) {
				continue
			}
			failed := []string{}
			for i, c := range demoChecks {
				if c.windows != strings.HasPrefix(p.id, "cis_win") || (n+i)%c.oneOf != 0 {
					continue
				}
				id := 26000 + i
				key := p.id + ":" + strconv.Itoa(id)
				out.Checks[key] = Check{Policy: p.id, PolicyName: p.name, ID: id, Title: c.title, Rationale: c.why, Remediation: c.fix, Compliance: []string{c.rule}}
				failed = append(failed, key)
			}
			score := int(math.Round(100 - float64(len(failed))/total*100))
			out.Agents[triage.AgentID(h.ID)] = []Policy{{Policy: p.id, Name: p.name, Score: score, Pass: total - len(failed), Fail: len(failed), EndScan: iso(now), Failed: failed}}
			break
		}
	}
	return out
}

// demoProof is the record of a made-up fix: without it the fix would not count in the time to fix. It says who looked and
// when, and nothing about what was seen, because nothing was. So the history of the demo shows no sentence of a proof.
func demoProof(day string) *triage.Proof {
	at, _ := time.Parse(time.DateOnly, day)
	return &triage.Proof{By: "Wazuh", At: at}
}
