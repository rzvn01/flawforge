package assets

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

var start = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// bench hands reports to a set without a database.
type bench struct {
	*testing.T
	set   *Set
	wazuh *triage.Inventory
	now   time.Time
	last  *Change
	lists map[string]*store.PackageList // of the packages, by asset
}

func newBench(t *testing.T, hosts ...triage.Host) *bench {
	b := &bench{T: t, set: Empty(), now: start, lists: map[string]*store.PackageList{}}
	if hosts != nil {
		b.wazuh = triage.Make(hosts, map[string][]triage.Finding{"CVE-2026-1": {{Host: 0, Level: 3, Score: 75, Day: 20000}}})
	}
	return b
}

func groupOf(name, os, own string) string {
	if own != "" {
		return own
	}
	return "Other"
}

func (b *bench) handed() *Handed {
	return &Handed{Now: b.now, Wazuh: b.wazuh, PackagesOf: func(id, list string) (*report.Packages, error) {
		if l := b.lists[id]; l != nil && l.Name == list {
			return Packages(l.Data)
		}
		return nil, nil
	}, GroupOf: groupOf, Judge: func(*triage.Change, *triage.Host, int) {},
		Waiting: func(string) ([]triage.Pending, error) { return nil, nil }, Texts: func(string) ([]byte, error) { return nil, nil }}
}

// save puts a change in force like the server does.
func (b *bench) save(c *Change) {
	rows, err := c.Rows(b.now)
	if err != nil {
		panic(err)
	}
	for i := range rows.Save {
		rows.Save[i].Mark = "m"
		if l := rows.Save[i].Packages; l != nil {
			b.lists[rows.Save[i].ID] = l
		}
	}
	b.set, b.last = c.Saved(rows), c
}

func (b *bench) try(r report.Report, h *Handed) (Result, error) {
	b.Helper()
	b.now = b.now.Add(24 * time.Hour)
	h.Now = b.now
	c := b.set.Change()
	out, err := c.Take(&r, h)
	if err == nil {
		b.save(c)
	}
	return out, err
}

func (b *bench) take(r report.Report) Result {
	b.Helper()
	out, err := b.try(r, b.handed())
	if err != nil {
		b.Fatal(err)
	}
	return out
}

func host(scanner, name, address, id string, cves ...string) report.Report {
	r := report.Report{Scanner: scanner, Asset: report.Asset{Kind: Host, Name: name, Address: address, ID: id}}
	if scanner == "greenbone" || scanner == "nessus" {
		r.Method, r.Look = "a task", report.Look{Host: "answered", Finished: "yes", Feed: "1"}
	}
	for _, cve := range cves {
		r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High", Check: "check of " + cve})
	}
	return r
}

func image(scanner, name string, findings ...report.Finding) report.Report {
	return report.Report{Scanner: scanner, Asset: report.Asset{Kind: Image, Name: name}, Findings: findings}
}

func agent(id, name, ip, status string) triage.Host {
	return triage.Host{ID: id + "@" + name, Name: name, OS: "Ubuntu 22.04", Group: "Linux", Agent: &triage.Agent{Status: triage.AgentStatus(status), IP: ip}}
}

func TestWhichHost(t *testing.T) {
	fleet := []triage.Host{agent("001", "WEB01", "10.0.0.1", "active"), agent("002", "db01", "10.0.0.2", "active"), agent("003", "twin.a", "10.0.0.3", "active"), agent("004", "twin.b", "10.0.0.4", "active"),
		agent("005", "nat1", "192.0.2.1", "active"), agent("006", "nat2", "192.0.2.1", "active"), agent("007", "old", "10.0.0.7", "removed"), agent("008", "old", "10.0.0.8", "active"), agent("009", "10.0.0.9", "10.0.0.9", "active"), agent("010", "db02.prod.example", "10.0.0.10", "active")}
	for _, c := range []struct{ what, name, address, want string }{
		{"letter case and domain", "web01.example.org", "", "001@WEB01"},
		{"the name of one and the address of another one", "web01", "10.0.0.2", "host:web01"},
		{"the address, with another name", "ip-10-0-0-2", "10.0.0.2", "host:ip-10-0-0-2"},
		{"only an address", "", "10.0.0.2", "002@db01"},
		{"an address written as IPv6", "", "::ffff:10.0.0.2", "002@db01"},
		{"an address as the name of both", "10.0.0.9", "", "009@10.0.0.9"},
		{"two with this name", "twin", "", "host:twin"},
		{"two with this name, one with the domain", "TWIN.b", "", "004@twin.b"},
		{"two with this name, one with the address", "twin", "10.0.0.3", "003@twin.a"},
		{"two behind one address", "", "192.0.2.1", "host:192.0.2.1"},
		{"the same name in another domain", "db02.lab.example", "10.0.0.10", "host:db02.lab.example"},
		{"the same name in the same domain", "DB02.prod.example", "10.9.9.9", "010@db02.prod.example"},
		{"the same name without a domain at another address", "db02", "10.9.9.9", "host:db02"},
		{"the same name without a domain at the same address", "db02", "10.0.0.10", "010@db02.prod.example"},
		{"the same name without a domain, and no address", "db02", "", "010@db02.prod.example"},
		{"the agent that is still there", "old", "", "008@old"},
		{"an address of nobody", "", "127.0.0.1", ""},
		{"a name of everybody", "localhost", "", "host:localhost"},
		{"nobody", "new.example.org", "10.9.9.9", "host:new.example.org"},
	} {
		b := newBench(t, fleet...)
		got, err := b.try(host("greenbone", c.name, c.address, ""), b.handed())
		if got.Host != c.want || (err != nil) != (c.want == "") {
			t.Errorf("%s: %q %v, want %q", c.what, got.Host, err, c.want)
		}
	}

	b := newBench(t, fleet...)
	b.take(host("greenbone", "web01", "10.0.0.1", ""))
	if got := b.take(host("greenbone", "web01", "10.0.0.77", "")); got.Host != "host:web01" || !got.First {
		t.Error("the same name with another address:", got)
	}
	if got := b.take(host("nessus", "web01", "10.0.0.1", "")); got.Host != "001@WEB01" || len(got.Scanners) != 3 {
		t.Error("a third scanner:", got)
	}
	// Images and apps are never hosts, and their names count as they are.
	for _, r := range []report.Report{image("trivy", "WEB01"), image("trivy", "web01"), {Scanner: "trivy", Asset: report.Asset{Kind: App, Name: "web01"}}} {
		if got := b.take(r); got.Host != r.Asset.Kind+":"+r.Asset.Name || len(got.Scanners) != 1 {
			t.Error(got)
		}
	}
	if got := b.take(image("grype", "web01")); got.Host != "image:web01" || !slices.Equal(got.Scanners, []string{"Grype", "Trivy"}) && !slices.Equal(got.Scanners, []string{"Trivy", "Grype"}) {
		t.Error("the same image:", got)
	}
}

// A scanner that scans its own machine calls it localhost, or names it by an address that every machine has. That names
// no host: two scanners that say the same stand on two machines.
func TestWhatNamesNoHost(t *testing.T) {
	for _, name := range []string{"localhost", "LocalHost.localdomain", "127.0.0.1", "127.8.8.8", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::1%lo", "::%lo"} {
		p := &spot{}
		if p.learn(name, ""); short(name) != "" || len(p.names)+len(p.addresses) != 0 {
			t.Errorf("%s: the short name is %q, and a host is known by %v %v", name, short(name), p.names, p.addresses)
		}
		for _, address := range []string{"", "127.0.0.1"} { // a network scanner writes the address too, and as the name when it has none
			b := newBench(t)
			one := b.take(host("greenbone", name, address, "", "CVE-2026-1"))
			two := b.take(host("nessus", name, address, "", "CVE-2026-2"))
			if one.Host == two.Host || len(two.Scanners) != 1 || has(b, one.Host) != "1" || has(b, two.Host) != "2" {
				t.Errorf("%s at %q: %s has %q and %s has %q, seen by %v", name, address, one.Host, has(b, one.Host), two.Host, has(b, two.Host), two.Scanners)
			}
		}
	}
	// A person joins such a report with the host that the scanner runs on. It is still no name of that host, so nothing
	// else is the same host because of it: not one with the name of the host in another domain,
	for _, name := range []string{"localhost", "::1"} {
		b := newBench(t, agent("001", "scan.a.example", "10.0.0.1", "active"))
		b.take(host("greenbone", name, "", ""))
		b.join(0, "001@scan.a.example")
		if got := b.take(host("nessus", "scan.b.example", "", "")); got.Host != "host:scan.b.example" {
			t.Errorf("a report named %s on scan.a.example: scan.b.example is %s", name, got.Host)
		}
	}
	// and not one at another address that has such a report as well.
	here, there := &spot{}, &spot{}
	here.learn("web", "10.0.0.1")
	here.learn("127.0.0.1", "")
	there.learn("web.example.org", "10.0.0.2")
	there.learn("127.0.0.1", "")
	if got := here.against(there); got != OtherAddress {
		t.Errorf("web and web.example.org at two addresses, each with a report named 127.0.0.1: %q contradicts", got)
	}
}

func TestSameAsset(t *testing.T) {
	b := newBench(t)
	first := b.take(host("nessus", "web01", "10.0.0.1", "uuid-1", "CVE-2026-1"))

	if got := b.take(host("nessus", "web02", "10.0.0.2", "uuid-1", "CVE-2026-1")); got.ID != first.ID || got.Host != first.Host || got.New+got.Gone != 0 {
		t.Error("the scanner's ID:", got)
	}
	if got := b.take(host("nessus", "web02", "10.0.0.2", "uuid-2")); got.ID == first.ID || got.Host == first.Host {
		t.Error("another ID with the same name:", got)
	}
	b = newBench(t)
	first = b.take(host("greenbone", "", "10.0.0.1", ""))
	if got := b.take(host("greenbone", "web01", "10.0.0.1", "")); got.ID != first.ID {
		t.Error("a host that had no name before:", got)
	}
	// A given name counts more than anything in the report.
	h := b.handed()
	h.Name = "web01"
	if got, err := b.try(host("greenbone", "/x", "10.7.7.7", "uuid-9"), h); err != nil || got.ID != first.ID {
		t.Error("a given name:", got, err)
	}
	// The same twice in one file is one report.
	list := []report.Report{image("trivy", "a", report.Finding{CVE: "CVE-2026-1"}), image("trivy", "a", report.Finding{CVE: "CVE-2026-2"}), image("trivy", "b"), host("greenbone", "x", "10.0.0.1", ""), host("greenbone", "x", "10.0.0.2", "")}
	if got := Pool(list); len(got) != 4 || len(got[0].Findings) != 2 {
		t.Error(len(got))
	}
}

func TestRefused(t *testing.T) {
	b := newBench(t)
	b.take(host("greenbone", "web", "", ""))
	for what, r := range map[string]report.Report{
		"does not say what was scanned": host("trivy", "", "", ""), "folder /host": host("trivy", "/host", "", ""), "folder .": image("trivy", "."), `folder C:\x`: image("trivy", `C:\x`),
		"which scanner": host("", "a", "", ""), "read directly": host("wazuh", "a", "", ""), "Unknown kind": {Scanner: "x", Asset: report.Asset{Kind: "car", Name: "a"}},
		"is newer (2026-12-02 10:00 UTC)": {Scanner: "Greenbone", Asset: report.Asset{Kind: Host, Name: "web"}, Scanned: start},
	} {
		if _, err := b.try(r, b.handed()); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
	for i := range triage.MostScanners - 2 {
		b.take(host(fmt.Sprint("scanner", i), "web", "", ""))
	}
	if _, err := b.try(host("one more", "web", "", ""), b.handed()); err == nil || !strings.Contains(err.Error(), "different scanners") {
		t.Error(err)
	}
}

func has(b *bench, host string) string {
	inv := b.set.Inventory(b.wazuh, groupOf)
	n := inv.Host(host)
	var out []string
	for i := range inv.CVEs {
		if n >= 0 && inv.Finding(i, n) >= 0 {
			out = append(out, inv.CVEs[i].ID[len("CVE-2026-"):])
		}
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func fixed(c *Change) string {
	var out []string
	for _, x := range c.Fixed {
		out = append(out, x.Host+" "+x.CVE[len("CVE-2026-"):])
	}
	return strings.Join(out, ", ")
}

func TestReportsThatAreNotComplete(t *testing.T) {
	b := newBench(t)
	b.take(host("greenbone", "web", "", "", "CVE-2026-1", "CVE-2026-2"))
	r := host("greenbone", "web", "", "", "CVE-2026-2", "CVE-2026-3")
	r.Partial = "no sign-in"
	if got := b.take(r); got.Kept != 1 || got.Gone != 0 || got.New != 1 || has(b, "host:web") != "1 2 3" || b.last.Fixed != nil {
		t.Error(got, has(b, "host:web"))
	}
	if got := b.take(host("greenbone", "web", "", "", "CVE-2026-2")); got.Gone != 2 || fixed(b.last) != "host:web 1, host:web 3" {
		t.Error(got, fixed(b.last))
	}
}

// A scan is compared with those that could see the same.
func TestScansWithAndWithoutSignIn(t *testing.T) {
	b := newBench(t)
	step := func(signedIn bool, partial, found, want, wantFixed string, kept int) {
		t.Helper()
		var cves []string
		for _, n := range strings.Fields(found) {
			cves = append(cves, "CVE-2026-"+n)
		}
		r := host("nessus", "web", "", "", cves...)
		if r.Partial = partial; !signedIn {
			r.NoSignIn = "Nessus did not sign in to this host"
		}
		got := b.take(r)
		if has(b, "host:web") != want || fixed(b.last) != wantFixed || got.Kept != kept {
			t.Fatalf("%s: has %q, fixed %q, kept %d", found, has(b, "host:web"), fixed(b.last), got.Kept)
		}
	}
	// Somebody who never signs in: what is gone is gone.
	step(false, "", "1 2", "1 2", "", 0)
	step(false, "", "2 3", "2 3", "host:web 1", 0)
	// A scan with sign-in sees more. One without closes only what such a scan has seen last.
	step(true, "", "2 3 4 5", "2 3 4 5", "", 0)
	step(false, "", "3", "2 3 4 5", "", 3)
	step(false, "", "", "2 4 5", "host:web 3", 3)
	// One that stopped closes nothing, whatever it could see.
	step(false, "it stopped", "6", "2 4 5 6", "", 3)
	step(true, "it stopped", "", "2 4 5 6", "", 4)
	step(false, "", "", "2 4 5", "host:web 6", 3)
	// A finished scan with sign-in closes everything it does not have.
	step(true, "", "4", "4", "host:web 2, host:web 5", 0)
	// It survives the database, and the one who handed it in is read without a mail address.
	b.set.all[0].By = "kim@example.org"
	row, err := b.set.row(b.set.all[0], true)
	next := Empty().Load(&store.Reports{Marks: map[string]string{b.set.all[0].ID: "x"}, Changed: []store.Report{row}})
	if err != nil || next.all[0].hits[0].Code != b.set.all[0].hits[0].Code || next.all[0].hits[0].Code&triage.SignedIn == 0 {
		t.Error(err, next.all[0].hits)
	}
	if next.all[0].By != "kim" {
		t.Errorf("handed in by %q", next.all[0].By)
	}
	h := b.handed()
	h.Complete = true
	r := host("nessus", "web", "", "")
	r.NoSignIn = "Nessus did not sign in to this host"
	// Nobody can say from outside that something is gone that only a scan with sign-in has seen. A person closes it.
	if got, err := b.try(r, h); err != nil || got.Gone != 0 || got.Kept != 1 || b.set.all[0].Lost["CVE-2026-4"].Why != triage.WhyRights {
		t.Error("complete, but without a sign-in:", got, err)
	}
}

// A report of Trivy that suddenly lacks all findings of a sort and nothing else was made with a filter.
func TestFilteredReports(t *testing.T) {
	list := func(low, high, unfixed int) (out []report.Finding) {
		for i := range low {
			out = append(out, report.Finding{CVE: fmt.Sprint("CVE-2026-1", i), Package: "p", Severity: "Low", Fixed: "2"})
		}
		for i := range high {
			out = append(out, report.Finding{CVE: fmt.Sprint("CVE-2026-2", i), Package: "p", Severity: "High", Fixed: "2"})
		}
		for i := range unfixed {
			out = append(out, report.Finding{CVE: fmt.Sprint("CVE-2026-3", i), Package: "p", Severity: "High"})
		}
		return out
	}
	for _, c := range []struct {
		what          string
		scanner       string
		before, after []report.Finding
		doubt         string
		kept          bool // so much is gone that the scanner may have left it out
	}{
		{"a filter for the severity", "trivy", list(40, 20, 0), list(0, 20, 0), "--severity", true},
		{"a filter for fixes", "trivy", list(40, 20, 30), list(40, 20, 0), "--ignore-unfixed", true},
		{"an update", "trivy", list(40, 20, 0), list(0, 3, 0), "", true},
		{"few of them", "trivy", list(5, 20, 0), list(0, 20, 0), "", false},
		{"some are left", "trivy", list(40, 20, 30), list(1, 20, 1), "", true},
		{"nothing is left", "trivy", list(40, 0, 0), nil, "--severity", true},
		{"nothing is left of a few", "trivy", list(5, 0, 0), nil, "", true},
		{"a filter of Vuls for the score", "vuls", list(40, 20, 0), list(0, 20, 0), "Vuls may have run with -cvss-over", true},
		{"a filter of Vuls for fixes", "vuls", list(40, 20, 30), list(40, 20, 0), "Vuls may have run with -ignore-unfixed", true},
		{"another scanner", "greenbone", list(40, 20, 0), list(0, 20, 0), "", true},
	} {
		b, builds := newBench(t), 0
		image := func(scanner, name string, found ...report.Finding) report.Report { // each time another build
			r := image(scanner, name, found...)
			builds++
			r.Asset.ID = fmt.Sprint("sha256:", builds)
			return r
		}
		b.take(image(c.scanner, "a", c.before...))
		got := b.take(image(c.scanner, "a", c.after...))
		if (got.Partial != "") != (c.doubt != "") || !strings.Contains(got.Partial, c.doubt) || (got.Kept > 0) != c.kept || (got.Gone > 0) == c.kept || b.last.Fixed != nil {
			t.Errorf("%s: %+v", c.what, got)
		}
		if c.doubt == "" {
			continue
		}
		// The doubt stays while the reports look like that, also when other findings go.
		if got = b.take(image(c.scanner, "a", c.after[:len(c.after)/2]...)); got.Partial == "" || got.Kept == 0 {
			t.Errorf("%s, once more: %+v", c.what, got)
		}
		h := b.handed()
		h.Complete = true
		if got, err := b.try(image(c.scanner, "a", c.after...), h); err != nil || got.Partial != "" || got.Gone == 0 {
			t.Errorf("%s, but complete: %+v %v", c.what, got, err)
		}
	}
}

// What Wazuh knows of a host goes to the asset, so that nothing changes when Wazuh does not see it any more.
func TestWazuhComesAndGoes(t *testing.T) {
	b := newBench(t)
	r := host("greenbone", "web01.example.org", "", "", "CVE-2026-1")
	r.Asset.OS = "Linux 5.15"
	b.take(r)
	before := b.set.Inventory(nil, groupOf)
	b.wazuh = triage.Make([]triage.Host{agent("001", "web01", "", "active")}, map[string][]triage.Finding{"CVE-2026-1": {{Host: 0, Level: 1, Score: 20, Day: 20900}}})
	c := b.set.Meet(nil, b.wazuh)
	b.save(c)
	now := b.set.Inventory(b.wazuh, groupOf)
	h := now.Hosts[now.Host("host:web01.example.org")]
	if len(now.Hosts) != 1 || h.ID != "001@web01" || h.OS != "Ubuntu 22.04" || triage.Matches(&h, "os", "Linux 5.15") || triage.Matches(&h, "group", "Other") || now.Seen[0] != before.Seen[0] || now.Code[0]>>7 != 3 {
		t.Errorf("%+v %v", h, now.Seen)
	}
	if c.renamed["host:web01.example.org"] != "001@web01" {
		t.Error(c.renamed)
	}
	after := b.set.Inventory(nil, groupOf)
	h = after.Hosts[0]
	if h.ID != "001@web01" || h.OS != "Ubuntu 22.04" || h.Group != "Linux" || after.Host("host:web01.example.org") != 0 {
		t.Errorf("without Wazuh: %+v", h)
	}
	// Until the scanner itself says that the host is another system now.
	b.wazuh = nil
	r.Asset.OS = "Linux 6.8"
	b.take(r)
	if h = b.set.Inventory(nil, groupOf).Hosts[0]; h.OS != "Linux 6.8" || h.ID != "001@web01" {
		t.Errorf("after an upgrade: %+v", h)
	}
	// Enrolled again, it is the same host.
	b.wazuh = triage.Make([]triage.Host{agent("007", "web01", "", "active")}, nil)
	b.save(b.set.Meet(nil, b.wazuh))
	if inv := b.set.Inventory(b.wazuh, groupOf); inv.Host("001@web01") != 0 || inv.Host("host:web01.example.org") != 0 || len(inv.Hosts) != 1 {
		t.Error(inv.Hosts, inv.Former)
	}
}

func TestByHand(t *testing.T) {
	b := newBench(t, agent("001", "web01", "", "active"))
	other := b.take(host("greenbone", "frontend", "", "", "CVE-2026-2"))
	c := b.set.Change()
	if err := c.Join(c.Get(other.ID), "001@web01", b.handed()); err != nil {
		t.Fatal(err)
	}
	b.save(c)
	if inv := b.set.Inventory(b.wazuh, groupOf); len(inv.Hosts) != 1 || inv.Host("host:frontend") != 0 || has(b, "001@web01") != "1 2" {
		t.Error(inv.Hosts)
	}
	for to, want := range map[string]string{"001@web01": "already", "nobody": "Unknown host"} {
		if err := b.set.Change().Join(b.set.all[0], to, b.handed()); err == nil || !strings.Contains(err.Error(), want) {
			t.Error(to, err)
		}
	}
	c = b.set.Change()
	if err := c.Separate(c.Get(other.ID), b.handed()); err != nil {
		t.Fatal(err)
	}
	b.save(c)
	if inv := b.set.Inventory(b.wazuh, groupOf); len(inv.Hosts) != 2 || inv.Hosts[inv.Host("host:frontend")].ID != "host:frontend" || has(b, "001@web01") != "1" {
		t.Error(inv.Hosts, inv.Former)
	}
	if err := b.set.Change().Separate(b.set.all[0], b.handed()); err == nil {
		t.Error("separated twice")
	}
	// It stays alone, also when Wazuh finds a host with its name.
	b.wazuh = triage.Make([]triage.Host{agent("002", "frontend", "", "active")}, nil)
	b.save(b.set.Meet(nil, b.wazuh))
	if inv := b.set.Inventory(b.wazuh, groupOf); len(inv.Hosts) != 2 {
		t.Error(inv.Hosts)
	}

	// Removing the first scanner changes neither the ID nor what is shown.
	b = newBench(t)
	r := host("greenbone", "web", "", "", "CVE-2026-1")
	r.Asset.OS = "Linux A"
	first := b.take(r)
	r = host("nessus", "web", "", "", "CVE-2026-1")
	r.Asset.OS = "Linux B"
	b.take(r)
	day := b.set.Inventory(nil, groupOf).Seen[0]
	c = b.set.Change()
	c.Remove(c.Get(first.ID), b.handed())
	b.save(c)
	if inv := b.set.Inventory(nil, groupOf); inv.Hosts[0].OS != "Linux A" || inv.Hosts[0].ID != "host:web" || inv.Seen[0] != day || c.Fixed != nil {
		t.Errorf("%+v", inv.Hosts[0])
	}
}

// Two hosts can have the same name in two domains. A report that has only the short one does not say which it is about, also
// when one of them has a report of this scanner already.
func TestAShortNameOfTwoHosts(t *testing.T) {
	b := newBench(t, agent("001", "db.a.example", "10.0.0.1", "active"), agent("002", "db.b.example", "10.0.0.2", "active"))
	if got := b.take(host("nessus", "db.a.example", "", "", "CVE-2026-1")); got.Host != "001@db.a.example" {
		t.Fatal("the full name:", got.Host)
	}
	if got := b.take(host("nessus", "db", "", "", "CVE-2026-2")); got.Host == "001@db.a.example" || got.Host == "002@db.b.example" {
		t.Error("the short name is taken for", got.Host)
	}
	b = newBench(t, agent("001", "db.a.example", "10.0.0.1", "active"), agent("002", "db.b.example", "10.0.0.2", "active"))
	if got := b.take(host("greenbone", "db", "10.0.0.2", "", "CVE-2026-3")); got.Host != "002@db.b.example" {
		t.Error("the short name with the address of the second:", got.Host)
	}
	// One host alone with this name is meant.
	c := newBench(t, agent("001", "db.a.example", "10.0.0.1", "active"), agent("002", "web.b.example", "10.0.0.2", "active"))
	if got := c.take(host("nessus", "db", "", "", "CVE-2026-2")); got.Host != "001@db.a.example" {
		t.Error("the only host with this name:", got.Host)
	}
}
