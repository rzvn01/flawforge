package triage

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestNamesOfSystems(t *testing.T) {
	for _, name := range []string{
		"Microsoft Windows 10 Enterprise 10.0.19045.3996", "Microsoft Windows Server 2019 Standard 10.0.17763.9376", "Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.7314",
		"Microsoft Windows 11 Pro for Workstations 10.0.26100.1", "Microsoft Windows 7 Professional 6.1.7601", "Microsoft Windows 7 Professional 6.1.7601.24544", "Microsoft Windows Embedded Standard 6.1.7601",
		"Microsoft Windows Server 2012 R2 Datacenter 6.3.9600.21620", "Microsoft Windows 10 Pro 10.0", "Microsoft Windows 10 Pro", "Microsoft Windows 10 IoT Enterprise LTSC 10.0.19044.5011",
		"Microsoft Windows Server 2022 Datacenter Azure Edition 10.0.20348.2700", "Windows 10 10.0.19045.5131", "macOS 14.2", "macOS Sonoma 14.2.1", "Mac OS X 10.15.7", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)",
		"Red Hat Enterprise Linux 9.4 (Plow)", "Debian GNU/Linux 12 (bookworm)", "SUSE Linux Enterprise Server 15.5", "Amazon Linux 2023",
	} {
		if !NamesSystem(name) {
			t.Error("a system:", name)
		}
	}
	for _, name := range []string{
		"Microsoft Windows Desktop Runtime - 8.0.27 (x64)", "Windows 11 Installation Assistant", "Windows 10 Update Assistant", "Windows Admin Center", "Microsoft Windows SDK 10.0.22621", "Windows Software Development Kit - Windows 10.0.19041.685",
		"Windows Subsystem for Linux", "Windows Server Update Services 3.0 SP2", "Windows PC Health Check", "Windows Driver Package - Vendor 10.0.19041.1", "Microsoft Update Health Tools", "Microsoft Edge",
		"ubuntu-keyring", "centos-release", "fedora-logos", "debian-archive-keyring", "curl", "linux-image-6.8.0-31-generic", "kernel-core", "MacPorts", "",
	} {
		if NamesSystem(name) {
			t.Error("a program:", name)
		}
	}
}

// All flaws of Windows itself vanish on two hundred hosts in one afternoon, and nobody has updated anything. Each CVE is
// known only from other lines: from hosts that still have it, or from what an earlier version stored as programs.
func TestTheFlawsOfWindowsVanish(t *testing.T) {
	lines := []struct{ os, build, limit string }{
		{"Microsoft Windows Server 2019 Standard", "10.0.17763.9376", "10.0.17763.9500"},
		{"Microsoft Windows 10 Enterprise", "10.0.18363.1556", ""}, // no update repairs this one any more
		{"Microsoft Windows 10 Enterprise", "10.0.19045.3996", "10.0.19045.7940"},
		{"Microsoft Windows 11 Enterprise", "10.0.26100.4000", "10.0.26100.8100"},
		{"Microsoft Windows Server 2022 Standard", "10.0.20348.4000", "10.0.20348.5300"},
	}
	fleet, rows := NewBuilder(), []*Pending{}
	add := func(id, os, cve, name, text string) {
		add(t, fleet, Host{ID: id, Name: "h", OS: os}, Record{CVE: cve, Package: name, Condition: text})
	}
	for k, line := range lines {
		if line.limit != "" { // one host of each line still has its CVE
			add(fmt.Sprint(900+k, "@h"), line.os+" "+line.build, fmt.Sprint("CVE-", k), line.os+" "+line.build, "Package less than "+line.limit)
		}
	}
	for i := range 200 {
		line := lines[i%len(lines)]
		h := Host{ID: fmt.Sprintf("%03d@h", i), Name: "h", OS: line.os + " " + line.build, Agent: &Agent{Status: "active"}}
		if err := fleet.AddHost(&h); err != nil {
			t.Fatal(err)
		}
		for k, other := range lines {
			if other.limit == "" {
				continue
			}
			// As f07242f stored it: names of other lines look like programs.
			rows = append(rows, &Pending{Change: Change{CVE: fmt.Sprint("CVE-", k), Host: h.ID}, Programs: []Program{
				{Name: other.os + " " + other.build, Condition: "Package less than " + other.limit, System: systemName(other.os+" 1") == systemName(h.OS)}}})
		}
	}
	now := fleet.Finish(time.Now())
	count := func(rows []*Pending) (out map[Verdict]int) {
		out = map[Verdict]int{}
		StillThere(slices.Values(rows), now, func(agents, _ []string) map[string]map[string][]string {
			list := map[string]map[string][]string{}
			for _, id := range agents {
				list[id] = map[string][]string{} // a complete list, without any of these names
			}
			return list
		}, func(p *Pending, v Verdict, _ Left) { out[v]++ })
		return out
	}
	// Each host is below the limit of its own line, and for the other CVEs nobody names one.
	if got := count(rows); got[There] != 160 || got[Unsure] != 640 || len(got) != 2 {
		t.Error("stored before:", got)
	}
	var fresh []*Pending
	for _, p := range rows {
		fresh = append(fresh, &Pending{Change: p.Change, Programs: now.ProgramsOf(p.CVE, &now.Hosts[now.Host(p.Host)])})
	}
	if got := count(fresh); got[There] != 160 || got[Unsure] != 640 || len(got) != 2 {
		t.Error("read now:", got)
	}
}

// Only the limit of its own line shows that a system is repaired.
func TestABuildAndItsLimit(t *testing.T) {
	const ten, nineteen = "Microsoft Windows 10 Enterprise ", "Microsoft Windows Server 2019 Standard "
	const pro, eleven = "Microsoft Windows 10 Pro ", "Microsoft Windows 11 Pro "
	const standard, datacenter = "Microsoft Windows Server 2025 Standard ", "Microsoft Windows Server 2025 Datacenter "
	for _, c := range []struct {
		what, os, name, text, others string
		want                         Verdict
	}{
		{"below", ten + "10.0.19045.3996", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", There},
		{"at the limit", ten + "10.0.19045.7940", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", Gone},
		{"above", ten + "10.0.19045.8000", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", Gone},
		{"above one limit of two", ten + "10.0.19045.7000", ten + "10.0.19045.3996", "Package less than 10.0.19045.6900", "Package less than 10.0.19045.7940", There},
		{"above both", ten + "10.0.19045.7941", ten + "10.0.19045.3996", "Package less than 10.0.19045.6900", "Package less than 10.0.19045.7940", Gone},
		{"another edition of the same line", pro + "10.0.17763.9000", ten + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", There},
		{"the same, repaired", pro + "10.0.17763.9500", ten + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", Gone},
		{"a server of the same line", ten + "10.0.17763.9000", nineteen + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", There},
		{"the same, above it", ten + "10.0.17763.9501", nineteen + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", Gone},
		{"the same, exactly there", ten + "10.0.17763.9500", nineteen + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", Unsure},
		{"the server for a client in another line", eleven + "10.0.26100.34000", datacenter + "10.0.26100.32100", "Package less than 10.0.26100.33917", "", Unsure},
		{"below that one", eleven + "10.0.26100.10185", datacenter + "10.0.26100.32100", "Package less than 10.0.26100.33917", "", Unsure},
		{"nor the other way round", datacenter + "10.0.26100.20000", eleven + "10.0.26100.7000", "Package less than 10.0.26100.10185", "", Unsure},
		{"another edition of the server", datacenter + "10.0.26100.33917", standard + "10.0.26100.32100", "Package less than 10.0.26100.33917", "", Gone},
		{"the same, not repaired", datacenter + "10.0.26100.20000", standard + "10.0.26100.32100", "Package less than 10.0.26100.33917", "", There},
		{"a higher line proves nothing", ten + "10.0.19045.3996", nineteen + "10.0.17763.8000", "Package less than 10.0.17763.9500", "", Unsure},
		{"a lower one neither", ten + "10.0.18363.1556", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", Unsure},
		{"no limit, and a higher build", ten + "10.0.19045.8000", ten + "10.0.19045.3996", "Package default status", "", Unsure},
		{"the last number is missing", ten + "10.0.19045", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", There},
		{"the last number is missing, others are repaired", ten + "10.0.19045", nineteen + "10.0.17763.1", "Package less than 10.0.19045.7940", "", Unsure},
		{"the build is missing", "Microsoft Windows 10 Enterprise", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", Unsure},
		{"the system is not known", "", ten + "10.0.19045.3996", "Package less than 10.0.19045.7940", "", Unsure},
		{"macOS", "macOS 14.2.1", "macOS Sonoma 14.1", "Package less than 14.3", "", There},
		{"macOS, repaired", "macOS 14.3", "macOS Sonoma 14.1", "Package less than 14.3", "", Gone},
		{"macOS, the next one", "macOS 15.0", "macOS Sonoma 14.1", "Package less than 14.3", "", Unsure},
		{"another system", "Red Hat Enterprise Linux 9.4 (Plow)", "macOS 14.1", "Package less than 14.3", "", Unsure},
	} {
		b := NewBuilder()
		if err := b.AddHost(&Host{ID: "1@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active"}}); err != nil {
			t.Fatal(err)
		}
		p := &Pending{Change: Change{CVE: "X", Host: "1@a"}, Version: "10.0.19045.1", Programs: []Program{{Name: c.name, Condition: c.text, Others: c.others}}}
		StillThere(slices.Values([]*Pending{p}), b.Finish(time.Now()), func([]string, []string) map[string]map[string][]string {
			return map[string]map[string][]string{"1": {}}
		}, func(_ *Pending, v Verdict, left Left) {
			if v != c.want {
				t.Errorf("%s: %d instead of %d, %+v", c.what, v, c.want, left)
			}
		})
	}
}

// Windows 11 24H2 and Server 2025 are both 10.0.26100 and have limits of their own. While one of them still has the CVE, the
// other one is judged by its own limit only.
func TestWindowsForClientsAndServers(t *testing.T) {
	const eleven, server, cve = "Microsoft Windows 11 Pro ", "Microsoft Windows Server 2025 Standard ", "CVE-2026-125576"
	const forEleven, forServer = "Package less than 10.0.26100.10185", "Package less than 10.0.26100.33917"
	for _, c := range []struct {
		what, os, before, after, text string
		other, otherText              string
		want                          Verdict
	}{
		{"client repaired, a server is not", eleven, "10.0.26100.7000", "10.0.26100.10185", forEleven, server + "10.0.26100.32100", forServer, Gone},
		{"client not repaired", eleven, "10.0.26100.7000", "10.0.26100.10184", forEleven, server + "10.0.26100.32100", forServer, There},
		{"server repaired, a client is not", server, "10.0.26100.32100", "10.0.26100.33917", forServer, eleven + "10.0.26100.7000", forEleven, Gone},
		{"server above the limit of clients only", server, "10.0.26100.20000", "10.0.26100.20001", forServer, eleven + "10.0.26100.7000", forEleven, There},
		{"server with a low build, its finding is lost", server, "10.0.26100.32100", "10.0.26100.32100", "Package less than 10.0.26100.32230", eleven + "10.0.26100.7000", "Package less than 10.0.26100.7623", There},
		{"the same, its limit was not stored", server, "10.0.26100.32100", "10.0.26100.32100", "Package default status", eleven + "10.0.26100.7000", "Package less than 10.0.26100.7623", There},
		{"the same, with a higher build", server, "10.0.26100.32100", "10.0.26100.32150", "Package default status", eleven + "10.0.26100.7000", "Package less than 10.0.26100.7623", Unsure},
		{"a server from the time when both counted alike", server, "10.0.26100.3000", "10.0.26100.4000", "Package default status", eleven + "10.0.26100.3000", "Package less than 10.0.26100.3476", Unsure},
		{"the same number, its own text includes it", server, "10.0.26100.3000", "10.0.26100.3476", "Package less than or equal to 10.0.26100.3476", eleven + "10.0.26100.3000", "Package less than 10.0.26100.3476", There},
		{"the same number, its own text does not", server, "10.0.26100.3000", "10.0.26100.3476", "Package less than 10.0.26100.3476", eleven + "10.0.26100.3000", "Package less than or equal to 10.0.26100.3476", Gone},
		{"the same, its own limit is not known", server, "10.0.26100.20000", "10.0.26100.20001", "Package default status", eleven + "10.0.26100.7000", forEleven, Unsure},
	} {
		host := func(b *Builder, id, os, text string) {
			add(t, b, Host{ID: id, Name: "h", OS: os, Agent: &Agent{Status: "active"}}, Record{CVE: cve, Package: os, Condition: text})
		}
		before, after := NewBuilder(), NewBuilder()
		host(before, "1@a", c.os+c.before, c.text)
		for _, b := range []*Builder{before, after} {
			host(b, "2@a", c.other, c.otherText)
		}
		if err := after.AddHost(&Host{ID: "1@a", Name: "h", OS: c.os + c.after, Agent: &Agent{Status: "active"}}); err != nil {
			t.Fatal(err)
		}
		was, now := before.Finish(time.Now()), after.Finish(time.Now())
		p := &Pending{Change: Change{CVE: cve, Host: "1@a"}, Programs: was.ProgramsOf(cve, &was.Hosts[was.Host("1@a")])}
		StillThere(slices.Values([]*Pending{p}), now, func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"1": {}}
		}, func(_ *Pending, v Verdict, left Left) {
			if v != c.want {
				t.Errorf("%s: verdict %d %+v, expected %d", c.what, v, left, c.want)
			}
		})
	}
	// In a line with the same updates, the own limit still comes first, and the one CVE with two limits is left out.
	const ltsc, nineteen = "Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.", "Microsoft Windows Server 2019 Standard 10.0.17763."
	for _, c := range []struct {
		what, cve, build string
		own              string
		want             Verdict
	}{
		{"only the server has a limit", cve, "5000", "", Gone},
		{"its own is higher", cve, "5000", "Package less than 10.0.17763.5206", There},
		{"its own is lower", cve, "4700", "Package less than 10.0.17763.4600", Gone},
		{"its own is for another line", cve, "5000", "Package less than 10.0.19045.5000", Gone},
		{"exactly the build of the server", cve, "4737", "", Unsure},
		{"its own text includes that one", cve, "4737", "Package less than or equal to 10.0.17763.4737", There},
		{"its own text does not", cve, "4737", "Package less than 10.0.17763.4737", Gone},
		{"two different limits", "CVE-2023-20569", "5000", "", Unsure},
	} {
		now := Make([]Host{{ID: "1@a", Name: "a", OS: ltsc + c.build, Agent: &Agent{Status: "active"}}}, nil)
		p := &Pending{Change: Change{CVE: c.cve, Host: "1@a"}, Programs: []Program{
			{Name: ltsc + "4000", System: true, Condition: c.own}, {Name: nineteen + "4000", System: true, Condition: "Package less than 10.0.17763.4737"}}}
		a, left := p.system(now.Hosts[0].OS, nil)
		if v := map[answer]Verdict{fixed: Gone, flawed: There, unclear: Unsure}[a]; v != c.want {
			t.Errorf("%s: verdict %d %+v, expected %d", c.what, v, left, c.want)
		}
	}
	for name, want := range map[string]bool{
		"Microsoft Windows Server 2012 R2 Datacenter": true, "Windows Storage Server 2016": true, "Windows 2008 R2": true, "Windows 2000 Professional": false,
		"Microsoft Windows 10 Enterprise LTSC 2019": false, "Microsoft Windows 11 Pro": false, "Microsoft Windows Embedded Standard": false,
	} {
		if windowsServer.MatchString(name) != want {
			t.Error(name)
		}
	}
}

// A server does not get the builds of another line, whatever its number is.
func TestNoServerHasTheSameUpdates(t *testing.T) {
	for _, build := range []string{"10.0.22631.1", "10.0.26200.1"} {
		if from, to := sameUpdates("Microsoft Windows Server 2025 Standard "+build, build); from != "" || to != "" {
			t.Errorf("%s: %q %q", build, from, to)
		}
	}
}
