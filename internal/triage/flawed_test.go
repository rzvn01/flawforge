package triage

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// Names and versions as Windows, Red Hat and Debian write them.
func TestState(t *testing.T) {
	const windows, linux = true, false
	for _, c := range []struct {
		name, version, texts string
		windows              bool
		want                 answer
	}{
		// The installer counts for itself, and the version of the program is in the name.
		{"Microsoft .NET Host - 8.0.21 (x64)", "64.84.40925", "Package less than 8.0.27", windows, flawed},
		{"Microsoft .NET Host FX Resolver - 8.0.27 (x86)", "64.108.41000", "Package less than 8.0.27", windows, fixed},
		{"Microsoft .NET Runtime - 9.0.10 (x64)", "72.40.50000", "Package less than 9.0.11", windows, flawed},
		{"Microsoft Windows Desktop Runtime - 6.0.36 (x64)", "48.144.23186", "Package less than 6.0.37", windows, flawed},
		{"Microsoft .NET Core Host - 3.1.28 (x64)", "24.112.31513", "Package less than 3.1.32", windows, flawed},
		{"Microsoft .NET SDK 8.0.415 (x64)", "8.4.1525.47915", "Package less than 8.0.418", windows, unclear},
		{"Microsoft.NET.Workload.Mono.Toolchain.Current.Manifest (x64)", "64.76.37566", "Package less than 8.0.27", windows, unclear},
		{"Microsoft ASP.NET Core 8.0.21 - Shared Framework (x64)", "8.0.21.25475", "Package less than 8.0.27", windows, flawed},
		{"Microsoft ASP.NET Core 8.0.27 - Shared Framework (x64)", "8.0.27.26100", "Package less than 8.0.27", windows, fixed},
		{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135", "14.38.33135.0", "Package less than 14.42.34433", windows, flawed},
		{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211", "14.44.35211.0", "Package less than 14.42.34433", windows, fixed},
		{"Java 8 Update 401 (64-bit)", "8.0.4010.9", "Package less than 8.0.411", windows, flawed},
		{"Java 8 Update 421 (64-bit)", "8.0.4210.9", "Package less than 8.0.411", windows, fixed},
		{"Java 8 Update 401 (64-bit)", "8.0.4010.9", "Package less than 1.8.0_411", windows, flawed},
		{"Java SE Development Kit 8", "8.0_401", "Package less than 8.0_411", windows, flawed},
		{"Java SE Development Kit 8", "8.0_421", "Package less than 1.8.0_411", windows, fixed},
		{"Python 3.11.9 (64-bit)", "3.11.9150.0", "Package less than 3.11.10", windows, flawed},
		{"Python 3.11.11 (64-bit)", "3.11.11150.0", "Package less than 3.11.10", windows, fixed},
		{"Mozilla Firefox 130.0 (x64 en-US)", "130.0", "Package less than 131.0", windows, flawed},
		{"Mozilla Firefox 140.0.2 (x64 de)", "140.0.2", "Package less than 131.0", windows, fixed},
		{"Mozilla Firefox ESR", "128.10.0", "Package less than 128.12", windows, flawed},
		{"Microsoft Edge", "143.0.3650.96", "Package less than 142.0.3595.53", windows, fixed},
		{"Microsoft Edge", "141.0.3537.71", "Package less than 142.0.3595.53", windows, flawed},
		{"Google Chrome", "143.0.7499.192", "Package less than 143.0.7499.40", windows, fixed},
		{"7-Zip 22.01 (x64)", "22.01", "Package less than 24.07", windows, flawed},
		{"7-Zip 24.09 (x64 edition)", "24.09.00.0", "Package less than 24.07", windows, fixed},
		{"Notepad++ (64-bit x64)", "8.5.6", "Package less than 8.8.9", windows, flawed},
		{"Notepad++ (64-bit x64)", "8.8.9", "Package less than 8.8.9", windows, fixed},
		{"WinSCP 6.3.2", "6.3.2", "Package less than 6.3.3", windows, flawed},
		{"PuTTY release 0.81 (64-bit)", "0.81.0.0", "Package less than 0.81", windows, fixed},
		{"Security Update for Windows (KB5031356)", "1", "Package default status", windows, unclear},
		{"Some tool", "20240131", "Package less than 3.2", windows, unclear},
		{"Some tool", "2024.1", "Package less than 3.2", windows, unclear},
		{"Some tool", "nightly", "Package less than 3.2", windows, unclear},
		{"Some tool", "", "Package less than 3.2", windows, unclear},
		{"Some tool", "3.3", "", windows, unclear},
		{"Some tool", "5.1", "Package equal to 5.1", windows, flawed},
		{"Some tool", "5.2", "Package equal to 5.1", windows, fixed},
		{"Some tool", "5.1", "Package less than or equal to 5.1", windows, flawed},
		{"Another tool", "64.84.40925", "Package less than 40.1", windows, unclear}, // as it counts in 64.76
		// Two branches.
		{"Some server", "10.1.20", "Package less than 10.1.25\nPackage less than 9.0.90", windows, flawed},
		{"Some server", "10.1.25", "Package less than 10.1.25\nPackage less than 9.0.90", windows, fixed},
		{"Some server", "9.0.95", "Package less than 10.1.25\nPackage less than 9.0.90", windows, fixed},
		{"Some server", "9.0.80", "Package less than 10.1.25\nPackage less than 9.0.90", windows, flawed},
		{"Some server", "8.5.90", "Package less than 10.1.25\nPackage less than 9.0.90", windows, flawed},
		{"Some server", "11.0.1", "Package less than 10.1.25\nPackage less than 9.0.90", windows, fixed},
		{"Some server", "9.1.2", "Package less than 10.1.25\nPackage less than 8.5.90", windows, unclear},
		// Packages of Linux, whose names have numbers of their own.
		{"openssl-libs", "1:3.0.7-24.el9", "Package less than 1:3.0.7-27.el9_4", linux, flawed},
		{"openssl-libs", "1:3.0.7-28.el9_4", "Package less than 1:3.0.7-27.el9_4", linux, fixed},
		{"openssl-libs", "1:3.0.7-24.el9", "Package less than 3.0.7-27.el9_4", linux, flawed},
		{"openssl-libs", "3.0.7-28.el9_4", "Package less than 1:3.0.7-27.el9_4", linux, fixed},
		{"openssh-server", "1:9.6p1-3ubuntu13.4", "Package less than 1:9.6p1-3ubuntu13.5", linux, flawed},
		{"libssl1.1", "1.1.1n-0+deb11u5", "Package less than 1.1.1w-0+deb11u2", linux, flawed},
		{"linux-image-6.1.0-13-amd64", "6.1.66-1", "Package less than 6.1.64-1", linux, fixed},
		{"golang.org/x/net", "v0.17.0", "Package less than 0.23.0", linux, flawed},
		{"golang.org/x/net", "v0.24.0", "Package less than 0.23.0", linux, fixed},
		{"lodash", "4.17.21", "Package less than 4.17.20", linux, fixed},
	} {
		var texts []string
		if c.texts != "" {
			texts = strings.Split(c.texts, "\n")
		}
		var known []string
		if c.name == "Another tool" {
			known = []string{"64.76.37566"}
		}
		order := Dpkg
		if c.windows {
			order = Numbers
		}
		if got := state(c.name, c.version, texts, known, order); got != c.want {
			t.Errorf("%s %s, %q: %d instead of %d", c.name, c.version, c.texts, got, c.want)
		}
	}
}

// A model that knows the truth: programs with branches that are fixed in some patch, and installers that count in ways
// of their own. A finding is lost at random, and some programs are updated. No flaw may count as fixed.
func TestNoFlawCountsAsFixed(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	installers := []func(major, minor, patch int) string{
		func(a, b, c int) string { return fmt.Sprintf("%d.%d.%d", a, b, c) },
		func(a, b, c int) string { return fmt.Sprintf("%d.%d.%d.0", a, b, c) },
		func(a, b, c int) string { return fmt.Sprintf("%d.%d.%d", a*8, b*4+c*4, 30000+c*100) }, // .NET
		func(a, b, c int) string { return fmt.Sprintf("%d.%d.%d150.0", a, b, c) },              // Python
		func(a, b, c int) string { return fmt.Sprintf("%d.%d.%d0.9", a, b, c+100) },            // Java
		func(a, b, c int) string { return fmt.Sprintf("%d%02d%02d", 2015+a, 1+b%12, 1+c%28) },  // a day
		func(a, b, c int) string { return fmt.Sprintf("%d.%d", 2015+a, c) },                    // a year
		func(a, b, c int) string { return "build " + fmt.Sprint(a*100+b*10+c) },
	}
	wrong, proven, sure := 0, 0, 0
	for range 40_000 {
		how := installers[r.IntN(len(installers))]
		named := r.IntN(3) > 0
		branches := map[int]int{} // minor to the patch with the fix
		major := 1 + r.IntN(12)
		for range 1 + r.IntN(2) {
			branches[r.IntN(4)] = 2 + r.IntN(40)
		}
		var minors []int
		for m := range branches {
			minors = append(minors, m)
		}
		slices.Sort(minors)
		name := func(minor, patch int) string {
			if named {
				return fmt.Sprintf("Tool %d.%d.%d (x64)", major, minor, patch)
			}
			return "Tool"
		}
		// The fleet: this host, and others that may have the same.
		b := NewBuilder()
		host := Host{ID: "1@pc", Name: "pc", OS: "Microsoft Windows 11 Pro 10.0.26100.1"}
		minor := minors[r.IntN(len(minors))]
		had := r.IntN(branches[minor])
		record := func(h Host, m, p int) {
			add(t, b, h, Record{CVE: "X", Severity: "High", Package: name(m, p), Version: how(major, m, p), Condition: fmt.Sprintf("Package less than %d.%d.%d", major, m, branches[m])})
		}
		record(host, minor, had)
		others := NewBuilder()
		add(t, others, host, Record{CVE: "Y", Package: "other"})
		for i := range r.IntN(4) {
			m := minors[r.IntN(len(minors))]
			p := r.IntN(branches[m])
			h := Host{ID: fmt.Sprint(i+2, "@pc"), Name: "pc", OS: host.OS}
			record(h, m, p)
			add(t, others, h, Record{CVE: "X", Severity: "High", Package: name(m, p), Version: how(major, m, p), Condition: fmt.Sprintf("Package less than %d.%d.%d", major, m, branches[m])})
		}
		prev, now := b.Finish(time.Now()), others.Finish(time.Now())
		// What is installed when it is asked: the same, or an update, which can still have the flaw.
		m, p := minor, had
		if r.IntN(2) == 0 {
			p += 1 + r.IntN(30)
			if r.IntN(4) == 0 {
				m = minors[r.IntN(len(minors))]
			}
		}
		truth := p < branches[m]
		pending := &Pending{Change: Change{CVE: "X", Host: host.ID}, Programs: prev.ProgramsOf("X", &host)}
		installed := func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"1": {name(m, p): {how(major, m, p)}}}
		}
		StillThere(slices.Values([]*Pending{pending}), now, installed, func(_ *Pending, v Verdict, left Left) {
			// An update that has another name is not asked for: nobody knows that it belongs to the finding. The same is
			// true for a branch that is on no host: the scanner reports it anew when it has the flaw.
			said := fmt.Sprintf("Package less than %d.%d.%d", major, m, branches[m])
			asked := slices.ContainsFunc(pending.Programs, func(x Program) bool {
				return x.Name == name(m, p) && (x.Condition == said || hasLine(x.Others, said))
			})
			if v == Gone && truth && asked {
				if wrong++; wrong < 10 {
					t.Errorf("%s %s is fixed with %d.%d.%d, but counts as gone: %+v", name(m, p), how(major, m, p), major, m, branches[m], pending.Programs)
				}
			}
			if !truth {
				if proven++; v == Gone {
					sure++
				}
			}
			if m == minor && p == had && v != There {
				t.Errorf("nothing has changed, but the verdict is %v: %s %s", v, name(m, p), how(major, m, p))
			}
		})
	}
	t.Logf("of %d real fixes, %d are proven", proven, sure)
	if sure*10 < proven*6 {
		t.Error("too few of the real ones")
	}
}

// Fixes of the operating system need another build.
func TestSystems(t *testing.T) {
	const ten = "Microsoft Windows 10 Pro 10.0.19045."
	for _, c := range []struct {
		what, before, now string
		others            []string // builds of other hosts that have it now
		text              string
		want              Verdict
	}{
		{"nothing has changed, and others have it", ten + "5131", ten + "5131", []string{ten + "5131"}, "Package default status", There},
		{"nothing has changed", ten + "5131", ten + "5131", nil, "", There},
		{"another edition with the same build", ten + "5131", ten + "5131", []string{"Microsoft Windows 10 Enterprise 10.0.19045.5131"}, "", There},
		{"updated, and nobody knows how far is enough", ten + "5131", ten + "5608", []string{ten + "5131"}, "", Unsure},
		{"updated as far as the text says", ten + "5131", ten + "5608", []string{ten + "5131"}, "Package less than 10.0.19045.5608", Gone},
		{"updated, and nobody else has it", ten + "5131", ten + "5608", nil, "", Unsure},
		{"updated, but not enough", ten + "5131", ten + "5200", []string{ten + "5371"}, "", There},
		{"updated, but not enough for the text", ten + "5131", ten + "5200", nil, "Package less than 10.0.19045.5371", There},
		{"an update to another release", ten + "5131", "Microsoft Windows 11 Pro 10.0.26100.1", []string{ten + "5131"}, "", Unsure},
		{"another release, which the text knows", ten + "5131", "Microsoft Windows 11 Pro 10.0.26100.9000", []string{ten + "5131"}, "Package less than 10.0.26100.8000", Gone},
		{"old", "Microsoft Windows 7 Professional 6.1.7601", "Microsoft Windows 7 Professional 6.1.7601", []string{"Microsoft Windows 7 Ultimate 6.1.7601"}, "", There},
		{"no build", "Ubuntu", "Ubuntu", nil, "", Unsure},
	} {
		b, n := NewBuilder(), NewBuilder()
		h := Host{ID: "1@pc", Name: "pc", OS: c.before}
		add(t, b, h, Record{CVE: "X", Package: c.before, Condition: c.text})
		prev := b.Finish(time.Now())
		after := h
		after.OS = c.now
		add(t, n, after, Record{CVE: "Y", Package: "other"})
		for i, os := range c.others {
			add(t, n, Host{ID: fmt.Sprint(i+2, "@pc"), Name: "pc", OS: os}, Record{CVE: "X", Package: os, Condition: c.text})
		}
		p := &Pending{Change: Change{CVE: "X", Host: h.ID}, Programs: prev.ProgramsOf("X", &h)}
		StillThere(slices.Values([]*Pending{p}), n.Finish(time.Now()), nil, func(_ *Pending, v Verdict, left Left) {
			if v != c.want {
				t.Errorf("%s: %v instead of %v, %+v", c.what, v, c.want, left)
			}
		})
	}
}

// What production got wrong, with other names: the installed version is that of the installer, a package is as high as
// the limit that is written with an epoch, and other releases of the system have other limits.
func TestWhatWasWrong(t *testing.T) {
	const nine, eight = "Red Hat Enterprise Linux 9.7", "Red Hat Enterprise Linux 8.10"
	fleet := NewBuilder()
	add := func(id, os, pkg, version, text string) {
		add(t, fleet, Host{ID: id + "@h", Name: "h", OS: os}, Record{CVE: "X", Package: pkg, Version: version, Condition: "Package less than " + text})
	}
	add("2", "Microsoft Windows Server 2022 Standard 10.0.20348.1", "Tool Runtime - 8.0.21 (x64)", "64.84.40925", "8.0.27")
	add("3", nine, "libtool", "1.7.10-8.el9", "0:1.7.10-9.el9_4")
	add("4", eight, "libtool", "1.7.10-1.el8", "0:1.7.10-2.el8_10")
	add("5", eight, "libtool", "1.7.10-2.el8_10", "0:1.7.10-2.el8_10") // left from before its update
	for _, h := range []Host{{ID: "1@win", Name: "win", OS: "Microsoft Windows Server 2022 Standard 10.0.20348.1"}, {ID: "1@eight", Name: "eight", OS: eight}, {ID: "1@nine", Name: "nine", OS: nine}} {
		ok := fleet.AddHost(&h)
		if ok != nil {
			t.Fatal(ok)
		}
	}
	now := fleet.Finish(time.Now())
	for _, c := range []struct {
		host, name, version string
		want                Verdict
	}{
		{"1@win", "Tool Runtime - 8.0.21 (x64)", "64.84.40925", There},
		{"1@win", "Tool Runtime - 8.0.27 (x64)", "64.108.41000", Gone}, // has another name, which nobody asks for
		{"1@eight", "libtool", "1.7.10-2.el8_10", Unsure},
		{"1@eight", "libtool", "1.7.10-4.el8_10", Gone},
		{"1@eight", "libtool", "1.7.10-1.el8", There},
		{"1@nine", "libtool", "1.7.10-8.el9", There},
		{"1@nine", "libtool", "1.7.10-9.el9_4", Gone},
	} {
		p := &Pending{Change: Change{CVE: "X", Host: c.host}}
		p.Programs = now.ProgramsOf("X", &now.Hosts[now.Host(c.host)])
		StillThere(slices.Values([]*Pending{p}), now, func(_, _ []string) map[string]map[string][]string {
			return map[string]map[string][]string{"1": {c.name: {c.version}}}
		}, func(_ *Pending, v Verdict, left Left) {
			if v != c.want {
				t.Errorf("%s %s on %s: %v instead of %v, %+v", c.name, c.version, c.host, v, c.want, left)
			}
		})
	}
}

// Only one of two versions of Ubuntu names its release. With the same release on the host it is still a later build.
func TestOneVersionNamesTheRelease(t *testing.T) {
	const plain, named = "1.0-1", "1.0-1ubuntu0.22.04.2"
	if !newerBuild(plain, named, Dpkg, true) || newerBuild(plain, named, Dpkg, false) {
		t.Error("the later one names it")
	}
	if !newerBuild("1.0-1ubuntu0.22.04.1", "1.0-1ubuntu2", Dpkg, true) {
		t.Error("the earlier one names it")
	}
}
