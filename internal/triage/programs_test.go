package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	for _, list := range [][]string{
		{"60.0.3112.113", "130.0", "130.0.6723.58"},
		{"1.0~rc1", "1.0", "1.0-1", "1.0-1ubuntu2.3", "1.0-1ubuntu10", "1.0+b1-1", "1.0.1-1", "1.1"},
		{"3.0.7-27.el9", "3.0.7-28.el9_4", "3.0.13-1.el9"},
		{"2.4.6", "2.4.6b", "2.4.52"},
		{"1:9.9", "2:1.0"},
	} {
		for i, a := range list {
			for j, b := range list {
				if n := CompareVersions(a, b); (n < 0) != (i < j) || (n > 0) != (i > j) {
					t.Errorf("%s and %s: %d", a, b, n)
				}
			}
		}
	}
	for _, same := range [][2]string{{"130.0", "130.0.0.0"}, {"0:3.0.7-1", "3.0.7-1"}, {"1.02", "1.2"}} {
		if n := CompareVersions(same[0], same[1]); n != 0 {
			t.Errorf("%v: %d", same, n)
		}
	}
}

func TestProgramsOfAFinding(t *testing.T) {
	b := NewBuilder()
	for i := range 30 {
		add(t, b, Host{ID: "l", Name: "l", OS: "Ubuntu 22.04"}, Record{CVE: "X", Package: fmt.Sprintf("linux-%02d", i), Condition: "Package less than 6"})
	}
	add(t, b, Host{ID: "w", Name: "w", OS: "Microsoft Windows 10 Pro 10.0"}, Record{CVE: "X", Package: "App", Condition: "Package less than 2"})
	add(t, b, Host{ID: "w", Name: "w", OS: "Microsoft Windows 10 Pro 10.0"}, Record{CVE: "Y", Package: "Bare"})
	inv := b.Finish(time.Now())
	if got := inv.ProgramsOf("X", &Host{OS: "Microsoft Windows 10 Pro 10.0"}); len(got) != 1 || got[0].Name != "App" || got[0].Condition != "Package less than 2" {
		t.Error(got)
	}
	if got := inv.ProgramsOf("Y", &Host{OS: "Microsoft Windows 10 Pro 10.0"}); len(got) != 1 || got[0].Name != "Bare" || got[0].Condition != "" || got[0].System {
		t.Error(got)
	}
	// The host has only the last one. All others are not there, which says nothing.
	still := func(inv *Inventory, last string) (out Verdict) {
		p := &Pending{Change: Change{CVE: "X", Host: "1@l"}, Programs: inv.ProgramsOf("X", &Host{OS: "Ubuntu 22.04"})}
		StillThere(slices.Values([]*Pending{p}), nil, func(agents, names []string) map[string]map[string][]string {
			has := map[string][]string{}
			if slices.Contains(names, last) {
				has[last] = []string{"5"}
			}
			return map[string]map[string][]string{"1": has}
		}, func(_ *Pending, v Verdict, _ Left) { out = v })
		return out
	}
	if got := still(inv, "linux-29"); got != There {
		t.Error("it is still installed:", got)
	}
	if got := still(inv, "linux-30"); got != Unsure {
		t.Error("none of them is there, which proves nothing:", got)
	}
	b = NewBuilder()
	for i := range mostPrograms + 1 {
		add(t, b, Host{ID: "l", Name: "l", OS: "Ubuntu 22.04"}, Record{CVE: "X", Package: fmt.Sprintf("linux-a%03d", i), Condition: "Package less than 6"})
	}
	many := b.Finish(time.Now())
	if got := still(many, "none"); len(many.ProgramsOf("X", &Host{OS: "Ubuntu 22.04"})) != mostPrograms || got != Unsure {
		t.Error("there are more than anybody asked about:", got)
	}
	if got := inv.ProgramsOf("Z", &Host{OS: "Ubuntu 22.04"}); got != nil {
		t.Error(got)
	}
}

func TestVerdicts(t *testing.T) {
	const system = "Microsoft Windows 10 Pro"
	for _, c := range []struct {
		name, condition string
		known           string // the version when somebody last asked
		lists           map[string]map[string][]string
		want            Verdict
		version         string
	}{
		{"App", "Package less than 130.0", "", installs("60.0.3112.113"), There, "60.0.3112.113"},
		{"App", "Package less than 130.0", "", installs("130.0.6723.58", "60.0.1"), There, "60.0.1"},
		{"App", "Package less than 130.0", "60.0.1", installs("130.0.6723.58"), Gone, ""},
		{"App", "Package less than or equal to 8", "", installs("8"), There, "8"},
		{"App", "Package less than or equal to 8", "", installs("8.1"), Gone, ""},
		{"App", "Package equal to 5.1", "", installs("5.1"), There, "5.1"},
		{"App", "Package equal to 5.1", "", installs("5.2"), Gone, ""},
		{"App", "Package default status", "", installs("5.1"), Unsure, "5.1"},
		{"App", "Package default status", "5.1", installs("5.1"), Unsure, "5.1"},
		{"App", "Package default status", "5.1", installs("5.2"), Updated, "5.2"},
		{"App", "Package less than 5", "", installs("nightly"), Unsure, "nightly"},
		{"App", "Package less than 130.0", "", installs(), Unsure, "unknown"},
		{"App", "Package less than 130.0", "", map[string]map[string][]string{}, Unasked, ""},
		{"App", "Package less than 130.0", "", nil, NoList, ""},
		{"", "", "", installs("1"), Unsure, "unknown"},
		{system, "Package less than 10.0.19045.9", "", nil, Unsure, ""}, // without the inventory, nobody knows its build
		{unknownPackage, "", "", nil, System, ""},
	} {
		p := &Pending{Change: Change{CVE: "X", Host: "001@pc"}, Version: c.known}
		if c.name != "" {
			b := NewBuilder()
			h := Host{ID: "001@pc", Name: "pc", OS: system + " 10.0.19045.1"}
			had := "0.9"
			if strings.Contains(c.condition, "equal to 5.1") {
				had = "5.1"
			} else if c.condition == "Package default status" {
				had = "" // nobody knows what it had
			}
			add(t, b, h, Record{CVE: "X", Package: c.name, Condition: c.condition, Version: had})
			p.Programs = b.Finish(time.Now()).ProgramsOf("X", &h)
		}
		StillThere(slices.Values([]*Pending{p}), nil, func(_, _ []string) map[string]map[string][]string { return c.lists }, func(_ *Pending, v Verdict, left Left) {
			if v != c.want || left.Version != c.version {
				t.Errorf("%+v: %v, %+v", c, v, left)
			}
		})
	}
}

func installs(versions ...string) map[string]map[string][]string {
	return map[string]map[string][]string{"001": {"App": versions, "another": {"1"}}}
}

// What the programs say about a host that lost most of its findings.
func TestTheHoldEndsWithThePrograms(t *testing.T) {
	for name, c := range map[string]struct {
		hours     int
		left      string
		installed []string // versions of the program, nil for no list
		held      bool
	}{
		"patched":                      {0, " CVE-0", []string{"9"}, false},
		"not in the list":              {0, " CVE-0", []string{}, true},
		"not in it after two days":     {50, " CVE-0", []string{}, false},
		"still there":                  {0, " CVE-0", []string{"1"}, true},
		"still there after two days":   {50, " CVE-0", []string{"1"}, true},
		"patched after two days":       {50, " CVE-0", []string{"9"}, false},
		"no lists":                     {0, " CVE-0", nil, true},
		"no lists after two days":      {50, " CVE-0", nil, false},
		"all is gone, patched":         {0, "", []string{"9"}, true},
		"all is gone, after two days":  {50, "", []string{"9"}, false},
		"all is gone, but it is there": {50, "", []string{"1"}, true},
	} {
		prev, next := read(t, now, "001 active"+many(80)), read(t, now, "001 active"+c.left)
		for i := range prev.CVEs {
			prev.CVEs[i].Pkg, prev.CVEs[i].Conditions = "App", []Condition{{Words: &Words{Pkg: "App", Family: OSFamily(prev.Hosts[0].OS), Text: "Package less than 5", Versions: "1"}}}
		}
		prev.Hosts[0].HeldSince = now.Add(-time.Duration(c.hours) * time.Hour).UTC().Format(timeText)
		ask := func(agents, names []string) map[string]map[string][]string {
			if c.installed == nil {
				return nil
			}
			return map[string]map[string][]string{"001": {"App": c.installed}}
		}
		if held := HoldRescans(prev, next, ask, now); held == 1 != c.held {
			t.Errorf("%s: held %d", name, held)
		}
	}
	prev, next := read(t, now, "001 active"+many(80)), read(t, now, "001 active")
	prev.Hosts[0].HeldSince = now.Add(-50 * time.Hour).UTC().Format(timeText)
	if held := HoldRescans(prev, next, func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{} }, now); held != 1 {
		t.Error("nothing is known about the host, and its short list was believed")
	}
}

// On Linux, python3.11 and python3 are two packages that can be there together. The one that stays did not take the place
// of the one that is missing, so it proves nothing about it. A package of a kernel has its whole version in the name, so the next one did.
func TestPackagesWithANumberInTheName(t *testing.T) {
	const el, deb = "Red Hat Enterprise Linux 9.7", "Debian GNU/Linux 12"
	for _, c := range []struct {
		os, name, condition string
		now                 map[string][]string
		want                Verdict
	}{
		{el, "python3.11", "Package less than 0:3.11.13-5.el9_7", map[string][]string{"python3": {"3.9.25-17.el9_9"}}, Unsure},
		{el, "python3.11-libs", "Package default status", map[string][]string{"python3-libs": {"3.9.25-17.el9_9"}}, Unsure},
		{el, "python3.11", "Package less than 0:3.11.13-5.el9_7", map[string][]string{"python3.12": {"3.12.1-1.el9"}}, Unsure},
		{el, "python3.11", "Package less than 0:3.11.13-5.el9_7", map[string][]string{"python3.11": {"3.11.13-4.el9_7"}, "python3": {"3.9.25-17.el9_9"}}, There},
		{deb, "linux-image-6.1.0-18-amd64", "Package less than 6.1.90-1", map[string][]string{"linux-image-6.1.0-20-amd64": {"6.1.85-1"}}, There},
		{deb, "linux-image-6.1.0-18-amd64", "Package less than 6.1.90-1", map[string][]string{"linux-image-6.1.0-22-amd64": {"6.1.94-1"}}, Gone},
		{"Ubuntu 24.04.1 LTS", "libssl3", "Package less than 3.0.13-0ubuntu3.5", map[string][]string{"libssl3t64": {"3.0.13-0ubuntu3.4"}}, There},
		{"Ubuntu 24.04.1 LTS", "libssl3", "Package less than 3.0.13-0ubuntu3.5", map[string][]string{"libssl3t64": {"3.0.13-0ubuntu3.5"}}, Gone},
		{"Ubuntu 24.04.1 LTS", "libssl3", "Package less than 3.0.13-0ubuntu3.5", map[string][]string{"libssl-dev": {"3.0.13-0ubuntu3.4"}}, Unsure},
		{"Microsoft Windows 11 Pro 10.0.22631.1", "Python 3.11.4 (64-bit)", "Package less than 3.11.9", map[string][]string{"Python 3.11.5 (64-bit)": {"3.11.5150.0"}}, There},
	} {
		kernel := &Uname{Release: "6.1.0-22-amd64", Build: "#1 SMP Debian 6.1.94-1 (2024-06-21)"} // the newest one runs
		now := Make([]Host{{ID: "001@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active", Kernel: kernel}}}, nil)
		p := Pending{Change: Change{CVE: "CVE-1", Host: "001@a"}, Programs: []Program{{Name: c.name, Condition: c.condition, Versions: "0.1"}}}
		got, left := p.verdict(now, map[string]map[string][]string{"001": c.now})
		if got != c.want {
			t.Errorf("%s with %v: verdict %d (%+v), want %d", c.name, c.now, got, left, c.want)
		}
	}
}

// After an upgrade of the release, the packages are others and have other limits. That the version is above the limit of
// the earlier release proves nothing.
func TestAnUpgradeOfTheRelease(t *testing.T) {
	const old, now = "Ubuntu 20.04.6 LTS (Focal Fossa)", "Ubuntu 22.04.5 LTS (Jammy Jellyfish)"
	curl := Program{Name: "curl", Condition: "Package less than 7.68.0-1ubuntu2.22", Versions: "7.68.0-1ubuntu2.20"}
	for _, c := range []struct {
		what, os, version, others string // others have the CVE on the new release, below this version
		want                      Verdict
	}{
		{"nothing is known about the new release", now, "7.81.0-1ubuntu1.1", "", Unsure},
		{"below the limit of the new release", now, "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.15", There},
		{"above the limit of the new release", now, "7.81.0-1ubuntu1.16", "7.81.0-1ubuntu1.15", Gone},
		{"the package stayed as it was", now, "7.68.0-1ubuntu2.20", "", Unsure},
		{"the same release, updated", old, "7.68.0-1ubuntu2.22", "", Gone},
		{"the same release, not enough", old, "7.68.0-1ubuntu2.21", "", There},
	} {
		b := NewBuilder()
		add(t, b, Host{ID: "001@a", Name: "a", OS: c.os}, Record{CVE: "Y", Package: "other"})
		if c.others != "" {
			add(t, b, Host{ID: "002@b", Name: "b", OS: now}, Record{CVE: "X", Package: "curl", Version: "7.81.0-1ubuntu1.2", Condition: "Package less than " + c.others})
		}
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(old), Programs: []Program{curl}}
		if got, left := p.verdict(b.Finish(time.Now()), map[string]map[string][]string{"001": {"curl": {c.version}}}); got != c.want {
			t.Errorf("%s: verdict %d (%+v), want %d", c.what, got, left, c.want)
		}
	}
}

// The new name is asked for, too. Otherwise the list would not have it, and the package would look removed.
func TestTheNewNameOfALibraryIsAsked(t *testing.T) {
	p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Programs: []Program{{Name: "libssl3"}, {Name: "curl"}}}
	var asked []string
	StillThere(slices.Values([]*Pending{&p}), nil, func(_, names []string) map[string]map[string][]string {
		asked = names
		return nil
	}, func(*Pending, Verdict, Left) {})
	slices.Sort(asked)
	if want := []string{"curl", "libssl3", "libssl3t64"}; !slices.Equal(asked, want) {
		t.Errorf("asked %v, want %v", asked, want)
	}
}

// No text names the version that repairs it. That a package was updated can still be seen, and is a word of its own.
func TestAnUpdateWithoutALimit(t *testing.T) {
	const el9 = "AlmaLinux 9.8 (Olive Jaguar)" // for Red Hat itself, a new kernel says nothing: see SilentAbout
	for _, c := range []struct {
		what, condition, had string
		now                  []string
		want                 Verdict
	}{
		{"updated", "Package default status", "5.14.0-687.54.1.el9_8", []string{"5.15.0-12.1.el9_8"}, Updated},
		{"another build for the same release", "Package default status", "5.14.0-687.54.1.el9_8", []string{"5.14.0-687.65.1.el9_8"}, Updated},
		{"the old kernel is still there", "Package default status", "5.14.0-687.54.1.el9_8", []string{"5.14.0-687.54.1.el9_8", "5.14.0-687.65.1.el9_8"}, Unsure},
		{"nothing changed", "Package default status", "5.14.0-687.54.1.el9_8", []string{"5.14.0-687.54.1.el9_8"}, Unsure},
		{"another host had a higher one", "Package default status", "5.14.0-687.54.1.el9_8\n5.14.0-700.1.1.el9_8", []string{"5.14.0-687.65.1.el9_8"}, Unsure},
		{"nobody knows what it had", "Package default status", "", []string{"5.14.0-687.65.1.el9_8"}, Unsure},
		{"it was reported for this version, whatever the text says", "Package less than 0:5.14.0-687.60.1.el9_8", "5.14.0-687.65.1.el9_8", []string{"5.14.0-687.65.1.el9_8"}, There},
		{"above the limit, but somebody had it with this version: this host or another one", "Package less than 0:5.14.0-687.60.1.el9_8", "5.14.0-687.54.1.el9_8\n5.14.0-687.55.1.el9_8\n5.14.0-687.65.1.el9_8", []string{"5.14.0-687.65.1.el9_8"}, Unsure},
	} {
		now := Make([]Host{{ID: "001@a", Name: "a", OS: el9, Agent: &Agent{Status: "active", Kernel: &Uname{Release: c.now[len(c.now)-1] + ".x86_64"}}}}, nil)
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(el9), Programs: []Program{{Name: "kernel-core", Condition: c.condition, Versions: c.had}}}
		if got, left := p.verdict(now, map[string]map[string][]string{"001": {"kernel-core": c.now}}); got != c.want {
			t.Errorf("%s: verdict %d (%+v), want %d", c.what, got, left, c.want)
		}
	}
}

// One question is about the programs of many hosts. A name that would be too much for the indexer is not in it, and nothing
// about it is proven; the others are asked for as always.
func TestANameThatNobodyAsksFor(t *testing.T) {
	odd := strings.Repeat("a1", 200)
	list := []*Pending{{Change: Change{CVE: "X", Host: "001@a"}, Programs: []Program{{Name: odd, Condition: "Package less than 2"}}},
		{Change: Change{CVE: "Y", Host: "002@b"}, Programs: []Program{{Name: "curl", Condition: "Package less than 2", Versions: "1"}}}}
	var asked []string
	got := map[string]Verdict{}
	StillThere(slices.Values(list), nil, func(_, names []string) map[string]map[string][]string {
		asked = names
		return map[string]map[string][]string{"001": {}, "002": {"curl": {"2"}}}
	}, func(p *Pending, v Verdict, _ Left) { got[p.CVE] = v })
	if !slices.Equal(asked, []string{"curl"}) || got["X"] == Gone || got["X"] == Updated || got["Y"] != Gone {
		t.Errorf("asked %d names, verdicts %v", len(asked), got)
	}
	for _, name := range []string{"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33135", "linux-image-6.1.0-0.deb11.13-cloud-amd64", "Python 3.11.4 (64-bit)"} {
		if OddName(name) {
			t.Error("a usual name:", name)
		}
	}
	for _, name := range []string{"tool 1a" + strings.Repeat("\uFFFD", 6), "1\uFFFD" + strings.Repeat("a", 100)} {
		if !OddName(name) {
			t.Errorf("%q would be refused", name)
		}
	}
}

// Who says which program a CVE is in, when no host with the same system has it any more: other releases of Windows, and
// only without them a Linux host, whose names prove nothing.
func TestWhoNamesTheProgram(t *testing.T) {
	const ten, eleven, linux = "Microsoft Windows Server 2019 Standard 10.0.17763.1", "Microsoft Windows Server 2022 Standard 10.0.20348.1", "Red Hat Enterprise Linux 9.8 (Plow)"
	fleet := func(os ...string) *Inventory {
		b := NewBuilder()
		add(t, b, Host{ID: "009@me", Name: "me", OS: eleven}, Record{CVE: "Y", Package: "other"})
		for i, os := range os {
			name, limit := "Python 3.6.0 (64-bit)", "3.9.0"
			if os == linux {
				name, limit = "python3", "0:3.9.21-1.el9"
			}
			add(t, b, Host{ID: fmt.Sprint(i, "@x"), Name: "x", OS: os}, Record{CVE: "X", Package: name, Version: "3.6.150.0", Condition: "Package less than " + limit})
		}
		return b.Finish(time.Now())
	}
	me := &Host{ID: "009@me", Name: "me", OS: eleven}
	for what, c := range map[string]struct {
		os   []string
		want string
	}{
		"Windows and Linux": {[]string{ten, linux}, "Python 3.6.0 (64-bit) false Package less than 3.9.0"},
		"only Linux":        {[]string{linux}, "python3 true "},
		"the same system":   {[]string{ten, linux, eleven}, "Python 3.6.0 (64-bit) false Package less than 3.9.0"},
	} {
		inv := fleet(c.os...)
		list := inv.ProgramsOf("X", me)
		if len(list) != 1 || fmt.Sprint(list[0].Name, " ", list[0].Borrowed, " ", list[0].Condition) != c.want {
			t.Errorf("%s: %+v, want %s", what, list, c.want)
			continue
		}
		p := Pending{Change: Change{CVE: "X", Host: me.ID}, Programs: list}
		got, _ := p.verdict(inv, map[string]map[string][]string{"009": {"Python 3.9.1 (64-bit)": {"3.9.1150.0"}}})
		if want := map[bool]Verdict{false: Gone, true: Unsure}[list[0].Borrowed]; got != want {
			t.Errorf("%s: verdict %d, want %d", what, got, want)
		}
	}
}

// A missing program on Windows says that it was repaired only when another one of them is installed in a repaired version.
// Otherwise the finding would not come back to the open list.
func TestAMissingProgramRepairsNothing(t *testing.T) {
	const os = "Microsoft Windows 11 Pro 10.0.22631.1"
	gone := Program{Name: "Tool A", Condition: "Package less than 2.0", Versions: "1.0"}
	other := Program{Name: "Tool B", Condition: "Package less than 2.0", Versions: "1.0"}
	for _, c := range []struct {
		programs []Program
		now      map[string][]string
		repaired bool
	}{
		{[]Program{gone}, map[string][]string{}, false},
		{[]Program{gone, other}, map[string][]string{"Tool B": {"2.1"}}, true},
	} {
		now := Make([]Host{{ID: "001@a", Name: "a", OS: os, Agent: &Agent{Status: "active"}}}, nil)
		p := Pending{Change: Change{CVE: "CVE-1", Host: "001@a"}, Programs: c.programs}
		got, left := p.verdict(now, map[string]map[string][]string{"001": c.now})
		if got != Unsure || left.Reason != WhySignedIn || left.Repaired != c.repaired {
			t.Errorf("%v: verdict %d (%+v)", c.now, got, left)
		}
	}
}
