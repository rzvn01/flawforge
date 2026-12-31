package app

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestPackageManager(t *testing.T) {
	for os, want := range map[string]string{
		"Ubuntu 22.04.4 LTS": "apt", "debian 12.1": "apt", "Alpine Linux 3.19": "apk", "SUSE Linux Enterprise Server 15 SP5": "zypper", "opensuse.leap 15.5": "zypper",
		"Red Hat Enterprise Linux 9.4 (Plow)": "dnf", "redhat 7.9": "yum", "CentOS Linux 7.9.2009": "yum", "Rocky Linux 8.9": "dnf", "Amazon Linux 2": "yum", "Amazon Linux 2023": whySystem, "openSUSE Tumbleweed 20261220": whySystem,
		"Microsoft Windows Server 2022 10.0.20348.1": whyWindows, "": whySystem, "FreeBSD 14": whySystem, "Red Hat": whySystem,
		"Oracle Solaris 11.4": whySystem, "Fedora CoreOS 39": whySystem, "SUSE Linux Enterprise Micro 5.5": whySystem, "Ubuntu Core 22": whySystem, "Oracle Linux Server 8.9": "dnf", "macOS 14.4": whySystem,
	} {
		manager, why := packageManager(os)
		if got := manager + why; got != want {
			t.Errorf("%q: %q, want %q", os, got, want)
		}
	}
}

// Names that a scanner can send and that must never reach a shell, apt or YAML.
func TestHostileNamesAreNotWritten(t *testing.T) {
	for _, name := range []string{"", "-y", "--force", "a b", "a'b", `a"b`, "$(reboot)", "a$(reboot)", "a`id`", "a\nreboot", "a\n", "{{ x }}", "a{{", "#a", "a #b", "a;b", "a|b", "a&b", "a=1", "a/b", "a*", "a?",
		"openssl-", "x.deb", "x.rpm", "a\u202e", strings.Repeat("a", 129)} {
		for manager := range updateLines {
			if writable(manager, name, "1.0") != whyPackageName {
				t.Errorf("%s writes the package %q", manager, name)
			}
		}
		if name != "" && writable("apt", "openssl", name) == "" && (strings.ContainsAny(name, " '\"$`\n{}#;|&=/*?") || strings.HasPrefix(name, "-")) {
			t.Errorf("the version %q is written", name)
		}
		if safeHost.MatchString(name) && strings.ContainsAny(name, " '\"$`\n{}#;|&=/*?") {
			t.Errorf("the host %q is written", name)
		}
	}
	for name, want := range map[string]string{"g++": whyPackageName, "libstdc6": "", "a.+": whyPackageName, "OpenSSL": whyPackageName, "linux-image-5.15.0-91-generic": whyKernel} {
		if got := writable("apt", name, "1:2.0~rc1+b2-3"); got != want {
			t.Errorf("apt %q: %q", name, got)
		}
	}
	if got := shellQuote("a'$(b)"); got != `'a'\''$(b)'` {
		t.Error(got)
	}
	if got := unsafeYAML("{{ a }}'\"#"); got != `!unsafe '{{ a }}''"#'` {
		t.Error(got)
	}
}

// Every value of a play that came from a scanner is marked, so that Ansible takes none for a template.
func TestPlaybookMarksValues(t *testing.T) {
	for manager := range updateLines {
		var out strings.Builder
		writePlay(&out, manager, []string{"web-1"}, []neededPackage{{"openssl", "3.0.9"}})
		for _, line := range strings.Split(out.String(), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") && (strings.Contains(line, "web-1") || strings.Contains(line, "openssl")) && !strings.Contains(line, "- !unsafe '") {
				t.Errorf("%s: %q", manager, line)
			}
		}
		// A host name can be the name of a group of the inventory: every task asks for the exact name.
		if text := out.String(); strings.Count(text, "\n    - name: ") != strings.Count(text, "\n      when: inventory_hostname in flawforge_hosts\n") || !strings.Contains(text, "    flawforge_hosts:\n      - !unsafe 'web-1'\n") {
			t.Errorf("%s: a task does not ask for the exact host\n%s", manager, text)
		}
	}
}

func TestHostileVersionsAndHostsAreNotWritten(t *testing.T) {
	for _, text := range []string{"-1", "--force", "1 2", "1'", `1"`, "$(reboot)", "1$(reboot)", "1`id`", "1\nreboot", "1\n", "{{ x }}", "1{{", "#1", "1 #b", "1;b", "1|b", "1&b", "1/b", "1*", "1\u202e"} {
		if got := writable("apt", "openssl", text); got != whyVersionText {
			t.Errorf("the version %q: %q", text, got)
		}
		if safeHost.MatchString(text) {
			t.Errorf("the host %q is written", text)
		}
	}
	if writable("apt", "openssl", strings.Repeat("1", 129)) != whyVersionText || safeHost.MatchString(strings.Repeat("a", 254)) {
		t.Error("a long text is written")
	}
	if writable("apt", "openssl", "") != whyNoVersion {
		t.Error("a package without a version is written")
	}
}

// A package that cannot be written is named with the reason, and nothing is written for it.
func TestPlanCommandsNameWhatIsLeftOut(t *testing.T) {
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	h := &triage.Host{ID: "001", Name: "web-1", OS: "Ubuntu 22.04.4 LTS"}
	b.AddHost(h)
	if err := b.Add(h, &triage.Record{CVE: "CVE-2028-2", Severity: "critical", Package: "x; $(reboot) `id` {{ 7*7 }} #", Condition: "Package less than 1.0", Seen: f.now}); err != nil {
		t.Fatal(err)
	}
	f.inv = b.Finish(f.now)
	w := f.world()
	plan, err := w.Plan(url.Values{})
	if err != nil || len(plan.Steps) != 1 {
		t.Fatal(err, plan)
	}
	got, err := w.PlanCommands(url.Values{"update": {plan.Steps[0].Key}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Blocks) != 0 || got.Playbook != "" || len(got.LeftOut) != 2 || got.LeftOut[0].Why != whyNothingLeft || got.LeftOut[0].Names[0] != "web-1" || got.LeftOut[1].Why != whyPackageName || got.LeftOut[1].Count != 1 || !strings.Contains(got.LeftOut[1].Names[0], "$(reboot)") {
		t.Errorf("%+v", got)
	}
}

func TestPlanCommandsOfAStep(t *testing.T) {
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	for i, x := range []struct{ name, os string }{
		{"web-1", "Ubuntu 22.04.4 LTS"},
		{"web-2", "Ubuntu 22.04.4 LTS"},
		{"old", "Red Hat Enterprise Linux 7.9"},
		{"$(reboot)", "Ubuntu 22.04.4 LTS"},
		{"all", "Ubuntu 22.04.4 LTS"},
		{"Localhost", "Ubuntu 22.04.4 LTS"},
		{"win", "Microsoft Windows Server 2022 10.0.20348.1"},
	} {
		h := &triage.Host{ID: fmt.Sprintf("%03d", i), Name: x.name, OS: x.os}
		b.AddHost(h)
		if err := b.Add(h, &triage.Record{CVE: "CVE-2028-1", Severity: "critical", Package: "openssl", Condition: "Package less than " + map[bool]string{true: "3.0.9-1.el7_9", false: "3.0.9-0ubuntu1.2"}[x.name == "old"], Seen: f.now}); err != nil {
			t.Fatal(err)
		}
	}
	f.inv = b.Finish(f.now)
	got, err := f.world().PlanCommands(url.Values{"update": {"openssl"}})
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, block := range got.Blocks {
		texts[block.Manager] = block.Text
	}
	for manager, want := range map[string]string{"apt": "apt-get install --only-upgrade -- 'openssl'\n", "yum": "yum update -- 'openssl'\n"} {
		if !strings.Contains(texts[manager], want) || !strings.Contains(texts[manager], "#   openssl 3.0.9-") {
			t.Errorf("%s: %q", manager, texts[manager])
		}
	}
	left := map[string]string{}
	for _, l := range got.LeftOut {
		left[l.Why] = strings.Join(l.Names, ",")
	}
	if len(got.Blocks) != 2 || left[whyWindows] != "win" || left[whyHostName] != "$(reboot),Localhost,all" {
		t.Errorf("%d blocks, left out %v", len(got.Blocks), left)
	}
	if all := texts["apt"] + texts["yum"] + got.Playbook; strings.Contains(all, "reboot") || strings.Contains(all, "'win'") || strings.Contains(all, "'all'") || strings.Contains(strings.ToLower(all), "localhost") || !strings.Contains(got.Playbook, "- !unsafe 'web-2'\n") {
		t.Errorf("%s", all)
	}
}

// The list of updates and the commands name the same version, for all hosts and for one.
func TestTheListAndTheCommandsNameOneVersion(t *testing.T) {
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	for i, needs := range [][]string{{"1.2.11-1", "1.2.9-1"}, {"1.2.11-1", "1.2.13-1"}, {"1.2.9-1"}} {
		h := &triage.Host{ID: fmt.Sprintf("%03d", i), Name: fmt.Sprintf("web-%d", i), OS: "Ubuntu 22.04.4 LTS"}
		b.AddHost(h)
		for _, version := range needs {
			if err := b.Add(h, &triage.Record{CVE: "CVE-2028-" + strings.ReplaceAll(version, ".", ""), Severity: "high", Package: "zlib1g", Condition: "Package less than " + version, Seen: f.now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.inv = b.Finish(f.now)
	w := f.world()
	for host, want := range map[string]string{"": "1.2.13-1", "000": "1.2.13-1", "001": "1.2.13-1", "002": "1.2.13-1"} {
		q := url.Values{"host": {host}}
		plan, err := w.Plan(q)
		if err != nil || len(plan.Steps) != 1 {
			t.Fatal(host, err, plan)
		}
		if got := plan.Steps[0].FixVersions["Ubuntu 22.04"]; got != want {
			t.Errorf("the list for %q: %q, expected %q", host, got, want)
		}
		q.Set("update", plan.Steps[0].Key)
		got, err := w.PlanCommands(q)
		if err != nil || len(got.Blocks) != 1 || !strings.Contains(got.Blocks[0].Text, "#   zlib1g "+want+"\n") {
			t.Errorf("the commands for %q: %v %+v", host, err, got)
		}
	}
}

// Without an update there is one block for each host, or for all that need the same, with everything that it needs.
func TestPlanCommandsOfAllUpdates(t *testing.T) {
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	for i, needs := range [][]string{{"zlib1g", "sudo"}, {"zlib1g", "sudo"}, {"sudo"}} {
		h := &triage.Host{ID: fmt.Sprintf("%03d", i), Name: fmt.Sprintf("web-%d", i), OS: "Ubuntu 22.04.4 LTS"}
		b.AddHost(h)
		for _, pkg := range needs {
			if err := b.Add(h, &triage.Record{CVE: "CVE-2028-" + pkg, Severity: "high", Package: pkg, Condition: "Package less than 1.2-3", Seen: f.now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.inv = b.Finish(f.now)
	got, err := f.world().PlanCommands(url.Values{"take": {"all"}})
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]string{}
	for _, block := range got.Blocks {
		texts[strings.Join(block.Hosts, " ")] = block.Text
	}
	if len(texts) != 2 || !strings.HasSuffix(texts["web-0 web-1"], "-- 'sudo' 'zlib1g'\n") || !strings.HasSuffix(texts["web-2"], "-- 'sudo'\n") {
		t.Errorf("%q", texts)
	}
}

// apt-get takes a name with a "." or a "+" that no package has for a pattern, and upgrades every package that it fits.
func TestAptGetsNoNameThatItCanTakeForAPattern(t *testing.T) {
	for _, name := range []string{"e+", "a.", "lib.a", "g++", "python3.11"} {
		if got := writable("apt", name, "1.0"); got != whyPackageName {
			t.Errorf("apt writes %q: %q", name, got)
		}
	}
	for _, name := range []string{"libssl3", "gcc-12-base"} {
		if got := writable("apt", name, "1.0"); got != "" {
			t.Errorf("apt does not write %q: %q", name, got)
		}
	}
	// The other tools look for a name as it is.
	if got := writable("dnf", "python3.11", "1.0"); got != "" {
		t.Errorf("dnf does not write python3.11: %q", got)
	}
}

// A flaw in the package tar of npm is not repaired by an update of the program tar.
func TestNoCommandForAPackageOfALanguage(t *testing.T) {
	for manager, versions := range map[string][2][]string{
		"apt":    {{"1:2.0~rc1+b2-3", "3.0.2-0ubuntu1.18", "12.4+deb12u5", "2.36-9+deb12u7", "5.15.0-91.101", "1.34+dfsg-1.2", "2024a-0ubuntu0.22.04"}, {"6.2.1", "1.0", "2.31.0", "4.17.21"}},
		"dnf":    {{"3.0.7-28.el9_4", "1:1.1.1k-12.el8_9", "8.2.2637-20.el9_1", "2.6.4-1.fc40"}, {"6.2.1", "2.31.0"}},
		"zypper": {{"3.0.8-150500.5.24.1", "1.2.3-lp155.4.3"}, {"6.2.1", "2.31.0"}},
		"apk":    {{"3.1.4-r5", "1.36.1_git20230101-r15"}, {"6.2.1", "1.0-1"}},
	} {
		for i, all := range versions {
			for _, v := range all {
				if got := systemVersion[manager].MatchString(v); got != (i == 0) {
					t.Errorf("%s, version %s: %v", manager, v, got)
				}
			}
		}
	}
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	h := &triage.Host{ID: "001", Name: "web-1", OS: "Ubuntu 22.04.4 LTS"}
	b.AddHost(h)
	if err := b.Add(h, &triage.Record{CVE: "CVE-2028-3", Severity: "critical", Package: "tar", Condition: "Package less than 6.2.1", Seen: f.now}); err != nil {
		t.Fatal(err)
	}
	f.inv = b.Finish(f.now)
	got, err := f.world().PlanCommands(url.Values{"update": {"tar"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Blocks) != 0 || got.Playbook != "" || len(got.LeftOut) != 2 || got.LeftOut[0].Why != whyNothingLeft || got.LeftOut[1].Why != whyLibrary || got.LeftOut[1].Names[0] != "tar" {
		t.Errorf("%+v", got)
	}
}
