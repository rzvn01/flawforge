package app

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Commands for one step of the patch plan, for people to read, copy and run themselves. FlawForge runs nothing. Names of
// packages, versions and hosts come from scanners and can be anything: only what matches a strict pattern is written, it is
// quoted all the same, and what is left out is said.

const (
	// namedLeftOut is how many names of what was left out are listed. All of them are counted.
	namedLeftOut = 20
	// mostCommands is how many bytes the commands and the playbook of a step can have.
	mostCommands = 4 << 20
)

var (
	safePackage = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	// Debian's own rule. apt reads another name as a pattern.
	safeDebPackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	safeVersion    = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:_^-]{0,127}$`)
	safeHost       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)
	// A newer kernel of Debian and Ubuntu is a package with another name.
	debKernel = regexp.MustCompile(`^linux-(image|headers|modules|modules-extra)-[0-9]`)
	// Names that Ansible does not read as one host: the two groups that every inventory has, and the machine that runs it.
	notOneHost = []string{"all", "ungrouped", "localhost", "127.0.0.1"}
)

// Why something is left out.
const (
	whyHostName    = "host-name"
	whyNoPackage   = "no-package"
	whyPackageName = "package-name"
	whyVersionText = "version-text"
	whyNoVersion   = "no-version"
	whyKernel      = "kernel"
	whyLibrary     = "not-of-system"
	whyNothingLeft = "nothing-left"
	whyWindows     = "windows"
	whySystem      = "system"
)

// PlanCommands are the commands of a step.
type PlanCommands struct {
	Blocks  []CommandBlock `json:"blocks"`
	LeftOut []NotWritten   `json:"leftOut"`
	// An Ansible playbook that does the same. Empty when there is no block.
	Playbook string `json:"playbook"`
}

// CommandBlock is what to run on hosts that need the same.
type CommandBlock struct {
	Manager string   `json:"manager" about:"apt, dnf, yum, zypper or apk."`
	Hosts   []string `json:"hosts"`
	Text    string   `json:"text"`
}

// NotWritten counts what is not in the commands, for one reason.
type NotWritten struct {
	Why   string   `json:"why" about:"windows, system, host-name, no-package and nothing-left name hosts; package-name, version-text, no-version, kernel and not-of-system name packages."`
	Count int      `json:"count"`
	Names []string `json:"names" about:"The first of them."`
}

// packageManager says how the packages of a system are updated, or why nobody knows.
func packageManager(os string) (manager, why string) {
	name := strings.ToLower(os)
	has := func(words ...string) bool {
		return slices.ContainsFunc(words, func(w string) bool { return strings.HasPrefix(name, w) })
	}
	major := 0
	if at := strings.IndexAny(name, "0123456789"); at >= 0 {
		for _, c := range name[at:] {
			if c < '0' || c > '9' || major > 9999 {
				break
			}
			major = major*10 + int(c-'0')
		}
	}
	switch {
	case strings.Contains(name, "windows"):
		return "", whyWindows
	case slices.ContainsFunc([]string{"coreos", "microos", "micro ", "ubuntu core", "atomic", "silverblue", "solaris", "tumbleweed"}, func(w string) bool { return strings.Contains(name, w) }):
		// Systems that are updated as a whole, and one that only shares a word with a Linux.
		return "", whySystem
	case has("ubuntu", "debian", "raspbian", "kali", "linux mint"):
		return "apt", ""
	case has("alpine"):
		return "apk", ""
	case has("suse", "sles", "opensuse"):
		return "zypper", ""
	case has("fedora", "rocky", "alma"):
		return "dnf", ""
	case has("amazon") && major == 2023:
		// It stays at the release that it was installed with, so a plain upgrade finds nothing.
		return "", whySystem
	case has("amazon") && major == 2:
		return "yum", ""
	case has("red hat", "redhat", "centos", "oracle"):
		switch {
		case major >= 8:
			return "dnf", ""
		case major >= 5:
			return "yum", ""
		}
	}
	return "", whySystem
}

// writable says why a package cannot be written, or nothing.
func writable(manager, name, version string) string {
	switch {
	case !safePackage.MatchString(name), strings.HasSuffix(name, "-"), strings.HasSuffix(name, ".rpm"), strings.HasSuffix(name, ".deb"), strings.HasSuffix(name, ".apk"),
		// apt-get takes a name with a "." or a "+" that no package has for a pattern, and upgrades every package that it fits.
		manager == "apt" && (!safeDebPackage.MatchString(name) || strings.ContainsAny(name, ".+") && !debKernel.MatchString(name)):
		return whyPackageName
	case version == "":
		return whyNoVersion
	case !safeVersion.MatchString(version):
		return whyVersionText
	case manager == "apt" && debKernel.MatchString(name):
		return whyKernel
	}
	return ""
}

// systemVersion is how the versions of the packages of a system end. A package of npm, Python or another language can have
// the name of one of the system, such as tar, and its version has no such end. A few packages of Debian itself have none
// either: nobody can tell then, and no command is better than one for something else.
var systemVersion = map[string]*regexp.Regexp{
	"apt":    regexp.MustCompile(`ubuntu|\+deb\d|-[A-Za-z0-9.+~]*\d[A-Za-z0-9.+~]*$`),
	"dnf":    regexp.MustCompile(`-\d[\w.~^+]*$`),
	"yum":    regexp.MustCompile(`-\d[\w.~^+]*$`),
	"zypper": regexp.MustCompile(`-[\w.~^+]*\d[\w.~^+]*$`),
	"apk":    regexp.MustCompile(`-r\d+$`),
}

var updateLines = map[string][2]string{
	"apt":    {"apt-get update", "apt-get install --only-upgrade --"},
	"dnf":    {"", "dnf upgrade --refresh --"},
	"yum":    {"", "yum update --"},
	"zypper": {"zypper refresh", "zypper update --"},
	"apk":    {"apk update", "apk upgrade --"},
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// unsafeYAML is a value that YAML reads as it is and that Ansible never takes for a template.
func unsafeYAML(s string) string { return "!unsafe '" + strings.ReplaceAll(s, "'", "''") + "'" }

type neededPackage struct{ name, version string }

// neededOn returns for each host of a step its packages of that update, each with the version to install there, or none. It is
// the version that the list of updates names for the operating system, see place, also where this host has only flaws that
// a lower one repairs: two numbers for one update would make people stop at the lower one.
func (w *World) neededOn(q url.Values, steps map[int32]int) map[int][]neededPackage {
	s, _ := scopeOf(q)
	in, _ := w.hostsIn(s)
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	u, all := w.planner.known, map[int]map[int32]int32{}
	type place struct{ pkg, family int32 }
	by, named := map[place]uint8{}, map[place]int32{}
	one := func(x *openFinding, group int32) {
		here := u.here(x, group)
		h := all[x.host]
		if h == nil {
			h = map[int32]int32{}
			all[x.host] = h
		}
		for _, p := range here.packages {
			version := int32(-1)
			for _, e := range x.exact {
				if e.pkg == p {
					version = u.higher(x.host, version, e.version)
				}
			}
			if version < 0 {
				version = here.version
			}
			before, ok := h[p]
			if !ok {
				before = -1
			}
			h[p] = u.higher(x.host, before, version)
			by[place{p, u.family[x.host]}] |= x.by
		}
	}
	u.walk(w, in, steps, func(x *openFinding) {
		if x.need < 0 {
			return
		}
		for _, group := range u.needs[x.need] {
			if _, ok := steps[group]; ok {
				one(x, group)
			}
		}
	})
	for _, f := range u.fixes {
		at := place{f.pkg, f.family}
		if f.version < 0 || by[at]&f.by == 0 {
			continue
		}
		if v, ok := named[at]; !ok || triage.OrderOf(u.families[f.family]).Rank(u.fixed[f.version], u.fixed[v]) > 0 {
			named[at] = f.version
		}
	}
	out := make(map[int][]neededPackage, len(all))
	for n, packages := range all {
		for p, v := range packages {
			x := neededPackage{name: u.names[p]}
			if list, ok := named[place{p, u.family[n]}]; ok {
				v = u.higher(n, v, list)
			}
			if v >= 0 {
				x.version = u.fixed[v]
			}
			out[n] = append(out[n], x)
		}
		slices.SortFunc(out[n], func(a, b neededPackage) int { return strings.Compare(a.name, b.name) })
	}
	return out
}

// PlanCommands writes the commands of one step, chosen by the system of each host.
func (w *World) PlanCommands(q url.Values) (*PlanCommands, error) {
	w.planner.mu.Lock()
	plan, k, err := w.planWith(q, q.Get("update"))
	w.planner.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if k < 0 && q.Get("update") != "" {
		return nil, planChanged
	}
	if plan.Kind != "host" {
		return nil, fail(bad, "Commands are only for hosts. An image or an app is built again.")
	}
	// Of one update, or of all of them: then each host has one block with everything that it needs.
	steps, hosts := map[int32]int{}, []StepHost{}
	if k >= 0 {
		steps[plan.Steps[k].group], hosts = k, w.stepHosts(plan, k)
	} else {
		seen := map[int]bool{}
		for i := range plan.Steps {
			steps[plan.Steps[i].group] = i
			for _, h := range w.stepHosts(plan, i) {
				if !seen[h.n] {
					seen[h.n], hosts = true, append(hosts, h)
				}
			}
		}
	}
	needed := w.neededOn(q, steps)

	left := map[string]map[string]bool{}
	leave := func(why, name string) {
		if left[why] == nil {
			left[why] = map[string]bool{}
		}
		left[why][name] = true
	}
	type block struct {
		manager  string
		packages []neededPackage
		hosts    []string
	}
	var blocks []*block
	same := map[string]*block{}
	for _, h := range hosts {
		manager, why := packageManager(w.Inv.Hosts[h.n].OS)
		if why != "" {
			leave(why, h.Name)
			continue
		}
		if !safeHost.MatchString(h.Name) || slices.Contains(notOneHost, strings.ToLower(h.Name)) {
			leave(whyHostName, h.Name)
			continue
		}
		if len(needed[h.n]) == 0 {
			leave(whyNoPackage, h.Name)
			continue
		}
		var packages []neededPackage
		key := manager
		for _, p := range needed[h.n] {
			why := writable(manager, p.name, p.version)
			if why == "" && !systemVersion[manager].MatchString(p.version) {
				why = whyLibrary
			}
			if why != "" {
				leave(why, p.name)
				continue
			}
			packages = append(packages, p)
			key += "\x00" + p.name + "\x00" + p.version
		}
		if len(packages) == 0 {
			leave(whyNothingLeft, h.Name)
			continue
		}
		b := same[key]
		if b == nil {
			b = &block{manager: manager, packages: packages}
			blocks, same[key] = append(blocks, b), b
		}
		b.hosts = append(b.hosts, h.Name)
	}

	out := &PlanCommands{Blocks: []CommandBlock{}, LeftOut: []NotWritten{}}
	var playbook strings.Builder
	size := 0
	for _, b := range blocks {
		var text strings.Builder
		fmt.Fprintf(&text, "# %s on: %s\n# Run as root. Afterwards check that these versions or newer are installed. They are what the list of updates names:\n", b.manager, strings.Join(b.hosts, " "))
		names := make([]string, len(b.packages))
		for i, p := range b.packages {
			fmt.Fprintf(&text, "#   %s %s\n", p.name, p.version)
			names[i] = shellQuote(p.name)
		}
		lines := updateLines[b.manager]
		if lines[0] != "" {
			text.WriteString(lines[0] + "\n")
		}
		text.WriteString(lines[1] + " " + strings.Join(names, " ") + "\n")
		if slices.ContainsFunc(b.packages, func(p neededPackage) bool { return triage.IsKernel(p.name) }) {
			text.WriteString("# A new kernel runs only after the host has been restarted.\n")
		}
		out.Blocks = append(out.Blocks, CommandBlock{b.manager, b.hosts, text.String()})
		writePlay(&playbook, b.manager, b.hosts, b.packages)
		if size = size + text.Len(); size+playbook.Len() > mostCommands {
			return nil, fail(bad, "These are too many commands for one page. Narrow the list to a group, a team or a window.")
		}
	}
	if len(out.Blocks) > 0 {
		out.Playbook = "# Written by FlawForge, which runs nothing itself. Read it before you run it.\n" +
			"# The hosts have the names that the scanners give them: your Ansible inventory has to know these names.\n" +
			"# See which hosts it would reach before you run it: ansible-playbook --list-hosts <this file>\n" +
			"# It installs the newest version that each system offers. Check that it is at least the one named here.\n" + playbook.String()
	}
	for _, why := range []string{whyWindows, whySystem, whyHostName, whyNoPackage, whyNothingLeft, whyPackageName, whyVersionText, whyNoVersion, whyKernel, whyLibrary} {
		if names := left[why]; len(names) > 0 {
			all := make([]string, 0, len(names))
			for name := range names {
				all = append(all, name)
			}
			slices.Sort(all)
			out.LeftOut = append(out.LeftOut, NotWritten{why, len(all), all[:min(namedLeftOut, len(all))]})
		}
	}
	return out, nil
}

// writePlay adds the play for one block.
func writePlay(out *strings.Builder, manager string, hosts []string, packages []neededPackage) {
	fmt.Fprintf(out, "\n- name: Update with %s\n  hosts:\n", manager)
	for _, h := range hosts {
		out.WriteString("    - " + unsafeYAML(h) + "\n")
	}
	// A name that is also a group of the inventory would mean all hosts of that group, so every task asks for the exact name.
	out.WriteString("  become: true\n  vars:\n    flawforge_hosts:\n")
	for _, h := range hosts {
		out.WriteString("      - " + unsafeYAML(h) + "\n")
	}
	out.WriteString("  tasks:\n")
	for _, p := range packages {
		fmt.Fprintf(out, "    # %s %s or newer\n", p.name, p.version)
	}
	const exact = "      when: inventory_hostname in flawforge_hosts\n"
	list := func(indent string) {
		for _, p := range packages {
			out.WriteString(indent + "- " + unsafeYAML(p.name) + "\n")
		}
	}
	switch manager {
	case "apt", "dnf", "yum":
		fmt.Fprintf(out, "    - name: Upgrade the packages that are installed\n"+exact+"      ansible.builtin.%s:\n        state: latest\n        update_cache: true\n", manager)
		if manager == "apt" {
			out.WriteString("        only_upgrade: true\n")
		} else {
			out.WriteString("        update_only: true\n")
		}
		out.WriteString("        name:\n")
		list("          ")
	default:
		refresh, command := "[zypper, --non-interactive, refresh]", []string{"zypper", "--non-interactive", "update", "--"}
		if manager == "apk" {
			refresh, command = "[apk, update]", []string{"apk", "upgrade", "--"}
		}
		fmt.Fprintf(out, "    - name: Read the package lists again\n"+exact+"      ansible.builtin.command:\n        argv: %s\n", refresh)
		out.WriteString("    - name: Upgrade the packages\n" + exact + "      ansible.builtin.command:\n        argv:\n")
		for _, word := range command {
			out.WriteString("          - '" + word + "'\n")
		}
		list("          ")
	}
}
