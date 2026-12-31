package triage

import (
	"regexp"
	"slices"
	"strings"
)

// A finding can be about the operating system itself. Its name is that of the system then, no list of programs has it, and
// that it is in none proves nothing: only the build of the host does. The name can be that of another edition or release,
// when only other hosts still have the CVE.

var (
	// "Microsoft Windows Server 2019 Standard 10.0.17763.9376" ends with a build. "Windows 11 Installation Assistant" and
	// "Microsoft Windows Desktop Runtime - 8.0.27 (x64)" are programs.
	windowsBuild = regexp.MustCompile(`(?i)^(?:microsoft )?windows (?:nt|xp|vista|7|8|8\.1|1\d|20\d\d|server|embedded|storage|iot|thin|posready|web)\b.*\s(?:5\.[0-2]|6\.[0-4]|10\.0)\.\d{4,5}(?:\.\d+)*$`)
	windowsWords = regexp.MustCompile(`(?i)^(?:microsoft )?windows (?:nt|xp|vista|7|8|8\.1|1\d|20\d\d|server|embedded|storage|iot|thin|posready|web)` +
		`(?: (?:\d+(?:\.\d+)*|\d\dh\d|r2|sp\d|service|pack|server|storage|standard|datacenter|enterprise|pro|professional|home|education|ultimate|business|essentials|foundation|premium|basic|starter|core|n|kn|e|ltsc|ltsb|iot|evaluation|edition|for|workstations|multi-session|single|language|azure|pc|posready|industry|compact|version))*$`)
	otherSystem = regexp.MustCompile(`(?i)^(?:mac ?os(?: x)?|os x|ubuntu|debian(?: gnu/linux)?|red hat enterprise linux|centos|almalinux|rocky linux|oracle linux|suse linux enterprise|opensuse|amazon linux|fedora|alpine linux|photon os|vmware photon|linux mint|kali|raspbian|scientific linux)(?: [a-z()-]+){0,2} v?\d+(?:\.\d+)*(?: .*)?$`)
	macOS       = regexp.MustCompile(`(?i)^(?:mac ?os|os x)\b`)
)

// NamesSystem tells whether a name is that of an operating system and not of a program.
func NamesSystem(name string) bool {
	name = strings.TrimSpace(name)
	return windowsBuild.MatchString(name) || windowsWords.MatchString(name) || otherSystem.MatchString(name)
}

// aboutSystem tells whether a finding with this package is about the system of a host, or of one like it.
func aboutSystem(name, os string) bool {
	return name == unknownPackage || os != "" && systemName(name) == systemName(os) || NamesSystem(name)
}

func isWindows(os string) bool { return strings.Contains(strings.ToLower(os), "windows") }

// windowsServer matches the names of Windows for servers, also those without the word.
var windowsServer = regexp.MustCompile(`(?i)\bserver\b|\bwindows 20(?:0[1-9]|[1-9]\d)\b`)

// oneKind tells whether the builds of two systems can be compared at all. All editions of Windows for clients count the same
// way, and all for servers. The two can share a line and still get different updates: 10.0.26100 is Windows 11 24H2, repaired
// in 10.0.26100.10187 for example, and Server 2025, repaired in 10.0.26100.33922. See also standsIn.
func oneKind(name, os string) bool {
	return systemName(name) == systemName(os) || macOS.MatchString(name) && macOS.MatchString(os) ||
		isWindows(name) && isWindows(os) && windowsServer.MatchString(name) == windowsServer.MatchString(os)
}

// standsIn tells whether the builds of the other kind of Windows count for a CVE when nothing names a limit for the own one.
// They do in the two lines in which clients and servers get the same updates: Windows 10 1607 and Server 2016, and Windows 10
// 1809 and Server 2019. Of 8,186 CVEs with a limit for both, one has two different ones.
func standsIn(cve, name, os, build string) bool {
	return isWindows(name) && isWindows(os) && cve != "CVE-2023-20569" &&
		(strings.HasPrefix(build, "10.0.14393.") || strings.HasPrefix(build, "10.0.17763."))
}

// sameUpdates returns the line before that of a build when one update is for both, and only the third number tells them
// apart: Windows 11 22H2 and 23H2, and 24H2 and 25H2. The later one is the earlier one with more of it switched on. Microsoft
// names a repair for both of 5,469 CVEs from 2022 to 2026, and the last number is the same for all. That is not so for the
// lines of Windows 10, where it differs for one of a hundred, nor for a server.
func sameUpdates(os, build string) (before, now string) {
	if !isWindows(os) || windowsServer.MatchString(os) {
		return "", ""
	}
	for _, x := range [][2]string{{"10.0.22621.", "10.0.22631."}, {"10.0.26100.", "10.0.26200."}} {
		if strings.HasPrefix(build, x[1]) {
			return x[0], x[1]
		}
	}
	return "", ""
}

// limitsLine tells whether one of the conditions has a limit in the line of a build or, when asked for, at that very build.
func limitsLine(texts []string, build string, depth int, exactly bool) bool {
	mine := numbers(build)
	return depth > 0 && len(mine) >= depth && slices.ContainsFunc(texts, func(text string) bool {
		bound := FixedIn(text)
		if bound == nil {
			return false
		}
		limit := numbers(bound.Version)
		return len(limit) > depth && slices.Equal(limit[:depth], mine[:depth]) && (!exactly || slices.Equal(limit, mine))
	})
}

// lineOf is how many numbers of a build name its line: 10.0.19045 of Windows, 14 of macOS. It is below 1 when the build is
// not known.
func lineOf(os, build string) int {
	mine := numbers(build)
	switch {
	case isWindows(os):
		return 3
	case macOS.MatchString(os) && len(mine) > 0 && mine[0] > 10:
		return 1
	}
	return min(len(mine)-1, 3)
}

// markSystems corrects what was stored about the programs of a finding. Earlier versions took the system for a program when
// the name was not that of the host.
func (p *Pending) markSystems(now *Inventory, h *heard) {
	os := ""
	if now != nil {
		if n := now.Host(p.Host); n >= 0 {
			os = now.Hosts[n].OS
		}
	}
	for i := range p.Programs {
		if x := &p.Programs[i]; !x.System && h.aboutSystem(x.Name, os) {
			p.Programs = slices.Clone(p.Programs) // others can share them
			for k := range p.Programs {
				p.Programs[k].System = p.Programs[k].System || h.aboutSystem(p.Programs[k].Name, os)
			}
			return
		}
	}
}

// OfSystem tells whether a finding is about the operating system itself, as far as its names say.
func (p *Pending) OfSystem() bool {
	return slices.ContainsFunc(p.Programs, func(x Program) bool {
		return x.Name != unknownPackage && (x.System || NamesSystem(x.Name))
	})
}
