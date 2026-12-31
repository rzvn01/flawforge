package triage

import (
	"regexp"
	"slices"
	"strings"
)

// The data of Wazuh 4.8 to 4.14 has a gap: once Red Hat publishes the repair of a flaw in the kernel of Enterprise Linux 9,
// the entry for that release is gone (github.com/wazuh/wazuh/issues/41593). All hosts lose the finding at once, whether
// they were updated or not. CentOS Stream 9 takes its fixed versions from the same data and is treated alike. Rebuilds such as AlmaLinux and Rocky Linux have data of their own and are right. When Wazuh has
// repaired this, SilentAbout and everything that asks it can go.

// kernelOfRedHat are the packages that are built from the kernel, tools included.
var kernelOfRedHat = regexp.MustCompile(`^(?:kernel(?:-.*)?|bpftool|perf|python3-perf|rv|rtla|libperf(?:-.*)?|kpatch-patch(?:-.*)?)$`)

// SilentAbout tells whether it means nothing that Wazuh does not report a flaw of this package any more. The versions
// decide when the host has a later release now, which can keep a kernel of the one before, or when nobody knows its system
// at the moment.
func SilentAbout(os, pkg string, versions ...string) bool {
	family := OSFamily(os)
	red := strings.HasPrefix(family, "Red Hat Enterprise Linux") || strings.HasPrefix(family, "CentOS")
	if !kernelOfRedHat.MatchString(pkg) || !red && family != "Unknown" {
		return false
	}
	return red && strings.HasSuffix(family, " 9") || slices.ContainsFunc(versions, func(v string) bool { return strings.Contains(v, ".el9") })
}

// KernelGap tells whether flaws of the kernel can be missing on a host, because only Wazuh would have reported them.
func (h *Host) KernelGap() bool {
	return h.SeenBy()&ByWazuh != 0 && strings.Contains(h.OS, " 9") && SilentAbout(h.OS, "kernel")
}

// Silent is SilentAbout for all packages of a finding, on the system of today or the one on which it was found.
func (p *Pending) Silent(os string) bool {
	for i := range p.Programs {
		if x := &p.Programs[i]; SilentAbout(os, x.Name, x.Versions, p.Version) || p.Family != "" && SilentAbout(p.Family, x.Name, x.Versions, p.Version) {
			return true
		}
	}
	return false
}
