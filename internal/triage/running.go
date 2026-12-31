package triage

import (
	"regexp"
	"strings"
)

// A new kernel does nothing until the host is started again. Wazuh judges the packages, so after an update it does not
// report the flaws of the kernel that still runs. The list of agents says which one that is.

// Uname is what the kernel of a host says about itself.
type Uname struct {
	Release string `json:"release"`         // uname -r
	Build   string `json:"build,omitempty"` // uname -v
}

// UnameOf reads the text of an agent: "Linux |name |6.1.0-28-amd64 |#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22) |x86_64".
// It returns nil for other systems.
func UnameOf(text string) *Uname {
	parts := strings.Split(text, "|")
	if len(parts) < 4 || strings.TrimSpace(parts[0]) != "Linux" || len(text) > 600 {
		return nil
	}
	u := &Uname{strings.TrimSpace(parts[2]), strings.TrimSpace(parts[3])}
	if u.Release == "" {
		return nil
	}
	return u
}

var (
	// The packages that a running kernel is made of. Headers and tools are used whichever kernel runs, and a package such
	// as linux-image-amd64 or linux-generic has no kernel in it.
	debKernel  = regexp.MustCompile(`^linux-(?:image|modules|modules-extra)-(?:unsigned-)?\d\S*?-([a-z][a-z0-9-]*)$`)
	apkKernel  = regexp.MustCompile(`^linux-(lts|virt|edge|stable|rpi|rpi4)$`)
	suseKernel = regexp.MustCompile(`^kernel-(default|azure|preempt|64kb)(?:-(?:base|extra|optional))?$`)
	// Amazon has the number of the kernel in the name, and kernel-uki-virt is the kernel of Red Hat in one file.
	rpmKernel = regexp.MustCompile(`^kernel(?:\d+\.\d+)?(?:-(rt-debug|64k-debug|uek-debug|rt|64k|uek|debug))?(?:-(?:core|modules|modules-core|modules-extra|uki-virt|uki-virt-addons))?$`)

	debRelease  = regexp.MustCompile(`^(\d\S*?)-([a-z][a-z0-9-]*)$`)
	apkRelease  = regexp.MustCompile(`^(\d\S*)-(\d+)-([a-z][a-z0-9]*)$`)
	suseRelease = regexp.MustCompile(`^(\d\S*)-(default|azure|preempt|64kb|rt)$`)
	rpmRelease  = regexp.MustCompile(`^(\d\S*\.(?:el|fc|amzn)\d\S*?)\.(?:x86_64|aarch64|ppc64le|s390x|i686|riscv64)(?:\+([a-z0-9-]+))?$`)

	debianBuild = regexp.MustCompile(`\bDebian (\d[\w.+~:-]*)`)
	ubuntuBuild = regexp.MustCompile(`^#(\d+(?:~[\w.~+]+)?)-Ubuntu\b`)
)

// IsKernel tells whether a package is a kernel or a part that runs with it.
func IsKernel(name string) bool {
	return debKernel.MatchString(name) || apkKernel.MatchString(name) || suseKernel.MatchString(name) || rpmKernel.MatchString(name)
}

// KernelNotSeen tells whether a package is a kernel and its host does not say whether that is the one that runs.
func KernelNotSeen(pkg string, h *Host) bool {
	if !IsKernel(pkg) || h.Agent == nil {
		return false
	}
	versions, other := h.Agent.Kernel.runs(pkg)
	return len(versions) == 0 && !other
}

// runs returns the version of a kernel package that runs, or the lowest and the highest that it can be. Other means that
// the host surely runs another kind of kernel, so this package does not matter. Without either, nobody can tell: in a
// container, where the kernel is that of the machine below, or with a kernel that somebody built.
func (u *Uname) runs(name string) (versions []string, other bool) {
	if u == nil {
		return nil, false
	}
	switch {
	case debKernel.MatchString(name):
		m, kind := debRelease.FindStringSubmatch(u.Release), strings.TrimSuffix(debKernel.FindStringSubmatch(name)[1], "-unsigned")
		if m == nil {
			return nil, false
		}
		if b := debianBuild.FindStringSubmatch(u.Build); b != nil {
			return []string{b[1]}, m[2] != kind
		}
		if b := ubuntuBuild.FindStringSubmatch(u.Build); b != nil {
			return []string{m[1] + "." + b[1]}, m[2] != kind
		}
	case apkKernel.MatchString(name):
		if m := apkRelease.FindStringSubmatch(u.Release); m != nil && strings.Contains(u.Build, "Alpine") {
			return []string{m[1] + "-r" + m[2]}, m[3] != apkKernel.FindStringSubmatch(name)[1]
		}
	case suseKernel.MatchString(name):
		// The kernel does not say how often its package was built, which is the last number.
		if m := suseRelease.FindStringSubmatch(u.Release); m != nil {
			return []string{m[1] + ".0", m[1] + ".99999"}, m[2] != suseKernel.FindStringSubmatch(name)[1]
		}
	case rpmKernel.MatchString(name):
		if m := rpmRelease.FindStringSubmatch(u.Release); m != nil {
			kind := m[2]
			switch {
			case kind != "":
			case strings.Contains(m[1], ".rt"):
				kind = "rt"
			case strings.Contains(m[1], "uek"):
				kind = "uek"
			}
			return []string{m[1]}, kind != rpmKernel.FindStringSubmatch(name)[1]
		}
	}
	return nil, false
}
