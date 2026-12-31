package triage

import "strings"

// Several kernels can be installed, and only one of them runs. A mark says for a version of a kernel package which of
// the two it is. It is only shown: nothing is opened, closed or counted by it.

// KernelMark is what a version of a kernel package is to the kernel that its host runs.
type KernelMark string

const (
	KernelRunning KernelMark = "running"     // this version is the kernel that runs
	KernelBeside  KernelMark = "not-running" // it is installed, and the host runs another kernel
	KernelUnknown KernelMark = "unknown"     // nobody can tell which kernel runs, or whether it is this one
)

// MarkOfKernel compares a version of a package with the kernel that the host runs. It is empty for a package that is no
// kernel, and for images and apps, which run no kernel of their own. In doubt it is KernelUnknown, and never KernelBeside:
// that mark makes a finding look less urgent.
func MarkOfKernel(pkg, version string, h *Host) KernelMark {
	if h.Kind != "" || !IsKernel(pkg) || strings.Contains(strings.ToLower(h.OS), "windows") {
		return ""
	}
	if h.Agent == nil || h.Agent.Kernel == nil {
		return KernelUnknown
	}
	u := h.Agent.Kernel
	versions, other := u.runs(pkg)
	if other {
		return KernelBeside // the host runs another kind of kernel
	}
	if debKernel.MatchString(pkg) {
		// The name has the release in it. A package for another release does not run, whatever its version is.
		if !strings.HasSuffix(strings.TrimSuffix(pkg, "-unsigned"), "-"+u.Release) {
			if debRelease.MatchString(u.Release) {
				return KernelBeside
			}
			return KernelUnknown
		}
		// Under the same name it can have been updated since the start, and a signed build can have a number of its own.
		if len(versions) == 1 && version != "" && withoutEpoch(versions[0]) == withoutEpoch(version) {
			return KernelRunning
		}
		return KernelUnknown
	}
	if version == "" || len(versions) == 0 {
		return KernelUnknown
	}
	// One version, or the lowest and the highest that it can be: the kernel of SUSE does not say how often its package was
	// built, and every build of its version can be the one.
	order := OrderOf(h.OS)
	low, known := order.Compare(withoutEpoch(version), withoutEpoch(versions[0]))
	high, sure := order.Compare(withoutEpoch(version), withoutEpoch(versions[len(versions)-1]))
	switch {
	case !known || !sure:
		return KernelUnknown
	case low >= 0 && high <= 0:
		return KernelRunning
	}
	return KernelBeside
}

// withoutEpoch leaves out the "0:" that some lists write before a version and others do not.
func withoutEpoch(version string) string { return strings.TrimPrefix(strings.TrimSpace(version), "0:") }

// RunningKernel is how the kernel that a host runs names itself, or empty when nobody knows it.
func RunningKernel(h *Host) string {
	if h.Agent == nil || h.Agent.Kernel == nil {
		return ""
	}
	return h.Agent.Kernel.Release
}
