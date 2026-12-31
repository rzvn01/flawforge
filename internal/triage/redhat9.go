package triage

import (
	_ "embed"
	"regexp"
	"strings"
	"sync"
)

// Wazuh does not say any more when a flaw in the kernel of Red Hat Enterprise Linux 9 is repaired, see SilentAbout. Red
// Hat itself does, so for these packages alone its own list decides. The list is part of the program and is made anew for
// a release with redhat9.mjs. A CVE that is not in it stays open, as does one that Red Hat has not repaired.
//
//go:embed redhat9.txt
var redhat9 string

// redHatLimit is the version of the kernel that repairs a CVE. Lowest is the repair for an earlier minor release, when
// there was one, and otherwise the same.
type redHatLimit struct{ highest, lowest string }

type redHatList struct {
	limits map[string]redHatLimit
	last   map[string]string // the last known kernel of each minor release, by "el9_8"
	apart  map[string]redHatLimit
	newest string // the last minor release of which it has a kernel
}

// While a minor release is prepared, the one before still gets repairs. Some of them are not in the first kernels of the new
// one, which then needs a repair of its own. Apart says for each minor release from which of its repairs on that happened,
// and up to which later kernel: from 687.22.1 of 9.8 to 741.38.1 of 9.9. Red Hat names the later repair only when there is
// one, so a repair in this range without another one does not say whether the later kernels need it.

var redHat9 = sync.OnceValue(func() redHatList {
	out := redHatList{limits: map[string]redHatLimit{}, last: map[string]string{}, apart: map[string]redHatLimit{}}
	for line := range strings.Lines(redhat9) {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] == "#" {
			continue
		}
		out.limits[f[0]] = redHatLimit{f[1], f[len(f)-1]}
		for _, v := range f[1:] {
			if minor := minorOf(v); compareRpm(v, out.last[minor], false) > 0 {
				out.last[minor] = v
			}
		}
		if minor := minorOf(f[len(f)-1]); minor != minorOf(f[1]) {
			from, to, ok := f[len(f)-1], f[1], false
			var x redHatLimit
			if x, ok = out.apart[minor]; ok && compareRpm(x.lowest, from, false) < 0 {
				from = x.lowest
			}
			if ok && compareRpm(x.highest, to, false) > 0 {
				to = x.highest
			}
			out.apart[minor] = redHatLimit{to, from}
		}
	}
	newest := ""
	for minor, v := range out.last {
		if compareRpm(v, newest, false) > 0 {
			out.newest, newest = minor, v
		}
	}
	return out
})

var (
	kernelBuild = regexp.MustCompile(`^5\.14\.0-\d+(?:\.\d+)*\.el9(?:_\d+)?$`)
	// Until 9.5, bpftool was built from the kernel and has its build with a version of its own: 7.4.0-503.40.1.el9_5.
	toolBuild = regexp.MustCompile(`^\d+\.\d+\.\d+-(\d{3,}(?:\.\d+)*\.el9(?:_\d+)?)$`)
)

func minorOf(version string) string { return version[strings.LastIndex(version, ".")+1:] }

// isRedHat9 tells whether the host has Red Hat Enterprise Linux 9 itself. Rebuilds have other data and other versions.
func isRedHat9(os string) bool {
	family := OSFamily(os)
	return strings.HasPrefix(family, "Red Hat Enterprise Linux") && strings.HasSuffix(family, " 9")
}

// byRedHat is what the list says about a package of the kernel that is installed.
type byRedHat uint8

const (
	redHatSilent   byRedHat = iota // nothing: the CVE is not in the list, or the version is none of this kernel
	redHatNoKernel                 // the package was not built from the kernel, so its flaws are not in it
	redHatRepaired                 // at or above the version that repairs it
	redHatBelow                    // before it, on the line that every host has
	redHatOther                    // nobody can tell: the host can have longer support with repairs of its own, it is between two repairs, or see apart
)

// redHatSays compares an installed version with the limit of a CVE. Pkg has to be one of kernelOfRedHat.
func redHatSays(cve, pkg, version string) (says byRedHat, limit string) {
	list := redHat9()
	l, ok := list.limits[cve]
	if !ok {
		return redHatSilent, ""
	}
	version = strings.TrimPrefix(version, "0:")
	if pkg == "bpftool" {
		m := toolBuild.FindStringSubmatch(version)
		if m == nil {
			return redHatNoKernel, l.highest
		}
		version = "5.14.0-" + m[1]
	}
	if !kernelBuild.MatchString(version) {
		return redHatSilent, ""
	}
	switch last, apart := list.last[minorOf(version)], list.apart[minorOf(l.highest)]; {
	case compareRpm(version, l.highest, false) >= 0:
		// The first kernels of a release that came after the list can lack repairs of the last one that the list knows.
		if last == "" && minorOf(l.highest) == list.newest {
			return redHatOther, l.highest
		}
		if apart.lowest != "" && minorOf(version) != minorOf(l.highest) && compareRpm(l.highest, apart.lowest, false) >= 0 && compareRpm(version, apart.highest, false) < 0 {
			return redHatOther, l.highest
		}
		return redHatRepaired, l.highest
	case last == "" || compareRpm(version, last, false) > 0 || compareRpm(version, l.lowest, false) >= 0:
		// Kernels for longer support go on after the last one that every host got in their minor release.
		return redHatOther, l.highest
	}
	return redHatBelow, l.highest
}

// redHatHolds tells whether an installed or a running version of a package of the kernel has the flaw. Known is false when
// the list does not help, and then everything is as without it. Today are the versions that are reported with it now.
func redHatHolds(os, cve, pkg, version string, today []string) (a answer, why, limit string, known bool) {
	if !isRedHat9(os) || !kernelOfRedHat.MatchString(pkg) {
		return unclear, "", "", false
	}
	says, limit := redHatSays(cve, pkg, version)
	repaired := "Red Hat fixed it in " + limit
	switch says {
	case redHatNoKernel:
		return fixed, "it is not made from the kernel", limit, true
	case redHatBelow:
		return flawed, repaired, limit, true
	case redHatOther:
		return unclear, repaired + ", and this version can have a repair of its own", limit, true
	case redHatRepaired:
		if Rpm.among(today, version) { // Red Hat and Wazuh contradict each other at this moment
			return unclear, repaired + ", but the CVE is reported for this version now", limit, true
		}
		return fixed, repaired, limit, true
	}
	return unclear, "", "", false
}
