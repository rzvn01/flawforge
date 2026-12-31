package triage

import (
	"regexp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/report"
)

// A distribution repairs a package in each of its releases on its own, and names a limit for each. So the limit of one
// release says nothing about the package of another one.

var distribution = regexp.MustCompile(`(ubuntu|debian|red ?hat enterprise linux|rhel|centos|rocky|alma|oracle linux|fedora|amazon linux|azure linux|cbl-mariner|photon|alpine|opensuse|suse linux enterprise|sles)[^0-9]{0,40}(\d+)(\.\d+| sp\d+)?`)

// releaseIn reads the release of a distribution from what a scanner says about the system: "ubuntu 22.04", "debian 12",
// "el 9", or nothing.
func releaseIn(os string) string {
	all := distribution.FindAllStringSubmatch(strings.ToLower(os), -1)
	if len(all) != 1 {
		return "" // several are guesses
	}
	name, major, minor := all[0][1], all[0][2], strings.Replace(all[0][3], " sp", ".", 1)
	switch name {
	case "ubuntu", "alpine", "opensuse", "suse linux enterprise", "sles": // each of them has limits of its own
		if name == "suse linux enterprise" {
			name = "sles"
		}
		return name + " " + major + minor
	case "redhat enterprise linux", "red hat enterprise linux", "rhel", "centos", "rocky", "alma", "oracle linux":
		name = "el"
	}
	return name + " " + major
}

// SameRelease tells whether two looks have seen the same release of a distribution. One without releases, which is
// updated all the time, stays the same.
func SameRelease(before, now string) Sameness {
	x, y := releaseIn(before), releaseIn(now)
	switch {
	case x != "" && x == y, before != "" && x == "" && before == now:
		return Yes
	case x != "" && y != "":
		return No
	}
	return Unknown
}

// ofSystem tells whether a package is one of the system, and not a library with a place of its own.
func (e *Evidence) ofSystem(p *Flawed) bool {
	if places := e.Packages.Places(p.Name); len(places) > 0 {
		return slices.ContainsFunc(places, report.OfSystem)
	}
	return onlyOne(p.Name, p.Version)
}

// otherLimits tells whether a package can be the one of another release than before, so that neither the fixed versions
// of that one nor a higher number says anything. When nobody names the release, the mark in the versions tells it, and
// without that the same version with another revision is from the same one.
func (e *Evidence) otherLimits(p *Flawed, now Present) bool {
	switch {
	case e.Release == Yes || !e.ofSystem(p):
		return false
	case e.Release == No:
		return true
	}
	if before, after := marked(p.Version), marked(now.Version); before != nil && after != nil {
		return !slices.Equal(before, after)
	}
	return upstream(p.Version) != upstream(now.Version)
}

// marked returns the release that a version names itself: "el" and "9".
func marked(version string) []string {
	if m := releaseOf.FindStringSubmatch(version); m != nil {
		return m[1:]
	}
	return nil
}

// upstream is the version without the revision of the package.
func upstream(version string) string {
	if at := strings.LastIndexByte(version, '-'); at > 0 {
		return version[:at]
	}
	return version
}
