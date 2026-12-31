package triage

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Whether a program that is installed still has a flaw. A finding that Wazuh lost counts as fixed only with a proof, so
// every doubt here has to end as a doubt: numbers that do not belong to the same way of counting prove nothing.

// answer is what one version says.
type answer uint8

const (
	unclear answer = iota
	flawed
	fixed
)

var (
	numbersOf = regexp.MustCompile(`^v?(\d+(?:[._]\d+)*)`)
	oldJava   = regexp.MustCompile(`^1\.([5-8])\.0(?:_(\d+))?`)
	// "Runtime - 8.0.21 (x64)", but not "libssl1.1" or "net8.0".
	inName   = regexp.MustCompile(`(?:^|[^\w.])v?(\d+(?:\.\d+)+)`)
	javaName = regexp.MustCompile(`\b(\d+) Update (\d+)\b`)
)

// plainVersion brings the ways to write a version of Java together: 1.8.0_401 is 8.0.401.
func plainVersion(v string) string {
	if m := oldJava.FindStringSubmatch(v); m != nil {
		if m[2] == "" {
			return m[1] + ".0" + v[len(m[0]):]
		}
		return m[1] + ".0." + m[2] + v[len(m[0]):]
	}
	if m := numbersOf.FindStringSubmatch(v); m != nil && strings.Contains(m[1], "_") {
		return strings.ReplaceAll(m[1], "_", ".") + v[len(m[0]):]
	}
	return strings.TrimPrefix(v, "v")
}

// numbers are those that a version begins with, without its epoch.
func numbers(v string) (out []uint64) {
	m := numbersOf.FindStringSubmatch(v[len(epoch.FindString(v)):])
	if m == nil {
		return nil
	}
	for part := range strings.FieldsFuncSeq(m[1], func(r rune) bool { return r == '.' || r == '_' }) {
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// alike tells whether a version that is higher than a bound can count in the same way. 64.84.40925 does not belong to
// 8.0.27, 8.0.4010.9 does not to 8.0.411 and 3.11.9150 not to 3.11.10.
func alike(version, bound string) bool {
	a, b := numbers(version), numbers(bound)
	if len(a) == 0 || len(b) == 0 || a[0] > 2*b[0]+10 {
		return false
	}
	for i := range min(len(a), len(b), 3) {
		if a[i] != b[i] {
			return i == 0 || a[i] < 100 || a[i] < 8*b[i]
		}
	}
	return true
}

// sameMain tells whether two versions have the same first number, or one that grows with every update, such as that of a
// browser or a year.
func sameMain(a, b string) bool {
	x, y := numbers(plainVersion(a)), numbers(plainVersion(b))
	return len(x) > 0 && len(y) > 0 && (x[0] == y[0] || min(x[0], y[0]) >= rolling)
}

const rolling = 60

var (
	// "deb12" in 1.1.1w-0+deb12u1 and "el9" in 3.0.7-27.el9_4: the release of the system that a package was built for.
	releaseOf = regexp.MustCompile(`(?:[~+.-]|^)(deb|el|fc|amzn|azl|cm|ol|suse|sles|lp|bpo)(\d+)`)
	builtBy   = regexp.MustCompile(`(?:deb|ubuntu)\d|[.+](?:el|fc|amzn|azl|ol)\d`)
	// "1.2.0-rc.1", "4.0.0b1" and "5.0.0-M1" come before the version itself. "17.0.10-b06" is a build of it.
	early = regexp.MustCompile(`(?i)^(?:[-._]?(?:alpha|beta|preview|pre|rc|cr|snapshot|dev|canary|nightly|milestone|ea)(?:[-._\d]|$)|\.?[ab]\d|[-.]m\d)`)
)

// otherRelease tells whether two versions of a package were made for different releases of a system. Each has a patch of
// its own, so the one says nothing about the other.
func otherRelease(a, b string) bool {
	x, y := releaseOf.FindStringSubmatch(a), releaseOf.FindStringSubmatch(b)
	if x != nil && y != nil {
		return x[1] != y[1] || x[2] != y[2]
	}
	// Without a mark on both sides, only another main version tells.
	return (builtBy.MatchString(a) || builtBy.MatchString(b)) && !sameMain(a, b)
}

// newerBuild tells whether a version is a later build of the same one for the same release of a distribution:
// 5.14.0-687.65.1.el9_8 after 5.14.0-687.54.1.el9_8. Versions of Ubuntu do not name the release, nor do those of Debian before
// the first update. For them somebody has to know that the host still has the same one.
func newerBuild(before, now string, o Order, sameRelease bool) bool {
	if o == Dpkg {
		before, now = rebuilt.ReplaceAllString(before, ""), rebuilt.ReplaceAllString(now, "")
	}
	if n, known := o.Compare(now, before); !known || n <= 0 {
		return false
	}
	if x, y := releaseOf.FindStringSubmatch(before), releaseOf.FindStringSubmatch(now); x != nil && y != nil {
		return x[1] == y[1] && x[2] == y[2]
	}
	if o != Dpkg || !sameRelease || !debUpdate.MatchString(now) || !debUpdate.MatchString(before) && !debPlain.MatchString(before) {
		return false
	}
	x, y := ubuntuOf.FindStringSubmatch(before), ubuntuOf.FindStringSubmatch(now)
	return x == nil || y == nil || x[1] == y[1]
}

var (
	// Debian and Ubuntu build a package again with the same source when a library has changed: "5.9-4+b2", "1.2-3build1".
	rebuilt = regexp.MustCompile(`(?:\+b|build)\d+$`)
	// Updates of the two: "5.9-4+deb12u1", "7.81.0-1ubuntu1.15", "2.4.52-1ubuntu4.9+esm1", "1.7.2-0ubuntu1~22.04.1". Packages of
	// somebody else have more behind it, such as "+ppa1", and say nothing about what the distribution has repaired.
	debUpdate = regexp.MustCompile(`-[\d.]+(?:\+deb\d+u\d+|ubuntu\d+(?:\.\d+)*(?:~\d\d\.\d\d(?:\.\d+)*)?(?:[+~]esm\d+)?)$`)
	debPlain  = regexp.MustCompile(`-\d+(?:\.\d+)*$`)
	// The release of Ubuntu, in the versions that name it: "0ubuntu0.22.04.1".
	ubuntuOf = regexp.MustCompile(`(?:ubuntu0\.|~)(\d\d\.\d\d)(?:\.|[+~]|$)`)
)

// earlier compares two versions with the same numbers when only one of them is a preview: -1 when it is the first.
func earlier(a, b string) int {
	rest := func(v string) (numbers, rest string) {
		v = v[len(epoch.FindString(v)):]
		n := numbersOf.FindString(v)
		return zeros.ReplaceAllString(n, ""), v[len(n):]
	}
	x, after := rest(a)
	y, later := rest(b)
	if one, two := early.MatchString(after), early.MatchString(later); x == y && one != two {
		if one {
			return -1
		}
		return 1
	}
	return 0
}

// against compares a version with one text of the scanner about the versions that have the flaw. When nobody knows how
// they are counted and that matters, it cannot tell.
func against(version, condition string, o Order) answer {
	version = plainVersion(version)
	if len(numbers(version)) == 0 {
		return unclear
	}
	bound, same := FixedIn(condition), false
	if bound == nil {
		m := sameVersion.FindStringSubmatch(condition)
		if m == nil {
			return unclear
		}
		bound, same = &Fix{Version: m[1]}, true
	}
	limit := plainVersion(bound.Version)
	if !bound.Exact && o != Numbers && !strings.ContainsAny(limit, "-+") {
		// The versions up to 1.2.3 have it, or that one, and 1.2.3-1 is a package of 1.2.3.
		if at := strings.IndexAny(version, "-+"); at > 0 {
			version = version[:at]
		}
	}
	if otherRelease(version, limit) {
		return unclear
	}
	if n := earlier(version, limit); n != 0 && !same {
		if n < 0 {
			return flawed
		}
		if o == Numbers {
			return fixed
		}
		// A package manager has an order of its own for previews, and the limit is written for it.
	}
	if (epoch.FindString(version) == "") != (epoch.FindString(limit) == "") {
		// One of them leaves the epoch out. The rest can still be compared, unless the way to count has changed since.
		if one := strings.Trim(epoch.FindString(version)+epoch.FindString(limit), "0:"); one != "" && !sameMain(version, limit) {
			return unclear
		}
		version, limit = version[len(epoch.FindString(version)):], limit[len(epoch.FindString(limit)):]
	}
	n, known := o.Compare(version, limit)
	if !known {
		return unclear
	}
	if n == 0 && !bound.Exact || n < 0 && !same {
		return flawed
	}
	if n < 0 {
		version, limit = limit, version
	}
	if !alike(version, limit) {
		return unclear
	}
	return fixed
}

// compare asks all texts about a package. Those of the same branch as the version count: 9.0.95 has nothing to do with
// "less than 10.1.25".
func compare(version string, texts []string, o Order) answer {
	var about []string
	if own := releaseOf.FindString(version); own != "" { // those for the same release know it best
		if same := slices.DeleteFunc(slices.Clone(texts), func(text string) bool {
			bound := FixedIn(text)
			return bound == nil || otherRelease(version, bound.Version)
		}); len(same) > 0 {
			texts = same
		}
	}
	mine := numbers(plainVersion(version))
	for depth := 2; depth > 0 && len(about) == 0 && len(texts) > 1; depth-- {
		for _, text := range texts {
			if bound := FixedIn(text); bound != nil {
				if b := numbers(plainVersion(bound.Version)); len(b) >= depth && len(mine) >= depth && slices.Equal(b[:depth], mine[:depth]) {
					about = append(about, text)
				}
			}
		}
	}
	one := len(about) > 0 || len(texts) == 1
	if len(about) == 0 {
		about = texts
	}
	found := map[answer]bool{}
	for _, text := range about {
		found[against(version, text, o)] = true
	}
	switch {
	case found[flawed] && (one || !found[fixed]):
		return flawed
	case found[fixed] && !found[flawed] && (one || !found[unclear]):
		return fixed
	}
	return unclear
}

// versionsIn are those that the name of a program has.
func versionsIn(name string) (out []string) {
	for _, m := range inName.FindAllStringSubmatch(name, -1) {
		out = append(out, m[1])
	}
	if m := javaName.FindStringSubmatch(name); m != nil {
		out = append(out, m[1]+".0."+m[2])
	}
	return out
}

// begins tells whether one version is the beginning of the other: 22.01 and 22.01.0.0.
func begins(a, b string) bool {
	x, y := numbers(plainVersion(a)), numbers(plainVersion(b))
	n := min(len(x), len(y))
	return n > 0 && slices.Equal(x[:n], y[:n])
}

// state tells whether a program has the flaw. Installers of Windows can have a number of their own as the version, and
// the version of the program in its name. Known are versions with which the CVE was reported: when the comparison calls
// most of them fixed, it does not work for this program. A few can be left from before an update.
func state(name, version string, texts, known []string, o Order) answer {
	return stateWhen(name, version, texts, credit(known, texts, o) >= 0, o)
}

// credit is by how many versions the comparison is right more often than wrong, for those with which a CVE was reported.
func credit(known, texts []string, o Order) int { return (*heard)(nil).credit(known, texts, o) }

func (h *heard) credit(known, texts []string, o Order) (n int) {
	for _, v := range known {
		switch h.compare(v, texts, o) {
		case flawed:
			n++
		case fixed:
			n--
		}
	}
	return n
}

// stateWhen is state when it is known whether the comparison works for this program.
func stateWhen(name, version string, texts []string, works bool, o Order) answer {
	return (*heard)(nil).stateWhen(name, version, texts, works, o)
}

func (h *heard) stateWhen(name, version string, texts []string, works bool, o Order) answer {
	field := h.compare(version, texts, o)
	if field == fixed && !works {
		field = unclear
	}
	if o != Numbers {
		return field
	}
	named := unclear
	for _, v := range versionsIn(name) {
		if begins(v, version) {
			return field // it says the same with fewer numbers
		}
		switch a := h.compare(v, texts, o); {
		case a == flawed:
			named = flawed
		case named == unclear:
			named = a
		}
	}
	switch {
	case field == unclear:
		return named
	case named == unclear || named == field:
		return field
	}
	return unclear // they contradict each other
}

var buildOf = regexp.MustCompile(`(\d+(?:\.\d+)+)\D*$`)

// systemState tells whether an operating system has a flaw, from its build and those with which the CVE is reported. An
// update of the system is a higher build of the same branch: 10.0.19045.5608 and 10.0.19045.5131. Only a text with a limit
// proves a repair.
func systemState(build string, known, texts []string, depth int) (a answer, why string) {
	mine := numbers(build)
	if depth < 1 || len(mine) < depth {
		return unclear, "the build of the system is not known"
	}
	below := false
	for _, v := range known {
		other := numbers(v)
		switch {
		case slices.Equal(mine, other):
			return flawed, "the CVE is reported for this build"
		case len(other) <= depth || !slices.Equal(other[:depth], mine[:depth]):
		case slices.Compare(mine, other) < 0:
			return flawed, "the CVE is reported for a higher build"
		default:
			below = true
		}
	}
	// A CVE can have several limits for the same line, and the build has to reach all of them.
	repaired, limits := "", 0
	for _, text := range texts {
		bound := FixedIn(text)
		if bound == nil {
			continue
		}
		limit := numbers(bound.Version)
		if len(limit) <= depth || !slices.Equal(limit[:depth], mine[:depth]) {
			continue
		}
		if limits++; len(mine) <= depth {
			return unclear, "the last number of the build is not known, and the flaw is repaired in one: " + text
		}
		switch against(build, text, Numbers) {
		case flawed:
			return flawed, "compared with: " + text
		case fixed:
			repaired = text
			limits--
		}
	}
	if repaired != "" && limits == 0 {
		return fixed, "compared with: " + repaired
	}
	if below {
		// The flaw may be repaired in a later one still.
		return unclear, "a higher build than all with the CVE, but nothing says in which one it is repaired"
	}
	return unclear, "nothing is known about this branch of the system"
}

// appleBuild is what follows the version of a Mac: "macOS 14.3 (23D56)", "macOS 14.3 (Sonoma)". It is no part of it.
var appleBuild = regexp.MustCompile(`\s*\([^()]*\)\s*$`)

func buildIn(os string) string {
	if macOS.MatchString(os) {
		os = appleBuild.ReplaceAllString(os, "")
	}
	if m := buildOf.FindStringSubmatch(os); m != nil {
		return m[1]
	}
	return ""
}
