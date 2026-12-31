package triage

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Every package manager has its own order of versions. For rpm, 5.14.0-427.el9_4 is older than 5.14.0-427.20.1.el9_4,
// because a number ranks above letters. For dpkg it is the other way round. So a version can only be compared with a limit
// when it is known who counts.

// Order is the way in which versions are compared.
type Order uint8

const (
	AnyOrder Order = iota // nobody knows which one: two versions can only be compared when all of them agree
	Dpkg
	Rpm
	Apk
	Numbers // programs of Windows and libraries, which have no package manager of a system
)

// OrderOfKind reads it from the format of a package: the "type" of Wazuh, the kind of a purl, or the word of a scanner
// for the system. Known is false when the word is none that says anything.
func OrderOfKind(kind string) (o Order, known bool) {
	kind = strings.ToLower(kind)
	switch kind {
	case "":
		return AnyOrder, false
	case "deb":
		return Dpkg, true
	case "rpm":
		return Rpm, true
	case "apk":
		return Apk, true
	case "win", "npm", "pypi", "maven", "golang", "gem", "nuget", "cargo", "composer", "generic":
		return Numbers, true
	}
	o = OrderOf(kind)
	return o, o != AnyOrder
}

var systemOrders = []struct {
	order Order
	names []string
}{
	{Numbers, []string{"windows", "macos", "mac os", "darwin"}},
	{Dpkg, []string{"ubuntu", "debian", "linux mint", "raspbian", "raspberry pi", "kali", "pop!_os", "devuan", "proxmox", "elementary os"}},
	{Rpm, []string{"red hat", "redhat", "rhel", "centos", "rocky", "alma", "oracle", "fedora", "amazon", "azure", "azl", "mariner", "photon", "suse", "sles", "scientific linux", "cloudlinux", "openeuler", "anolis", "opencloudos"}},
	{Apk, []string{"alpine", "wolfi", "chainguard"}},
}

// OrderOf reads it from the name of a system or of its family. Arch and others have orders of their own, which are not
// known here.
func OrderOf(system string) Order {
	system = strings.ToLower(system)
	for _, x := range systemOrders {
		for _, name := range x.names {
			if strings.Contains(system, name) {
				return x.order
			}
		}
	}
	return AnyOrder
}

// Compare tells which of two versions is older, and whether that is known.
func (o Order) Compare(a, b string) (n int, known bool) {
	if a == b {
		return 0, true
	}
	switch o {
	case Dpkg:
		return compareDpkg(a, b), true
	case Rpm:
		return compareRpm(a, b, false), true
	case Apk:
		return compareApk(a, b)
	case Numbers:
		return CompareVersions(a, b), true
	}
	n = CompareVersions(a, b)
	if dotted.MatchString(a) && dotted.MatchString(b) {
		return n, true // packages of a system have a revision, so these are of a program
	}
	apk, ok := compareApk(a, b)
	known = n == compareDpkg(a, b) && n == compareRpm(a, b, false) && n == compareRpm(a, b, true) && (!ok || n == apk)
	return n, known
}

// among tells whether a version is one of a list, also when it is written in another way: with epoch 0 or without one,
// with a "v" in front, or in other letters. In doubt it is the same one.
func (o Order) among(list []string, version string) bool {
	return slices.ContainsFunc(list, func(one string) bool { return o.same(one, version) })
}

func (o Order) same(one, version string) bool {
	a, b := strings.ToLower(strings.TrimSpace(one)), strings.ToLower(strings.TrimSpace(version))
	if x, y := epoch.FindString(a), epoch.FindString(b); (x == "") != (y == "") {
		a, b = a[len(x):], b[len(y):]
	}
	a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	n, known := o.Compare(a, b)
	return known && n == 0
}

// Rank only sorts, for lists and texts: when nobody knows which version is older, it still answers. It proves nothing.
func (o Order) Rank(a, b string) int {
	if n, known := o.Compare(a, b); known {
		return n
	}
	return CompareVersions(a, b)
}

func splitVersion(v string) (before, version, revision string, has bool) {
	before = epoch.FindString(v)
	version = v[len(before):]
	if at := strings.LastIndexByte(version, '-'); at >= 0 {
		version, revision, has = version[:at], version[at+1:], true
	}
	return strings.TrimSuffix(before, ":"), version, revision, has
}

func compareDpkg(a, b string) int {
	ea, va, ra, _ := splitVersion(a)
	eb, vb, rb, _ := splitVersion(b)
	return cmp.Or(compareNumbers(ea, eb), compareParts(va, vb), compareParts(ra, rb))
}

// compareRpm follows rpmvercmp. A version without a release comes before every one with it. Pacman of Arch has an
// earlier form of this order, in which letters at the end come before the version: 1.0rc before 1.0.
func compareRpm(a, b string, pacman bool) int {
	ea, va, ra, x := splitVersion(a)
	eb, vb, rb, y := splitVersion(b)
	if n := cmp.Or(compareNumbers(ea, eb), rpmParts(va, vb, pacman)); n != 0 {
		return n
	}
	switch {
	case x && y:
		return rpmParts(ra, rb, pacman)
	case x:
		return 1
	case y:
		return -1
	}
	return 0
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// leading returns the first characters of a kind, and the rest.
func leading(text string, is func(byte) bool) (part, rest string) {
	at := 0
	for at < len(text) && is(text[at]) {
		at++
	}
	return text[:at], text[at:]
}

func rpmParts(a, b string, pacman bool) int {
	between := func(c byte) bool { return !isDigit(c) && !isLetter(c) && c != '~' && c != '^' }
	for a != "" || b != "" {
		_, a = leading(a, between)
		_, b = leading(b, between)
		// A tilde comes before everything, even the end.
		if x, y := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~"); x || y {
			if x != y {
				if x {
					return -1
				}
				return 1
			}
			a, b = a[1:], b[1:]
			continue
		}
		// A caret comes after the end and before everything else.
		if x, y := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^"); x || y {
			switch {
			case x && y:
				a, b = a[1:], b[1:]
				continue
			case a == "":
				return -1
			case b == "":
				return 1
			case x:
				return -1
			}
			return 1
		}
		if a == "" || b == "" {
			break
		}
		is, number := isLetter, isDigit(a[0])
		if number {
			is = isDigit
		}
		var x, y string
		x, a = leading(a, is)
		y, b = leading(b, is)
		switch {
		case y == "" && number:
			return 1 // a number ranks above letters
		case y == "":
			return -1
		}
		n := strings.Compare(x, y)
		if number {
			n = compareNumbers(x, y)
		}
		if n != 0 {
			return n
		}
	}
	switch {
	case a == "" && b == "":
		return 0
	case pacman && a == "" && isLetter(b[0]):
		return 1
	case pacman && b == "" && isLetter(a[0]):
		return -1
	case a == "":
		return -1
	}
	return 1
}

// What a version of apk consists of, in the order that decides when one of two ends.
const (
	apkFraction = iota // a number after a point: with a zero in front it is a decimal fraction, so 1.09 is before 1.9
	apkNumber
	apkLetter
	apkSuffix
	apkSuffixNumber
	apkRevision
	apkEnd
)

var (
	apkForm   = regexp.MustCompile(`^\d+(?:\.\d+)*(?:[a-z]\d+(?:\.\d+)*)*[a-z]?(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)\d*)*(?:-r\d+)?$`)
	apkPieces = regexp.MustCompile(`^\d+|\.\d+|_[a-z]+|-r\d+|[a-z]|\d+`)
	apkWords  = map[string]int{"_alpha": -4, "_beta": -3, "_pre": -2, "_rc": -1, "_cvs": 0, "_svn": 1, "_git": 2, "_hg": 3, "_p": 4}
)

type apkPiece struct {
	what  int
	zeros int    // in front of a fraction
	text  string // of a number, or the letter
	word  int
}

func apkParts(v string) (out []apkPiece) {
	for i, s := range apkPieces.FindAllString(v, -1) {
		switch {
		case i == 0:
			out = append(out, apkPiece{what: apkNumber, text: s})
		case s[0] == '.':
			n := strings.TrimLeft(s[1:], "0")
			out = append(out, apkPiece{what: apkFraction, zeros: len(s) - 1 - len(n), text: n})
		case s[0] == '_':
			out = append(out, apkPiece{what: apkSuffix, word: apkWords[s]})
		case s[0] == '-':
			out = append(out, apkPiece{what: apkRevision, text: s[2:]})
		case isLetter(s[0]):
			out = append(out, apkPiece{what: apkLetter, text: s})
		case out[len(out)-1].what == apkLetter:
			out = append(out, apkPiece{what: apkNumber, text: s})
		default:
			out = append(out, apkPiece{what: apkSuffixNumber, text: s})
		}
	}
	return append(out, apkPiece{what: apkEnd})
}

// compareApk follows apk-tools. It answers only for versions that are written as apk wants them.
func compareApk(a, b string) (n int, known bool) {
	if !apkForm.MatchString(a) || !apkForm.MatchString(b) {
		return 0, false
	}
	x, y := apkParts(a), apkParts(b)
	for i := range min(len(x), len(y)) {
		p, q := x[i], y[i]
		if p.what != q.what {
			// 1.0_rc1 is before 1.0, and 1.0_p1 after it. Apart from that, the one that ends or goes on with less is older.
			switch {
			case p.what == apkSuffix && p.word < 0:
				return -1, true
			case q.what == apkSuffix && q.word < 0:
				return 1, true
			}
			return cmp.Compare(q.what, p.what), true
		}
		if p.zeros > 0 || q.zeros > 0 {
			if n := cmp.Compare(q.zeros, p.zeros); n != 0 {
				return n, true
			}
		}
		if p.what == apkLetter {
			n = strings.Compare(p.text, q.text)
		} else {
			n = cmp.Or(cmp.Compare(p.word, q.word), compareNumbers(p.text, q.text))
		}
		if n != 0 {
			return n, true
		}
	}
	return 0, true
}
