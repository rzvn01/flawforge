package triage

import (
	"cmp"
	"math/rand/v2"
	"strings"
	"testing"
)

func oDigit(c byte) bool { return c >= '0' && c <= '9' }
func oAlpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func oNum(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func oEpoch(v string) (string, string) {
	if i := strings.IndexByte(v, ':'); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
		return v[:i], v[i+1:]
	}
	return "0", v
}

func oSpan(s string, f func(byte) bool) (string, string) {
	i := 0
	for i < len(s) && f(s[i]) {
		i++
	}
	return s[:i], s[i:]
}

func rpmPart(a, b string) int {
	for a != "" || b != "" {
		other := func(c byte) bool { return !oDigit(c) && !oAlpha(c) && c != '~' && c != '^' }
		_, a = oSpan(a, other)
		_, b = oSpan(b, other)
		ta, tb := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if ta || tb {
			if !ta {
				return 1
			}
			if !tb {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ca, cb := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ca || cb {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ca:
				return 1
			case !cb:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}
		var x, y string
		if oDigit(a[0]) {
			x, a = oSpan(a, oDigit)
			if y, b = oSpan(b, oDigit); y == "" {
				return 1
			}
			if n := oNum(x, y); n != 0 {
				return n
			}
		} else {
			x, a = oSpan(a, oAlpha)
			if y, b = oSpan(b, oAlpha); y == "" {
				return -1
			}
			if n := strings.Compare(x, y); n != 0 {
				return n
			}
		}
	}
	return cmp.Compare(len(a), len(b)) * 1
}

// RPM compares epoch, version and release.
func oRPM(a, b string) int {
	ea, a := oEpoch(a)
	eb, b := oEpoch(b)
	cut := func(s string) (string, string) {
		if i := strings.LastIndexByte(s, '-'); i >= 0 {
			return s[:i], s[i+1:]
		}
		return s, ""
	}
	va, ra := cut(a)
	vb, rb := cut(b)
	return cmp.Or(oNum(ea, eb), oSign(rpmPart(va, vb)), oSign(rpmPart(ra, rb)))
}

func oSign(n int) int { return cmp.Compare(n, 0) }

func debPart(a, b string) int {
	order := func(s string) int {
		switch {
		case s == "" || oDigit(s[0]):
			return 0
		case s[0] == '~':
			return -1
		case oAlpha(s[0]):
			return int(s[0])
		}
		return int(s[0]) + 256
	}
	for a != "" || b != "" {
		for a != "" && !oDigit(a[0]) || b != "" && !oDigit(b[0]) {
			if x, y := order(a), order(b); x != y {
				return cmp.Compare(x, y)
			}
			if a != "" {
				a = a[1:]
			}
			if b != "" {
				b = b[1:]
			}
		}
		var x, y string
		x, a = oSpan(a, oDigit)
		y, b = oSpan(b, oDigit)
		if n := oNum(x, y); n != 0 {
			return n
		}
	}
	return 0
}

// Deb compares as dpkg does.
func oDeb(a, b string) int {
	ea, a := oEpoch(a)
	eb, b := oEpoch(b)
	cut := func(s string) (string, string) {
		if i := strings.LastIndexByte(s, '-'); i >= 0 {
			return s[:i], s[i+1:]
		}
		return s, ""
	}
	va, ra := cut(a)
	vb, rb := cut(b)
	return cmp.Or(oNum(ea, eb), debPart(va, vb), debPart(ra, rb))
}

// The order that was written from the source of rpm and dpkg, and a second one by somebody else, have to agree.
func TestTwoOrdersAgree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 9))
	bits := []string{"0", "1", "2", "9", "10", "09", "20240101", ".", ".", ".", "-", "~", "^", "+", "rc", "rc1", "b1", "a", "p1", "el9", "el9_4", "deb12u1", "ubuntu0.1", "dfsg", "really", "module+", "_", "git", "A", "Z", "beta"}
	make1 := func() string {
		v := []string{"", "", "", "0:", "1:", "2:"}[r.IntN(6)] + []string{"0", "1", "2", "10"}[r.IntN(4)]
		for range r.IntN(6) {
			v += bits[r.IntN(len(bits))]
		}
		return v
	}
	bad := map[string]int{}
	for range 100_000 {
		a := make1()
		b := make1()
		if r.IntN(2) == 0 && len(a) > 1 { // nearly the same
			i := 1 + r.IntN(len(a)-1)
			b = a[:i] + bits[r.IntN(len(bits))] + a[i:]
		}
		_, _, ra, hasA := splitVersion(a)
		_, _, rb, hasB := splitVersion(b)
		if hasA == hasB && ra != "" == (rb != "") {
			if n, _ := Rpm.Compare(a, b); oSign(n) != oSign(oRPM(a, b)) {
				if bad["rpm"]++; bad["rpm"] < 8 {
					t.Errorf("rpm %s %s: %d, oracle %d", a, b, n, oRPM(a, b))
				}
			}
		}
		if n, _ := Dpkg.Compare(a, b); oSign(n) != oSign(oDeb(a, b)) {
			if bad["dpkg"]++; bad["dpkg"] < 8 {
				t.Errorf("dpkg %s %s: %d, oracle %d", a, b, n, oDeb(a, b))
			}
		}
		for _, o := range []Order{AnyOrder, Dpkg, Rpm, Apk, Numbers} {
			n, k := o.Compare(a, b)
			m, l := o.Compare(b, a)
			if k != l || k && oSign(n) != -oSign(m) {
				if bad["back"]++; bad["back"] < 8 {
					t.Errorf("order %d %s %s: %d %v, backwards %d %v", o, a, b, n, k, m, l)
				}
			}
		}
	}
}
