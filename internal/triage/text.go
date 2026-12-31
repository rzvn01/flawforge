package triage

import (
	"cmp"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

// A collator keeps buffers, so each goroutine takes its own.
var (
	plain   = sync.Pool{New: func() any { return collate.New(language.English) }}
	numeric = sync.Pool{New: func() any { return collate.New(language.English, collate.Numeric) }}
)

func with(p *sync.Pool, a, b string) int {
	c := p.Get().(*collate.Collator)
	defer p.Put(c)
	return c.CompareString(a, b)
}

// CompareText orders text the way people expect: "apple" before "Banana".
func CompareText(a, b string) int { return with(&plain, a, b) }

// CompareNumeric also reads numbers inside the text: "host-9" before "host-10".
func CompareNumeric(a, b string) int { return with(&numeric, a, b) }

var (
	epoch  = regexp.MustCompile(`^\d+:`)
	dotted = regexp.MustCompile(`^[\d.]+$`)
	zeros  = regexp.MustCompile(`(\.0+)+$`)
)

// CompareVersions follows the rules of Debian, which also fit RPM and the numbers of Windows programs: an epoch, the
// version, and after the last hyphen the revision of the package.
func CompareVersions(a, b string) int {
	cut := func(v string) (before, version, revision string) {
		// "1:2.0" has epoch 1, which outranks any version without one.
		before = epoch.FindString(v)
		version = v[len(before):]
		if at := strings.LastIndexByte(version, '-'); at >= 0 {
			version, revision = version[:at], version[at+1:]
		}
		return strings.TrimSuffix(before, ":"), version, revision
	}
	ea, va, ra := cut(a)
	eb, vb, rb := cut(b)
	if dotted.MatchString(va) && dotted.MatchString(vb) { // 130.0 is 130.0.0.0
		va, vb = zeros.ReplaceAllString(va, ""), zeros.ReplaceAllString(vb, "")
	}
	return cmp.Or(compareNumbers(ea, eb), compareParts(va, vb), compareParts(ra, rb))
}

func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareParts compares text and numbers in turn.
func compareParts(a, b string) int {
	take := func(text string, digits bool) (part, rest string) {
		at := strings.IndexFunc(text, func(c rune) bool { return (c >= '0' && c <= '9') != digits })
		if at < 0 {
			at = len(text)
		}
		return text[:at], text[at:]
	}
	// A tilde comes before everything, even the end. Letters come before other characters.
	order := func(text string, i int) int {
		switch {
		case i >= len(text):
			return 0
		case text[i] == '~':
			return -1
		case text[i] >= 'A' && text[i] <= 'Z' || text[i] >= 'a' && text[i] <= 'z':
			return int(text[i])
		}
		return int(text[i]) + 256
	}
	for a != "" || b != "" {
		var x, y string
		x, a = take(a, false)
		y, b = take(b, false)
		for i := range max(len(x), len(y)) {
			if n := cmp.Compare(order(x, i), order(y, i)); n != 0 {
				return n
			}
		}
		x, a = take(a, true)
		y, b = take(b, true)
		if n := compareNumbers(x, y); n != 0 {
			return n
		}
	}
	return 0
}
