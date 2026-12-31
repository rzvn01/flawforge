package report

import (
	"fmt"
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func vulsIgnoring(patterns []string, cves string) string {
	return vulsFile(cves, `,"config":{"report":{"servers":{"web-01":{"ignorePkgsRegexp":[`+strings.Join(patterns, ",")+`]}}}}`)
}

// The work of a pattern is in its classes too: one with a few instructions can take a tenth of a second. A file has room for
// a few of these, whatever number of documents and patterns it has, and the report says that not all were used.
func TestVulsPatternsWithLargeClasses(t *testing.T) {
	for what, c := range map[string]struct {
		pattern string // with a number, so that each is another one
		most    int
	}{
		"classes of Unicode":                    {`^[%d` + strings.Repeat(`\pL`, 90) + `]$`, 2},
		"one that cannot be read":               {`^[%d` + strings.Repeat(`\pL`, 90) + `](`, 2},
		"others than these classes":             {`(?i)%d` + strings.Repeat(`\P{Lu}`, 45), 5},
		"long ranges, capitals or not":          {`(?i)[%d` + strings.Repeat(`B-\x{1e942}`, 24) + `]`, 0},
		"the same in letters":                   {`(?s:(?i:[%d` + strings.Repeat("B-\U0001e942", 40) + `]))`, 0},
		"one long range":                        {`(?i)%d[B-\x{1e942}]`, 5},
		"many instructions, as it always was":   {`(?:%d` + strings.Repeat(`a?`, 100) + `){900}`, 1},
		"many short ones, all documents, 300 B": {`%d` + strings.Repeat(`a`, 280), 1000},
	} {
		b := newBuilder()
		unused := 0
		for d := range 20 {
			i := &vulsIgnored{}
			for k := range 500 {
				i.patterns = append(i.patterns, fmt.Sprintf(c.pattern, 1000*d+k))
			}
			i.matcher(b)
			if i.unused {
				unused++
			}
		}
		if len(b.patterns) > c.most || unused < 18 {
			t.Errorf("%s: %d patterns were read, %d documents have some that were not used", what, len(b.patterns), unused)
		}
	}
	for _, large := range []string{`(?i)[` + strings.Repeat(`B-\\x{1e942}`, 24) + `]`, "^(perl" + strings.Repeat("|other", 60) + ")$"} { // work, and a length
		r := vulsRead(t, large, vulsIgnoring([]string{`"^bash$"`, `"` + large + `"`}, vulsCVE("CVE-2026-0001", vulsBash)+","+vulsCVE("CVE-2026-0002", `,"affectedPackages":[{"name":"perl"}]`)))
		if len(r.Findings) != 1 || r.Findings[0].Package != "perl" || !strings.Contains(r.Partial, "ignorePkgsRegexp") {
			t.Errorf("%q %+v", r.Partial, r.Findings)
		}
	}
}

// Thousands of documents with the same usual patterns read each of them once.
func TestVulsPatternsAreReadOnce(t *testing.T) {
	b, usual := newBuilder(), []string{"^linux-", `(?i)^python3?-.*`, `^lib(ssl|crypto)[0-9.]+$`, "("}
	for range 20_000 {
		i := &vulsIgnored{patterns: usual}
		if match := i.matcher(b); i.unused || !match("linux-image") || !match("Python3-pip") || match("bash") {
			t.Fatal("a usual pattern is not used")
		}
	}
	if len(b.patterns) != len(usual) || b.parts > 500 {
		t.Error(len(b.patterns), "patterns,", b.parts)
	}
}

// Usual patterns leave out what they say, as regexp itself does.
func TestVulsPatternsLeaveOutTheSame(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	pieces := []string{"^", "$", "lib", "linux-", "python3", ".*", "[a-z]+", `\d+`, `[0-9.]*`, "(ssl|crypto)", "(?i)", "image", "-dev", `\.`, "a{1,3}", "(", "ü", "[^-]", `\w`, "|", "bash"}
	names := []string{"bash", "libssl1.1", "libcrypto3", "linux-image-6.1.0", "Python3-pip", "python3", "lib-dev", "aaa", "müsli", "LIBSSL", "perl"}
	for n := range 400 {
		var patterns, cves []string
		var all []*regexp.Regexp
		for range 1 + random.Intn(4) {
			s := ""
			for range 1 + random.Intn(5) {
				s += pieces[random.Intn(len(pieces))]
			}
			patterns = append(patterns, `"`+strings.ReplaceAll(s, `\`, `\\`)+`"`)
			if one, err := regexp.Compile(s); err == nil {
				all = append(all, one)
			}
		}
		var want, got []string
		for i, name := range names {
			cves = append(cves, vulsCVE(fmt.Sprintf("CVE-2026-%04d", i), `,"affectedPackages":[{"name":"`+name+`"}]`))
			if !slices.ContainsFunc(all, func(r *regexp.Regexp) bool { return r.MatchString(name) }) {
				want = append(want, name)
			}
		}
		r := vulsRead(t, fmt.Sprint(n), vulsIgnoring(patterns, strings.Join(cves, ",")))
		for _, f := range r.Findings {
			got = append(got, f.Package)
		}
		if !slices.Equal(got, want) || r.Partial != "" {
			t.Fatalf("%v: got %v, want %v, %q", patterns, got, want, r.Partial)
		}
	}
}
