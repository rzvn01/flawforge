// Package support knows until when the makers repair systems and programs. The dates are in dates.json, each with the page
// of the maker that it comes from and the day on which somebody read it there. They are for information: no finding, no
// deadline and no figure depends on them.
//
// A rule fits a name exactly or not at all, and nothing is said about what no rule fits. That is why some things that people
// know are missing: PHP and nginx have no usual name among the programs of Windows, and for Java it depends on who made it.
package support

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed dates.json
var dates []byte

// Entry is a row of dates.json. In the texts, {v} stands for each of the versions in Ends.
type Entry struct {
	Name    string            `json:"name"`
	Match   string            `json:"match"`             // the name, as an expression; upper and lower case are the same
	Starts  []string          `json:"starts,omitempty"`  // of a program: how the names begin that Match fits
	Not     string            `json:"not,omitempty"`     // names that Match fits too, and that mean something else
	Version string            `json:"version,omitempty"` // of a program: it has to fit too
	Ends    map[string]string `json:"ends,omitempty"`    // the last day by version
	Depends string            `json:"depends,omitempty"` // why no day can be named, for a name that no other row fits
	Page    string            `json:"page"`
	Read    string            `json:"read"`
}

// Product is one version of a system or program.
type Product struct {
	Name, Ends, Page string
	Depends          string // why Ends is empty
	match, not       *regexp.Regexp
	version          *regexp.Regexp
}

type list struct{ systems, depends, programs []*Product }

// Entries are all rows, for the test that looks at their age.
func Entries() (systems, depends, programs []Entry) {
	var all struct{ Systems, Depends, Programs []Entry }
	if err := json.Unmarshal(dates, &all); err != nil {
		panic(err) // the file is part of the program
	}
	return all.Systems, all.Depends, all.Programs
}

var known = sync.OnceValue(func() (out list) {
	systems, depends, programs := Entries()
	for i := range depends {
		depends[i].Ends = map[string]string{"": ""}
	}
	return list{products(systems), products(depends), products(programs)}
})

func products(rows []Entry) (out []*Product) {
	for _, e := range rows {
		for v, ends := range e.Ends {
			rule := func(text string) *regexp.Regexp {
				if text == "" {
					return nil
				}
				return regexp.MustCompile("(?i)" + strings.ReplaceAll(text, "{v}", regexp.QuoteMeta(v)))
			}
			out = append(out, &Product{Name: strings.ReplaceAll(e.Name, "{v}", v), Ends: ends, Page: e.Page, Depends: e.Depends, match: rule(e.Match), not: rule(e.Not), version: rule(e.Version)})
		}
	}
	return out
}

func (p *Product) fits(name string) bool {
	return p.match.MatchString(name) && (p.not == nil || !p.not.MatchString(name))
}

// only returns the one that fits. With several, nobody knows.
func only(all []*Product, name string) (found *Product) {
	for _, p := range all {
		if p.fits(name) {
			if found != nil {
				return nil
			}
			found = p
		}
	}
	return found
}

// System finds an operating system by the text that a scanner has for it, or nil. A scanner that only guesses can name
// several.
func System(os string) *Product {
	if low := strings.ToLower(os); strings.Count(low, "windows") > 1 || strings.Count(low, "linux kernel") > 1 {
		return nil
	}
	os = strings.TrimSpace(os)
	if slices.ContainsFunc(known().systems, func(p *Product) bool { return p.fits(os) }) {
		return only(known().systems, os)
	}
	return only(known().depends, os)
}

// Program finds a program of Windows by its name and all versions of it that are known to be installed, or nil. On Linux
// nobody can tell the package of a distribution, which is repaired for longer, from one of the maker.
func Program(name string, versions []string) *Product {
	var fits []*Product
	for _, p := range known().programs {
		if !p.fits(name) {
			continue
		}
		if p.version != nil && (len(versions) == 0 || slices.ContainsFunc(versions, func(v string) bool { return !p.version.MatchString(v) })) {
			continue
		}
		fits = append(fits, p)
	}
	if len(fits) != 1 {
		return nil
	}
	return fits[0]
}

// Starts is how the names of all programs with a date begin, so that a list of programs can be asked for them. Not every name
// that begins like this has a date, see Named.
var Starts = sync.OnceValue(func() (out []string) {
	_, _, programs := Entries()
	for _, e := range programs {
		out = append(out, e.Starts...)
	}
	slices.Sort(out)
	return slices.Compact(out)
})

// Named tells whether some version of a program has this name, so that the versions are worth a look.
func Named(name string) bool {
	return slices.ContainsFunc(known().programs, func(p *Product) bool { return p.match.MatchString(name) })
}

// Months adds months to a day: the last day until which something ends soon.
func Months(day string, n int) string {
	t, err := time.Parse(time.DateOnly, day)
	if err != nil {
		return day
	}
	return t.AddDate(0, n, 0).Format(time.DateOnly)
}
