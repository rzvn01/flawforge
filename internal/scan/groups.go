package scan

import (
	"regexp"
	"strings"
)

// GroupRule puts hosts into a group by their name. Match is a name in any case; * stands for any text.
type GroupRule struct {
	Match string `json:"match"`
	Group string `json:"group"`
}

// Groups decides to which group a host belongs.
type Groups struct {
	named map[string]string
	rules []groupRule
}

type groupRule struct {
	name  *regexp.Regexp
	group string
}

// NewGroups takes the groups of single hosts by name, and rules for the others.
func NewGroups(named map[string]string, rules []GroupRule) *Groups {
	g := &Groups{named: named}
	for _, r := range rules {
		if r.Match != "" {
			pattern := strings.ReplaceAll(regexp.QuoteMeta(strings.ToLower(r.Match)), `\*`, `.*`)
			g.rules = append(g.rules, groupRule{regexp.MustCompile(`(?s)^` + pattern + `$`), r.Group})
		}
	}
	return g
}

var systems = []struct {
	name  *regexp.Regexp
	group string
}{
	{regexp.MustCompile(`windows`), "Windows"},
	{regexp.MustCompile(`mac ?os|darwin`), "macOS"},
	{regexp.MustCompile(`linux|ubuntu|debian|red hat|rhel|centos|rocky|alma|suse|fedora|oracle|amazon`), "Linux"},
}

// Of returns the group of a host: the one given to its name, then the first rule that matches, then its own group in
// the scanner if it has one, then the kind of operating system.
func (g *Groups) Of(name, os, own string) string {
	if group, ok := g.named[name]; ok {
		return group
	}
	lower := strings.ToLower(name)
	for _, r := range g.rules {
		if r.name.MatchString(lower) {
			return r.group
		}
	}
	if own != "" {
		return own
	}
	os = strings.ToLower(os)
	for _, s := range systems {
		if s.name.MatchString(os) {
			return s.group
		}
	}
	return "Other"
}
