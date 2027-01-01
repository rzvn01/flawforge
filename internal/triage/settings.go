package triage

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// TeamRule gives the hosts it matches a default owner. Match is a host group or a host name; * stands for any text.
type TeamRule struct {
	Match string `json:"match"`
	Team  string `json:"team"`
}

// DeadlineRule gives some hosts other days than the normal ones. It names them as a TeamRule does, or by their owner team.
type DeadlineRule struct {
	Match string        `json:"match,omitempty"`
	Team  string        `json:"team,omitempty"`
	Days  map[Level]int `json:"days"`
	KEV   int           `json:"kev"`
}

// DeadlineRuleOf returns the position of the first rule for a host of a team, counted from 1, or 0 when none is about it.
func DeadlineRuleOf(rules []DeadlineRule, h *Host, team string) int {
	for i := range rules {
		if r := &rules[i]; r.Team != "" && r.Team == team || r.Team == "" && applies(r.Match, h) {
			return i + 1
		}
	}
	return 0
}

// FactRule says something about the hosts it matches.
type FactRule struct {
	Match    string `json:"match"`
	Critical bool   `json:"critical"`
	Exposed  bool   `json:"exposed" about:"Reachable from the internet."`
	Control  string `json:"control"`
	Window   string `json:"window"`
}

// Facts is what is known about a host: whether it is business-critical or reachable from the internet, the compensating control in place, and when
// it can be patched.
type Facts struct {
	Critical bool
	Exposed  bool
	Control  string
	Window   string
}

func (f Facts) Empty() bool { return f == Facts{} }

// applies also knows the names and groups that scanners give a host, but not when Wazuh knows it: whoever hands in a
// report can write any name into it.
func applies(match string, h *Host) bool {
	if h.Also != nil && h.By&ByWazuh == 0 && (slices.ContainsFunc(h.Also.Names, func(name string) bool { return fits(match, name, "") }) ||
		slices.ContainsFunc(h.Also.Groups, func(group string) bool { return fits(match, "", group) })) {
		return true
	}
	return fits(match, h.Name, h.Group)
}

func fits(match, name, group string) bool {
	match, name = strings.ToLower(match), strings.ToLower(name)
	if !strings.Contains(match, "*") {
		return strings.ToLower(group) == match || name == match
	}
	parts := strings.Split(match, "*")
	rest, ok := strings.CutPrefix(name, parts[0])
	if !ok {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		_, after, found := strings.Cut(rest, part)
		if !found {
			return false
		}
		rest = after
	}
	return strings.HasSuffix(rest, parts[len(parts)-1])
}

// TeamOf returns the default owner of a host: the team of the first rule that matches.
func TeamOf(rules []TeamRule, h *Host) string {
	for _, r := range rules {
		if applies(r.Match, h) {
			return r.Team
		}
	}
	return ""
}

// FactsOf collects the facts of a host. Each comes from the first matching rule that states it, so a rule for one host
// can add to the rule of its group.
func FactsOf(rules []FactRule, h *Host) (f Facts) {
	for _, r := range rules {
		if !applies(r.Match, h) {
			continue
		}
		f.Critical, f.Exposed = f.Critical || r.Critical, f.Exposed || r.Exposed
		if f.Control == "" {
			f.Control = r.Control
		}
		if f.Window == "" {
			f.Window = r.Window
		}
	}
	return
}

var windowText = regexp.MustCompile(`(?i)^(?:(1st|2nd|3rd|4th|last) )?(sunday|monday|tuesday|wednesday|thursday|friday|saturday)$`)

// NextWindow returns the next day of a maintenance window, today included. A window is a date, every week ("Sunday")
// or once a month ("2nd Sunday", "last Friday"). The answer is empty when a date has passed.
func NextWindow(spec string, now time.Time) string {
	today := now.UTC().Truncate(24 * time.Hour)
	if d, err := time.Parse(time.DateOnly, spec); err == nil {
		if d.Before(today) {
			return ""
		}
		return spec
	}
	m := windowText.FindStringSubmatch(spec)
	if m == nil {
		return ""
	}
	nth := strings.ToLower(m[1])
	for i := range 63 {
		d := today.AddDate(0, 0, i)
		if !strings.EqualFold(d.Weekday().String(), m[2]) {
			continue
		}
		last := d.AddDate(0, 0, 7).Month() != d.Month()
		if nth == "" || nth == "last" && last || nth != "last" && (d.Day()+6)/7 == int(nth[0]-'0') {
			return d.Format(time.DateOnly)
		}
	}
	return ""
}

// SupportRule says what an administrator knows about the end of support of the systems of some hosts. Until a day, the
// maker repairs them for a contract, or they stay without support on purpose.
type SupportRule struct {
	Match  string `json:"match"`
	Until  string `json:"until"`
	Paid   bool   `json:"paid"`
	Reason string `json:"reason"`
}

// SupportOf returns the first rule that matches a host, or nil.
func SupportOf(rules []SupportRule, h *Host) *SupportRule {
	for i := range rules {
		if applies(rules[i].Match, h) {
			return &rules[i]
		}
	}
	return nil
}

// Fits tells whether a rule for owner teams or host facts is about a host.
func Fits(match string, h *Host) bool { return applies(match, h) }
