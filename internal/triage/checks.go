package triage

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Wazuh does not know every operating system. For one that it does not know, it reports the flaws of the programs only,
// and says so nowhere but in its debug log. The hosts then look cleaner than they are.

// Checks is what the scanner says about flaws of the systems themselves.
type Checks struct {
	Release int                `json:"release,omitempty"` // of Wazuh: 4 or 5; 0 when an earlier version stored this
	At      int64              `json:"at"`                // when it was asked, in Unix seconds
	Own     map[string]bool    `json:"own"`               // the agents with a finding of the system itself
	Listed  map[string]string  `json:"listed,omitempty"`  // the names of the agents with a list of programs, by ID; nil when that is not known
	Lost    map[string]string  `json:"lost,omitempty"`    // the agents whose list has lost a part, with a package that is missing, or NoPackages
	Absent  map[string]Without `json:"absent,omitempty"`  // the agents whose list is without a program that was reported there
	Found   map[string]bool    `json:"found,omitempty"`   // the agents with any finding; only without a Watch, which knows them
	Agents  int64              `json:"agents,omitempty"`  // the last read of the list of agents, 0 for never; only without a Watch, which knows it
	Known   map[string]int64   `json:"known,omitempty"`   // by system, when a host last had such a finding
	Silent  map[string]int64   `json:"silent,omitempty"`  // by system without any, since when
	Fit     *Fit               `json:"fit,omitempty"`     // what does not fit to the lists of programs; nil before the first look
	// The versions with findings of each host; nil before the first look.
	Affected *Affected `json:"affected,omitempty"`
	// The installed programs for which the end of support is known; nil before the first look, or without the lists of programs.
	Dated *Affected `json:"dated,omitempty"`
}

const (
	// One host, or a few, can have every update. That no host of a larger number has a flaw of its system is unlikely.
	fewestHosts = 5
	// A system without any finding may only be waiting for its first scan.
	firstScan = 24 * time.Hour
	// Hosts that get every update can be without findings between two months. For longer, the scanner has forgotten the system.
	stillKnown = 90 * 24 * time.Hour
	// An answer that is older says nothing about today.
	answerLasts = 7 * 24 * time.Hour
)

var build = regexp.MustCompile(`\s+\d+(\.\d+){2,}\S*$`)

// SystemOf is the name by which a scanner knows an operating system or not. The build of Windows says how old the
// updates are, so it does not count. Of macOS, Wazuh writes the release in two ways.
func SystemOf(os string) string {
	switch {
	case strings.Contains(os, "Windows"):
		return strings.TrimSpace(build.ReplaceAllString(os, ""))
	case strings.HasPrefix(os, "macOS"):
		return "macOS"
	}
	return OSFamily(os)
}

// UncheckedSystem is an operating system that the scanner does not seem to check.
type UncheckedSystem struct {
	Name  string
	Hosts []int
	// There are so few hosts that all of them can have every update. Then these are the ones with findings of programs.
	Few bool
}

// Asked returns what is known about the systems, or nil.
func (inv *Inventory) Asked() *Checks {
	if inv.Watch != nil {
		return inv.Watch.Checks
	}
	return inv.Checks
}

// KnowsSystems tells whether there is an answer about the systems that still counts.
func (inv *Inventory) KnowsSystems(now time.Time) bool {
	if inv.Parts != nil {
		return !slices.ContainsFunc(inv.Parts, func(p Part) bool { return !p.Inv.KnowsSystems(now) })
	}
	c := inv.Asked()
	return c != nil && now.Sub(time.Unix(c.At, 0)) < answerLasts
}

// found tells whether Wazuh has any record about an agent.
func (inv *Inventory) found(id string) bool {
	if inv.Watch != nil {
		r := inv.Watch.Agents[id]
		return r != nil && r.Look.N > 0
	}
	return inv.Checks != nil && inv.Checks.Found[id]
}

// scanned tells whether Wazuh has the host in its hands: its agent was there once, and is not removed.
func (h *Host) scanned() bool {
	return h.Kind == "" && h.SeenBy()&ByWazuh != 0 && !IsManager(AgentID(h.ID)) && (h.Agent == nil || h.Agent.Status != "removed" && h.Agent.Status != "never_connected" && h.Agent.Status != "pending")
}

// bySystem gives each system its hosts, those of unknown systems aside.
func (inv *Inventory) bySystem() map[string][]int {
	out := map[string][]int{}
	for n := range inv.Hosts {
		if h := &inv.Hosts[n]; h.scanned() {
			if name := SystemOf(h.OS); name != "Unknown" {
				out[name] = append(out[name], n)
			}
		}
	}
	return out
}

// Note brings the memory about the systems up to date after a new answer.
func (c *Checks) Note(old *Checks, inv *Inventory) {
	c.Known, c.Silent = map[string]int64{}, map[string]int64{}
	if old != nil {
		for name, at := range old.Known {
			if c.At-at < int64(stillKnown.Seconds()) {
				c.Known[name] = at
			}
		}
	}
	for name, hosts := range inv.bySystem() {
		if slices.ContainsFunc(hosts, func(n int) bool { return c.Own[AgentID(inv.Hosts[n].ID)] }) {
			c.Known[name] = c.At
		} else if c.Silent[name] = c.At; old != nil && old.Silent[name] > 0 {
			c.Silent[name] = min(old.Silent[name], c.At)
		}
	}
}

// Unchecked returns the systems that the scanner does not seem to check, the one with the most hosts first. Hosts that
// another scanner sees too are left out. Of a system with a few hosts it is only certain that nothing was reported.
func (inv *Inventory) Unchecked() (out []UncheckedSystem) {
	defer func() {
		slices.SortFunc(out, func(a, b UncheckedSystem) int {
			if len(a.Hosts) != len(b.Hosts) {
				return len(b.Hosts) - len(a.Hosts)
			}
			return strings.Compare(a.Name, b.Name)
		})
	}()
	if inv.Parts != nil {
		return inv.uncheckedOnAll()
	}
	c := inv.Asked()
	if c == nil {
		return nil
	}
	for name, hosts := range inv.bySystem() {
		since := c.Silent[name]
		if since == 0 || c.Known[name] > 0 {
			continue
		}
		programs, listed := 0, 0 // hosts with a finding of a program, and those that could have one
		for _, n := range hosts {
			id := AgentID(inv.Hosts[n].ID)
			if inv.found(id) {
				programs++
				listed++
			} else if c.Listed[id] != "" {
				listed++
			}
		}
		scannedLong := c.At-since >= int64(firstScan.Seconds())
		few := programs < fewestHosts && (listed < fewestHosts || !scannedLong)
		if few && (programs == 0 || !scannedLong) {
			continue
		}
		hosts = slices.DeleteFunc(hosts, func(n int) bool {
			return inv.Hosts[n].SeenBy() != ByWazuh || few && !inv.found(AgentID(inv.Hosts[n].ID))
		})
		if len(hosts) > 0 {
			out = append(out, UncheckedSystem{name, hosts, few})
		}
	}
	return out
}

// WithoutPrograms tells whether Wazuh has no list of the programs of a host, so that there is nothing it could check.
func (inv *Inventory) WithoutPrograms(h *Host) bool {
	if inv.Parts != nil { // one list is enough
		sides := inv.sidesOf(h)
		return len(sides) > 0 && !slices.ContainsFunc(sides, func(s side) bool { return !s.part.Inv.WithoutPrograms(s.host) })
	}
	c := inv.Asked()
	return c != nil && c.Listed != nil && h.scanned() && c.Listed[AgentID(h.ID)] == ""
}

// NoPackages says that no package of the system itself is left in a list: its package database cannot be read.
const NoPackages = "*"

// ListLost returns a package that every system needs and that is missing in the list of a host, so that the list has lost a
// part, or NoPackages. It is empty when nothing says so.
func (inv *Inventory) ListLost(h *Host) string {
	for _, s := range inv.sidesOf(h) {
		if lost := s.part.Inv.ListLost(s.host); lost != "" {
			return lost
		}
	}
	if inv.Parts != nil {
		return ""
	}
	c := inv.Asked()
	if c == nil || !h.scanned() {
		return ""
	}
	return c.Lost[AgentID(h.ID)]
}

// Without is a program that was reported on a host while the list of its programs did not have it.
type Without struct {
	Name  string `json:"name"`
	Until string `json:"until,omitempty"` // the day on which the list is believed again, or empty when only the program ends it
}

// ListWithout returns it for a host. The name is empty for all others.
func (inv *Inventory) ListWithout(h *Host) Without {
	for _, s := range inv.sidesOf(h) {
		if x := s.part.Inv.ListWithout(s.host); x.Name != "" {
			return x
		}
	}
	if inv.Parts != nil {
		return Without{}
	}
	c := inv.Asked()
	if c == nil || !h.scanned() {
		return Without{}
	}
	return c.Absent[AgentID(h.ID)]
}

// ListInPart tells whether the list of the programs of a host is surely not complete.
func (inv *Inventory) ListInPart(h *Host) bool {
	return inv.ListLost(h) != "" || inv.ListWithout(h).Name != ""
}

// ReportedPrograms returns the packages with findings of each agent, sorted. Those of the system itself are in no list.
func (inv *Inventory) ReportedPrograms() map[string][]string {
	found := make([]map[string]bool, len(inv.Hosts))
	for i := range inv.CVEs {
		for p := int(inv.First[i]); p < int(inv.First[i+1]); p++ {
			n := inv.On[p]
			for _, name := range inv.NamesAt(i, p) {
				if found[n][name] || aboutSystem(name, inv.Hosts[n].OS) {
					continue
				}
				if found[n] == nil {
					found[n] = map[string]bool{}
				}
				found[n][name] = true
			}
		}
	}
	out := map[string][]string{}
	for n, names := range found {
		if h := &inv.Hosts[n]; len(names) > 0 && h.HeldSince == "" { // what is held was found earlier
			out[AgentID(h.ID)] = slices.Sorted(maps.Keys(names))
		}
	}
	return out
}

// sameChecks tells whether both say the same about what is not checked.
func sameChecks(a, b *Inventory) bool {
	release := func(inv *Inventory) int {
		if c := inv.Asked(); c != nil {
			return c.Release
		}
		return 0
	}
	return release(a) == release(b) && slices.EqualFunc(a.Unchecked(), b.Unchecked(), func(x, y UncheckedSystem) bool {
		return x.Name == y.Name && x.Few == y.Few && slices.Equal(x.Hosts, y.Hosts)
	}) &&
		slices.EqualFunc(a.Hosts, b.Hosts, func(x, y Host) bool {
			return a.WithoutPrograms(&x) == b.WithoutPrograms(&y) && a.ListLost(&x) == b.ListLost(&y) && a.ListWithout(&x) == b.ListWithout(&y) &&
				sameMisfit(a.ReportedOld(&x), b.ReportedOld(&y)) && sameMisfit(a.NotJudged(&x), b.NotJudged(&y))
		}) &&
		sameAffected(a, b)
}
