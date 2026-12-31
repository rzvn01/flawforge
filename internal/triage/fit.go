package triage

import (
	"cmp"
	"hash/fnv"
	"maps"
	"slices"
	"time"
)

// What Wazuh reports on a host and the list of its programs can say different things for a long time. Findings stay on a
// version that is not installed any more, and a host has none for a version that has some on nearly all others. FlawForge
// only says so: it neither opens nor closes a finding because of it.

// Fit is what two looks in a row have found, a day apart: Wazuh is late by minutes or hours after every update.
type Fit struct {
	At   int64             `json:"at"`             // the last look, in Unix seconds
	Old  map[string]Misfit `json:"old,omitempty"`  // by agent: reported for a version that is not in the list
	None map[string]Misfit `json:"none,omitempty"` // by agent: nothing is reported for a version, although most others have something
	// By agent, the programs with findings that were there in several versions side by side. See beside.go.
	Beside map[string][]SideBySide `json:"beside,omitempty"`
}

// Misfit is about the programs of one host.
type Misfit struct {
	N       int      `json:"n,omitempty"` // how many programs both looks have found; without any, nothing is said
	Name    string   `json:"name,omitempty"`
	Version string   `json:"version,omitempty"`
	Now     string   `json:"now,omitempty"`  // the version that is installed
	With    int      `json:"with,omitempty"` // of so many other hosts with this system and version, so many have findings
	Of      int      `json:"of,omitempty"`
	Seen    []uint32 `json:"seen,omitempty"` // the programs of the last look, for the next one
}

const (
	// FitEvery is how often it is looked at.
	FitEvery = 24 * time.Hour
	// MostMisfits are remembered for a host. With more, the number says "at least".
	MostMisfits = 200
	// So many other hosts have to have findings for a version, and this share of all that have it.
	fitHosts          = 5
	fitPart, fitOfAll = 4, 5
)

// Version is a program in one version on the host of an agent.
type Version struct{ Agent, Name, Version string }

// Fitting puts together what is reported and what is installed. First everything that is reported is added, then what is installed.
type Fitting struct {
	inv      *Inventory
	host     map[string]int
	reported map[string]map[string][]string // by agent and name, the versions
	some     map[[3]string]bool             // system, name and version that have findings anywhere
	names    map[[2]string]bool             // agent and name of what is reported, that the list has
	versions map[[2]string][]string         // its versions there, a few of them
	here     map[Version]bool               // what is reported and installed
	all      map[[3]string][]string         // the agents that have it installed, for those of some
	groups   map[[2]string]*versionsOf      // by agent and sideName, of what is reported
	sides    [2]map[string]string           // sideName of each name, not Windows and Windows: thousands of hosts have the same
}

// NewFitting begins it for the hosts that Wazuh has in its hands.
func NewFitting(inv *Inventory) *Fitting {
	f := &Fitting{inv, map[string]int{}, map[string]map[string][]string{}, map[[3]string]bool{}, map[[2]string]bool{}, map[[2]string][]string{}, map[Version]bool{}, map[[3]string][]string{}, map[[2]string]*versionsOf{}, [2]map[string]string{{}, {}}}
	for n := range inv.Hosts {
		if h := &inv.Hosts[n]; h.scanned() {
			f.host[AgentID(h.ID)] = n
		}
	}
	return f
}

func (f *Fitting) key(n int, x Version) [3]string {
	return [3]string{SystemOf(f.inv.Hosts[n].OS), x.Name, x.Version}
}

// Reported adds a version with findings. Those about the system itself are in no list.
func (f *Fitting) Reported(x Version) {
	n, ok := f.host[x.Agent]
	if !ok || x.Name == "" || x.Version == "" || aboutSystem(x.Name, f.inv.Hosts[n].OS) {
		return
	}
	if f.reported[x.Agent] == nil {
		f.reported[x.Agent] = map[string][]string{}
	}
	f.reported[x.Agent][x.Name] = append(f.reported[x.Agent][x.Name], x.Version)
	f.some[f.key(n, x)] = true
	f.reportedBeside(n, x)
}

// Installed adds a version of a list. Only what somebody has findings for is kept.
func (f *Fitting) Installed(x Version) {
	n, ok := f.host[x.Agent]
	if !ok || x.Version == "" {
		return
	}
	order := OrderOf(f.inv.Hosts[n].OS)
	f.installedBeside(n, x, order)
	if versions := f.reported[x.Agent][x.Name]; versions != nil {
		at := [2]string{x.Agent, x.Name}
		if f.names[at] = true; len(f.versions[at]) < 5 {
			f.versions[at] = append(f.versions[at], x.Version)
		}
		for _, v := range versions {
			if order.same(v, x.Version) {
				f.here[Version{x.Agent, x.Name, v}] = true
			}
		}
	}
	if k := f.key(n, x); f.some[k] && k[0] != "Unknown" {
		f.all[k] = append(f.all[k], x.Agent)
	}
}

// Result compares it with the look before.
func (f *Fitting) Result(before *Fit, now time.Time) *Fit {
	out := &Fit{At: now.Unix(), Old: map[string]Misfit{}, None: map[string]Misfit{}}
	if before == nil {
		before = &Fit{}
	}
	// When no host has the reported version of a program in its list, Wazuh writes the versions in two ways.
	fits, not := map[string]bool{}, map[string]int{}
	for agent, names := range f.reported {
		for name, versions := range names {
			if !f.names[[2]string{agent, name}] {
				continue
			}
			if slices.ContainsFunc(versions, func(v string) bool { return f.here[Version{agent, name, v}] }) {
				fits[name] = true
			} else {
				not[name]++
			}
		}
	}
	for agent, names := range f.reported {
		var list []Misfit
		for _, name := range slices.Sorted(maps.Keys(names)) {
			at := [2]string{agent, name}
			if !f.names[at] || !fits[name] && not[name] >= fitHosts {
				continue // it is not in the list at all, which others look at, see ListWithout
			}
			for _, v := range names[name] {
				if !f.here[Version{agent, name, v}] {
					list = append(list, Misfit{Name: name, Version: v, Now: f.versions[at][0]})
				}
			}
		}
		put(out.Old, agent, list, before.Old[agent])
	}
	missing := map[string][]Misfit{}
	for k, agents := range f.all {
		slices.Sort(agents)
		agents = slices.Compact(agents)
		with := 0
		for _, agent := range agents {
			if f.reportedIn(agent, k[1], k[2]) {
				with++
			}
		}
		// The host itself is not one of the others.
		if of := len(agents) - 1; with >= fitHosts && with < len(agents) && with*fitOfAll >= of*fitPart {
			for _, agent := range agents {
				if !f.reportedIn(agent, k[1], k[2]) {
					missing[agent] = append(missing[agent], Misfit{Name: k[1], Version: k[2], With: with, Of: of})
				}
			}
		}
	}
	for agent, list := range missing {
		slices.SortFunc(list, func(a, b Misfit) int {
			return cmp.Or(b.With-a.With, cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
		})
		put(out.None, agent, list, before.None[agent])
	}
	out.Beside = f.beside(before.Beside, now)
	return out
}

func (f *Fitting) reportedIn(agent, name, version string) bool {
	order := OrderOf(f.inv.Hosts[f.host[agent]].OS)
	return order.among(f.reported[agent][name], version)
}

// put keeps what a look has found on a host, and says of it what the look before has found too.
func put(all map[string]Misfit, agent string, list []Misfit, before Misfit) {
	if len(list) == 0 {
		return
	}
	var out Misfit
	n, seen := 0, []uint32{}
	for _, x := range list[:min(len(list), MostMisfits)] {
		h := fnv.New32a()
		h.Write([]byte(x.Name + "\x00" + x.Version))
		seen = append(seen, h.Sum32())
		if slices.Contains(before.Seen, h.Sum32()) {
			if n++; n == 1 {
				out = x
			}
		}
	}
	out.N, out.Seen = n, seen
	all[agent] = out
}

// misfit returns what is known about a host. An old look says nothing about today.
func (inv *Inventory) misfit(h *Host, of func(*Fit) map[string]Misfit) Misfit {
	c := inv.Asked()
	if c == nil || c.Fit == nil || c.At-c.Fit.At > int64(answerLasts/time.Second) || !h.scanned() {
		return Misfit{}
	}
	m := of(c.Fit)[AgentID(h.ID)]
	if m.Seen = nil; m.N == 0 {
		return Misfit{}
	}
	return m
}

// ReportedOld returns a program whose findings are about a version that the host does not have any more. N is 0 without one.
func (inv *Inventory) ReportedOld(h *Host) Misfit {
	return inv.misfit(h, func(f *Fit) map[string]Misfit { return f.Old })
}

// NotJudged returns a program for which nothing is reported on a host although most others with its version have findings.
// N is 0 without one. What another scanner sees too is judged by that one.
func (inv *Inventory) NotJudged(h *Host) Misfit {
	if h.SeenBy() != ByWazuh {
		return Misfit{}
	}
	return inv.misfit(h, func(f *Fit) map[string]Misfit { return f.None })
}

func sameMisfit(a, b Misfit) bool {
	return a.N == b.N && a.Name == b.Name && a.Version == b.Version && a.Now == b.Now && a.With == b.With && a.Of == b.Of
}
