package triage

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// A record of a finding has the version of its program, but the inventory keeps the versions of all hosts together. So the
// versions with findings of each host are asked for apart. They only say what is installed: no finding depends on them.

// AffectedEvery is how often they are asked for.
const AffectedEvery = 6 * time.Hour

// Affected is some programs of each agent in their versions: those with findings, or those with a known end of support.
type Affected struct {
	At       int64              `json:"at"`       // in Unix seconds
	Programs []ProgramVersion   `json:"programs"` // each once: thousands of hosts have the same
	On       map[string][]int32 `json:"on"`       // by agent, which of them
}

// ProgramVersion is a program in one version.
type ProgramVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// AffectedBuilder puts it together.
type AffectedBuilder struct {
	out    Affected
	number map[ProgramVersion]int32
}

func NewAffected(now time.Time) *AffectedBuilder {
	return &AffectedBuilder{Affected{now.Unix(), []ProgramVersion{}, map[string][]int32{}}, map[ProgramVersion]int32{}}
}

// Add notes a version with findings on the host of an agent.
func (b *AffectedBuilder) Add(x Version) {
	if x.Agent == "" || x.Name == "" || x.Version == "" {
		return
	}
	p := ProgramVersion{x.Name, x.Version}
	n, ok := b.number[p]
	if !ok {
		n = int32(len(b.out.Programs))
		b.number[p], b.out.Programs = n, append(b.out.Programs, p)
	}
	if !slices.Contains(b.out.On[x.Agent], n) {
		b.out.On[x.Agent] = append(b.out.On[x.Agent], n)
	}
}

func (b *AffectedBuilder) Done() *Affected { return &b.out }

// Due tells whether it is time to ask again.
func (a *Affected) Due(now time.Time) bool {
	return a == nil || a.At > now.Unix() || now.Sub(time.Unix(a.At, 0)) >= AffectedEvery
}

// EachAffected calls do for each program with findings on a host, in each version that has them, as every scanner
// says it. The same one can come twice.
func (inv *Inventory) EachAffected(n int, do func(ProgramVersion)) {
	h := &inv.Hosts[n]
	for _, s := range inv.sheets[n] {
		for _, hit := range s.Hits {
			if f := &inv.flaws[hit.Flaw]; f.Pkg != "" && f.Installed != "" {
				do(ProgramVersion{f.Pkg, f.Installed})
			}
		}
	}
	inv.eachAsked(h, func(c *Checks) *Affected { return c.Affected }, do)
}

// EachDated calls do for each installed program with a known end of support, as the lists of programs have it. It tells
// whether there is a list that counts.
func (inv *Inventory) EachDated(n int, do func(ProgramVersion)) bool {
	return inv.eachAsked(&inv.Hosts[n], func(c *Checks) *Affected { return c.Dated }, do)
}

// eachAsked goes through what Wazuh has answered about a host, on each of its servers. An old answer says nothing about today.
func (inv *Inventory) eachAsked(h *Host, of func(*Checks) *Affected, do func(ProgramVersion)) (answered bool) {
	look := func(c *Checks, h *Host) {
		if c == nil || of(c) == nil || c.At-of(c).At > int64(answerLasts/time.Second) || !h.scanned() {
			return
		}
		answered = true
		a := of(c)
		for _, p := range a.On[AgentID(h.ID)] {
			do(a.Programs[p])
		}
	}
	if inv.Parts == nil {
		look(inv.Asked(), h)
		return
	}
	for _, s := range inv.sidesOf(h) {
		look(s.part.Inv.Asked(), s.host)
	}
	return
}

// AwaitsVersions tells whether Wazuh was not asked yet which versions with findings a host has.
func (inv *Inventory) AwaitsVersions(n int) bool {
	return inv.awaits(&inv.Hosts[n], func(c *Checks) *Affected { return c.Affected })
}

// AwaitsPrograms tells whether Wazuh was not asked yet for the programs of a host with a known end of support.
func (inv *Inventory) AwaitsPrograms(n int) bool {
	return inv.awaits(&inv.Hosts[n], func(c *Checks) *Affected { return c.Dated })
}

func (inv *Inventory) awaits(h *Host, of func(*Checks) *Affected) bool {
	open := func(c *Checks, h *Host) bool { return h.scanned() && (c == nil || of(c) == nil) }
	if inv.Parts == nil {
		return open(inv.Asked(), h)
	}
	return slices.ContainsFunc(inv.sidesOf(h), func(s side) bool { return open(s.part.Inv.Asked(), s.host) })
}

// sameAffected tells whether two inventories with the same hosts say the same about their versions.
func sameAffected(a, b *Inventory) bool {
	of := func(inv *Inventory, n int) (out []ProgramVersion) {
		inv.EachAffected(n, func(p ProgramVersion) { out = append(out, p) })
		// The two lists are kept apart by a name that no program has.
		if inv.EachDated(n, func(p ProgramVersion) { out = append(out, ProgramVersion{"\x00" + p.Name, p.Version}) }) {
			out = append(out, ProgramVersion{Name: "\x00"})
		}
		slices.SortFunc(out, func(a, b ProgramVersion) int {
			return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Version, b.Version))
		})
		return slices.Compact(out)
	}
	for n := range a.Hosts {
		if !slices.Equal(of(a, n), of(b, n)) {
			return false
		}
	}
	return true
}
