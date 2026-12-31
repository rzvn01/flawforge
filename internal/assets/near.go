package assets

import (
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// near finds hosts by their short name and address. A file can hold thousands of hosts, and to compare each of them
// with all others would take longer with the square of their number.
type near struct {
	base   *triage.Inventory
	hosts  map[string][]int    // of Wazuh, by position
	assets map[string][]string // of reports, by ID. One that was changed since can stand under its former name too
	known  []*Asset            // what is in assets, in the order of Change.now
}

// keys are what two spots of the same host have in common.
func (p *spot) keys() (out []string) {
	for _, name := range p.names {
		if name = short(name); name != "" {
			out = append(out, "name "+name)
		}
	}
	for _, at := range p.addresses {
		out = append(out, "at "+at)
	}
	return out
}

// nearby returns the spots that share a name or an address with this one. All others are nothing to match.
func (c *Change) nearby(p *spot, wazuh *triage.Inventory) []*spot {
	if c.near == nil || c.near.base != wazuh {
		c.near = &near{base: wazuh, hosts: map[string][]int{}, assets: map[string][]string{}}
		if wazuh != nil {
			for n := range wazuh.Hosts {
				for _, key := range wazuhSpot(&wazuh.Hosts[n]).keys() {
					c.near.hosts[key] = append(c.near.hosts[key], n)
				}
			}
		}
	}
	x := c.near
	for i, a := range c.now {
		if i < len(x.known) && x.known[i] == a {
			continue
		}
		for _, one := range spots(nil, []*Asset{a}) {
			for _, key := range one.keys() {
				if !slices.Contains(x.assets[key], a.ID) {
					x.assets[key] = append(x.assets[key], a.ID)
				}
			}
		}
		x.known = append(x.known[:min(i, len(x.known))], a)
	}
	ids, reported := map[string]bool{}, map[string]bool{}
	for _, key := range p.keys() {
		for _, n := range x.hosts[key] {
			ids[wazuh.Hosts[n].ID] = true
		}
		for _, id := range x.assets[key] {
			reported[id] = true
		}
	}
	if len(ids)+len(reported) == 0 {
		return nil
	}
	free := len(ids) > 0 // a scanner sees a host once, so one with a report of the same scanner is no match
	for _, a := range c.now {
		if reported[a.ID] {
			ids[a.Host] = true
			free = free || !slices.Contains(p.scanners, a.Scanner)
		}
	}
	if !free {
		return nil
	}
	return spotsOf(wazuh, c.now, ids)
}
