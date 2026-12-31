package triage

import (
	"slices"
	"strings"
	"time"
)

// Past is a host that has left the scanner with its findings. A machine that is enrolled again gets another ID there, and
// all of its findings are new until somebody remembers that they are not.
type Past struct {
	Host  string `json:"host"` // its ID
	Name  string `json:"name"`
	Left  int    `json:"left"`  // the day, counted from 1970
	Count int    `json:"count"` // of its findings
	// Each finding with the day on which it was seen first. Empty when there are too many in all.
	CVEs []string `json:"cves,omitempty"`
	Days []uint16 `json:"days,omitempty"`
}

const (
	pastDays = 90
	mostPast = 500_000 // findings of all of them
)

// gone tells whether a host of prev is not in the scanner any more. Without the list of agents nobody knows.
func (next *Inventory) gone(at int) bool {
	return at < 0 || next.Hosts[at].Agent != nil && next.Hosts[at].Agent.Status == "removed"
}

// remember returns the hosts that left: those that prev remembers, and those that prev still had.
func remember(prev, next *Inventory, pending []Pending) (out []Past) {
	today := int(next.Updated.Unix() / 86400)
	known := map[string]int{}
	size := 0
	for _, p := range prev.Past {
		// A clock that was ahead must not keep one for longer.
		if p.Left = min(p.Left, today); today-p.Left <= pastDays && next.gone(find(next.byID, p.Host)) {
			known[p.Host] = len(out)
			out = append(out, p)
			size += len(p.CVEs)
		}
	}
	to, open := places(prev, next), prev.Reporting()
	// What waits for a proof is open too, also when the scanner has nothing about the host any more.
	for i := range pending {
		if n := prev.Host(pending[i].Host); n >= 0 {
			open[n] = true
		}
	}
	left := make([]int, len(prev.Hosts)) // position in out + 1
	some := false
	for n := range prev.Hosts {
		h := &prev.Hosts[n]
		if !open[n] || !next.gone(to[n]) {
			continue
		}
		at, ok := known[h.ID]
		if !ok {
			at = len(out)
			known[h.ID] = at
			out = append(out, Past{Host: h.ID, Name: h.Name, Left: today})
		}
		left[n], some = at+1, true
	}
	if !some {
		return out
	}
	// The records of an agent that was removed go one after the other, so there can be fewer than last time.
	had := map[int]map[string]int{}
	note := func(at int, cve string, day int) {
		p := &out[at]
		if had[at] == nil {
			had[at] = make(map[string]int, len(p.CVEs))
			for i, cve := range p.CVEs {
				had[at][cve] = i
			}
			p.CVEs, p.Days = slices.Clip(p.CVEs), slices.Clone(p.Days) // prev has them too
		}
		if i, ok := had[at][cve]; ok {
			p.Days[i] = min(p.Days[i], uint16(day))
		} else if size < mostPast {
			had[at][cve] = len(p.CVEs)
			p.CVEs, p.Days = append(p.CVEs, cve), append(p.Days, uint16(day))
			size++
		}
	}
	now := make([]int, len(out))
	for i := range prev.CVEs {
		for p := prev.First[i]; p < prev.First[i+1]; p++ {
			if at := left[prev.On[p]]; at > 0 {
				note(at-1, prev.CVEs[i].ID, int(prev.Seen[p]))
				now[at-1]++
			}
		}
	}
	for i := range pending {
		p := &pending[i]
		if n := prev.Host(p.Host); n >= 0 && left[n] > 0 {
			note(left[n]-1, p.CVE, p.First())
		}
	}
	for at := range out {
		out[at].Count = max(out[at].Count, now[at], len(out[at].CVEs))
	}
	return out
}

// Before returns the hosts that had the name of another one and left, by the number of that one. A name that several
// hosts have now tells nothing.
func (inv *Inventory) Before() map[int][]*Past {
	if len(inv.Past) == 0 {
		return nil
	}
	by := map[string][]*Past{}
	for i := range inv.Past {
		name := strings.ToLower(inv.Past[i].Name)
		by[name] = append(by[name], &inv.Past[i])
	}
	out, of := map[int][]*Past{}, map[string]int{}
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		name := strings.ToLower(h.Name)
		if by[name] == nil || h.Kind != "" || h.By != 0 && h.By&ByWazuh == 0 || inv.gone(n) {
			continue
		}
		if other, twice := of[name]; twice {
			delete(out, other)
			continue
		}
		of[name], out[n] = n, by[name]
	}
	return out
}

// again gives the findings of a host that was enrolled again the days that they had before. It returns how many moved.
func (inv *Inventory) again() (moved int) {
	own := false
	for n, list := range inv.Before() {
		for _, p := range list {
			for k, cve := range p.CVEs {
				i := inv.CVE(cve)
				if i < 0 {
					continue
				}
				if at := inv.Finding(i, n); at >= 0 && p.Days[k] < inv.Seen[at] {
					if !own { // the inventory in use can have the same list
						inv.Seen, own = slices.Clone(inv.Seen), true
					}
					inv.Seen[at] = p.Days[k]
					moved++
				}
			}
		}
	}
	return moved
}

// Day is when it left.
func (p *Past) Day() string { return time.Unix(int64(p.Left)*86400, 0).UTC().Format(time.DateOnly) }

func samePast(a, b Past) bool {
	return a.Host == b.Host && a.Count == b.Count && len(a.CVEs) == len(b.CVEs)
}
