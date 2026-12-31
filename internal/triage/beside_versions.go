package triage

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"
)

// A host can have a program twice, in a version with a flaw and in a newer one without it. When Wazuh loses the old one,
// the list shows the newer version alone, which looks like an update. So the daily look notes which programs with findings
// were there in several versions, and a finding of one of them that is only missing stays open until a person closes it.
// This only ever keeps a finding open.

// SideBySide is a program that was on a host in several versions.
type SideBySide struct {
	Name   string `json:"name"` // see sideName
	Copies []Copy `json:"copies"`
	N      int    `json:"n"`    // how many there were
	Seen   int64  `json:"seen"` // the last look that saw them side by side, in Unix seconds
	At     int64  `json:"at"`   // the last look that still knew something about them
}

// Copy is one of them.
type Copy struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Flawed  bool   `json:"flawed,omitempty"` // findings were reported for it
}

const (
	sideKept   = 8 * 7 * 24 * time.Hour // after they were seen last
	mostCopies = 10                     // of a program
	mostSides  = 50                     // programs of a host
	allSides   = 50_000                 // of all hosts
)

// sideName is what the copies of a program have in common, or nothing for a kernel: there the one that runs decides.
func sideName(windows bool, name string) string {
	switch {
	case windows:
		return Alike(name)
	case IsKernel(name) || sideBySide.MatchString(name):
		return ""
	case wholeVersion.MatchString(name):
		return WithoutNumbers(name)
	}
	return name
}

// versionsOf is what one look knows about a program on a host.
type versionsOf struct {
	reported, listed []Copy
}

func (f *Fitting) sideOf(n int, name string) string {
	windows, i := isWindows(f.inv.Hosts[n].OS), 0
	if windows {
		i = 1
	}
	out, ok := f.sides[i][name]
	if !ok {
		out = sideName(windows, name)
		f.sides[i][name] = out
	}
	return out
}

func (f *Fitting) reportedBeside(n int, x Version) {
	if side := f.sideOf(n, x.Name); side != "" {
		at := [2]string{x.Agent, side}
		g := f.groups[at]
		if g == nil {
			g = &versionsOf{}
			f.groups[at] = g
		}
		g.reported = append(g.reported, Copy{Name: x.Name, Version: x.Version})
	}
}

func (f *Fitting) installedBeside(n int, x Version, order Order) {
	if f.reported[x.Agent] == nil {
		return
	}
	g := f.groups[[2]string{x.Agent, f.sideOf(n, x.Name)}]
	if g == nil {
		return
	}
	windows := isWindows(f.inv.Hosts[n].OS)
	c := Copy{Name: x.Name, Version: x.Version}
	if slices.ContainsFunc(g.listed, func(o Copy) bool { return sameCopy(windows, o, c) }) {
		return
	}
	c.Flawed = slices.ContainsFunc(g.reported, func(o Copy) bool {
		return (o.Name == c.Name || windows && strings.EqualFold(o.Name, c.Name)) && order.same(o.Version, c.Version)
	})
	g.listed = append(g.listed, c)
}

func sameCopy(windows bool, a, b Copy) bool {
	return a.Version == b.Version && (a.Name == b.Name || windows && strings.EqualFold(a.Name, b.Name))
}

// beside joins what this look has seen with what was noted before.
func (f *Fitting) beside(before map[string][]SideBySide, now time.Time) map[string][]SideBySide {
	var seen, kept []struct {
		agent string
		SideBySide
	}
	add := func(to *[]struct {
		agent string
		SideBySide
	}, agent string, x SideBySide) {
		*to = append(*to, struct {
			agent string
			SideBySide
		}{agent, x})
	}
	done := map[[2]string]bool{}
	for at, g := range f.groups {
		if len(g.listed) < 2 || !slices.ContainsFunc(g.listed, func(c Copy) bool { return c.Flawed }) {
			continue
		}
		x := SideBySide{Name: at[1], N: len(g.listed), Seen: now.Unix(), At: now.Unix()}
		slices.SortFunc(g.listed, func(a, b Copy) int { return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version)) })
		// Those with findings first, so that the limit leaves out the others.
		slices.SortStableFunc(g.listed, func(a, b Copy) int {
			if a.Flawed == b.Flawed {
				return 0
			} else if a.Flawed {
				return -1
			}
			return 1
		})
		x.Copies = g.listed[:min(len(g.listed), mostCopies)]
		// What was there before and is missing now stays noted, with the number that there was.
		windows := isWindows(f.inv.Hosts[f.host[at[0]]].OS)
		for _, old := range before[at[0]] {
			if old.Name != at[1] {
				continue
			}
			for _, c := range old.Copies {
				if c.Flawed && len(x.Copies) < mostCopies && !slices.ContainsFunc(g.listed, func(o Copy) bool { return sameCopy(windows, o, c) }) {
					x.Copies, x.N = append(x.Copies, c), max(x.N, old.N)
				}
			}
		}
		done[at] = true
		add(&seen, at[0], x)
	}
	for agent, list := range before {
		for _, x := range list {
			if done[[2]string{agent, x.Name}] {
				continue
			}
			// As long as Wazuh reports one of them, the question is not over.
			if g := f.groups[[2]string{agent, x.Name}]; g != nil && slices.ContainsFunc(x.Copies, func(c Copy) bool {
				return c.Flawed && slices.ContainsFunc(g.reported, func(o Copy) bool { return o.Name == c.Name && o.Version == c.Version })
			}) {
				x.At = now.Unix()
			}
			if now.Unix()-x.At < int64(sideKept/time.Second) {
				add(&kept, agent, x)
			}
		}
	}
	// The newest first, when there are more than are kept.
	order := func(a, b struct {
		agent string
		SideBySide
	}) int {
		return cmp.Or(cmp.Compare(b.At, a.At), cmp.Compare(a.agent, b.agent), cmp.Compare(a.Name, b.Name))
	}
	slices.SortFunc(seen, order)
	slices.SortFunc(kept, order)
	out, total := map[string][]SideBySide{}, 0
	for _, x := range append(seen, kept...) {
		if total < allSides && len(out[x.agent]) < mostSides {
			out[x.agent], total = append(out[x.agent], x.SideBySide), total+1
		}
	}
	return out
}

// sideBySideOn returns what is noted about the host of a finding.
func (inv *Inventory) sideBySideOn(host string) []SideBySide {
	if inv == nil {
		return nil
	}
	if inv.Parts != nil {
		if p := inv.Server(ServerOf(host)); p != nil {
			return p.Inv.sideBySideOn(host)
		}
		return nil
	}
	if c := inv.Asked(); c != nil && c.Fit != nil {
		return c.Fit.Beside[AgentID(host)]
	}
	return nil
}

// onlyMissing tells whether a version that can have the flaw was beside another one on the host, is not in the list any
// more, and the list has fewer of them than there were. Then nothing shows that it was replaced. It returns that in words,
// and the names of what is missing.
func (p *Pending) onlyMissing(now *Inventory, list map[string][]string, h *heard) (said string, names []string) {
	noted := now.sideBySideOn(p.Host)
	if len(noted) == 0 || list == nil {
		return "", nil
	}
	n := now.Host(p.Host)
	if n < 0 {
		return "", nil
	}
	os := now.Hosts[n].OS
	windows, family, order, open := isWindows(os), OSFamily(os), OrderOf(os), now.words(p.CVE)
	list = onlyPrograms(list)
	for i := range p.Programs {
		program := &p.Programs[i]
		if program.System || program.Name == unknownPackage {
			continue
		}
		side := sideName(windows, program.Name)
		at := slices.IndexFunc(noted, func(x SideBySide) bool { return x.Name == side })
		if side == "" || at < 0 {
			continue
		}
		x := &noted[at]
		var there []Copy
		for _, name := range slices.Sorted(maps.Keys(list)) {
			if sideName(windows, name) != side {
				continue
			}
			for _, v := range list[name] {
				c := Copy{Name: name, Version: v}
				if !slices.ContainsFunc(there, func(o Copy) bool { return sameCopy(windows, o, c) }) {
					there = append(there, c)
				}
			}
		}
		if len(there) >= x.N {
			continue // as many as before: each can have been replaced
		}
		for _, c := range x.Copies {
			if !c.Flawed || slices.ContainsFunc(there, func(o Copy) bool { return sameCopy(windows, o, c) }) {
				continue
			}
			if a, _ := h.holds(p, program, Present{c.Name, c.Version}, h.said(p, program, open, family, order), order); a == fixed {
				continue
			}
			var others []string
			for _, o := range x.Copies {
				if !sameCopy(windows, o, c) && len(others) < 3 {
					others = append(others, o.Name+" "+o.Version)
				}
			}
			return c.Name + " " + c.Version + " was beside " + strings.Join(others, " and ") + " on this host until " +
				time.Unix(x.Seen, 0).UTC().Format(time.DateOnly) + ", and it is only missing now", []string{c.Name}
		}
	}
	return "", nil
}
