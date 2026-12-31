package triage

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// These stand in the list of an agent as if they were programs.
const (
	PartOfList = "\x00part"    // the list may be incomplete
	ListOf5    = "\x00wazuh5"  // it is one of Wazuh 5, see partly
	Several    = "\x00several" // its versions are the names of programs that a host can have several times, such as packages of Python
)

// sideBySide are packages of which several versions stay installed.
var sideBySide = regexp.MustCompile(`^(?:kernel(?:-.*)?|gpg-pubkey)$`)

// provenBy tells whether a list can show that a finding is gone. A part of a list proves an update of every package that
// it has, but not that something was removed, nor that an old version is not there beside the new one.
func (p *Pending) provenBy(list map[string][]string) bool {
	if partly(list) == "" {
		return true
	}
	return !slices.ContainsFunc(p.Programs, func(x Program) bool {
		return !x.System && (len(list[x.Name]) == 0 || besideOthers(x.Name, list))
	})
}

// partly tells why what is missing in a list proves nothing, or nothing when it does.
//
// Of Wazuh 5, nobody has shown yet that its lists have the same kinds of programs under the same names as those of Wazuh 4: a
// program that only one of them lists would look removed after an update of Wazuh. Neither does it say which kernel a
// host runs. So such a list is treated like a part, however long it has stayed as it is.
func partly(list map[string][]string) (why string) {
	if _, part := list[PartOfList]; part {
		return WhyPart
	}
	if _, five := list[ListOf5]; five {
		return WhyWazuh5
	}
	return ""
}

// besideOthers tells whether a host can have several versions of a program. A new one says nothing about the old one then: only
// that the old one is missing does, as with a program that was removed.
func besideOthers(name string, list map[string][]string) bool {
	return sideBySide.MatchString(name) || IsKernel(name) || slices.Contains(list[Several], name)
}

// onlyPrograms is a list without the marks.
func onlyPrograms(list map[string][]string) map[string][]string {
	if _, several := list[Several]; !several && partly(list) == "" {
		return list
	}
	list = maps.Clone(list)
	delete(list, PartOfList)
	delete(list, ListOf5)
	delete(list, Several)
	return list
}

// Removed returns the programs of a proof that are not there any more.
func (p *Proof) Removed() (names []string) {
	if p == nil {
		return nil
	}
	for _, s := range p.Seen {
		if s.Now == "" {
			names = append(names, s.Name)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// AwayFor is how long a program has to be missing before that counts as a removal. While a host is updated or scanned
// anew, programs can be missing in its list for one look. Only tests change it.
var AwayFor = 24 * time.Hour

// Missed notes a look at a list in which programs of the finding are missing, and tells for how long that has been watched.
// When another one goes, it begins anew. Of the time between two looks, at most half of AwayFor counts: nobody knows what was in between.
func (p *Pending) Missed(names []string, now time.Time) time.Duration {
	at, before := now.Unix(), linesOf(p.AwayOf)
	another := slices.ContainsFunc(names, func(name string) bool { return !slices.Contains(before, name) })
	slices.Sort(names)
	p.AwayOf = strings.Join(slices.Compact(names), "\n")
	switch {
	case p.Away == 0 || another || p.AwaySeen > at || p.Away > at: // the first look, or a clock was ahead
		p.Away = at
	default:
		p.Away = min(at, p.Away+max(0, at-p.AwaySeen-int64(AwayFor/2/time.Second)))
	}
	p.AwaySeen = at
	return time.Duration(at-p.Away) * time.Second
}

// scannedAfter is how long after the first look without a program its host has to be alive: with the default of an hour
// between two scans, the list is a new one then.
const scannedAfter = 2 * time.Hour

// Signs tells whether hosts were alive. What Wazuh knows about a host that is off stays as it was at its last scan.
type Signs struct {
	inv   *Inventory
	known bool
}

// SignsOf reads them. When the newest sign of all hosts is old, nobody writes them any more, and they say nothing.
func SignsOf(inv *Inventory, now time.Time) Signs {
	for n := range inv.Hosts {
		if a := inv.Hosts[n].Agent; a != nil && a.Status == "active" {
			if seen, ok := instant(a.LastSeen); ok && now.Sub(seen) < 3*time.Hour {
				return Signs{inv, true}
			}
		}
	}
	return Signs{inv, false}
}

// Removed notes a look at a list in which programs of the finding are missing, and tells whether they count as removed. A
// look counts only when the host was alive since the one before.
func (s Signs) Removed(p *Pending, names []string, now time.Time) bool {
	n := s.inv.Host(p.Host)
	if !s.known || n < 0 || s.inv.Hosts[n].Agent == nil || AwayFor == 0 {
		return p.Missed(names, now) >= AwayFor
	}
	a := s.inv.Hosts[n].Agent
	seen, ok := instant(a.LastSeen)
	if !ok || a.Status != "active" || seen.Unix() <= p.AwaySeen && p.AwaySeen <= now.Unix() {
		return false
	}
	return p.Missed(names, now) >= AwayFor && seen.Unix() >= p.Away+int64(min(scannedAfter, AwayFor)/time.Second)
}

// Had tells whether a finding was reported for a program in this very version.
func (p *Pending) Had(name, version string) bool {
	return version != "" && slices.ContainsFunc(p.Programs, func(x Program) bool {
		return x.Name == name && slices.Contains(linesOf(x.Versions), version)
	})
}
