package triage

import "strings"

// AboveLimits is asked about a fix that was recorded long ago, when nothing proves it any more: whether all that is there of
// the programs from which its finding can have come is at or above every limit that is said about the CVE, and is none of the
// versions with which it was reported. That such a list was cut, or that Wazuh has reported the CVE for another version that no
// limit explains, makes the limit doubtful and is enough to keep a finding open that waits. It is no reason to take a fix back.
func (p *Pending) AboveLimits(now *Inventory, lists map[string]map[string][]string) bool {
	n, id := now.Host(p.Host), AgentID(p.Host)
	if n < 0 || lists[id] == nil {
		return false
	}
	os, names := now.Hosts[n].OS, map[string]bool{}
	for i := range p.Programs {
		if x := &p.Programs[i]; x.System || x.Name == unknownPackage || IsKernel(x.Name) || kernelOfRedHat.MatchString(x.Name) {
			return false // more than the version decides about these
		}
		names[p.Programs[i].Name] = true
	}
	family, order, windows := OSFamily(os), OrderOf(os), strings.Contains(strings.ToLower(os), "windows")
	list := onlyPrograms(now.oneSpelling(map[string]map[string][]string{id: lists[id]}, names)[id])
	open := now.words(p.CVE)
	seen := false
	for i := range p.Programs {
		x := &p.Programs[i]
		about := p.said(x, open, family, nil)
		there := p.successors(x, list, about, windows)
		for _, v := range list[x.Name] {
			there = append(there, Present{x.Name, v})
		}
		for _, is := range there {
			if len(about.texts) == 0 || order.among(about.before, is.Version) || order.among(about.today, is.Version) {
				return false
			}
			for _, text := range about.texts {
				if FixedIn(text) == nil || stateWhen(is.Name, is.Version, []string{text}, true, order) != fixed {
					return false
				}
			}
			seen = true
		}
	}
	return seen
}
