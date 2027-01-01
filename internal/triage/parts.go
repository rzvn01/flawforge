package triage

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Several Wazuh servers. Each one has an inventory of its own, which is all that its reads know and compare. Combine puts
// them together before anything is judged: what any of them reports is open, and what one of them does not see proves
// nothing as long as another one does. With the first server alone there are no parts, and nothing here does anything.
//
// The hosts of the first server keep the IDs that they always had. Those of the others begin with the key of their server,
// "1f2e3d4c.001@name", because the agents of two servers can have the same number.

// Part is what one server knows.
type Part struct {
	Key  string // empty for the first server
	Link string // the ID of its connection
	Name string
	Inv  *Inventory
	// Its hosts that an earlier server knows too, by their own ID, with the ID under which both are one host. It is
	// remembered, so that a new address does not make two hosts of one again.
	Twins map[string]string
}

const (
	keyLength = 8
	keyEnd    = '.'
)

// KeyOf makes the key of a further server from the ID of its connection.
func KeyOf(link string) string {
	sum := sha256.Sum256([]byte(link))
	return hex.EncodeToString(sum[:])[:keyLength]
}

// ServerOf returns the key of the server that a host ID or agent ID belongs to, empty for the first one.
func ServerOf(id string) string {
	if len(id) <= keyLength || id[keyLength] != keyEnd || strings.Trim(id[:keyLength], "0123456789abcdef") != "" {
		return ""
	}
	return id[:keyLength]
}

// OnServer is the ID of an agent or a host of a server among those of all servers.
func OnServer(key, id string) string {
	if key == "" {
		return id
	}
	return key + string(keyEnd) + id
}

// OwnID is the ID that the server itself uses.
func OwnID(id string) string {
	if key := ServerOf(id); key != "" {
		return id[len(key)+1:]
	}
	return id
}

// IsManager tells whether an agent ID is that of a Wazuh server itself.
func IsManager(agent string) bool { return OwnID(agent) == "000" }

// side is a host as one of several servers knows it.
type side struct {
	part *Part
	host *Host
}

// canon is the ID under which a host of a part is known among all.
func (p *Part) canon(own string) string { return cmp.Or(p.Twins[own], own) }

// Server returns what a server knows, or nil. An inventory without parts is that of the first one.
func (inv *Inventory) Server(key string) *Part {
	if inv == nil {
		return nil
	}
	for i := range inv.Parts {
		if inv.Parts[i].Key == key {
			return &inv.Parts[i]
		}
	}
	if inv.Parts == nil && key == "" {
		return &Part{Inv: inv}
	}
	return nil
}

// Hearing returns what one server knows, for judging its findings. What is said about a CVE counts wherever it is said:
// which versions have it, below which limit, and in which other packages it is. So the answer is the same as if all hosts
// were at one server. The hosts and the findings are still only its own.
func (inv *Inventory) Hearing(all *Inventory) *Inventory {
	if inv == nil || all == nil {
		return inv
	}
	out := *inv
	out.all = all
	return &out
}

// everybody is where the words about CVEs are looked up, see Hearing.
func (inv *Inventory) everybody() *Inventory {
	if inv.all != nil {
		return inv.all
	}
	return inv
}

// words returns what is said about a CVE.
func (inv *Inventory) words(cve string) []Condition {
	from := inv.everybody()
	if i := from.CVE(cve); i >= 0 {
		return from.CVEs[i].Conditions
	}
	return nil
}

// Vacant is what stands in the place of the first server when there is none.
func Vacant() *Inventory {
	inv, none := NewBuilder().Finish(time.Time{}), 0
	unnamed := none
	inv.Agents, inv.Unnamed = &none, &unnamed
	return inv
}

// IsVacant tells whether nothing was ever read for an inventory.
func (inv *Inventory) IsVacant() bool {
	return inv != nil && len(inv.Hosts) == 0 && inv.Updated.Unix() <= 0
}

// AllParts returns the parts, also when there is only the first one.
func (inv *Inventory) AllParts() []Part {
	switch {
	case inv == nil:
		return nil
	case inv.Parts == nil:
		return []Part{{Inv: inv}}
	}
	return inv.Parts
}

// FirstPart is what the first server knows.
func (inv *Inventory) FirstPart() *Inventory {
	if p := inv.Server(""); p != nil {
		return p.Inv
	}
	return nil
}

// sidesOf returns a host as each server knows it, with the kind and the scanners that it has here.
func (inv *Inventory) sidesOf(h *Host) (out []side) {
	if inv.Parts == nil {
		return nil
	}
	add := func(p *Part, own string) {
		if n := p.Inv.Host(own); n >= 0 {
			one := p.Inv.Hosts[n]
			one.Kind, one.By = h.Kind, h.By
			out = append(out, side{p, &one})
		}
	}
	if list := inv.twins[h.ID]; list != nil {
		for _, own := range list {
			if p := inv.Server(ServerOf(own)); p != nil {
				add(p, own)
			}
		}
		return out
	}
	if p := inv.Server(ServerOf(h.ID)); p != nil {
		add(p, h.ID)
	}
	return out
}

// Servers returns the keys of the servers that know a host.
func (inv *Inventory) Servers(h *Host) (keys []string) {
	if inv.Parts == nil || h.SeenBy()&ByWazuh == 0 {
		return nil
	}
	for _, s := range inv.sidesOf(h) {
		keys = append(keys, s.part.Key)
	}
	return keys
}

// AgentsOf returns the agent IDs under which the servers know an agent of this inventory.
func (inv *Inventory) AgentsOf(agent string) []string {
	if list := inv.twinAgents[agent]; list != nil {
		return list
	}
	return []string{agent}
}

// HostOf returns the ID in this inventory for a host as its server knows it.
func (inv *Inventory) HostOf(own string) string {
	if inv != nil && inv.Parts != nil {
		if p := inv.Server(ServerOf(own)); p != nil {
			return p.canon(own)
		}
	}
	return own
}

// OwnHosts returns the IDs under which the servers know a host.
func (inv *Inventory) OwnHosts(host string) []string {
	if list := inv.twins[host]; list != nil {
		return list
	}
	return []string{host}
}

// LivingIDs are those of OwnHosts under which the agent was not removed.
func (inv *Inventory) LivingIDs(h *Host) (ids []string) {
	all := inv.twins[h.ID]
	if all == nil {
		return []string{h.ID}
	}
	for _, own := range all {
		if p := inv.Server(ServerOf(own)); p != nil {
			if n := p.Inv.Host(own); n >= 0 && p.Inv.Hosts[n].Agent != nil && p.Inv.Hosts[n].Agent.Status == "removed" {
				continue
			}
		}
		ids = append(ids, own)
	}
	return ids
}

// OtherIDs returns the IDs of a host at the other servers that know it.
func (inv *Inventory) OtherIDs(host string) (out []string) {
	for _, own := range inv.twins[host] {
		if own != host {
			out = append(out, own)
		}
	}
	return out
}

// Combine makes one inventory of those of several servers. The first server comes first. With it alone, the result is what
// it knows, as it is. Nothing in the parts changes, but the twins of the result are worked out anew.
func Combine(parts []Part) *Inventory {
	if len(parts) == 0 {
		return nil
	}
	if len(parts) == 1 && parts[0].Key == "" {
		return parts[0].Inv
	}
	parts = slices.Clone(parts)
	first := parts[0].Inv
	out, records, agents, updated, unnamed := first, first.Records, first.Agents, first.Updated, first.Unnamed
	past, twins := slices.Clip(first.Past), map[string][]string{}
	for i := 1; i < len(parts); i++ {
		p := &parts[i]
		p.Twins = out.pair(p)
		view := *p.Inv
		view.Hosts, view.byID = slices.Clone(p.Inv.Hosts), make(map[string]int, len(p.Inv.Hosts))
		how := make([]How, len(view.Hosts))
		merged := map[string]Host{}
		for m := range view.Hosts {
			h := &view.Hosts[m]
			own := h.ID
			if id := p.Twins[own]; id != "" {
				if twins[id] == nil {
					twins[id] = []string{id}
				}
				twins[id] = append(twins[id], own)
				h.ID, how[m] = id, Grow
				merged[id] = oneHost(&out.Hosts[out.Host(id)], h)
			}
			view.byID[h.ID] = m
		}
		next, _ := Merge(out, &view, how, false)
		for id, h := range merged {
			n := next.Host(id)
			h.N = n
			next.Hosts[n] = h
		}
		out = next
		records += p.Inv.Records
		if agents != nil && p.Inv.Agents != nil {
			all := *agents + *p.Inv.Agents - len(p.Twins)
			agents = &all
		} else {
			agents = nil // nobody knows how many there are
		}
		if p.Inv.Updated.After(updated) {
			updated = p.Inv.Updated
		}
		if unnamed != nil && p.Inv.Unnamed != nil { // that one of the others is not known holds nobody up
			all := *unnamed + *p.Inv.Unnamed
			unnamed = &all
		}
		past = append(past, p.Inv.Past...)
	}
	if out == first { // no part has been added, which cannot be
		return out
	}
	out.Records, out.Agents, out.Updated, out.Unnamed, out.Past = records, agents, updated, unnamed, past
	out.Watch, out.Checks, out.Parts, out.twins = first.Watch, first.Checks, parts, twins
	if len(twins) > 0 {
		out.twinAgents = make(map[string][]string, len(twins))
		for id, list := range twins {
			for _, own := range list {
				out.twinAgents[AgentID(id)] = append(out.twinAgents[AgentID(id)], AgentID(own))
			}
		}
	}
	out.again() // a machine that has moved from one server to another keeps its first days
	return out
}

// With returns the parts with one of them replaced or added.
func (inv *Inventory) With(next Part) []Part {
	parts := slices.Clone(inv.AllParts())
	if i := slices.IndexFunc(parts, func(p Part) bool { return p.Key == next.Key }); i >= 0 {
		if next.Twins == nil {
			next.Twins = parts[i].Twins
		}
		parts[i] = next
		return parts
	}
	parts = append(parts, next)
	slices.SortFunc(parts, func(a, b Part) int { return strings.Compare(a.Key, b.Key) })
	return parts
}

// WithoutPart returns the parts without one of the further servers.
func (inv *Inventory) WithoutPart(key string) []Part {
	return slices.DeleteFunc(slices.Clone(inv.AllParts()), func(p Part) bool { return p.Key == key && key != "" })
}

// alive tells whether an agent reports for a machine, now or as soon as that is on.
func (a *Agent) alive() bool {
	return a != nil && a.Status != "removed" && a.Status != "never_connected" && a.Status != "pending"
}

// pair finds the hosts of a further server that are known already: the same machine has an agent at both. What it was once
// stays, until it has another name or one of the two is gone. A new pair needs the same name, which no other host may have,
// the same address and the same kind of system. When that is not certain, there are two hosts, and nothing is hidden.
func (inv *Inventory) pair(p *Part) map[string]string {
	out, taken := map[string]string{}, map[string]bool{}
	for _, own := range slices.Sorted(maps.Keys(p.Twins)) {
		id := p.Twins[own]
		m, n := p.Inv.Host(own), inv.Host(id)
		if m >= 0 && n >= 0 && !taken[id] && strings.EqualFold(p.Inv.Hosts[m].Name, inv.Hosts[n].Name) {
			out[own], taken[id] = id, true
		}
	}
	names := func(inv *Inventory) map[string]int {
		at := make(map[string]int, len(inv.Hosts))
		for n := range inv.Hosts {
			if h := &inv.Hosts[n]; h.Agent.alive() {
				name := strings.ToLower(h.Name)
				if _, twice := at[name]; twice {
					at[name] = -1
				} else {
					at[name] = n
				}
			}
		}
		return at
	}
	known, own := names(inv), names(p.Inv)
	for name, m := range own {
		n, ok := known[name]
		if !ok || n < 0 || m < 0 || IsManager(AgentID(p.Inv.Hosts[m].ID)) || IsManager(AgentID(inv.Hosts[n].ID)) {
			continue
		}
		a, b := &inv.Hosts[n], &p.Inv.Hosts[m]
		if out[b.ID] == "" && !taken[a.ID] && sameMachine(a, b) {
			out[b.ID], taken[a.ID] = a.ID, true
		}
	}
	return out
}

func sameMachine(a, b *Host) bool {
	x, err := netip.ParseAddr(a.Agent.IP)
	y, wrong := netip.ParseAddr(b.Agent.IP)
	if err != nil || wrong != nil || x.Unmap() != y.Unmap() || x.IsLoopback() || x.IsUnspecified() {
		return false
	}
	return systemName(a.OS) == systemName(b.OS)
}

// oneHost is one host from what two servers say about it. What the first one says is shown, but its agent there can be an
// earlier one.
func oneHost(a, b *Host) Host {
	out := *a
	rank := func(x *Agent) int {
		switch {
		case x == nil:
			return 0
		case x.Status == "active":
			return 3
		case x.alive():
			return 2
		}
		return 1
	}
	best, other := a.Agent, b.Agent
	if d := cmp.Compare(rank(b.Agent), rank(a.Agent)); d > 0 || d == 0 && b.Agent != nil && later(b.Agent.LastSeen, a.Agent.LastSeen) {
		best, other = b.Agent, a.Agent
	}
	if out.Agent = best; best != nil && best.Kernel == nil && other != nil && other.Kernel != nil {
		one := *best
		one.Kernel = other.Kernel
		out.Agent = &one
	}
	if out.OS == "Unknown" {
		out.OS = b.OS
	}
	if out.HeldSince == "" || b.HeldSince != "" && b.HeldSince < out.HeldSince {
		out.HeldSince = b.HeldSince
	}
	out.HadFindings, out.Kept = a.HadFindings || b.HadFindings, a.Kept || b.Kept
	return out
}

func later(a, b string) bool {
	x, ok := instant(a)
	y, known := instant(b)
	return ok && (!known || x.After(y))
}

// Renamed returns the hosts that go on under another ID: a machine was found to be known to another server, or the server
// that gave it its ID does not know it any more.
func Renamed(before, next *Inventory) map[string]string {
	out := map[string]string{}
	if before == nil || next == nil {
		return out
	}
	for i := range next.Parts {
		p := &next.Parts[i]
		old := before.Server(p.Key)
		if p.Key == "" || old == nil {
			continue
		}
		for n := range p.Inv.Hosts {
			own := p.Inv.Hosts[n].ID
			if was, is := old.canon(own), p.canon(own); was != is && old.Inv.Host(own) >= 0 && next.Host(was) < 0 {
				out[was] = is
			}
		}
	}
	return out
}

// Follow returns the inventory as it would have been with the IDs that the hosts have in the next one, so that nothing that
// a machine had is forgotten because it goes on under another ID. Renamed is what Renamed says.
func (inv *Inventory) Follow(next *Inventory, renamed map[string]string) *Inventory {
	if len(renamed) == 0 {
		return inv
	}
	parts := slices.Clone(inv.Parts)
	for i := range parts {
		if p := next.Server(parts[i].Key); p != nil && len(p.Twins) > 0 {
			twins := maps.Clone(p.Twins)
			maps.Copy(twins, parts[i].Twins)
			parts[i].Twins = twins
		}
	}
	out := *Combine(parts) // two hosts that are one in the next inventory are one here, too
	out.Hosts, out.byID = slices.Clone(out.Hosts), maps.Clone(out.byID)
	for old, id := range renamed {
		n, there := out.byID[old]
		if _, both := out.byID[id]; there && !both {
			delete(out.byID, old)
			out.Hosts[n].ID, out.byID[id] = id, n
		}
	}
	return &out
}

// Every finding that waits belongs to the server that reported it: its host is the one of that server, under the ID that it
// has there, and it is judged with the reads and the lists of that server alone. So what another server says about the same
// machine closes nothing, and what waits leaves together with its server. Only where it is shown, the servers come together.

// Shown returns the host of this inventory on which a finding that waits is shown, or nothing.
func (inv *Inventory) Shown(p *Pending) string {
	id := p.Host
	if inv.Parts != nil {
		part := inv.Server(ServerOf(id))
		if part == nil {
			return "" // its server was removed
		}
		if part.Inv.Host(id) >= 0 {
			id = part.canon(id)
		} else {
			id = cmp.Or(p.On, id)
		}
	}
	if inv.Host(id) < 0 {
		return ""
	}
	return id
}

// gathered has the findings that wait on the hosts where they are shown. One that waits for several servers is there once,
// with the packages of each, and owners has the hosts of these servers.
func (inv *Inventory) gathered(list []Pending) (out []Pending, owners map[[2]string][]string) {
	at := make(map[[2]string]int, len(list))
	owners = map[[2]string][]string{}
	for i := range list {
		p := list[i]
		if p.Host = inv.Shown(&p); p.Host == "" {
			continue
		}
		key := [2]string{p.CVE, p.Host}
		owners[key] = append(owners[key], list[i].Host)
		if p.On = ""; owners[key][0] != list[i].Host {
			k := at[key]
			p.Joined(&out[k])
			out[k] = p
			continue
		}
		at[key] = len(out)
		out = append(out, p)
	}
	return out, owners
}

// Owners returns the hosts of the servers that report a finding of a host here, or for which it waits.
func (inv *Inventory) Owners(cve, host string) []string {
	if inv.Parts == nil {
		return nil
	}
	out := slices.Clone(inv.kept.owners[[2]string{cve, host}])
	for _, own := range inv.OwnHosts(host) {
		if !slices.Contains(out, own) && inv.reports(cve, own) {
			out = append(out, own)
		}
	}
	return out
}

// reports tells whether a server reports a finding now, on a host with the ID that it has there.
func (inv *Inventory) reports(cve, own string) bool {
	p := inv.Server(ServerOf(own))
	if p == nil {
		return false
	}
	i, n := p.Inv.CVE(cve), p.Inv.Host(own)
	return i >= 0 && n >= 0 && p.Inv.Finding(i, n) >= 0
}

// Elsewhere returns what tells whether another server reports a finding on the machine of one of its hosts too, or whether it
// waits there for that one. Then it is still open, and neither fixed nor new.
func (inv *Inventory) Elsewhere(waiting []Pending) func(cve, own string) bool {
	_, owners := inv.gathered(waiting)
	return func(cve, own string) bool {
		host := inv.HostOf(own)
		return slices.ContainsFunc(inv.OwnHosts(host), func(id string) bool { return id != own && inv.reports(cve, id) }) ||
			slices.ContainsFunc(owners[[2]string{cve, host}], func(id string) bool { return id != own })
	}
}

// living tells whether a server still has the agent of a host.
func (inv *Inventory) living(own string) bool {
	p := inv.Server(ServerOf(own))
	if p == nil {
		return false
	}
	n := p.Inv.Host(own)
	if n < 0 {
		return false
	}
	h := &p.Inv.Hosts[n]
	return h.Agent == nil || h.Agent.Status != "removed" && h.Agent.Status != "never_connected"
}

// staying returns what tells whether a host is still judged at its server, as in left: one whose agent was removed goes with
// the last of its records.
func (inv *Inventory) staying() func(own string) bool {
	by := map[string]func(string) bool{}
	return func(own string) bool {
		key := ServerOf(own)
		if by[key] == nil {
			p := inv.Server(key)
			if p == nil {
				return false
			}
			by[key] = p.Inv.Has()
		}
		return by[key](own)
	}
}

// Left returns the findings of the agents that left a server with this read while their machine goes on with an agent of
// another one, and where that is. Nobody has seen a repair of what only the agent that left was reported with.
func (inv *Inventory) Left(before *Inventory, key string) (gone []Change, on map[string]string) {
	was, is := before.Server(key), inv.Server(key)
	if was == nil || is == nil {
		return nil, nil // a server that was removed takes its findings with it
	}
	on = map[string]string{}
	at, stays, stayed := make([]string, len(was.Inv.Hosts)), inv.staying(), before.staying()
	for n := range was.Inv.Hosts {
		own := was.Inv.Hosts[n].ID
		if stays(own) || !stayed(own) {
			continue
		}
		for _, other := range before.OwnHosts(was.canon(own)) {
			if other != own && inv.living(other) {
				at[n] = inv.HostOf(other)
				on[own] = at[n]
				break
			}
		}
	}
	if len(on) == 0 {
		return nil, nil
	}
	today, day := int(is.Inv.Updated.Unix()/86400), is.Inv.Updated.UTC().Format(time.DateOnly)
	for i := range was.Inv.CVEs {
		for p := was.Inv.First[i]; p < was.Inv.First[i+1]; p++ {
			n := was.Inv.On[p]
			if at[n] == "" {
				continue
			}
			h := &was.Inv.Hosts[n]
			gone = append(gone, Change{Day: day, CVE: was.Inv.CVEs[i].ID, Host: h.ID, Name: h.Name, Group: h.Group, Severity: int(was.Inv.Code[p] >> 7), Days: max(0, today-int(was.Inv.Seen[p]))})
		}
	}
	return gone, on
}

// Orphans are findings that wait although the agent that was reported with them has left its server. While the machine goes
// on with an agent of another server, they are open there. That one reported none of them, so its list, which can be old,
// proves nothing: a person decides, or a new agent of the same machine at the same server. When the other server reports the
// same packages itself, or did and they wait, this is the one that counts. Before is the inventory of all servers that this one follows.
func (inv *Inventory) Orphans(all []Pending, before *Inventory, now time.Time) (changed, dropped []Pending) {
	renamed := Renamed(before, inv)
	type key = [2]string // CVE and own host
	level := func(p *Pending) int { return max(p.Severity, int(p.Code>>7)) }
	waits, stays := map[key]*Pending{}, inv.staying()
	for i := range all {
		waits[key{all[i].CVE, all[i].Host}] = &all[i]
	}
	covers := func(p *Pending, severity int, packages []string) bool {
		return severity >= level(p) && len(p.Packages) > 0 && !slices.ContainsFunc(p.Packages, func(name string) bool { return !slices.Contains(packages, name) })
	}
	has := func(p *Pending, own string) bool {
		if there := waits[key{p.CVE, own}]; there != nil && covers(p, level(there), there.Packages) {
			return true
		}
		if !inv.reports(p.CVE, own) {
			return false
		}
		of := inv.Server(ServerOf(own)).Inv
		i := of.CVE(p.CVE)
		at := of.Finding(i, of.Host(own))
		return covers(p, int(of.Code[at]>>7), of.NamesAt(i, at))
	}
	for i := range all {
		p := all[i]
		if stays(p.Host) {
			if p.On != "" { // the agent is there again
				p.On = ""
				changed = append(changed, p)
			}
			continue
		}
		on := cmp.Or(p.On, before.HostOf(p.Host))
		if inv.Host(on) < 0 {
			on = renamed[on]
		}
		if on == "" || inv.Host(on) < 0 {
			continue // the machine is gone
		}
		next := ""
		others := slices.DeleteFunc(slices.Clone(inv.OwnHosts(on)), func(id string) bool { return id == p.Host || !inv.living(id) })
		if len(others) == 0 {
			continue
		}
		if slices.ContainsFunc(others, func(id string) bool { return has(&p, id) }) {
			dropped = append(dropped, p)
			continue
		}
		for _, id := range others {
			if ServerOf(id) == ServerOf(p.Host) {
				next = id
			}
		}
		if next != "" { // its new agent at the same server
			dropped = append(dropped, p)
			if p.Host, p.On, p.Since = next, "", now; waits[key{p.CVE, next}] != nil {
				p.Joined(waits[key{p.CVE, next}])
			}
			waits[key{p.CVE, next}] = &p
			changed = append(changed, p)
			continue
		}
		old := p
		if p.On = on; p.Kept.IsZero() {
			p.Kept = now
		}
		if now.Sub(p.Since) > orphanSince { // nobody asks about it, and what waits for a year is forgotten
			if p.Noted.IsZero() {
				p.Noted = p.Since
			}
			p.Since = now
		}
		if p.Why = WhyNoAgent; p.On != old.On || p.Why != old.Why || !p.Since.Equal(old.Since) || !p.Kept.Equal(old.Kept) {
			changed = append(changed, p)
		}
	}
	return changed, dropped
}

const orphanSince = 30 * 24 * time.Hour

// CarryWaiting gives what one server reports anew the first day of the same finding that waits for another one. It changes the
// part, which must not be in use yet. Before is the inventory of all servers.
func (p *Part) CarryWaiting(before *Inventory, waiting []Pending) {
	if before == nil || before.Parts == nil {
		return
	}
	own := map[string]string{}
	for n := range p.Inv.Hosts {
		id := p.Inv.Hosts[n].ID
		own[p.canon(id)] = id
	}
	cloned := false
	for i := range waiting {
		x := &waiting[i]
		if ServerOf(x.Host) == p.Key {
			continue // its own read has done that
		}
		k, n := p.Inv.CVE(x.CVE), p.Inv.Host(own[before.Shown(x)])
		if k < 0 || n < 0 {
			continue
		}
		if at := p.Inv.Finding(k, n); at >= 0 && x.First() < int(p.Inv.Seen[at]) {
			if !cloned {
				p.Inv.Seen, cloned = slices.Clone(p.Inv.Seen), true
			}
			p.Inv.Seen[at] = uint16(x.First())
		}
	}
}

// CarryFrom gives the findings of a new read of one server the days that they have among all servers. It changes the part,
// which must not be in use yet.
func (p *Part) CarryFrom(before *Inventory) {
	if before == nil || before.Parts == nil || len(p.Twins) == 0 && len(before.Past) == 0 {
		return
	}
	at, to, own := make([]uint32, len(before.Hosts)), make([]int, len(p.Inv.Hosts)), false
	for n := range p.Inv.Hosts {
		to[n] = before.Host(p.canon(p.Inv.Hosts[n].ID))
	}
	for i := range p.Inv.CVEs {
		old := before.CVE(p.Inv.CVEs[i].ID)
		if old < 0 {
			continue
		}
		before.mark(old, at)
		for q := p.Inv.First[i]; q < p.Inv.First[i+1]; q++ {
			if n := to[p.Inv.On[q]]; n >= 0 && at[n] > 0 && before.Seen[at[n]-1] < p.Inv.Seen[q] {
				if !own {
					p.Inv.Seen, own = slices.Clone(p.Inv.Seen), true
				}
				p.Inv.Seen[q] = before.Seen[at[n]-1]
			}
		}
		before.unmark(old, at)
	}
}

// oldest is the earlier of the times at which the servers read a host: only when each of them has looked again, something
// is gone.
func (inv *Inventory) oldest(h *Host) (at time.Time) {
	for i, s := range inv.sidesOf(h) {
		if t := s.part.Inv.ReadAt(s.host); i == 0 || t.Before(at) {
			at = t
		}
	}
	return at
}

func (inv *Inventory) anySide(h *Host, is func(*Inventory, *Host) bool) bool {
	return slices.ContainsFunc(inv.sidesOf(h), func(s side) bool { return is(s.part.Inv, s.host) })
}

// uncheckedOnAll is Unchecked for several servers. Each one knows its own systems. A host that another server checks is
// checked.
func (inv *Inventory) uncheckedOnAll() (out []UncheckedSystem) {
	by, checked := map[string]*UncheckedSystem{}, map[int]bool{}
	for i := range inv.Parts {
		p := &inv.Parts[i]
		without := map[int]bool{}
		list := p.Inv.Unchecked()
		for _, x := range list {
			for _, m := range x.Hosts {
				without[m] = true
			}
		}
		for m := range p.Inv.Hosts {
			if !without[m] {
				checked[inv.Host(p.canon(p.Inv.Hosts[m].ID))] = true
			}
		}
		for _, x := range list {
			if by[x.Name] == nil {
				by[x.Name] = &UncheckedSystem{Name: x.Name, Few: true}
			}
			all := by[x.Name]
			all.Few = all.Few && x.Few
			for _, m := range x.Hosts {
				if n := inv.Host(p.canon(p.Inv.Hosts[m].ID)); n >= 0 && !slices.Contains(all.Hosts, n) {
					all.Hosts = append(all.Hosts, n)
				}
			}
		}
	}
	for _, x := range by {
		x.Hosts = slices.DeleteFunc(x.Hosts, func(n int) bool { return checked[n] || inv.Hosts[n].SeenBy() != ByWazuh })
		if slices.Sort(x.Hosts); len(x.Hosts) > 0 {
			out = append(out, *x)
		}
	}
	return out
}

// Several tells whether more than one server is a part of the inventory, or one that is not the first.
func (inv *Inventory) Several() bool { return inv != nil && inv.Parts != nil }
