package assets

import (
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Two hosts are joined by a name or an address only when nothing else that is known contradicts. Otherwise the decisions
// about one machine would count for another one, and nobody would have looked at its findings. They stay beside each
// other, and a person says whether they are the same.

// Why two that have something in common can be two machines all the same.
const (
	OtherAddress = "address" // the short name is the same, a domain is missing, and the addresses differ
	OtherName    = "name"    // the address is the same, and the names differ
)

// Double is a host of reports that may be the same machine as another host.
type Double struct {
	Assets []string `json:"assets" about:"The reports about it, by ID."`
	Host   string   `json:"host" about:"The host of these reports."`
	Name   string   `json:"name"`
	Other  string   `json:"other" about:"The host that may be the same."`
	// What both are called and where they are.
	OtherName string   `json:"otherName"`
	Here      []string `json:"here" about:"The names or addresses of the one."`
	There     []string `json:"there" about:"Those of the other one."`
	Joined    bool     `json:"joined" about:"They are one host here, since an earlier version."`
	Why       string   `json:"why" enum:"address name" about:"What contradicts: the addresses or the names."`
}

// otherDomain tells whether both have the same name in two domains: web.dev.example is not web.prod.example. A name
// without a domain can be either, so it says nothing, also beside one that has a domain.
func (p *spot) otherDomain(o *spot) (other bool) {
	for _, x := range p.names {
		for _, y := range o.names {
			switch {
			case bare(x) || bare(y):
			case full(x) == full(y):
				return false
			default:
				other = other || short(x) == short(y)
			}
		}
	}
	return other
}

// against tells what contradicts that two are the same host, or nothing. An address that is not known contradicts nothing,
// and neither does another address when both have the same name with its domain: many hosts change theirs.
func (p *spot) against(o *spot) string {
	name, whole, named := false, false, [2]bool{}
	for _, x := range p.names {
		named[0] = named[0] || short(x) != ""
		for _, y := range o.names {
			name = name || short(x) != "" && short(x) == short(y)
			whole = whole || !bare(x) && full(x) == full(y)
		}
	}
	named[1] = slices.ContainsFunc(o.names, func(y string) bool { return short(y) != "" })
	at := slices.ContainsFunc(p.addresses, func(x string) bool { return slices.Contains(o.addresses, x) })
	switch {
	case whole:
		return ""
	case p.otherDomain(o):
		return OtherName
	case name && !at && len(p.addresses) > 0 && len(o.addresses) > 0:
		return OtherAddress
	case !name && named[0] && named[1]:
		return OtherName
	}
	return ""
}

// said is what contradicts, for people.
func (p *spot) said(why string) []string {
	list := p.names
	if why == OtherAddress {
		list = p.addresses
	}
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

// others is what is known of the host of a report without this one: from Wazuh, and from the reports that were there
// before. It is nil when there is nothing.
func (a *Asset) others(list []*Asset, wazuh *triage.Inventory) (out *spot) {
	if wazuh != nil {
		if n := wazuh.Host(a.Host); n >= 0 {
			out = wazuhSpot(&wazuh.Hosts[n])
		}
	}
	for _, b := range list {
		if b.ID == a.ID {
			break
		}
		one := spots(nil, []*Asset{b})
		if len(one) == 0 {
			continue
		}
		if out == nil {
			out = one[0]
			continue
		}
		out.names, out.addresses = append(out.names, one[0].names...), append(out.addresses, one[0].addresses...)
	}
	return out
}

// agrees tells whether a report was joined with others and nothing contradicts. That is noted, so that an address that
// changes later is no contradiction.
func (a *Asset) agrees(list []*Asset, wazuh *triage.Inventory) bool {
	if a.Agreed || a.Kind != Host {
		return a.Agreed
	}
	o := a.others(list, wazuh)
	return o != nil && spots(nil, []*Asset{a})[0].against(o) == ""
}

// mostAlike is how many can have a name or an address in common before nobody asks which of them are the same.
const mostAlike = 50

// Doubles lists the hosts that a person has to look at: those that are not joined because something contradicts, and those
// that an earlier version has joined all the same. Nothing takes these apart by itself, because decisions belong to them.
func (s *Set) Doubles(wazuh *triage.Inventory) (out []Double) {
	of := map[string][]*Asset{}
	for _, a := range s.all {
		if a.Kind == Host {
			of[a.Host] = append(of[a.Host], a)
		}
	}
	if len(of) == 0 {
		return nil
	}
	all, alike := spots(wazuh, s.all), map[string][]int{}
	for i, p := range all {
		for _, key := range p.keys() {
			if list := alike[key]; len(list) == 0 || list[len(list)-1] != i {
				alike[key] = append(list, i)
			}
		}
	}
	done := map[[2]string]bool{}
	for i, p := range all {
		list := of[p.id]
		if len(list) == 0 {
			continue
		}
		for _, a := range list {
			if a.Agreed || a.Alone {
				continue
			}
			if o := a.others(list, wazuh); o != nil {
				one := spots(nil, []*Asset{a})[0]
				if why := one.against(o); why != "" {
					out = append(out, Double{Assets: []string{a.ID}, Host: p.id, Name: a.Name, Other: p.id, OtherName: firstOf(o), Here: one.said(why), There: o.said(why), Joined: true, Why: why})
				}
			}
		}
		own := *p
		if p.scanners[0] == triage.Wazuh {
			if !p.lost {
				continue
			}
			own.scanners = p.scanners[1:] // as in Meet
		}
		near, crowd := map[int]bool{}, false
		for _, key := range p.keys() {
			crowd = crowd || len(alike[key]) > mostAlike
			for _, k := range alike[key][:min(len(alike[key]), mostAlike)] {
				if k != i {
					near[k] = true
				}
			}
		}
		var others []*spot
		for k := range near {
			others = append(others, all[k])
		}
		if crowd || len(others) == 0 {
			continue
		}
		o, why := own.match(others)
		if o == nil || why == "" || done[[2]string{p.id, o.id}] {
			continue
		}
		done[[2]string{p.id, o.id}], done[[2]string{o.id, p.id}] = true, true
		if o.scanners[0] != triage.Wazuh && slices.Index(all, o) > i {
			p, o = o, p // the one that was there first keeps its page
		}
		x := Double{Host: p.id, Name: firstOf(p), Other: o.id, OtherName: firstOf(o), Here: p.said(why), There: o.said(why), Why: why}
		for _, a := range of[p.id] {
			x.Assets = append(x.Assets, a.ID)
		}
		out = append(out, x)
	}
	return out
}

func firstOf(p *spot) string {
	for _, list := range [][]string{p.names, p.addresses} {
		if len(list) > 0 {
			return list[0]
		}
	}
	return p.id
}
