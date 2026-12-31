package app

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/support"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Until when the makers repair the systems and programs of the hosts. This is information: no finding, no deadline and no
// other figure depends on it.

// Where something stands.
const (
	supportEnded   = "ended"   // nobody repairs it any more
	supportSoon    = "soon"    // that ends within the time of the setting
	supportOpen    = "depends" // on something that no scanner names
	supportPaid    = "paid"    // an administrator says that there is a contract
	supportStays   = "stays"   // an administrator says that it stays without support, and why; never while its vendor still repairs it
	supportUnknown = "unknown" // there is no date for this system, which does not mean that somebody repairs it
	supportLater   = "later"
)

var supportStates = []string{supportEnded, supportSoon, supportOpen, supportPaid, supportStays, supportUnknown, supportLater}

// Support is what is known about a system or program.
type Support struct {
	Name  string `json:"name"`
	Kind  string `json:"kind" about:"system or program"`
	Ends  string `json:"ends" about:"The last day of the support that comes without a contract. Empty when it depends on something or nobody knows it."`
	State string `json:"state" about:"ended, soon, depends, paid, stays (without support, on purpose), unknown (there is no date, which does not mean that it is supported) or later."`
	// What an administrator said about it.
	Paid    bool   `json:"paid,omitempty" about:"There is a contract for longer support, until the day in until."`
	Until   string `json:"until,omitempty" about:"The end of that contract, or of the time that it may stay without support."`
	Reason  string `json:"reason,omitempty"`
	Depends string `json:"depends,omitempty" about:"Why no day can be named, in a sentence."`
	Page    string `json:"page" about:"Where the maker says so. Empty when unknown."`
}

// SupportCount is the same for several hosts.
type SupportCount struct {
	Support
	Hosts int            `json:"hosts" about:"With images and apps."`
	Kinds map[string]int `json:"kinds"`
}

// support is what is known about each host: its system first, then its programs by name.
func (w *World) support() *supports {
	out, packages, systems := make([][]Support, len(w.Inv.Hosts)), make([]map[string]string, len(w.Inv.Hosts)), map[string]*support.Product{}
	today := isoDay(w.today())
	soon := support.Months(today, w.Settings.SupportMonths)
	state := func(ends string) string {
		switch {
		case ends < today:
			return supportEnded
		case ends <= soon && w.Settings.SupportMonths > 0:
			return supportSoon
		}
		return supportLater
	}
	for n := range w.Inv.Hosts {
		h := &w.Inv.Hosts[n]
		p, ok := systems[h.OS]
		if !ok {
			p = support.System(h.OS)
			systems[h.OS] = p
		}
		var s Support
		switch {
		case p == nil && kindOf(h) == "app":
			continue // it runs on a system that has a row of its own, or that nobody scans
		case p == nil:
			s = Support{Name: triage.OSFamily(h.OS), Kind: "system", State: supportUnknown}
		case p.Depends != "":
			s = Support{Name: p.Name, Kind: "system", State: supportOpen, Depends: p.Depends, Page: p.Page}
		default:
			s = Support{Name: p.Name, Kind: "system", Ends: p.Ends, State: state(p.Ends), Page: p.Page}
		}
		if r := triage.SupportOf(w.Settings.Support, h); r != nil && r.Until > s.Ends && (s.State != supportUnknown || r.Until >= today) {
			s.Paid, s.Until, s.Reason = r.Paid, r.Until, r.Reason
			switch now := state(r.Until); {
			case now == supportEnded: // the contract or the time is over too
			case r.Paid && now == supportSoon:
				s.State = supportSoon
			case r.Paid:
				s.State = supportPaid
			case s.State != supportLater && s.State != supportSoon: // until then somebody repairs it
				s.State = supportStays
			}
		}
		out[n] = append(out[n], s)
	}
	exact := make([]map[string][]string, len(w.Inv.Hosts))
	type program struct{ name, versions string }
	programs := map[program]*support.Product{}
	w.Inv.EachProgram(support.Named, func(host int, pkg string, versions []string) {
		key := program{pkg, strings.Join(versions, "\n")}
		p, ok := programs[key]
		if !ok {
			p = support.Program(pkg, versions)
			programs[key] = p
		}
		if p == nil {
			return
		}
		if packages[host] == nil {
			packages[host] = map[string]string{}
		}
		packages[host][pkg] = p.Name
		if len(versions) == 1 { // with several, nobody knows which one is there
			if v := versionOf(triage.ProgramVersion{Name: pkg, Version: versions[0]}); !slices.Contains(exact[host][p.Name], v) {
				if exact[host] == nil {
					exact[host] = map[string][]string{}
				}
				exact[host][p.Name] = append(exact[host][p.Name], v)
			}
		}
		if !slices.ContainsFunc(out[host], func(s Support) bool { return s.Name == p.Name }) {
			out[host] = append(out[host], Support{Name: p.Name, Kind: "program", Ends: p.Ends, State: state(p.Ends), Page: p.Page})
		}
	})
	for _, list := range out {
		slices.SortFunc(list, func(a, b Support) int {
			return cmp.Or(-strings.Compare(a.Kind, b.Kind), strings.Compare(a.Name, b.Name))
		})
	}
	return &supports{out, packages, exact}
}

// supportIn counts hosts by what is known, for a part of the fleet: what is over first, then what ends first.
func (w *World) supportIn(holds func(n int) bool) []SupportCount {
	at, out := map[Support]int{}, []SupportCount{}
	for n, list := range w.ends() {
		if !holds(n) {
			continue
		}
		for _, s := range list {
			if s.State == supportLater {
				continue
			}
			if s.State == supportUnknown {
				s.Name = "Systems without a known date" // one row for all
			}
			i, ok := at[s]
			if !ok {
				i = len(out)
				at[s] = i
				out = append(out, SupportCount{Support: s, Kinds: map[string]int{}})
			}
			out[i].Hosts++
			out[i].Kinds[kindOf(&w.Inv.Hosts[n])]++
		}
	}
	slices.SortFunc(out, func(a, b SupportCount) int {
		state := func(s string) int { return slices.Index(supportStates, s) }
		if c := state(a.State) - state(b.State); c != 0 {
			return c
		}
		if a.State == supportSoon {
			if c := strings.Compare(a.last(), b.last()); c != 0 {
				return c
			}
		}
		return cmp.Or(b.Hosts-a.Hosts, strings.Compare(a.Name, b.Name), strings.Compare(a.Until, b.Until), strings.Compare(a.Reason, b.Reason))
	})
	return out
}

// last is the day on which it is really over.
func (s *Support) last() string {
	if s.Paid {
		return max(s.Until, s.Ends)
	}
	return s.Ends
}

// before tells whether something is over earlier than the same on another host, or on the same day and nobody said what
// comes then.
func (s *Support) before(x *Support) bool {
	return cmp.Or(strings.Compare(s.last(), x.last()), strings.Compare(s.Until, x.Until)) < 0
}

// hasSupport tells whether something on a host is in a state, or this product. Both can be empty.
func (w *World) hasSupport(n int, state, product string) bool {
	return slices.ContainsFunc(w.ends()[n], func(s Support) bool {
		return (state == "" || s.State == state) && (product == "" || s.Name == product)
	})
}

// supportLine is all of it in one line for a message, empty when there is nothing to do. What stays on purpose is no news.
func (w *World) supportLine(team string) string {
	var ended, soon []string
	more := map[string]int{}
	for _, s := range w.supportIn(func(n int) bool { return team == allTeams || w.TeamOf(n) == team }) {
		if s.State == supportSoon && !s.Paid && s.Until != "" { // it stays after that
			continue
		}
		list, text := &ended, s.Name+" ("+kindsText(s.Kinds)+")"
		if s.State == supportSoon {
			d, _ := dayNumber(s.last())
			list, text = &soon, s.Name+" ("+longDay(d)+", "+kindsText(s.Kinds)+")"
		} else if s.State != supportEnded {
			continue
		}
		if len(*list) == 3 {
			more[s.State]++
			continue
		}
		*list = append(*list, text)
	}
	var out []string
	for _, x := range []struct {
		head, state string
		list        []string
	}{{"Support has ended", supportEnded, ended}, {"Support ends soon", supportSoon, soon}} {
		if len(x.list) > 0 {
			text := x.head + ": " + strings.Join(x.list, ", ")
			if n := more[x.state]; n > 0 {
				text += " and " + thousands(n) + " more"
			}
			out = append(out, text)
		}
	}
	return strings.Join(out, ". ")
}

// supportCell is what is known about a host in one cell of a table: "Windows 10 2025-10-14 (ended)". Its system is always
// there, so that nobody takes an empty cell for support.
func (w *World) supportCell(n int) string {
	var out []string
	for _, s := range w.ends()[n] {
		if s.State != supportLater || s.Kind == "system" {
			out = append(out, strings.TrimSpace(s.Name+" "+s.last())+" ("+s.State+")")
		}
	}
	return strings.Join(out, "; ")
}
