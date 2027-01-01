package app

import (
	"errors"
	"slices"
	"sync"

	"github.com/rzvn01/flawforge/internal/triage"
)

// HostsOf marks the hosts whose owner team is one of these. Hosts without a team are never among them.
func (w *World) HostsOf(teams []string) []bool {
	in := make([]bool, len(w.teams))
	for n, team := range w.teams {
		in[n] = team != "" && slices.Contains(teams, team)
	}
	return in
}

// Part is the world of somebody who sees only the hosts of some teams: every answer is as if there were no others. The part
// of the inventory comes from the one of this world and has the hosts that HostsOf marks.
//
// What is known about a host stays the same as in the whole: which decision counts for a finding, and whether Wazuh checks
// its system at all. Otherwise the same finding could be closed for one person and open for another one, or a host could
// look clean because the others that would show the gap are not there.
func (w *World) Part(teams []string, part *triage.Inventory, from *triage.Origin) (*World, error) {
	return w.PartWith(teams, part, from, nil)
}

// PartWith is Part with the team that was noted last for each host that was ever there, by ID. It says to whom a host
// belonged that is gone. Without it, nothing about such a host is taken to be about an own one.
func (w *World) PartWith(teams []string, part *triage.Inventory, from *triage.Origin, noted map[string]string) (*World, error) {
	if from.Broken {
		return nil, errors.New("the part of the inventory has not the findings of its hosts")
	}
	settings := *w.Settings
	settings.Owners = map[string]string{}
	for _, id := range teams {
		if name, ok := w.Settings.Owners[id]; ok {
			settings.Owners[id] = name
		}
	}
	// They name hosts, groups and teams of others, and their number is told on Overview. Here they are applied already.
	settings.HostOwners, settings.HostContext, settings.DeadlineRules = nil, nil, nil
	p := &World{Inv: part, KEV: w.KEV, Likely: w.Likely, Settings: &settings, Exploited: w.Exploited, Chance: w.Chance, Now: w.Now, StaleDays: w.StaleDays, ReportDays: w.ReportDays, FewPlans: true, again: map[int]*triage.Past{}, others: map[string]bool{},
		Guard: w.Guard, WindowsUpdates: w.WindowsUpdates, Servers: w.namelessServers(), WithoutWazuh: w.WithoutWazuh, Unreadable: min(w.Unreadable, 1)} // how many reports cannot be read says something about others
	p.rules = w.rules
	p.rules.Fixable = func(q int) bool { return !p.unfixable(q) }
	p.rules.Important, p.rules.Own = map[string]bool{}, map[string]*triage.Deadlines{}
	for n, whole := range from.Hosts {
		// The number of the rule stays behind: it says something about the rules for others.
		p.own = append(p.own, w.own[whole])
		if w.own[whole] != nil {
			p.rules.Own[part.Hosts[n].ID] = w.own[whole]
		}
		p.teams, p.facts = append(p.teams, w.teams[whole]), append(p.facts, w.facts[whole])
		if w.facts[whole].Critical {
			p.rules.Important[part.Hosts[n].ID] = true
		}
		// The name of a removed host is no proof that it was an own one.
		if past := w.again[whole]; past != nil && noted[past.Host] != "" && slices.Contains(teams, noted[past.Host]) {
			p.again[n] = past
		}
	}
	p.Events = triage.PartOf(w.Events, part, settings.Owners, w.Settings.TeamReaderNotes == "shown")
	stand := w.standIns(p, part, from)
	var err error
	if p.Sum, err = w.Sum.Part(w.Inv, part, from, p.Events, p.rules, stand); err != nil {
		return nil, err
	}
	p.repairs = &sync.Map{}
	p.apart = sync.OnceValue(func() map[int]*calling { return namedApart(part) })
	p.left = sync.OnceValue(func() []remedy { return remediesOf(part) })
	p.prepare()
	// A host that a decision names and that is gone is left out of the history of the part. That its fix is not confirmed
	// for it stays. One that was noted for another team is not the business of this one.
	p.gap = map[string]bool{}
	for _, e := range w.Events.All() {
		for _, id := range e.Hosts {
			if team := noted[id]; w.Inv.Host(id) < 0 && (team == "" || slices.Contains(teams, team)) {
				p.gap[e.ID] = true
			}
		}
	}
	holes, faint := make([]string, len(from.Hosts)), make([]string, len(from.Hosts))
	allHoles, allFaint := w.holes(), w.faint()
	for n, whole := range from.Hosts {
		holes[n], faint[n] = allHoles[whole], allFaint[whole]
	}
	p.holes, p.faint = func() []string { return holes }, func() []string { return faint }

	// All versions of an image have one history, and it belongs to the newest one.
	own := map[int]bool{}
	for _, whole := range from.Hosts {
		own[whole] = true
	}
	known := map[string]bool{}
	for n := range part.Hosts {
		h := &part.Hosts[n]
		if h.Image == nil || known[historyID(h)] {
			continue
		}
		id := historyID(h)
		if known[id] = true; !own[w.hostOf(id)] {
			p.others[id] = true
		}
	}
	return p, nil
}

// namelessServers says how the Wazuh servers are without telling which ones there are.
func (w *World) namelessServers() func() map[string]Server {
	if w.Servers == nil {
		return nil
	}
	return func() map[string]Server {
		out := map[string]Server{}
		for key, x := range w.Servers() {
			x.Name = ""
			out[key] = x
		}
		return out
	}
}

// OwnerRule is a rule for the owner teams and what it does.
type OwnerRule struct {
	Match string   `json:"match"`
	Team  string   `json:"team" about:"ID of the team."`
	Name  string   `json:"name" about:"Name of the team. Empty when there is no such team any more: then these hosts have none."`
	Hosts int      `json:"hosts" about:"How many hosts it decides for: those that no rule before it fits."`
	First []string `json:"first" about:"The names of the first of them."`
	Also  int      `json:"also" about:"Hosts that it fits too, but a rule before it decides for them."`
	// Whoever hands in a report can give such a host any name and group.
	Reported int `json:"reported" about:"How many of the hosts only reports know, and not Wazuh. Their name and group are what the reports say."`
}

// TeamHosts are the hosts that people of a team see when they have the role team-reader.
type TeamHosts struct {
	Team
	Hosts int `json:"hosts"`
}

// TeamCheck says which hosts belong to which team, and why.
type TeamCheck struct {
	Teams   []TeamHosts `json:"teams"`
	Rules   []OwnerRule `json:"rules" about:"In their order. The first one that fits a host decides."`
	Without int         `json:"without" about:"Hosts without a team. Nobody with the role team-reader sees them."`
	First   []string    `json:"first" about:"The names of the first of them."`
}

const fewNamesOfHosts = 8

// CheckTeams answers which rule gives each host its team. A wrong rule shows a host to the wrong people, and only somebody
// who knows the hosts can find that.
func (w *World) CheckTeams() *TeamCheck {
	return w.CheckRules(w.Settings.HostOwners, w.Settings.Owners)
}

// CheckRules answers it for rules and teams that are not saved yet.
func (w *World) CheckRules(rules []triage.TeamRule, owners map[string]string) *TeamCheck {
	out := &TeamCheck{Teams: []TeamHosts{}, Rules: make([]OwnerRule, len(rules)), First: []string{}}
	for i, r := range rules {
		out.Rules[i] = OwnerRule{Match: r.Match, Team: r.Team, Name: owners[r.Team], First: []string{}}
	}
	count := map[string]int{}
	order := make([]int, len(w.Inv.Hosts))
	for n := range order {
		order[n] = n
	}
	slices.SortFunc(order, func(a, b int) int { return triage.CompareText(w.Inv.Hosts[a].Name, w.Inv.Hosts[b].Name) })
	for _, n := range order {
		h, decided := &w.Inv.Hosts[n], false
		for i := range out.Rules {
			r := &out.Rules[i]
			switch {
			case !triage.Fits(r.Match, h):
			case decided:
				r.Also++
			default:
				decided = true
				if h.SeenBy()&triage.ByWazuh == 0 {
					r.Reported++
				}
				if r.Hosts++; len(r.First) < fewNamesOfHosts {
					r.First = append(r.First, h.Name)
				}
			}
		}
		team := triage.TeamOf(rules, h)
		if !has(owners, team) {
			team = ""
		}
		if count[team]++; team == "" && len(out.First) < fewNamesOfHosts {
			out.First = append(out.First, h.Name)
		}
	}
	for _, t := range named(owners) {
		out.Teams = append(out.Teams, TeamHosts{t, count[t.ID]})
	}
	out.Without = count[""]
	return out
}
