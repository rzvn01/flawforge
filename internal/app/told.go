package app

import (
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Told is what the daily messages have named as past due. Each finding is named once, also when no message went out on
// the day after its deadline, or when it came past due already. One that is not past due any more is forgotten, so it is
// named again when a decision about it ends.
type Told struct {
	Day   string   `json:"day"` // of the last message
	At    string   `json:"at,omitempty"`
	Hosts []string `json:"hosts"`
	// By CVE, one bit for each of the hosts: named in the message about everything, and in that of the team.
	All  map[string][]byte `json:"all"`
	Team map[string][]byte `json:"team"`
	// By CVE, the teams, or "all", that have heard that it is exploited although it was closed for another reason.
	Exploited map[string][]string `json:"exploited,omitempty"`

	at map[string]int
}

func (t *Told) index() {
	t.at = make(map[string]int, len(t.Hosts))
	for i, id := range t.Hosts {
		t.at[id] = i
	}
}

// heardAt is the time up to which everybody has heard what left the decisions for many findings: a day ago before the first
// message.
func (t *Told) heardAt(now time.Time) string {
	if t != nil && t.At != "" {
		return t.At
	}
	return now.Add(-24 * time.Hour).UTC().Format(timeText)
}

func bit(set []byte, i int) bool { return i/8 < len(set) && set[i/8]&(1<<(i%8)) != 0 }

// named tells whether a finding was in a message, about everything or of its team.
func (t *Told) named(cve, host string, all bool) bool {
	if t == nil {
		return false
	}
	if t.at == nil {
		t.index()
	}
	i, ok := t.at[host]
	set := t.Team
	if all {
		set = t.All
	}
	return ok && bit(set[cve], i)
}

func (t *Told) heard(cve, team string) bool {
	return t != nil && slices.Contains(t.Exploited[cve], team)
}

// overtaken returns since when a finding is known to be exploited, if nothing says that this was known at the decision on it: an accepted
// risk, which awaits review again, or a decision about the fact, which stays. Nil when that is not so.
func (w *World) overtaken(cve, host int, applied *triage.Event) *string {
	if fact := applied != nil && slices.Contains(facts, applied.State) && w.rules.Overtaken(applied); !fact && !slices.Contains(w.Sum.Overtaken[cve], uint32(host)) {
		return nil
	}
	day := w.Exploited[w.Inv.CVEs[cve].ID].Added
	return &day
}

// facts are the decisions that say something about the finding and not about the risk. That it is exploited does not
// change them, but somebody should look again.
var facts = []triage.State{"Not affected", "False positive"}

// overtakenFacts returns the CVEs that were closed like this before they were known to be exploited, with the teams.
func (w *World) overtakenFacts() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for i, applied := range w.Sum.Applied {
		id := w.Inv.CVEs[i].ID
		if !w.rules.Exploited[id] {
			continue
		}
		for k, e := range applied {
			if e == nil || !slices.Contains(facts, e.State) || !w.rules.Overtaken(e) {
				continue
			}
			if out[id] == nil {
				out[id] = map[string]bool{allTeams: true}
			}
			out[id][w.TeamOf(int(w.Inv.On[int(w.Inv.First[i])+k]))] = true
		}
	}
	return out
}

// listed says whether a CVE is known to be exploited now, for a decision that is made now.
func (w *World) listed(cve string) *bool {
	_, yes := w.Exploited[cve]
	return &yes
}

// withoutFix is what an accepted risk notes about known fixes, see Event.WithoutFix. A rule names no hosts itself: it is about
// all that match it now.
func (w *World) withoutFix(e *triage.Event, hosts []string) []string {
	i := w.Inv.CVE(e.CVE)
	if e.State != accepted || i < 0 {
		return nil
	}
	named := make(map[string]bool, len(hosts))
	for _, id := range hosts {
		named[id] = true
	}
	var none []string
	all := true
	for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
		h := &w.Inv.Hosts[w.Inv.On[p]]
		if !named[h.ID] && !(e.Future && triage.Matches(h, e.Scope, e.Value) && triage.Covers(int(w.Inv.Code[p]>>7), slices.Index(triage.Levels, e.MaxSeverity), e.Unrated)) {
			continue
		}
		if !w.unfixable(p) {
			all = false
			continue
		}
		none = append(append(none, h.ID), w.Inv.OtherIDs(h.ID)...)
	}
	if all && none != nil {
		return []string{triage.NoFixAnywhere}
	}
	slices.Sort(none)
	return none
}

// repairable tells whether an accepted risk awaits review again because a fix is known that was not there at the decision.
func (w *World) repairable(cve, host int) bool {
	return slices.Contains(w.Sum.Repairable[cve], uint32(host))
}

// TellAll returns what is named after the messages of a day. Failed are the teams, or "all", whose message did not get
// through: they hear about it next time.
func (w *World) TellAll(before *Told, at time.Time, failed map[string]bool) *Told {
	today := int(at.Unix() / 86400)
	out := &Told{Day: isoDay(today), Hosts: make([]string, len(w.Inv.Hosts)), All: map[string][]byte{}, Team: map[string][]byte{}}
	for n := range w.Inv.Hosts {
		out.Hosts[n] = w.Inv.Hosts[n].ID
	}
	set := func(in map[string][]byte, cve string, n int) {
		b := in[cve]
		for len(b) <= n/8 {
			b = append(b, 0)
		}
		b[n/8] |= 1 << (n % 8)
		in[cve] = b
	}
	w.late(today, func(cve int, x *finding) {
		id, host := w.Inv.CVEs[cve].ID, w.Inv.Hosts[x.host].ID
		if !failed[allTeams] || before.named(id, host, true) {
			set(out.All, id, x.host)
		}
		if !failed[w.TeamOf(x.host)] || before.named(id, host, false) {
			set(out.Team, id, x.host)
		}
	})
	out.At = at.UTC().Format(timeText)
	if len(failed) > 0 {
		out.At = before.heardAt(at) // the others hear twice what left the decisions for many findings
	}
	for id, teams := range w.overtakenFacts() {
		for _, team := range sortedKeys(teams) {
			if !failed[team] || before.heard(id, team) {
				if out.Exploited == nil {
					out.Exploited = map[string][]string{}
				}
				out.Exploited[id] = append(out.Exploited[id], team)
			}
		}
	}
	return out
}

// late calls do for each finding that is past due.
func (w *World) late(today int, do func(cve int, x *finding)) {
	for _, r := range w.Sum.Rows {
		if r.Due >= today {
			continue
		}
		for p := int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); p++ {
			if x := w.finding(r.CVE, p, today, r.Exploited); x.due != triage.Never && x.due < today {
				do(r.CVE, &x)
			}
		}
	}
}
