package app

import (
	"strings"
	"sync"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Two people can decide at the same time. One of them has to look again only when the other one has changed something
// about the same findings.

// stance is what has been decided or asked for on each CVE, as it stands after some entries of the history.
type stance map[string][]position

type position struct {
	*triage.Event
	waits bool
}

func (w *World) stance(events triage.History) stance {
	out := stance{}
	active, waiting := triage.Active(events, w.Now())
	for _, e := range active {
		out[e.CVE] = append(out[e.CVE], position{e, false})
	}
	for _, e := range waiting {
		out[e.CVE] = append(out[e.CVE], position{e, true})
	}
	return out
}

// stood keeps the stance after the whole history. A decision about many CVEs asks for it with each of them.
type stood struct {
	mu           sync.Mutex
	day, entries int
	stance
}

func (w *World) stanceNow() stance {
	s := &w.stood
	s.mu.Lock()
	defer s.mu.Unlock()
	// Decisions end with a day.
	if day := w.today(); s.stance == nil || s.day != day || s.entries != w.Events.Len() {
		s.day, s.entries, s.stance = day, w.Events.Len(), w.stance(w.Events)
	}
	return s.stance
}

// on names the decisions and requests about a CVE that touch any of the hosts.
func (s stance) on(w *World, cve string, hosts []string) string {
	if len(s[cve]) == 0 {
		return ""
	}
	mine := make(map[string]bool, len(hosts))
	for _, id := range hosts {
		mine[id] = true
	}
	var out strings.Builder
	for _, e := range s[cve] {
		if touches(w, e.Event, hosts, mine) {
			out.WriteString(e.ID)
			if e.waits {
				out.WriteByte('?') // it is another thing once it is approved
			}
			out.WriteByte('\n')
		}
	}
	return out.String()
}

func touches(w *World, e *triage.Event, hosts []string, mine map[string]bool) bool {
	if !e.Future {
		for _, id := range e.Hosts {
			if mine[id] {
				return true
			}
		}
		return false
	}
	for _, id := range hosts {
		if n := w.Inv.Host(id); n >= 0 && triage.Matches(&w.Inv.Hosts[n], e.Scope, e.Value) {
			return true
		}
	}
	return false
}

// Touched tells whether anything about the findings of some decisions was decided, asked for, approved or taken back
// after somebody saw the history with so many entries.
func (w *World) Touched(revision int, made []triage.Event) bool {
	if revision == w.Events.Len() {
		return false
	}
	if revision < 0 || revision > w.Events.Len() { // the database lost some
		return true
	}
	before, now := w.stance(w.Events.Until(revision)), w.stanceNow()
	for i := range made {
		if e := &made[i]; before.on(w, e.CVE, w.hostsOf(e)) != now.on(w, e.CVE, w.hostsOf(e)) {
			return true
		}
	}
	return false
}

// hostsOf are the hosts that a decision is about: for a rule those that it matches now.
func (w *World) hostsOf(e *triage.Event) []string {
	if !e.Future {
		return e.Hosts
	}
	i, out := w.Inv.CVE(e.CVE), []string{}
	if i < 0 {
		return out
	}
	for _, n := range w.Inv.On[w.Inv.First[i]:w.Inv.First[i+1]] {
		if h := &w.Inv.Hosts[n]; triage.Matches(h, e.Scope, e.Value) {
			out = append(out, h.ID)
		}
	}
	return out
}
