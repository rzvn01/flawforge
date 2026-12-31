package app

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A decision for many findings holds findings of several teams under one signature. Somebody who sees only some hosts reads
// for each CVE that it holds there what a single decision would say whose reason and people are hidden: nothing about how
// many findings, hosts or CVEs it has, about its choice, who signed, or that it is one for many. These stand-ins are added
// to the history of the part, and the function returns the ID of the one for a set and a CVE. The record of a set is never
// written from here, and nothing that is not seen here counts as gone.
func (w *World) standIns(p *World, part *triage.Inventory, from *triage.Origin) func(*triage.Event, string) string {
	id := func(e *triage.Event, cve string) string {
		sum := sha256.Sum256([]byte(e.ID + "\x00" + cve))
		return hex.EncodeToString(sum[:16])
	}
	owners := map[string]bool{}
	for _, name := range p.Settings.Owners {
		owners[strings.ToLower(name)] = true
	}
	since := map[string]string{} // when each set came into force
	for _, l := range w.live {
		if since[l.ID] = l.At; l.Approval != nil {
			since[l.ID] = l.Approval.At
		}
	}
	found := map[string]*triage.Event{}
	for k := range part.CVEs {
		cve := int(from.CVEs[k])
		applied := w.Sum.Applied[cve]
		if applied == nil {
			continue
		}
		for q := int(part.First[k]); q < int(part.First[k+1]); q++ {
			e := applied[from.Findings[q]-w.Inv.First[cve]]
			if e == nil || e.Scope != triage.ManyScope {
				continue
			}
			key, level := id(e, part.CVEs[k].ID), triage.Levels[part.Code[q]>>7]
			x := found[key]
			if x == nil {
				x = &triage.Event{ID: key, CVE: part.CVEs[k].ID, Scope: "selection", Value: "Selected hosts", State: e.State, Severity: level, MaxSeverity: level, Listed: e.Listed,
					Expires: e.Expires, At: since[e.ID], Owner: e.Owner, OwnerGroup: e.OwnerGroup}
				if e.Reason != "" {
					x.Reason = triage.ReasonNotShown
				}
				x.Nameless()
				if _, is := p.Settings.Owners[x.OwnerGroup]; !is && (x.OwnerGroup != "" || x.Owner != "" && !owners[strings.ToLower(x.Owner)]) {
					x.Owner, x.OwnerGroup = triage.AnotherTeam, ""
				}
				found[key] = x
			}
			if slices.Index(triage.Levels, level) > slices.Index(triage.Levels, x.MaxSeverity) {
				x.Severity, x.MaxSeverity = level, level
			}
			x.Hosts = append(x.Hosts, part.Hosts[part.On[q]].ID)
		}
	}
	if len(found) > 0 {
		all := []triage.Event{}
		for _, e := range p.Events.All() {
			all = append(all, *e)
		}
		for _, key := range slices.Sorted(maps.Keys(found)) {
			x := found[key]
			n := len(x.Hosts)
			x.Count = &n
			all = append(all, *x)
		}
		slices.SortStableFunc(all, func(a, b triage.Event) int { return strings.Compare(a.At, b.At) })
		p.Events = triage.HistoryOf(all)
	}
	return id
}
