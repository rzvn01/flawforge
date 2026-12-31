package app

import (
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Coverage says how many hosts a scanner has looked at in the last Days days, today included (CIS Control 7.5). A host of
// which that is not known is never among the scanned ones.
type Coverage struct {
	Days int `json:"days"`
	Scans
	// By owner team, only when hosts have one.
	Teams []TeamScans `json:"teams,omitempty"`
}

// Scans are hosts by whether they were looked at. The three parts add up to Hosts.
type Scans struct {
	Hosts   int `json:"hosts"` // with images and apps
	Scanned int `json:"scanned"`
	Not     int `json:"notScanned"`
	Unknown int `json:"unknown"`
}

type TeamScans struct {
	ID   string `json:"id"` // "none" for hosts without a team
	Name string `json:"name"`
	Scans
}

const (
	scanSeen    = ""
	scanNot     = "not"
	scanUnknown = "unknown"
)

// scanOf tells whether a scanner that can find flaws has looked at a host in the last days. It goes by the same days as
// the package of evidence (scanDays), with two differences: without the status of its agent, and without a list of its
// programs, Wazuh is not taken to have looked.
func (w *World) scanOf(n int) string {
	h := &w.Inv.Hosts[n]
	today := w.today()
	first, last := isoDay(today-w.Settings.ScanDays+1), isoDay(today+1) // a day in the future proves nothing
	unknown, seen := false, false
	look := func(day string) {
		switch _, err := time.Parse(time.DateOnly, day); {
		case err != nil || day > last: // a day that nobody can read proves nothing either
			unknown = true
		case day >= first:
			seen = true
		}
	}
	if h.SeenBy()&triage.ByWazuh != 0 {
		a := h.Agent
		_, unread := w.statusRead(h)
		switch {
		case w.Inv.WithoutPrograms(h): // there was nothing to check
		case w.Inv.WazuhRead().IsZero() || a == nil:
			unknown = true
		case a.LastSeen != "":
			look(a.LastSeen[:min(10, len(a.LastSeen))])
			unknown = unknown || unread // it may have been connected since then
		case unread, a.Status != "never_connected" && a.Status != "pending":
			unknown = true
		}
	}
	if h.Also != nil {
		for i := range h.Also.Reports {
			if at := h.Also.Reports[i].Scanned; at.IsZero() {
				unknown = true
			} else {
				look(at.UTC().Format("2006-01-02"))
			}
		}
	}
	switch {
	case seen:
		return scanSeen
	case unknown:
		return scanUnknown
	}
	return scanNot
}

// coverage counts some hosts, nil for all.
func (w *World) coverage(in []bool) *Coverage {
	out := &Coverage{Days: w.Settings.ScanDays}
	teams, owned := map[string]*TeamScans{}, false
	for n := range w.Inv.Hosts {
		if in != nil && !in[n] {
			continue
		}
		id := w.TeamOf(n)
		t := teams[id]
		if t == nil {
			t = &TeamScans{ID: id, Name: w.TeamName(id)}
			teams[id] = t
		}
		owned = owned || id != noTeam
		state := w.scanOf(n)
		for _, s := range []*Scans{&out.Scans, &t.Scans} {
			s.Hosts++
			switch state {
			case scanSeen:
				s.Scanned++
			case scanNot:
				s.Not++
			default:
				s.Unknown++
			}
		}
	}
	if owned {
		for _, t := range teams {
			out.Teams = append(out.Teams, *t)
		}
		slices.SortFunc(out.Teams, func(a, b TeamScans) int { return triage.CompareText(a.Name, b.Name) })
	}
	return out
}

// text says it in one line, for the report.
func (c *Coverage) text() string {
	out := thousands(c.Scanned) + " of " + thousands(c.Hosts) + " hosts, images and apps were scanned in the last " + several(c.Days, "day")
	if c.Hosts > 0 {
		out += " (" + notify.Percent(c.Scanned, c.Hosts) + ")"
	}
	if c.Unknown > 0 {
		out += ". Not known: " + thousands(c.Unknown)
	}
	return out
}
