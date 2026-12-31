package app

import (
	"fmt"

	"github.com/rzvn01/flawforge/internal/triage"
)

// MisfitView is about programs of a host for which the findings and the list of programs say different things. It changes
// no finding and no figure of them.
type MisfitView struct {
	Programs int    `json:"programs"` // at most triage.MostMisfits, then there can be more
	More     bool   `json:"more,omitempty"`
	Name     string `json:"name"` // one of them
	Version  string `json:"version"`
	Now      string `json:"now,omitempty"`  // the version that is installed, when findings are about another one
	With     int    `json:"with,omitempty"` // of so many other hosts with this system and version, so many have findings
	Of       int    `json:"of,omitempty"`
}

func misfitView(m triage.Misfit) *MisfitView {
	if m.N == 0 {
		return nil
	}
	return &MisfitView{m.N, m.N >= triage.MostMisfits, m.Name, m.Version, m.Now, m.With, m.Of}
}

// notJudged is the view of what Wazuh may not have judged. In the part of somebody who sees only some hosts, the numbers
// of the other hosts are left out: they count hosts of others too.
func (w *World) notJudged(h *triage.Host) *MisfitView {
	m := w.Inv.NotJudged(h)
	if w.others != nil {
		m.With, m.Of = 0, 0
	}
	return misfitView(m)
}

// cell is the number of programs with an example, for a file.
func (m *MisfitView) cell() string {
	if m == nil {
		return ""
	}
	return fmt.Sprintf("%d, such as %s %s", m.Programs, m.Name, m.Version)
}
