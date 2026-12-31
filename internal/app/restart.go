package app

import (
	"slices"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A new kernel does nothing until the host is started again. This only shows where that is so, from what is recorded
// about the findings already: it decides nothing about them, and FlawForge never restarts anything.

// kernelView is what the page of a host says about its kernel.
type kernelView struct {
	Running string   `json:"running" about:"The kernel that the host runs, as it names itself. Empty: not known."`
	Restart []string `json:"restart" about:"The open CVEs of which the fixed kernel is installed while the host still runs the one before, so that only a restart removes them. FlawForge shows this and never restarts anything."`
}

// restartRemoves tells whether a finding, by its position, is open only because the host still runs the kernel before.
func (w *World) restartRemoves(cve, at int) bool {
	l := w.lost(at)
	return l != nil && l.Runs && w.finding(cve, at, 0, false).state <= triage.LastOpen
}

// countRestart counts for each host the findings that only a restart removes.
func (w *World) countRestart() []int {
	on := make([]int, len(w.Inv.Hosts))
	for i := range w.Inv.CVEs {
		if !w.Inv.HasLost(i) {
			continue
		}
		for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
			if w.restartRemoves(i, p) {
				on[w.Inv.On[p]]++
			}
		}
	}
	return on
}

// kernelOf is the view for the page of a host. It is nil when the host has no finding in a kernel.
func (w *World) kernelOf(n int, rows []HostCVE) *kernelView {
	h := &w.Inv.Hosts[n]
	v, has := &kernelView{Running: triage.RunningKernel(h), Restart: []string{}}, false
	for i := range rows {
		c := &rows[i]
		if state := slices.Index(triage.States, c.State); c.Lost != nil && c.Lost.Runs && state >= 0 && state <= triage.LastOpen {
			v.Restart = append(v.Restart, c.ID)
		}
		has = has || slices.ContainsFunc(c.Packages, func(p triage.HostPackage) bool { return triage.MarkOfKernel(p.Name, p.Version, h) != "" })
	}
	if !has && len(v.Restart) == 0 {
		return nil
	}
	return v
}
