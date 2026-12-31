package server

import (
	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Several kernels can be installed, and one of them runs. These are views only: nothing here changes a finding, and
// FlawForge never restarts anything.

var pRestart = param{name: "restart", yes: true, about: "Only hosts where the fixed kernel is installed and the one before still runs, so that a restart removes findings. FlawForge shows this and never restarts anything."}

// kernelMarks says for each version of a kernel package among the packages of a host whether it is the kernel that runs,
// by "name version". It is nil when none of them is a kernel.
func kernelMarks(w *app.World, host string, found map[string][]installed) map[string]triage.KernelMark {
	n := w.Inv.Host(host)
	if n < 0 {
		return nil
	}
	var out map[string]triage.KernelMark
	for _, list := range found {
		for _, p := range list {
			if mark := triage.MarkOfKernel(p.Pkg, p.Version, &w.Inv.Hosts[n]); mark != "" {
				if out == nil {
					out = map[string]triage.KernelMark{}
				}
				out[p.Pkg+" "+p.Version] = mark
			}
		}
	}
	return out
}
