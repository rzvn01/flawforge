package server

import (
	"maps"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The answer about the packages of a host marks each version of a kernel, and nothing else.
func TestKernelsAmongThePackagesOfAHost(t *testing.T) {
	const red, old, repaired = "Red Hat Enterprise Linux 9.8 (Plow)", "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"
	inv := triage.Make([]triage.Host{
		{ID: "001@runs", Name: "runs", OS: red, Agent: &triage.Agent{Status: "active", Kernel: triage.UnameOf("Linux |a |" + old + ".x86_64 |#1 SMP |x86_64")}},
		{ID: "002@silent", Name: "silent", OS: red, Agent: &triage.Agent{Status: "active"}},
	}, nil)
	settings := config.Standard()
	w := app.NewWorld(inv, nil, &settings, nil, nil, 7, 7, time.Now)
	found := map[string][]installed{
		"CVE-1": {{Pkg: "kernel-core", Version: old}, {Pkg: "kernel-core", Version: repaired}, {Pkg: "kernel-tools", Version: old}},
		"CVE-2": {{Pkg: "openssl", Version: "1:3.0.1-1.el9"}, {Pkg: "kernel-modules", Version: "0:" + old}},
	}
	for host, want := range map[string]map[string]triage.KernelMark{
		"001@runs":   {"kernel-core " + old: triage.KernelRunning, "kernel-core " + repaired: triage.KernelBeside, "kernel-modules 0:" + old: triage.KernelRunning},
		"002@silent": {"kernel-core " + old: triage.KernelUnknown, "kernel-core " + repaired: triage.KernelUnknown, "kernel-modules 0:" + old: triage.KernelUnknown},
		"003@gone":   nil,
	} {
		if got := kernelMarks(w, host, found); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", host, got, want)
		}
	}
	if got := kernelMarks(w, "001@runs", map[string][]installed{"CVE-2": {{Pkg: "openssl", Version: "1"}}}); got != nil {
		t.Errorf("no kernel among them: %v", got)
	}
}
