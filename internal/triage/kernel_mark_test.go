package triage

import "testing"

// Each mark, for the systems whose kernels are known, also with several installed kernels and with a kernel that
// nobody can read.
func TestTheMarkOfAKernel(t *testing.T) {
	const (
		deb, ubu, red, suse = "Debian GNU/Linux 12 (bookworm)", "Ubuntu 24.04.1 LTS (Noble Numbat)", "Red Hat Enterprise Linux 9.8 (Plow)", "openSUSE Leap 15.5"
		smp                 = "#1 SMP PREEMPT_DYNAMIC "
		oldEl, newEl        = "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"
		runsOld             = "Linux |a |" + oldEl + ".x86_64 |" + smp + "Tue Dec 1 |x86_64"
		debOld              = "Linux |a |6.1.0-50-amd64 |" + smp + "Debian 6.1.176-1 (2026-07-02) |x86_64"
		ubuOld              = "Linux |a |6.8.0-31-generic |#31-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 20 00:40:06 UTC 2024 |x86_64"
		suseOld             = "Linux |a |5.14.21-150500.55.52-default |" + smp + "Tue Mar 5 (a62851f) |x86_64"
	)
	for what, c := range map[string]struct {
		os, uname, pkg, version string
		want                    KernelMark
	}{
		"Red Hat, the one that runs":                       {red, runsOld, "kernel-core", oldEl, KernelRunning},
		"Red Hat, with the 0: that Wazuh writes":           {red, runsOld, "kernel-core", "0:" + oldEl, KernelRunning},
		"Red Hat, the repaired one beside it":              {red, runsOld, "kernel-core", newEl, KernelBeside},
		"Red Hat, an older one that was kept":              {red, runsOld, "kernel-modules", "5.14.0-600.1.1.el9_7", KernelBeside},
		"Red Hat, real time is installed and does not run": {red, runsOld, "kernel-rt-core", oldEl, KernelBeside},
		"Red Hat, nothing from the agent":                  {red, "", "kernel-core", oldEl, KernelUnknown},
		"Red Hat, a kernel that somebody built":            {red, "Linux |a |6.9.1-own |#1 SMP |x86_64", "kernel-core", oldEl, KernelUnknown},
		"Red Hat, a name with a line in it":                {red, "Linux |a |b |" + oldEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, KernelUnknown},
		"Red Hat, no version of the package":               {red, runsOld, "kernel-core", "", KernelUnknown},
		"the tools of a kernel are no kernel":              {red, runsOld, "kernel-tools", oldEl, ""},
		"no kernel at all":                                 {red, runsOld, "openssl", "1:3.0.7-1.el9", ""},
		"Debian, the one that runs":                        {deb, debOld, "linux-image-6.1.0-50-amd64", "6.1.176-1", KernelRunning},
		"Debian, the repaired one beside it":               {deb, debOld, "linux-image-6.1.0-59-amd64", "6.1.195-1", KernelBeside},
		"Debian, updated under its name":                   {deb, debOld, "linux-image-6.1.0-50-amd64", "6.1.180-1", KernelUnknown},
		"Debian, not signed":                               {deb, debOld, "linux-image-6.1.0-50-amd64-unsigned", "6.1.176-1", KernelRunning},
		"Debian, the build is cut":                         {deb, "Linux |a |6.1.0-50-amd64 |" + smp + "Debian 6.1.1", "linux-image-6.1.0-50-amd64", "6.1.176-1", KernelUnknown},
		"Debian, other words of the agent, another name":   {deb, "Linux|a|6.1.0-50-amd64|unknown|x86_64", "linux-image-6.1.0-59-amd64", "6.1.195-1", KernelBeside},
		"Debian, other words of the agent, the same name":  {deb, "Linux|a|6.1.0-50-amd64|unknown|x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", KernelUnknown},
		"Debian, a container on another machine":           {deb, "Linux |a |7.0.0-44-generic |#44~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Tue Nov 10 |x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", KernelBeside},
		"Ubuntu, the one that runs":                        {ubu, ubuOld, "linux-image-6.8.0-31-generic", "6.8.0-31.31", KernelRunning},
		"Ubuntu, its modules":                              {ubu, ubuOld, "linux-modules-6.8.0-31-generic", "6.8.0-31.31", KernelRunning},
		"Ubuntu, a signed build with a number of its own":  {ubu, ubuOld, "linux-image-6.8.0-31-generic", "6.8.0-31.31+1", KernelUnknown},
		"Ubuntu, the repaired one beside it":               {ubu, ubuOld, "linux-image-6.8.0-163-generic", "6.8.0-163.163", KernelBeside},
		"Ubuntu, one for a cloud that does not run":        {ubu, ubuOld, "linux-image-6.8.0-1012-aws", "6.8.0-1012.13", KernelBeside},
		"SUSE, a build of the version that runs":           {suse, suseOld, "kernel-default", "5.14.21-150500.55.52.1", KernelRunning},
		"SUSE, the repaired one beside it":                 {suse, suseOld, "kernel-default", "5.14.21-150500.55.62.2", KernelBeside},
		"Alpine, the one that runs":                        {"Alpine Linux v3.19", "Linux |a |6.6.21-0-lts |#1-Alpine SMP PREEMPT_DYNAMIC |x86_64", "linux-lts", "6.6.21-r0", KernelRunning},
		"Windows has no such package":                      {"Microsoft Windows Server 2022", "", "kernel-core", oldEl, ""},
	} {
		h := &Host{ID: "001@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active", Kernel: UnameOf(c.uname)}}
		if got := MarkOfKernel(c.pkg, c.version, h); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
	// A host that only a report knows has no agent that could say it, and an image runs no kernel of its own.
	if got := MarkOfKernel("kernel-core", oldEl, &Host{ID: "h", OS: red}); got != KernelUnknown {
		t.Errorf("without an agent: %q", got)
	}
	if got := MarkOfKernel("kernel-core", oldEl, &Host{ID: "image:x", OS: red, Kind: "image"}); got != "" {
		t.Errorf("an image: %q", got)
	}
	if RunningKernel(&Host{}) != "" || RunningKernel(&Host{Agent: &Agent{}}) != "" || RunningKernel(&Host{Agent: &Agent{Kernel: UnameOf(runsOld)}}) != oldEl+".x86_64" {
		t.Error("the name of the kernel that runs")
	}
}

// Several kernels are installed: exactly the one that runs has the mark, whichever it is, and none has it when nobody knows.
func TestOneOfSeveralKernelsRuns(t *testing.T) {
	const red = "Red Hat Enterprise Linux 9.8 (Plow)"
	installed := []string{"5.14.0-600.1.1.el9_7", "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"}
	for _, runs := range append(installed, "") {
		h := &Host{ID: "001@a", OS: red, Agent: &Agent{Status: "active"}}
		if runs != "" {
			h.Agent.Kernel = UnameOf("Linux |a |" + runs + ".x86_64 |#1 SMP |x86_64")
		}
		for _, v := range installed {
			want := KernelBeside
			if runs == "" {
				want = KernelUnknown
			} else if v == runs {
				want = KernelRunning
			}
			if got := MarkOfKernel("kernel-core", v, h); got != want {
				t.Errorf("%s runs, %s: %q, want %q", runs, v, got, want)
			}
		}
	}
}
