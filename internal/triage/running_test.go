package triage

import (
	"strings"
	"testing"
	"time"
)

// The names and versions are those of real machines with Wazuh 4.14.12: Debian 12, Debian 12 where the package was updated
// under its name, Ubuntu 24.04 and Red Hat 9. Those of SUSE and Alpine are from their documentation, not yet seen.
func TestAKernelIsRepairedWhenItRuns(t *testing.T) {
	const (
		deb, ubu, red, suse = "Debian GNU/Linux 12 (bookworm)", "Ubuntu 24.04.1 LTS (Noble Numbat)", "Red Hat Enterprise Linux 9.8 (Plow)", "openSUSE Leap 15.5"
		smp                 = "#1 SMP PREEMPT_DYNAMIC "
	)
	for what, c := range map[string]struct {
		os, uname    string
		name, before string // of the finding
		limit        string
		now          map[string][]string // that is installed
		want         Verdict
		reason       string
	}{
		"Debian, the old package is gone, the old kernel runs":     {deb, "Linux |a |6.1.0-50-amd64 |" + smp + "Debian 6.1.176-1 (2026-07-02) |x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", "6.1.195-1", map[string][]string{"linux-image-6.1.0-59-amd64": {"6.1.195-1"}}, There, ""},
		"Debian, after the restart":                                {deb, "Linux |a |6.1.0-59-amd64 |" + smp + "Debian 6.1.195-1 (2026-09-02) |x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", "6.1.195-1", map[string][]string{"linux-image-6.1.0-59-amd64": {"6.1.195-1"}}, Gone, ""},
		"Debian, updated under its name":                           {deb, "Linux |a |6.1.0-10-amd64 |" + smp + "Debian 6.1.37-1 (2023-07-03) |x86_64", "linux-image-6.1.0-10-amd64", "6.1.37-1", "6.1.38-1", map[string][]string{"linux-image-6.1.0-10-amd64": {"6.1.38-2"}}, There, ""},
		"Debian, updated under its name and restarted":             {deb, "Linux |a |6.1.0-10-amd64 |" + smp + "Debian 6.1.38-2 (2023-07-27) |x86_64", "linux-image-6.1.0-10-amd64", "6.1.37-1", "6.1.38-1", map[string][]string{"linux-image-6.1.0-10-amd64": {"6.1.38-2"}}, Gone, ""},
		"Ubuntu, the old kernel runs":                              {ubu, "Linux |a |6.8.0-31-generic |#31-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 20 00:40:06 UTC 2024 |x86_64", "linux-image-6.8.0-31-generic", "6.8.0-31.31", "6.8.0-100.100", map[string][]string{"linux-image-6.8.0-163-generic": {"6.8.0-163.163"}}, There, ""},
		"Ubuntu, after the restart":                                {ubu, "Linux |a |6.8.0-163-generic |#163-Ubuntu SMP PREEMPT_DYNAMIC Sat Apr 20 00:40:06 UTC 2026 |x86_64", "linux-image-6.8.0-31-generic", "6.8.0-31.31", "6.8.0-100.100", map[string][]string{"linux-image-6.8.0-163-generic": {"6.8.0-163.163"}}, Gone, ""},
		"Red Hat, the old kernel runs":                             {red, "Linux |a |5.14.0-687.65.1.el9_8.x86_64 |" + smp + "Tue Dec 1 |x86_64", "kernel-core", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-core": {"5.14.0-741.29.1.el9_9"}}, There, ""},
		"Ubuntu, a newer one runs, and no version is named":        {ubu, "Linux |a |6.8.0-151-generic |#151-Ubuntu SMP PREEMPT_DYNAMIC Wed Nov 11 01:28:36 UTC 2026 |x86_64", "linux-image-6.8.0-31-generic", "6.8.0-31.31", "", map[string][]string{"linux-image-6.8.0-151-generic": {"6.8.0-151.151"}}, Unsure, ""}, // open until the quiet days are over
		"Ubuntu, a newer one runs, and the old one is still there": {ubu, "Linux |a |6.8.0-151-generic |#151-Ubuntu SMP PREEMPT_DYNAMIC Wed Nov 11 01:28:36 UTC 2026 |x86_64", "linux-image-6.8.0-31-generic", "6.8.0-31.31", "6.8.0-100.100", map[string][]string{"linux-image-6.8.0-31-generic": {"6.8.0-31.31"}, "linux-image-6.8.0-151-generic": {"6.8.0-151.151"}}, There, ""},
		"Red Hat, after the restart":                               {red, "Linux |a |5.14.0-741.29.1.el9_9.x86_64 |" + smp + "Tue Dec 1 |x86_64", "kernel-core", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-core": {"5.14.0-741.29.1.el9_9"}}, Gone, ""},
		"Red Hat, with a tool for live patches":                    {red, "Linux |a |5.14.0-687.65.1.el9_8.x86_64 |" + smp + "Tue Dec 1 |x86_64", "kernel-core", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-core": {"5.14.0-741.29.1.el9_9"}, "kpatch": {"0.9.7-4.el9"}}, There, ""},
		"Red Hat, real time, which does not run":                   {red, "Linux |a |5.14.0-687.65.1.el9_8.x86_64 |" + smp + "Tue Dec 1 |x86_64", "kernel-rt-core", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-rt-core": {"5.14.0-741.29.1.el9_9"}}, Gone, ""},
		"the tools of a kernel are used whichever runs":            {red, "Linux |a |5.14.0-687.65.1.el9_8.x86_64 |" + smp + "Tue Dec 1 |x86_64", "kernel-tools", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-tools": {"5.14.0-741.29.1.el9_9"}}, Gone, ""},
		"the agent does not say what runs":                         {red, "", "kernel-core", "5.14.0-687.65.1.el9_8", "0:5.14.0-741.29.1.el9_9", map[string][]string{"kernel-core": {"5.14.0-741.29.1.el9_9"}}, Updated, WhyKernelSeen},
		"a container has the kernel of the machine below":          {deb, "Linux |a |7.0.0-44-generic |#44~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Tue Nov 10 |x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", "6.1.195-1", map[string][]string{}, Unsure, WhySignedIn},
		"SUSE, the old kernel runs":                                {suse, "Linux |a |5.14.21-150500.55.52-default |" + smp + "Tue Mar 5 (a62851f) |x86_64", "kernel-default", "5.14.21-150500.55.52.1", "5.14.21-150500.55.62.2", map[string][]string{"kernel-default": {"5.14.21-150500.55.62.2"}}, There, ""},
		"SUSE, after the restart":                                  {suse, "Linux |a |5.14.21-150500.55.65-default |" + smp + "Tue Mar 5 (a62851f) |x86_64", "kernel-default", "5.14.21-150500.55.52.1", "5.14.21-150500.55.62.2", map[string][]string{"kernel-default": {"5.14.21-150500.55.65.1"}}, Gone, ""},
		"SUSE, the number that nobody sees decides":                {suse, "Linux |a |5.14.21-150500.55.62-default |" + smp + "Tue Mar 5 (a62851f) |x86_64", "kernel-default", "5.14.21-150500.55.52.1", "5.14.21-150500.55.62.2", map[string][]string{"kernel-default": {"5.14.21-150500.55.62.2"}}, Updated, WhyKernelSeen},
		"Alpine, the old kernel runs":                              {"Alpine Linux v3.19", "Linux |a |6.6.21-0-lts |#1-Alpine SMP PREEMPT_DYNAMIC |x86_64", "linux-lts", "6.6.21-r0", "6.6.31-r0", map[string][]string{"linux-lts": {"6.6.31-r0"}}, There, ""},
		"no kernel at all, as always":                              {red, "Linux |a |5.14.0-687.65.1.el9_8.x86_64 |" + smp + "Tue Dec 1 |x86_64", "openssl", "1:3.0.1-1.el9", "1:3.0.7-1.el9", map[string][]string{"openssl": {"1:3.0.7-1.el9"}}, Gone, ""},
	} {
		now := Make([]Host{{ID: "001@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active", Kernel: UnameOf(c.uname)}}}, nil)
		now.Updated = time.Now()
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(c.os), Programs: []Program{{Name: c.name, Versions: c.before, Condition: map[bool]string{true: "Package less than " + c.limit, false: "Package default status"}[c.limit != ""]}}}
		got, left := p.verdict(now, map[string]map[string][]string{"001": c.now})
		if got != c.want || left.Reason != c.reason || left.Runs != (c.want == There && !strings.Contains(what, "still there")) {
			t.Errorf("%s: verdict %d, %+v; want %d %s", what, got, left, c.want, c.reason)
		}
	}
	for text, want := range map[string]bool{"Linux |a |6.1.0 |#1 |x86_64": true, "Microsoft Windows 10 Pro [Ver: 10.0.19045]": false, "Darwin |a |23.1 |x |arm64": false, "": false, "Linux |a": false} {
		if (UnameOf(text) != nil) != want {
			t.Error(text)
		}
	}
}

// A critical one does not leave without a proof. The page says what is there now.
func TestAGraveKernelFlawStaysOpen(t *testing.T) {
	const red = "Red Hat Enterprise Linux 9.8 (Plow)"
	for text, want := range map[string]string{"Package less than 0:5.14.0-741.29.1.el9_9": WhyKernelSeen, "Package default status": WhyUpdated} {
		kernel := &Uname{} // nobody knows
		if want == WhyUpdated {
			kernel = &Uname{Release: "5.14.0-741.29.1.el9_9.x86_64"}
		}
		now := Make([]Host{{ID: "001@a", Name: "a", OS: red, Agent: &Agent{Status: "active", Kernel: kernel}}}, nil)
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(red), Grave: true, Programs: []Program{{Name: "kernel-core", Versions: "5.14.0-687.65.1.el9_8", Condition: text}}}
		got, left := p.verdict(now, map[string]map[string][]string{"001": {"kernel-core": {"5.14.0-741.29.1.el9_9"}}})
		if got != Unsure || left.Reason != want || !strings.Contains(left.Proof.String(), "is now 5.14.0-741.29.1.el9_9") {
			t.Errorf("%s: verdict %d, %+v, %s", text, got, left, left.Proof.String())
		}
	}
}
