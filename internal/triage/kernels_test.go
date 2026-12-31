package triage

import (
	"testing"
	"time"
)

// Whatever the agent says or does not say: a kernel that may still run with the flaw is never repaired.
func TestAKernelThatMayStillRun(t *testing.T) {
	const red, deb, ubu, amz = "Red Hat Enterprise Linux 9.8 (Plow)", "Debian GNU/Linux 12 (bookworm)", "Ubuntu 24.04.1 LTS", "Amazon Linux 2023"
	const oldEl, newEl = "5.14.0-687.65.1.el9_8", "5.14.0-741.29.1.el9_9"
	const smp = "#1 SMP PREEMPT_DYNAMIC "
	type l = map[string][]string
	for _, c := range []struct {
		what, os, uname, name, before, limit string
		now                                  l
		never                                Verdict // must not be this
		only                                 []Verdict
	}{
		{"unknown", red, "", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}}, Gone, nil},
		{"unknown, and the package is gone", red, "", "kernel-core", oldEl, newEl, l{}, Gone, nil},
		{"several installed, the old one runs", red, "Linux |a |" + oldEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {oldEl, newEl}}, Gone, []Verdict{There}},
		{"several installed, the new one runs", red, "Linux |a |" + newEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {oldEl, newEl}}, Gone, []Verdict{There}},
		{"restart into an older one, which is not in the list", red, "Linux |a |5.14.0-600.1.1.el9_7.x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}}, Gone, []Verdict{There}},
		{"cut before the architecture", red, "Linux |a |" + newEl + " |" + smp + "|", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}}, Gone, nil},
		{"cut inside the version", red, "Linux |a |5.14.0-687.6", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}}, Gone, nil},
		{"cut inside the build of Debian", deb, "Linux |a |6.1.0-50-amd64 |" + smp + "Debian 6.1.1", "linux-image-6.1.0-50-amd64", "6.1.176-1", "6.1.195-1", l{"linux-image-6.1.0-59-amd64": {"6.1.195-1"}}, Gone, nil},
		{"other words of the agent", deb, "Linux|a|6.1.0-50-amd64|unknown|x86_64", "linux-image-6.1.0-50-amd64", "6.1.176-1", "6.1.195-1", l{"linux-image-6.1.0-59-amd64": {"6.1.195-1"}}, Gone, nil},
		{"a name with a line in it", red, "Linux |a |b |" + newEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}}, Gone, nil},
		{"container of the same distribution on an older machine", red, "Linux |a |" + oldEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{}, Gone, nil},
		{"container on a newer machine, its own package is old", red, "Linux |a |" + newEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {oldEl}}, Gone, []Verdict{There}},
		{"only the tool for live patches", red, "Linux |a |" + oldEl + ".x86_64 |" + smp + "|x86_64", "kernel-core", oldEl, newEl, l{"kernel-core": {newEl}, "kpatch": {"0.9.7-4.el9"}}, Gone, []Verdict{There}},
		{"Amazon, a kernel with its number in the name", amz, "Linux |a |6.12.20-23.97.amzn2023.x86_64 |" + smp + "|x86_64", "kernel6.12", "6.12.20-23.97.amzn2023", "6.12.40-60.114.amzn2023", l{"kernel6.12": {"6.12.40-60.114.amzn2023"}}, Gone, []Verdict{There}},
		{"Red Hat, one file for virtual machines", red, "Linux |a |" + oldEl + ".x86_64 |" + smp + "|x86_64", "kernel-uki-virt", oldEl, newEl, l{"kernel-uki-virt": {newEl}}, Gone, []Verdict{There}},
		{"Red Hat, real time with debugging", red, "Linux |a |" + oldEl + ".x86_64+rt-debug |" + smp + "|x86_64", "kernel-rt-debug-core", oldEl, newEl, l{"kernel-rt-debug-core": {newEl}}, Gone, []Verdict{There}},
		{"Debian, not signed", deb, "Linux |a |6.1.0-50-amd64 |" + smp + "Debian 6.1.176-1 (2026-07-02) |x86_64", "linux-image-6.1.0-50-amd64-unsigned", "6.1.176-1", "6.1.195-1", l{"linux-image-6.1.0-59-amd64-unsigned": {"6.1.195-1"}}, Gone, []Verdict{There}},
		{"Ubuntu, a later kernel for an older release", ubu, "Linux |a |6.8.0-31-generic |#31~22.04.1-Ubuntu SMP |x86_64", "linux-image-6.8.0-31-generic", "6.8.0-31.31~22.04.1", "6.8.0-100.100~22.04.1", l{"linux-image-6.8.0-163-generic": {"6.8.0-163.163~22.04.1"}}, Gone, []Verdict{There}},
		{"Ubuntu, in a cloud", ubu, "Linux |a |6.8.0-1012-aws |#13-Ubuntu SMP |x86_64", "linux-image-6.8.0-1012-aws", "6.8.0-1012.13", "6.8.0-1020.22", l{"linux-image-6.8.0-1020-aws": {"6.8.0-1020.22"}}, Gone, []Verdict{There}},
		{"Oracle, its own kernel", "Oracle Linux Server 9.4", "Linux |a |5.15.0-205.149.5.1.el9uek.x86_64 |" + smp + "|x86_64", "kernel-uek-core", "5.15.0-205.149.5.1.el9uek", "5.15.0-300.1.1.el9uek", l{"kernel-uek-core": {"5.15.0-300.1.1.el9uek"}}, Gone, []Verdict{There}},
	} {
		for _, grave := range []bool{false, true} {
			now := Make([]Host{{ID: "001@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active", Kernel: UnameOf(c.uname)}}}, nil)
			now.Updated = time.Now()
			p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(c.os), Grave: grave, Programs: []Program{{Name: c.name, Versions: c.before, Condition: "Package less than " + c.limit}}}
			got, left := p.verdict(now, map[string]map[string][]string{"001": c.now})
			bad := got == c.never || grave && got == Updated
			if len(c.only) > 0 {
				bad = bad || got != c.only[0]
			}
			if bad {
				t.Errorf("WRONG %s, grave %v: verdict %d %+v %s", c.what, grave, got, left, left.Proof)
			} else {
				t.Logf("%s, grave %v: %d %s", c.what, grave, got, left.Reason)
			}
		}
	}
}
