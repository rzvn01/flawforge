package triage

import "testing"

func TestWhatWazuhSaysNothingAbout(t *testing.T) {
	const nine = "Red Hat Enterprise Linux 9.8 (Plow)"
	for _, x := range []struct {
		os, pkg string
		want    bool
	}{
		{nine, "kernel", true}, {nine, "kernel-core", true}, {nine, "kernel-rt-core", true}, {nine, "kernel-tools", true}, {nine, "bpftool", true}, {nine, "python3-perf", true}, {nine, "kpatch-patch-5_14_0-687_42_1", true},
		{"Red Hat Enterprise Linux 9", "rtla", true}, // the name of the family
		{nine, "openssl", false}, {nine, "perftools", false}, {nine, "rv-tools", false}, {nine, "kernelshark", false},
		{"Red Hat Enterprise Linux 8.10 (Ootpa)", "kernel-core", false}, {"Red Hat Enterprise Linux 10.1", "kernel-core", false},
		{"CentOS Stream 9", "kernel-core", true}, {"CentOS Stream 9", "openssl", false}, {"CentOS Stream 10", "kernel-core", false}, {"CentOS Linux 7.9.2009", "kernel", false},
		{"AlmaLinux 9.8", "kernel-core", false}, {"Rocky Linux 9.8", "kernel-core", false}, {"Oracle Linux Server 9.8", "kernel-core", false}, {"", "kernel", false},
	} {
		if got := SilentAbout(x.os, x.pkg); got != x.want {
			t.Errorf("%s on %q: %v", x.pkg, x.os, got)
		}
	}
}
