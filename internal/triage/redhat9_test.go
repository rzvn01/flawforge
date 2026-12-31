package triage

import (
	"regexp"
	"strings"
	"testing"
)

const (
	redHat9OS = "Red Hat Enterprise Linux 9.8 (Plow)"
	cveOne    = "CVE-2024-26581" // repaired in one minor release
	cveTwo    = "CVE-2026-74752" // in 687.66.1.el9_8 and 741.22.1.el9_9
)

func TestTheListOfRedHat(t *testing.T) {
	list := redHat9()
	if n := len(list.limits); n < 2000 || len(list.last) < 7 {
		t.Fatal(n, list.last)
	}
	cve := regexp.MustCompile(`^CVE-20\d\d-\d{4,}$`)
	for id, l := range list.limits {
		if !cve.MatchString(id) || !kernelBuild.MatchString(l.highest) || !kernelBuild.MatchString(l.lowest) || compareRpm(l.lowest, l.highest, false) > 0 {
			t.Error(id, l)
		}
	}
	for _, word := range []string{"Red Hat, Inc.", "CC BY 4.0", "https://creativecommons.org/licenses/by/4.0/", "https://security.access.redhat.com/data/csaf/v2/vex/"} {
		if head, _, _ := strings.Cut(redhat9, "\nCVE-"); !strings.Contains(head, word) {
			t.Error("the head does not say", word)
		}
	}
	if l := list.limits[cveTwo]; l.highest != "5.14.0-741.22.1.el9_9" || l.lowest != "5.14.0-687.66.1.el9_8" {
		t.Error(l)
	}
}

func TestKernelsOfRedHat9(t *testing.T) {
	const newest = "5.14.0-741.38.1.el9_9"
	type l = map[string][]string
	silent := "Package default status"
	for _, c := range []struct {
		what, os, cve string
		programs      string // that had it, with " " between them
		before        string // versions with which it was reported
		list          l
		runs          string // the kernel, or "" when nobody knows
		want          Verdict
		limit         string
	}{
		{"updated", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, newest, Gone, ""},
		{"exactly the limit", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-741.22.1.el9_9"}}, newest, Gone, ""},
		{"epoch 0", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"0:" + newest}}, newest, Gone, ""},
		{"nothing was updated", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-687.42.1.el9_8"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"updated, but not enough", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-687.65.1.el9_8"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"updated, and an old one is still there", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-687.42.1.el9_8", newest}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"the other way round", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest, "5.14.0-687.42.1.el9_8"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"between two repairs", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-687.66.1.el9_8"}}, newest, Unsure, "5.14.0-741.22.1.el9_9"},
		{"one of its packages is old", redHat9OS, cveTwo, "kernel-core kernel-modules", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}, "kernel-modules": {"5.14.0-687.42.1.el9_8"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"the finding names only a package beside the kernel", redHat9OS, cveTwo, "kernel", "5.14.0-687.42.1.el9_8", l{"kernel": {newest}, "kernel-core": {newest, "5.14.0-687.42.1.el9_8"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"no kernel is in the list", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{}, newest, Unsure, ""},

		{"reported with the repaired version before the repair was published", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8\n" + newest, l{"kernel-core": {newest}}, newest, Gone, ""},

		{"longer support, before its last common kernel", redHat9OS, cveTwo, "kernel-core", "5.14.0-427.13.1.el9_4", l{"kernel-core": {"5.14.0-427.13.1.el9_4"}}, newest, There, "5.14.0-741.22.1.el9_9"},
		{"longer support, below the limit", redHat9OS, cveTwo, "kernel-core", "5.14.0-427.13.1.el9_4", l{"kernel-core": {"5.14.0-427.85.1.el9_4"}}, newest, Unsure, "5.14.0-741.22.1.el9_9"},
		{"longer support, reported for this version", redHat9OS, cveTwo, "kernel-core", "5.14.0-427.85.1.el9_4", l{"kernel-core": {"5.14.0-427.85.1.el9_4"}}, newest, Unsure, "5.14.0-741.22.1.el9_9"},
		{"longer support, above the limit", redHat9OS, "CVE-2024-1086", "kernel-core", "5.14.0-427.10.1.el9_4", l{"kernel-core": {"5.14.0-427.85.1.el9_4"}}, newest, Gone, ""},

		{"bpftool of the same build", redHat9OS, "CVE-2024-1086", "kernel-core bpftool", "5.14.0-362.8.1.el9_3", l{"kernel-core": {newest}, "bpftool": {"7.4.0-503.40.1.el9_5"}}, newest, Gone, ""},
		{"bpftool of an old build", redHat9OS, "CVE-2024-1086", "kernel-core bpftool", "5.14.0-362.8.1.el9_3", l{"kernel-core": {newest}, "bpftool": {"7.2.0-362.8.1.el9_3"}}, newest, There, "5.14.0-427.13.1.el9_4"},
		{"bpftool that is not made from the kernel", redHat9OS, cveTwo, "kernel-core bpftool", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}, "bpftool": {"7.5.0-1.el9"}}, newest, Gone, ""},

		{"not in the list", redHat9OS, "CVE-2023-1", "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, newest, Unsure, ""},
		{"a kernel that somebody else built", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"6.12.9-1.el9.elrepo"}}, newest, Unsure, "5.14.0-741.22.1.el9_9"},
		{"another package has it, too", redHat9OS, cveTwo, "kernel-core tool", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}, "tool": {"1.0-1.el9"}}, newest, Unsure, ""},
		{"the old kernel still runs", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, "5.14.0-687.42.1.el9_8", There, "5.14.0-741.22.1.el9_9"},
		{"nobody knows which kernel runs", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, "", Updated, ""},
		{"a kernel for longer support runs", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, "5.14.0-427.85.1.el9_4", Unsure, "5.14.0-741.22.1.el9_9"},
		{"no list of this host", redHat9OS, cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", nil, newest, Unasked, ""},
		{"Red Hat 8", "Red Hat Enterprise Linux 8.10 (Ootpa)", cveTwo, "kernel-core", "4.18.0-553.el8_10", l{"kernel-core": {"5.14.0-687.42.1.el9_8"}}, newest, Updated, ""},
		{"Red Hat 10 with a kernel of 9", "Red Hat Enterprise Linux 10.1 (Coughlan)", cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {newest}}, newest, Unsure, ""},
		{"AlmaLinux", "AlmaLinux 9.9 (Olive Jaguar)", cveTwo, "kernel-core", "5.14.0-687.42.1.el9_8", l{"kernel-core": {"5.14.0-687.42.1.el9_8"}}, newest, Unsure, ""},
		{"no kernel at all", redHat9OS, cveTwo, "openssl", "3.0.7-6.el9", l{"openssl": {"3.0.7-28.el9_4"}}, newest, Updated, ""},
	} {
		now := Make([]Host{{ID: "001@a", Name: "a", OS: c.os, Agent: &Agent{Status: "active", Kernel: &Uname{Release: c.runs + ".x86_64"}}}}, nil)
		p := Pending{Change: Change{CVE: c.cve, Host: "001@a"}, Family: OSFamily(c.os)}
		for name := range strings.FieldsSeq(c.programs) {
			p.Programs = append(p.Programs, Program{Name: name, Versions: c.before, Condition: silent})
		}
		lists := map[string]map[string][]string{}
		if c.list != nil {
			lists["001"] = c.list
		}
		if got, left := p.verdict(now, lists); got != c.want || left.Limit != c.limit {
			t.Errorf("%s: verdict %d %+v, expected %d %s", c.what, got, left, c.want, c.limit)
		} else if got == Gone && !strings.Contains(left.Proof.String(), "Red Hat: repaired in 5.14.0-") {
			t.Errorf("%s: the proof does not name Red Hat: %s", c.what, left.Proof)
		}
	}

	// While Wazuh still reports the repaired version on another host, the two contradict each other.
	now := Make([]Host{{ID: "001@a", Name: "a", OS: redHat9OS, Agent: &Agent{Status: "active"}}, {ID: "002@b", Name: "b", OS: redHat9OS}}, nil)
	b := NewBuilder()
	for _, id := range []string{"001@a", "002@b"} {
		pkg, cve := "vim", "CVE-2027-1"
		if id == "002@b" {
			pkg, cve = "kernel-core", cveTwo
		}
		if err := b.Add(&Host{ID: id, Name: id[4:], OS: redHat9OS}, &Record{CVE: cve, Severity: "High", Package: pkg, Version: newest, Condition: silent, Seen: now.Updated}); err != nil {
			t.Fatal(err)
		}
	}
	p := Pending{Change: Change{CVE: cveTwo, Host: "001@a"}, Programs: []Program{{Name: "kernel-core", Versions: "5.14.0-687.42.1.el9_8", Condition: silent}}}
	if got, left := p.verdict(b.Finish(now.Updated), map[string]map[string][]string{"001": {"kernel-core": {newest}}}); got != Unsure || !strings.Contains(left.Why, "reported for this version now") {
		t.Errorf("reported at the moment: %d %+v", got, left)
	}
}

// A repair of 9.8 is not in every kernel of 9.9. The first ones of a minor release needed many repairs of their own, and
// Red Hat does not say it of all that it had made for the one before.
func TestARepairOfTheMinorReleaseBefore(t *testing.T) {
	list := redHat9()
	const newest = "5.14.0-741.38.1.el9_9"
	if list.newest != "el9_9" {
		t.Error("the last release in the list is", list.newest)
	}
	for _, c := range []struct {
		cve, limit, version string
		want                byRedHat
	}{
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", "5.14.0-741.14.1.el9_9", redHatOther},
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", "5.14.0-741.31.1.el9_9", redHatOther},
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", newest, redHatRepaired},
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", "5.14.0-687.66.1.el9_8", redHatRepaired},
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", "5.14.0-687.65.1.el9_8", redHatBelow},
		{cveTwo, "5.14.0-741.22.1.el9_9", "5.14.0-741.14.1.el9_9", redHatOther}, // between its two repairs
		{"CVE-2024-1086", "5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5", redHatRepaired},
		// A release that is not in the list: what 9.9 got last can be missing in its first kernels.
		{cveTwo, "5.14.0-741.22.1.el9_9", "5.14.0-801.5.1.el9_10", redHatOther},
		{"CVE-2026-98403", "5.14.0-687.66.1.el9_8", "5.14.0-801.5.1.el9_10", redHatRepaired},
		{"CVE-2024-1086", "5.14.0-427.13.1.el9_4", "5.14.0-801.5.1.el9_10", redHatRepaired},
	} {
		if l := list.limits[c.cve]; l.highest != c.limit {
			t.Fatal(c.cve, l)
		}
		if got, _ := redHatSays(c.cve, "kernel-core", c.version); got != c.want {
			t.Errorf("%s in %s: %d, expected %d", c.cve, c.version, got, c.want)
		}
	}
	// Whoever installs the newest kernel gets everything closed. In each other minor release the last one can only wait for
	// what was repaired later, or for the very few repairs that are not said to be in it.
	open := map[string]int{}
	for cve, l := range list.limits {
		if got, _ := redHatSays(cve, "kernel-core", newest); got != redHatRepaired {
			t.Errorf("%s stays open on the newest kernel: %d", cve, got)
		}
		for minor, last := range list.last {
			if got, _ := redHatSays(cve, "kernel-core", last); got == redHatOther && compareRpm(last, l.highest, false) >= 0 {
				open[minor]++
			}
		}
	}
	t.Log("nobody can tell on the last kernel of a minor release:", open)
	for minor, n := range open {
		if n > 5 {
			t.Error(minor, n)
		}
	}
	for minor, x := range list.apart {
		if compareRpm(x.lowest, x.highest, false) >= 0 || minorOf(x.lowest) != minor {
			t.Error(minor, x)
		}
	}
	if x := list.apart["el9_8"]; x.lowest != "5.14.0-687.22.1.el9_8" || x.highest != newest {
		t.Error(x)
	}
}

// CentOS Stream 9 loses its findings like Red Hat 9, but has builds of its own, which the list does not know.
func TestKernelsOfStream9(t *testing.T) {
	const stream, old, silent = "CentOS Stream 9", "5.14.0-687.el9", "Package default status"
	for _, c := range []struct {
		what, text, has string
		gone            bool
	}{
		{"nothing updated", silent, old, false},
		{"updated, and no limit is known", silent, "5.14.0-760.el9", false},
		{"updated below the limit of Wazuh", "Package less than 5.14.0-750.el9", "5.14.0-700.el9", false},
		{"updated to it", "Package less than 5.14.0-750.el9", "5.14.0-750.el9", true},
	} {
		h := Host{ID: "001@a", Name: "a", OS: stream, Agent: &Agent{Status: "active", Kernel: &Uname{Release: c.has + ".x86_64"}}}
		p := Pending{Change: Change{CVE: cveTwo, Host: h.ID}, Version: old, Family: stream, Programs: []Program{{Name: "kernel-core", Versions: old, Condition: c.text}}}
		got, left := p.verdict(Make([]Host{h}, nil), map[string]map[string][]string{"001": {"kernel-core": {c.has}}})
		if (got == Gone) != c.gone || got == Updated || left.Limit != "" || strings.Contains(left.Why, "Red Hat repaired") {
			t.Errorf("%s: %d %+v", c.what, got, left)
		}
	}
}
