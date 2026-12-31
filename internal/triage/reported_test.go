package triage

import (
	"testing"
	"time"
)

type hadBy struct{ name, before, limit string }

// askOwn is one question of Wazuh about a host. Before is the version with which its own finding was reported.
func askOwn(os string, findings []hadBy, list map[string][]string) (Verdict, Left) {
	now := Make([]Host{{ID: "001@a", Name: "a", OS: os, Agent: &Agent{Status: "active"}}}, nil)
	now.Updated = time.Now()
	p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Family: OSFamily(os)}
	for _, f := range findings {
		p.Programs = append(p.Programs, Program{Name: f.name, Versions: f.before, Condition: map[bool]string{true: "Package less than " + f.limit, false: "Package default status"}[f.limit != ""]})
	}
	return p.verdict(now, map[string]map[string][]string{"001": list})
}

const (
	red    = "Red Hat Enterprise Linux 9.8 (Plow)"
	deb    = "Debian GNU/Linux 12 (bookworm)"
	alpine = "Alpine Linux v3.19"
	win    = "Microsoft Windows 11 Pro 10.0.26100.1"
)

func TestReportedVersions(t *testing.T) {
	type l = map[string][]string
	for _, c := range []struct {
		what, os string
		had      []hadBy
		now      l
		fixed    bool
	}{
		// The version that had it is still there, however the comparison comes out.
		{"unchanged, the limit is lower by mistake", red, []hadBy{{"tool", "2.0-1.el9", "1.0-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"unchanged, epoch 0 or none", red, []hadBy{{"tool", "0:2.0-1.el9", "1.0-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"unchanged, none or epoch 0", red, []hadBy{{"tool", "2.0-1.el9", "1.0-1.el9"}}, l{"tool": {"0:2.0-1.el9"}}, false},
		{"unchanged, one of several packages", red, []hadBy{{"a", "1.0-1.el9", "2.0-1.el9"}, {"b", "3.0-1.el9", "2.0-1.el9"}}, l{"a": {"2.0-1.el9"}, "b": {"3.0-1.el9"}}, false},
		{"unchanged, two versions installed", red, []hadBy{{"tool", "2.0-1.el9", "1.0-1.el9"}}, l{"tool": {"2.0-1.el9", "3.0-1.el9"}}, false},
		{"unchanged, no system is known", "", []hadBy{{"tool", "2.0-1", "1.0-1"}}, l{"tool": {"2.0-1"}}, false},
		{"unchanged, a comparison in the wrong format", alpine, []hadBy{{"tool", "1.0_rc1-r0", "1.0-r0"}}, l{"tool": {"1.0_rc1-r0"}}, false},
		{"unchanged on Windows", win, []hadBy{{"Tool", "5.0", "4.0"}}, l{"Tool": {"5.0"}}, false},

		// The order of each format.
		{"apk, a preview is before the version", alpine, []hadBy{{"tool", "0.9-r0", "1.0-r0"}}, l{"tool": {"1.0_rc1-r0"}}, false},
		{"apk, a patch is after it", alpine, []hadBy{{"tool", "0.9-r0", "1.0-r0"}}, l{"tool": {"1.0_p1-r0"}}, true},
		{"dpkg, a tilde is before it", deb, []hadBy{{"tool", "0.9-1", "1.0-1"}}, l{"tool": {"1.0~rc1-1"}}, false},
		{"rpm, a tilde is before it", red, []hadBy{{"tool", "0.9-1.el9", "1.0-1.el9"}}, l{"tool": {"1.0~rc1-1.el9"}}, false},
		{"rpm, a caret is after it", red, []hadBy{{"tool", "0.9-1.el9", "1.0-1.el9"}}, l{"tool": {"1.0^git1-1.el9"}}, true},
		{"rpm, a number is after a word", red, []hadBy{{"tool", "252-70.el9", "252-79.el9_9.4.alma.1"}}, l{"tool": {"252-79.el9_9.alma.1"}}, false},

		// Real repairs must not get stuck.
		{"repaired", red, []hadBy{{"tool", "1.0-1.el9", "2.0-1.el9"}}, l{"tool": {"2.0-1.el9"}}, true},
		{"repaired, epoch 0 in the limit", red, []hadBy{{"tool", "1.0-1.el9", "0:2.0-1.el9"}}, l{"tool": {"2.0-1.el9"}}, true},
		{"repaired, only the build", red, []hadBy{{"tool", "1.0-1.el9", "1.0-2.el9"}}, l{"tool": {"1.0-2.el9"}}, true},
		// The price: it is a real repair, but another host was once reported with this version, and nobody notes which one was
		// whose. It stays open.
		{"another host had it with this version once", red, []hadBy{{"tool", "1.0-1.el9\n2.0-1.el9", "2.0-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"both of two", red, []hadBy{{"a", "1.0-1.el9", "2.0-1.el9"}, {"b", "1.0-1.el9", "2.0-1.el9"}}, l{"a": {"2.0-1.el9"}, "b": {"2.0-1.el9"}}, true},
		// The same price: perhaps it was removed, perhaps Wazuh has lost a part of the list. A person closes it.
		{"one repaired, one not in the list", red, []hadBy{{"a", "1.0-1.el9", "2.0-1.el9"}, {"b", "1.0-1.el9", "2.0-1.el9"}}, l{"a": {"2.0-1.el9"}}, false},
		{"not in the list", red, []hadBy{{"tool", "2.0-1.el9", "1.0-1.el9"}}, l{}, false},
		{"Debian", deb, []hadBy{{"tool", "1.0-1+deb12u1", "1.0-1+deb12u2"}}, l{"tool": {"1.0-1+deb12u2"}}, true},
		{"Debian, dfsg and a rebuild", deb, []hadBy{{"tool", "1.0+dfsg-1+b1", "1.0+dfsg-1+deb12u1"}}, l{"tool": {"1.0+dfsg-1+deb12u1"}}, true},
		{"Alpine", alpine, []hadBy{{"tool", "1.0-r1", "1.0-r2"}}, l{"tool": {"1.0-r2"}}, true},
		{"Windows", win, []hadBy{{"Tool", "4.0", "5.0"}}, l{"Tool": {"5.0"}}, true},
	} {
		got, left := askOwn(c.os, c.had, c.now)
		if (got == Gone) != c.fixed {
			t.Errorf("%s: verdict %d, %+v", c.what, got, left)
		}
	}
}

// A preview of a library comes before the version, whatever the system of the host is.
func TestPreviewsOfLibraries(t *testing.T) {
	for _, c := range []struct{ os, name, version, limit string }{
		{deb, "django", "4.2rc1", "4.2"}, {deb, "django", "4.2b1", "4.2"}, {red, "django", "4.2rc1", "4.2"}, {red, "requests", "2.32.0.dev1", "2.32.0"}, {deb, "x", "1.2.0-rc.1", "1.2.0"}, {alpine, "django", "4.2rc1", "4.2"}, {"Arch Linux", "django", "4.2rc1", "4.2"}, {win, "django", "4.2rc1", "4.2"}, {"", "django", "4.2rc1", "4.2"},
	} {
		got, left := askOwn(c.os, []hadBy{{c.name, "3.0", c.limit}}, map[string][]string{c.name: {c.version}})
		if got == Gone {
			t.Errorf("WRONG FIXED %q %s %s, limit %s %+v", c.os, c.name, c.version, c.limit, left)
		} else {
			t.Logf("%q %s: %d %s", c.os, c.version, got, left.Why)
		}
	}
}

// The comparison works for the others and is wrong for the version of this host, which is still there.
func TestTheReportedVersionIsWrittenInAnotherWay(t *testing.T) {
	const old = "1.0-1.el9\n1.1-1.el9\n1.2-1.el9\n"
	type l = map[string][]string
	for _, c := range []struct {
		what, os string
		had      []hadBy
		now      l
		fixed    bool
	}{
		{"the same text", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"epoch 0, then none", red, []hadBy{{"tool", old + "0:2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"none, then epoch 0", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"0:2.0-1.el9"}}, false},
		{"epoch 1, then none", red, []hadBy{{"tool", old + "1:2.0-1.el9", "1:1.5-1.el9"}}, l{"tool": {"2.0-1.el9"}}, false},
		{"another case", red, []hadBy{{"tool", old + "2.0RC-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0rc-1.el9"}}, false},
		{"a v in front", red, []hadBy{{"tool", old + "v2.0", "1.5"}}, l{"tool": {"2.0"}}, false},
		{"a space at the end", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0-1.el9 "}}, false},
		{"one of two versions", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0-1.el9", "3.0-1.el9"}}, false},
		{"one of two versions, the other way round", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"3.0-1.el9", "2.0-1.el9"}}, false},
		{"one of two packages", red, []hadBy{{"a", old + "2.0-1.el9", "1.5-1.el9"}, {"b", old, "1.5-1.el9"}}, l{"a": {"2.0-1.el9"}, "b": {"2.0-1.el9"}}, false},
		{"a higher one", red, []hadBy{{"tool", old + "2.0-1.el9", "1.5-1.el9"}}, l{"tool": {"2.0-2.el9"}}, true},
		{"the second package has the version that the first one had", red, []hadBy{{"a", old + "2.0-1.el9", "1.5-1.el9"}, {"b", old, "1.5-1.el9"}}, l{"a": {"2.1-1.el9"}, "b": {"2.0-1.el9"}}, true},
	} {
		got, left := askOwn(c.os, c.had, c.now)
		if (got == Gone) != c.fixed {
			t.Errorf("%s: verdict %d %+v", c.what, got, left)
		}
	}
}
