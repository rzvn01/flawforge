package triage

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// An update of the same release is a sign, and only that: such a finding is not reported any more, and never fixed.
func TestNewerBuildOfUbuntuAndDebian(t *testing.T) {
	for _, c := range []struct {
		what, before, now string
		same, want        bool
	}{
		{"Ubuntu", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.15", true, true},
		{"nobody knows the release", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.15", false, false},
		{"the first update of Ubuntu", "1.2-3", "1.2-3ubuntu0.1", true, true},
		{"the version names the release", "3.0.2-0ubuntu0.22.04.1", "3.0.2-0ubuntu0.22.04.2", true, true},
		{"another one", "3.0.2-0ubuntu0.20.04.1", "3.0.2-0ubuntu0.22.04.1", true, false},
		{"another one behind a tilde", "1.7.2-0ubuntu1~20.04.1", "1.7.2-0ubuntu1~22.04.1", true, false},
		{"the same one behind a tilde", "1.7.2-0ubuntu1~22.04.1", "1.7.2-0ubuntu1~22.04.2", true, true},
		{"longer support", "7.68.0-1ubuntu2.22", "7.68.0-1ubuntu2.22+esm1", true, true},
		{"the first update of Debian", "5.9-4", "5.9-4+deb12u1", true, true},
		{"the first update of Debian, nobody knows the release", "5.9-4", "5.9-4+deb12u1", false, false},
		{"with an epoch", "1:9.2p1-2", "1:9.2p1-2+deb12u3", true, true},
		{"Debian, both name it", "5.9-4+deb12u1", "5.9-4+deb12u2", false, true},
		{"Debian, another release", "5.9-4+deb11u1", "5.9-4+deb12u1", true, false},
		{"built again, nothing else", "5.9-4", "5.9-4+b2", true, false},
		{"built again after an update", "5.9-4+deb12u1", "5.9-4+deb12u1+b1", true, false},
		{"built again for Ubuntu", "1.2-3", "1.2-3build1", true, false},
		{"built again twice", "1.2-3build1", "1.2-3build2", true, false},
		{"an update after it was built again", "1.2-3build1", "1.2-3ubuntu0.1", true, true},
		{"from somebody else", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.1+ppa1", true, false},
		{"from somebody else, higher", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.2~ppa3", true, false},
		{"from somebody else, for Debian", "8.2.1-1", "8.2.1-1+0~20240101.1+debian12~1.gbp1", true, false},
		{"a package made by hand", "7.81.0-1ubuntu1.1", "7.81.0-2local1", true, false},
		{"an older one", "7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.1", true, false},
		{"the same one", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.1", true, false},
		{"without a revision", "1.2ubuntu1", "1.2ubuntu2", true, false},
	} {
		if got := newerBuild(c.before, c.now, Dpkg, c.same); got != c.want {
			t.Errorf("%s: %s after %s: %v", c.what, c.now, c.before, got)
		}
		for _, o := range []Order{AnyOrder, Rpm, Apk, Numbers} {
			if c.before != "5.9-4+deb12u1" && newerBuild(c.before, c.now, o, c.same) {
				t.Errorf("%s: %s after %s in the order %d", c.what, c.now, c.before, o)
			}
		}
		for _, release := range []Sameness{Unknown, Yes, No} {
			for _, grave := range []bool{false, true} {
				list := &report.Packages{Worth: report.Complete}
				list.Put("ubuntu", "p", c.now)
				m := &Missing{CVE: "X", Packages: []Flawed{{Name: "p", Version: c.before}}, Kinds: []string{"ubuntu"}, Grave: grave}
				o := Judge(m, &Evidence{By: "x", At: time.Now(), Thing: Yes, Looked: true, Packages: list, Release: release, Order: Dpkg})
				if o.Word == FateFixed || o.Word != FateOpen && (grave || release == No) {
					t.Errorf("%s: release %d, grave %v: %+v", c.what, release, grave, o)
				}
				if release == Yes && c.same && !grave && (o.Word == FateNewVersion) != c.want {
					t.Errorf("%s: %+v", c.what, o)
				}
			}
		}
	}
}

// The same for what Wazuh does not report any more.
func TestAnUpdateOfUbuntuWithoutALimit(t *testing.T) {
	for _, c := range []struct {
		what, before, os string
		now              []string
		grave            bool
		want             Verdict
	}{
		{"updated", "Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", []string{"7.81.0-1ubuntu1.15"}, false, Updated},
		{"updated, critical", "Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", []string{"7.81.0-1ubuntu1.15"}, true, Unsure},
		{"nothing changed", "Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", []string{"7.81.0-1ubuntu1.10"}, false, Unsure},
		{"below the highest that had it", "Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", []string{"7.81.0-1ubuntu1.9"}, false, Unsure},
		{"the old one is there too", "Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", []string{"7.81.0-1ubuntu1.10", "7.81.0-1ubuntu1.15"}, false, Unsure},
		{"another release", "Ubuntu 22.04.3 LTS", "Ubuntu 22.10", []string{"7.81.0-1ubuntu1.15"}, false, Unsure},
	} {
		b := NewBuilder()
		add(t, b, Host{ID: "001@a", Name: "a", OS: c.os}, Record{CVE: "other", Package: "vim"})
		p := Pending{Change: Change{CVE: "X", Host: "001@a"}, Grave: c.grave, Family: OSFamily(c.before), Programs: []Program{{Name: "curl", Condition: "Package default status", Versions: "7.81.0-1ubuntu1.10"}}}
		if got, left := p.verdict(b.Finish(time.Now()), map[string]map[string][]string{"001": {"curl": c.now}}); got != c.want {
			t.Errorf("%s: verdict %d (%+v), want %d", c.what, got, left, c.want)
		}
	}
}
