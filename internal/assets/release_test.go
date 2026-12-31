package assets

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Each release of a distribution has limits of its own. The second scan has a filter, so it does not name the flaw.
func TestAnotherReleaseOfTheSystem(t *testing.T) {
	const fixes, leaves, stays = "fixed", "new version", "open"
	for _, c := range []struct {
		what, kind, before, now string // of the system
		pkg, had, has, limit    string
		host, image             string
	}{
		{"Ubuntu, the next release", "ubuntu", "Ubuntu 20.04", "Ubuntu 22.04", "curl", "7.68.0-1ubuntu2.18", "7.81.0-1ubuntu1.1", "7.68.0-1ubuntu2.20", stays, leaves},
		{"Ubuntu, half a year later", "ubuntu", "Ubuntu 24.04", "Ubuntu 24.10", "curl", "8.5.0-2ubuntu10.1", "8.9.1-2ubuntu2", "8.5.0-2ubuntu10.4", stays, leaves},
		{"Ubuntu, the same release", "ubuntu", "Ubuntu 22.04", "Ubuntu 22.04", "curl", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.15", fixes, fixes},
		{"Ubuntu, nobody names it, the same version", "ubuntu", "", "", "curl", "7.81.0-1ubuntu1.1", "7.81.0-1ubuntu1.15", "7.81.0-1ubuntu1.15", fixes, fixes},
		{"Ubuntu, nobody names it, another version", "ubuntu", "", "", "curl", "7.68.0-1ubuntu2.18", "7.81.0-1ubuntu1.1", "7.68.0-1ubuntu2.20", stays, leaves},
		{"Debian, without a mark in the version", "debian", "Debian 11.9", "Debian 12.5", "zsh", "5.8-6", "5.9-4", "5.8-7", stays, leaves},
		{"Debian, with a mark", "debian", "Debian 11", "Debian 12", "curl", "7.74.0-1.3+deb11u7", "7.88.1-10+deb12u1", "7.74.0-1.3+deb11u10", stays, leaves},
		{"Debian, an update of the same release", "debian", "Debian 12.4", "Debian 12.8", "zsh", "5.9-4", "5.9-4+deb12u1", "5.9-4+deb12u1", fixes, fixes},
		{"Debian, a kernel of the same release", "debian", "Debian 12.4", "Debian 12.8", "linux-libc-dev", "6.1.76-1", "6.1.115-1", "6.1.112-1", fixes, fixes},
		{"Red Hat", "redhat", "Red Hat Enterprise Linux 8.10", "Red Hat Enterprise Linux 9.4", "curl", "7.61.1-30.el8", "7.76.1-20.el9", "7.61.1-34.el8", stays, leaves},
		{"Red Hat, the next minor release", "redhat", "Red Hat Enterprise Linux 9.2", "Red Hat Enterprise Linux 9.4", "curl", "7.76.1-23.el9", "7.76.1-29.el9_4", "7.76.1-26.el9_2.1", fixes, fixes},
		{"Alpine", "alpine", "Alpine 3.18.4", "Alpine 3.19.1", "openssl", "3.1.2-r0", "3.1.4-r2", "3.1.2-r1", stays, leaves},
		{"Alpine, the same branch", "alpine", "Alpine 3.18.4", "Alpine 3.18.6", "openssl", "3.1.2-r0", "3.1.4-r5", "3.1.4-r1", fixes, fixes},
		{"SUSE", "suse", "SUSE Linux Enterprise Server 15.5", "SUSE Linux Enterprise Server 15.6", "curl", "8.0.1-150400.5.23.1", "8.6.0-150600.2.1", "8.0.1-150400.5.41.1", stays, leaves},
		{"one without releases", "wolfi", "Wolfi 20230201", "Wolfi 20230201", "curl", "8.4.0-r0", "8.9.0-r0", "8.5.0-r0", fixes, fixes},
		{"it is gone in the next release", "debian", "Debian 11", "Debian 12", "python2", "2.7.18-8", "", "", fixes, fixes},
		{"a library, whose limits are the same everywhere", "npm app/package-lock.json", "Debian 11", "Debian 12", "lodash", "4.17.20", "4.17.21", "4.17.21", fixes, fixes},
	} {
		for kind, want := range map[string]string{Host: c.host, Image: c.image} {
			scan := func(build, os, version string, flawed bool) report.Report {
				r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: kind, Name: "web:1", OS: os}, Packages: &report.Packages{Worth: report.Complete}}
				if kind == Image {
					r.Asset.ID = build
				}
				r.Packages.Put(c.kind, "zlib", "1.2-1")
				r.Findings = []report.Finding{f("CVE-2026-2", "zlib", "1.2-1", "", "High")}
				if version != "" {
					r.Packages.Put(c.kind, c.pkg, version)
				}
				if flawed {
					r.Findings = append(r.Findings, f("CVE-2026-1", c.pkg, version, c.limit, "Medium"))
				}
				return r
			}
			b := newBench(t)
			b.take(scan("sha256:a", c.before, c.had, true))
			b.take(scan("sha256:b", c.now, c.has, false))
			got, why := stays, ""
			switch l := b.set.all[0].Lost["CVE-2026-1"]; {
			case len(b.last.Fixed) == 1:
				got = fixes
			case len(b.last.Left) == 1 && b.last.Left[0].Why == triage.WhyNewVersion:
				got = leaves
			case l != nil:
				why = l.Why
			}
			if got != want {
				t.Errorf("%s, %s: %s %s, expected %s", c.what, kind, got, why, want)
			}
		}
	}
}

func TestSameRelease(t *testing.T) {
	for _, c := range []struct {
		before, now string
		want        triage.Sameness
	}{
		{"Ubuntu 22.04", "Linux Kernel 5.15 on Ubuntu 22.04", triage.Yes}, {"Ubuntu 22.04.3 LTS", "Ubuntu 22.04.5 LTS", triage.Yes}, {"Ubuntu 22.04", "Ubuntu 22.10", triage.No},
		{"Debian GNU/Linux 12 (bookworm)", "Debian 12.8", triage.Yes}, {"CentOS 8", "Rocky Linux 8.9", triage.Yes}, {"AlmaLinux 8.9", "AlmaLinux 9.1", triage.No},
		{"", "Debian 12", triage.Unknown}, {"Linux Kernel 5.15", "Linux Kernel 6.1", triage.Unknown}, {"openSUSE Tumbleweed", "openSUSE Tumbleweed", triage.Yes},
		{"SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Server 15.5", triage.Yes}, {"SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Server 15 SP6", triage.No},
		{"Debian 11, Ubuntu 20.04", "Debian 12", triage.Unknown}, {"Debian 12", "Alpine 3.19", triage.No}, {"Amazon Linux 2", "Amazon Linux 2023", triage.No},
	} {
		if got := triage.SameRelease(c.before, c.now); got != c.want {
			t.Errorf("%s and %s: %d, expected %d", c.before, c.now, got, c.want)
		}
	}
}
