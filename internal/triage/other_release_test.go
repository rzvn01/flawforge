package triage

import (
	"slices"
	"testing"
	"time"
)

// A finding that is kept never names a version for another system: an administrator would look for one that does not
// exist there.
func TestAKeptFindingNamesNoVersionOfAnotherSystem(t *testing.T) {
	const el8, el9, el10 = "Red Hat Enterprise Linux 8.10", "Red Hat Enterprise Linux 9.6", "Red Hat Enterprise Linux 10.1"
	const for8, for10 = "Package less than 0:4.18.0-553.el8_10", "Package less than 0:6.12.0-264.24.1.el10_3"
	kernel := func(text string) Program {
		return Program{Name: "kernel-core", Condition: text, Versions: "4.18.0-1.el8"}
	}
	borrowed := kernel("Package less than 6.8.0-147")
	borrowed.Borrowed = true
	type row struct {
		os       string
		packages []string
		program  Program
		want     string // the version that repairs it
	}
	named := []string{"kernel-core"}
	for _, c := range []struct {
		what         string
		others, text string // what is reported on another host
		rows         []row
	}{
		{"an earlier version took that of another release", el10, for10, []row{{el8, nil, kernel(for10), ""}}},
		{"no scanner reports it any more", "", "", []row{{el8, nil, kernel(for10), ""}, {el9, named, kernel(for10), ""}}},
		{"its own version", el10, for10, []row{{el8, named, kernel(for8), "0:4.18.0-553.el8_10"}}},
		{"its own version from before, reported nowhere", "", "", []row{{el8, nil, kernel(for8), "0:4.18.0-553.el8_10"}}},
		{"a version without a release that another system has", "Ubuntu 24.04", "Package less than 6.8.0-147", []row{{el8, nil, kernel("Package less than 6.8.0-147"), ""}}},
		{"it is noted that it is from elsewhere", "", "", []row{{el8, named, borrowed, ""}}},
		{"another host of the system knows it", el10, for10, []row{{el8, nil, kernel(for10), "0:4.18.0-553.el8_10"}, {el8, nil, kernel(for8), "0:4.18.0-553.el8_10"}}},
		{"the same, the other way round", el10, for10, []row{{el8, nil, kernel(for8), "0:4.18.0-553.el8_10"}, {el8, nil, kernel(for10), "0:4.18.0-553.el8_10"}}},
		{"the versions for Windows are the same everywhere", "Microsoft Windows 11 Pro 10.0.26100.1", "Package less than 130", []row{{"Microsoft Windows 10 Pro 10.0.19045.1", nil, kernel("Package less than 130"), "130"}}},
	} {
		b := NewBuilder()
		if c.others != "" {
			add(t, b, Host{ID: "other", Name: "other", OS: c.others}, Record{CVE: "X", Package: "kernel-core", Version: "1", Condition: c.text})
		}
		var list []Pending
		for i, r := range c.rows {
			id := string(rune('a' + i))
			add(t, b, Host{ID: id, Name: id, OS: r.os}, Record{CVE: "Y", Package: "p", Version: "1", Condition: "Package less than 2"})
			list = append(list, Pending{Change: Change{CVE: "X", Host: id, Day: "2026-12-01"}, Packages: r.packages, Programs: []Program{r.program}})
		}
		inv := b.Finish(time.Now()).Keep(list)
		i := inv.CVE("X")
		for k, r := range c.rows {
			p := inv.Finding(i, inv.Host(list[k].Host))
			got := ""
			for _, f := range inv.Among().Fixes(i, "kernel-core", slices.Values([]int{p})) {
				if f != nil && f.Exact {
					got += f.Version
				}
			}
			if names := inv.Among().At(i, p); got != r.want || !slices.Equal(names, named) {
				t.Errorf("%s, %s: %v is fixed by %q, not by %q", c.what, r.os, names, got, r.want)
			}
		}
	}
}

func TestProgramsOfAnotherSystemAreMarked(t *testing.T) {
	b := NewBuilder()
	add(t, b, Host{ID: "1", Name: "h", OS: "Red Hat Enterprise Linux 8.10"}, Record{CVE: "X", Package: "curl", Version: "1", Condition: "Package less than 2"})
	add(t, b, Host{ID: "2", Name: "h", OS: "Microsoft Windows 11 Pro 10.0.26100.1"}, Record{CVE: "Y", Package: "curl", Version: "1", Condition: "Package less than 2"})
	inv := b.Finish(time.Now())
	for _, c := range []struct {
		cve, os string
		want    bool
	}{
		{"X", "Red Hat Enterprise Linux 8.10", false}, {"X", "Red Hat Enterprise Linux 9.6", true}, // for example after an upgrade
		{"Y", "Microsoft Windows 10 Pro 10.0.19045.1", false}, {"Y", "Ubuntu 24.04", true},
	} {
		if list := inv.ProgramsOf(c.cve, &Host{ID: "3", OS: c.os}); len(list) != 1 || list[0].Borrowed != c.want {
			t.Errorf("%s on %s: %+v", c.cve, c.os, list)
		}
	}
}
