package triage

import (
	"bytes"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

// Names of systems without a build that can be read. The build of a Mac stands behind its version and is not part of it.
func TestSystemsWithoutABuild(t *testing.T) {
	for _, c := range []struct {
		os, name string
		want     Verdict
	}{
		{"macOS 14.3", "macOS 14.2", Gone},
		{"macOS 14.3 (23D56)", "macOS 14.2 (23C64)", Gone},
		{"macOS Sonoma 14.3 (23D56)", "macOS Sonoma 14.2 (23C64)", Gone},
		{"macOS 14.3 (Sonoma)", "macOS 14.2", Gone},
		{"macOS 14.2 (23C64)", "macOS 14.2 (23C64)", There},
		{"macOS 14.2.1 (23C71)", "macOS 14.2 (23C64)", There},
		{"macOS 15.1 (24B83)", "macOS 14.2 (23C64)", Unsure},
		{"macOS Sonoma", "macOS 14.2", Unsure},
		{"macOS 15", "macOS 14.2", Unsure}, // an ordinary upgrade; nothing says what is repaired in 15
		{"macOS 15", "macOS 15", Unsure},
		{"Debian GNU/Linux 12", "Debian GNU/Linux 12", Unsure},
		{"Fedora Linux 41", "Fedora Linux 41", Unsure},
		{"Fedora Linux 41", "macOS 14.2", Unsure},
		{"macOS", "macOS 14.2", Unsure},
		{"macOS 14", "macOS 14.2", Unsure},
		{"macOS (23D56)", "macOS 14.2", Unsure},
		{"Microsoft Windows 11 Pro", "Microsoft Windows 11 Pro", Unsure},
		{"Microsoft Windows 11 Pro", "macOS 14.2", Unsure},
		{"", "macOS 14.2", Unsure},
		{"", "", Unsure},
		{"Ubuntu", "Ubuntu", Unsure},
		{"Ubuntu", "Ubuntu 22.04.4 LTS", Unsure},
		{"Arch Linux", "Arch Linux", Unsure},
		{"openSUSE Tumbleweed", "openSUSE Tumbleweed", Unsure},
		{"Debian GNU/Linux trixie/sid", "Debian GNU/Linux trixie/sid", Unsure},
		{"Some System", "Some System", Unsure},
	} {
		now := Make([]Host{{ID: "1@h", Name: "h", OS: c.os, Agent: &Agent{Status: "active"}}}, nil)
		p := &Pending{Change: Change{CVE: "C", Host: "1@h"}, Programs: []Program{{Name: c.name, Condition: "Package less than 14.3", System: true}}}
		if got, left := p.verdict(now, map[string]map[string][]string{"1": {}}); got != c.want {
			t.Errorf("%q, found on %q: %d %+v, expected %d", c.os, c.name, got, left, c.want)
		}
	}
}

// Whatever stands in the names, versions and conditions, there is a verdict.
func TestNothingMakesAVerdictFail(t *testing.T) { neverFails(t, rand.New(rand.NewPCG(1, 2)), 20000) }

func neverFails(t *testing.T, r *rand.Rand, rounds int) {
	parts := []string{"", " ", ".", "-", "_", ":", "~", "^", "+", "(", ")", "()", "0", "1", "9", "14.3", "10.0", "10.0.", "26100", "10.0.17763", "10.0.17763.1", "10.0.26100.1", "99999999999999999999999", "1:", "0:", ":1", "v", "rc1",
		"macOS", "Mac OS X", "macOS Sonoma", "Microsoft Windows 11 Pro", "Microsoft Windows Server 2019 Standard", "Microsoft Windows 10 Enterprise LTSC", "Windows", "Red Hat Enterprise Linux 9.8 (Plow)", "Red Hat Enterprise Linux", "Ubuntu 22.04.4 LTS", "Debian GNU/Linux 12", "Alpine Linux v3.19", "Arch Linux", "SUSE Linux Enterprise Server 15.5", "CentOS Stream 9",
		"5.14.0-687.42.1.el9_8", "5.14.0-", ".el9", "el9_", "7.4.0-503.40.1.el9_5", "kernel-core", "bpftool", "kernel", "curl", "ü", "\x00", "\n",
		"Package less than ", "Package less than or equal to ", "Package default status", "Package equal to ", "less than"}
	word := func() string {
		var b strings.Builder
		for range r.IntN(5) {
			b.WriteString(parts[r.IntN(len(parts))])
			if r.IntN(2) == 0 {
				b.WriteByte(' ')
			}
		}
		return b.String()
	}
	limit := func() string { return parts[len(parts)-5+r.IntN(5)] + word() }
	for range rounds {
		os, what := word(), ""
		cve := []string{"C", "CVE-2026-98403", "CVE-2023-20569"}[r.IntN(3)]
		h := Host{ID: "1@h", Name: "h", OS: os, Agent: &Agent{Status: "active"}}
		b := NewBuilder()
		if err := b.AddHost(&h); err != nil {
			continue
		}
		p := &Pending{Change: Change{CVE: cve, Host: "1@h"}, Version: word()}
		list := map[string][]string{}
		for range 1 + r.IntN(3) {
			x := Program{Name: word(), Condition: limit(), Others: limit(), Versions: word() + "\n" + word(), Noted: Noted(r.IntN(5)), System: r.IntN(2) == 0}
			p.Programs, list[x.Name] = append(p.Programs, x), []string{word(), word()}
			_ = b.Add(&Host{ID: "2@h", Name: "o", OS: word()}, &Record{CVE: cve, Severity: "High", Package: []string{x.Name, word()}[r.IntN(2)], Version: word(), Condition: limit()}) // odd ones are refused
		}
		func() {
			defer func() {
				if failed := recover(); failed != nil {
					t.Fatalf("%v: system %q, %q, %+v, installed %q\n%s", failed, os, what, p, list, debug.Stack())
				}
			}()
			now := b.Finish(time.Now())
			if n := now.CVE(cve); n >= 0 {
				what = fmt.Sprintf("%+v", now.CVEs[n].Conditions)
				now.ProgramsOf(cve, &now.Hosts[0])
			}
			p.verdict(now, map[string]map[string][]string{"1": list})
		}()
	}
}

// A fault in the program leaves the finding open, is logged once, and all others are judged.
func TestAWaitingFindingThatFails(t *testing.T) {
	var out bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	beforeVerdict = func(p *Pending) {
		if p.CVE != "right" {
			var none []int
			_ = none[len(p.CVE)]
		}
	}
	t.Cleanup(func() { beforeVerdict = nil; slog.SetDefault(old); clear(failures.at) })
	now := Make([]Host{{ID: "1@h", Name: "h", OS: "macOS Sonoma", Agent: &Agent{Status: "active"}}}, nil)
	var all []*Pending
	for _, cve := range []string{"CVE-1", "right", "CVE-22", "CVE-333"} {
		all = append(all, &Pending{Change: Change{CVE: cve, Host: "1@h"}, Programs: []Program{{Name: "curl", Condition: "Package less than 2", Versions: "1"}}})
	}
	got := map[string]Verdict{}
	StillThere(slices.Values(all), now, func(_, _ []string) map[string]map[string][]string {
		return map[string]map[string][]string{"1": {"curl": {"2"}}}
	}, func(p *Pending, v Verdict, left Left) {
		if got[p.CVE] = v; v == Unsure && !strings.Contains(left.Why, "failed") {
			t.Error(p.CVE, left)
		}
	})
	if len(got) != 4 || got["right"] != Gone || got["CVE-1"] != Unsure || got["CVE-22"] != Unsure || got["CVE-333"] != Unsure {
		t.Error(got)
	}
	log := out.String()
	if strings.Count(log, "level=ERROR") != 3 || !strings.Contains(log, "cve=CVE-1 ") || strings.Contains(log, "1@h") {
		t.Error(log)
	}
}
