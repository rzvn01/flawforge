package upgrade

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// copied is the same installation with a copy of the database. No program may run meanwhile.
func (s *site) copied() *site {
	s.t.Helper()
	c := *s
	from := s.db.Config().Database
	name := from + fmt.Sprint("_", sites.Add(1))
	s.db.Close(s.t.Context())
	main, err := pgx.Connect(s.t.Context(), strings.Replace(s.database, "/"+from, "/postgres", 1))
	ok(s.t, err)
	defer main.Close(context.Background())
	_, err = main.Exec(s.t.Context(), "CREATE DATABASE "+name+" TEMPLATE "+from)
	ok(s.t, err)
	s.db, err = pgx.Connect(s.t.Context(), s.database)
	ok(s.t, err)
	c.database = strings.Replace(s.database, "/"+from, "/"+name, 1)
	c.db, err = pgx.Connect(s.t.Context(), c.database)
	ok(s.t, err)
	c.env = map[string]string{}
	for k, v := range s.env {
		c.env[k] = v
	}
	c.env["DATABASE_URL"] = c.database
	s.t.Cleanup(func() {
		c.db.Close(context.Background())
		if main, err := pgx.Connect(context.Background(), strings.Replace(s.database, "/"+from, "/postgres", 1)); err == nil {
			main.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
			main.Close(context.Background())
		}
	})
	return &c
}

// shape is a way in which a finding can be gone from Wazuh when the update comes.
type shape struct {
	what   string
	record wazuhtest.Record
	second string            // another program with the same CVE
	then   map[string]string // the programs of the host afterwards
	os     string            // the system of the host afterwards
	fixed  bool              // it is really repaired
	// Another host with the same system had both programs too, and has repaired the first one since.
	neighbour bool
	named     bool   // another host with the same system has this CVE in a package that Wazuh names
	version   string // that is reported, when it is not 1
	crowd     int    // so many hosts have it, each in a version of its own; no list holds 900 of them
	counts    string // how the versions of the others are written
	runs      string // the kernel that runs afterwards; the one before has it at first
	unknown   bool   // nothing says that it is repaired; for Red Hat 9, which kernel runs
	silent    bool   // nobody has reported it for 20 days
}

const (
	oldWindows = "Microsoft Windows 10 Pro 10.0.19045.4000"
	newWindows = "Microsoft Windows 10 Pro 10.0.19045.6000"
	server     = "Microsoft Windows Server 2022 Standard 10.0.20348.2000"
	redHat     = "Red Hat Enterprise Linux 9.4"
	repaired   = "CVE-2024-0340"   // in the kernel of Red Hat 9 since 5.14.0-503.11.1.el9_5
	in99       = "CVE-2026-146197" // since 5.14.0-741.38.1.el9_9
	kernel98   = "5.14.0-687.10.1.el9_8"
	windows11  = "Microsoft Windows 11 Pro 10.0.26100."
	server2025 = "Microsoft Windows Server 2025 Standard 10.0.26100."
	kernel94   = "5.14.0-427.13.1.el9_4"
)

// uname is what Wazuh says about the kernel that runs.
func uname(host, kernel string) string {
	return "Linux |" + host + "|" + kernel + ".x86_64|#1 SMP PREEMPT_DYNAMIC|x86_64"
}

func shapes() []shape {
	list := []shape{
		{what: "program updated", then: map[string]string{"app": "9"}, fixed: true},
		{what: "program removed", then: map[string]string{"app": ""}}, // that it is missing proves nothing
		{what: "program as before", then: map[string]string{}},
		{what: "critical, program updated", record: wazuhtest.Record{Severity: "Critical", Score: 9.8}, then: map[string]string{"app": "9"}, fixed: true},
		{what: "two programs, both updated", second: "app two", then: map[string]string{"app": "9", "app two": "9"}, fixed: true},
		{what: "two programs, one updated", second: "app two", then: map[string]string{"app": "9"}},
		{what: "its other package is on other hosts only", record: wazuhtest.Record{CVE: "CVE-2026-2004", Package: "app"}, then: map[string]string{"app": "9"}, fixed: true},
		{what: "one updated, the neighbour the other one", second: "app two", then: map[string]string{"app two": "9"}, neighbour: true},
		{what: "the version is in the name", record: wazuhtest.Record{OS: oldWindows, Package: "App 1.0 (x64)"}, then: map[string]string{"App 1.0 (x64)": "", "App 9.0 (x64)": "9"}, fixed: true},
		{what: "no version repairs it, program updated", record: wazuhtest.Record{Condition: "Package default status"}, then: map[string]string{"app": "9"}},
		{what: "no version repairs it, program removed", record: wazuhtest.Record{Condition: "Package default status"}, then: map[string]string{"app": ""}},
		{what: "kernel, updated beside the old one", record: wazuhtest.Record{Package: "linux-image-6.1.0-1-amd64"}, then: map[string]string{"linux-image-6.1.0-9-amd64": "9"}},
		{what: "record without a package", record: wazuhtest.Record{Package: " "}, then: map[string]string{}},
		{what: "no package, a neighbour has one", record: wazuhtest.Record{Package: " "}, then: map[string]string{}, named: true},
		{what: "no package, that of a neighbour is here", record: wazuhtest.Record{Package: " "}, then: map[string]string{"app": "9"}, named: true},
		{what: "Red Hat 9 kernel, gone, as before", record: wazuhtest.Record{OS: redHat, Package: "kernel"}, then: map[string]string{}},
		{what: "Red Hat 9 kernel, updated", record: wazuhtest.Record{OS: redHat, Package: "kernel"}, then: map[string]string{"kernel": "9"}, fixed: true, unknown: true},
		{what: "Red Hat 9 kernel, not in the list any more", record: wazuhtest.Record{OS: redHat, Package: "kernel-core"}, then: map[string]string{"kernel-core": ""}},
		{what: "Windows, updated", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package less than 10.0.19045.5000", System: true}, then: map[string]string{}, os: newWindows, fixed: true},
		{what: "Windows, as before", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package less than 10.0.19045.5000", System: true}, then: map[string]string{}, os: oldWindows},
		{what: "Windows, updated, but not far enough", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package less than 10.0.19045.5000", System: true}, then: map[string]string{}, os: "Microsoft Windows 10 Pro 10.0.19045.4500"},
		{what: "Windows, now another build line", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package less than 10.0.19045.5000", System: true}, then: map[string]string{}, os: "Microsoft Windows 11 Pro 10.0.22631.2000"},
		{what: "Windows Server, as before", record: wazuhtest.Record{OS: server, Package: server, Condition: "Package less than 10.0.20348.3000", System: true}, then: map[string]string{}, os: server},
		{what: "Windows, no condition, as before", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Unknown", System: true}, then: map[string]string{}, os: oldWindows},
		{what: "Windows, repaired by a hotfix", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package default status", System: true}, then: map[string]string{}, os: oldWindows, fixed: true, unknown: true},
		{what: "Windows, exactly at the limit", record: wazuhtest.Record{OS: oldWindows, Package: oldWindows, Condition: "Package less than 10.0.19045.5000", System: true}, then: map[string]string{}, os: "Microsoft Windows 10 Pro 10.0.19045.5000", fixed: true},
		{what: "Red Hat 9 kernel, below Red Hat's limit", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: repaired}, version: kernel94, then: map[string]string{"kernel-core": "5.14.0-503.10.1.el9_5"}},
		{what: "Red Hat 9 kernel, at Red Hat's limit", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: repaired}, version: kernel94, then: map[string]string{"kernel-core": "5.14.0-503.11.1.el9_5"}, fixed: true, unknown: true},
		{what: "Red Hat 9 kernel, at the limit, and it runs", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: repaired}, version: kernel94, then: map[string]string{"kernel-core": "5.14.0-503.11.1.el9_5"}, runs: "5.14.0-503.11.1.el9_5", fixed: true},
		{what: "Red Hat 9 kernel, at the limit, not started", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: repaired}, version: kernel94, then: map[string]string{"kernel-core": "5.14.0-503.11.1.el9_5"}, runs: kernel94},
		{what: "Red Hat 9 kernel, as before, repaired since", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: repaired}, version: kernel94, then: map[string]string{}},
		{what: "hundreds of versions, another one with it", record: wazuhtest.Record{Package: "many"}, version: "4.5", crowd: 900, then: map[string]string{"many": "4.6"}},
		{what: "hundreds of versions, as before", record: wazuhtest.Record{Package: "many"}, version: "4.5", crowd: 900, then: map[string]string{}},
		{what: "hundreds of versions, updated", record: wazuhtest.Record{Package: "many"}, version: "4.5", crowd: 900, then: map[string]string{"many": "9"}, fixed: true},
		{what: "hundreds of versions, removed", record: wazuhtest.Record{Package: "many"}, version: "4.5", crowd: 900, then: map[string]string{"many": ""}},
		{what: "hundreds of versions, Windows, updated", record: wazuhtest.Record{OS: oldWindows, Package: "Many"}, version: "4.5", crowd: 900, then: map[string]string{"Many": "9"}, fixed: true},
		{what: "hundreds of versions, Windows, another", record: wazuhtest.Record{OS: oldWindows, Package: "Many"}, version: "4.5", crowd: 900, then: map[string]string{"Many": "4.6"}},
		{what: "a list that fits, Windows, updated", record: wazuhtest.Record{OS: oldWindows, Package: "Some"}, version: "4.5", crowd: 300, then: map[string]string{"Some": "9"}, fixed: true},
		{what: "Chrome, 180 versions, updated", record: wazuhtest.Record{OS: oldWindows, Package: "Google Chrome", Condition: "Package less than 138.0.7204.49"}, version: "137.0.7151.68", crowd: 180, counts: "126.0.6478.%d", then: map[string]string{"Google Chrome": "138.0.7204.101"}, fixed: true},
		{what: "Chrome, 180 versions, exactly at the limit", record: wazuhtest.Record{OS: oldWindows, Package: "Google Chrome", Condition: "Package less than 138.0.7204.49"}, version: "137.0.7151.68", crowd: 180, counts: "126.0.6478.%d", then: map[string]string{"Google Chrome": "138.0.7204.49"}, fixed: true},
		{what: "Chrome, 180 versions, not far enough", record: wazuhtest.Record{OS: oldWindows, Package: "Google Chrome", Condition: "Package less than 138.0.7204.49"}, version: "137.0.7151.68", crowd: 180, counts: "126.0.6478.%d", then: map[string]string{"Google Chrome": "137.0.7151.120"}},
		{what: "Chrome, 40 versions, updated", record: wazuhtest.Record{OS: oldWindows, Package: "Google Chrome Beta", Condition: "Package less than 138.0.7204.49"}, version: "137.0.7151.68", crowd: 40, counts: "126.0.6478.%d", then: map[string]string{"Google Chrome Beta": "138.0.7204.101"}, fixed: true},
		{what: "Chrome, 40 versions, not far enough", record: wazuhtest.Record{OS: oldWindows, Package: "Google Chrome Beta", Condition: "Package less than 138.0.7204.49"}, version: "137.0.7151.68", crowd: 40, counts: "126.0.6478.%d", then: map[string]string{"Google Chrome Beta": "137.0.7151.120"}},
		{what: "macOS 15, without a build, as before", record: wazuhtest.Record{OS: "macOS 15", Package: "macOS 15", Condition: "Package less than 15.3", System: true}, then: map[string]string{}, os: "macOS 15"},
		{what: "macOS 15, now 15.4", record: wazuhtest.Record{OS: "macOS 15", Package: "macOS 15", Condition: "Package less than 15.3", System: true}, then: map[string]string{}, os: "macOS 15.4", fixed: true},
		{what: "Ubuntu without a version, updated", record: wazuhtest.Record{OS: "Ubuntu"}, then: map[string]string{"app": "9"}, fixed: true},
		{what: "Ubuntu without a version, as before", record: wazuhtest.Record{OS: "Ubuntu"}, then: map[string]string{}},
		{what: "Ubuntu, the system itself, as before", record: wazuhtest.Record{OS: "Ubuntu", Package: "Ubuntu", System: true}, then: map[string]string{}, os: "Ubuntu"},
		{what: "a list that fits, another one with it", record: wazuhtest.Record{Package: "some"}, version: "4.5", crowd: 300, then: map[string]string{"some": "4.6"}},
		{what: "a list that fits, one that others had", record: wazuhtest.Record{Package: "some"}, version: "4.5", crowd: 300, then: map[string]string{"some": "4.4.7"}},
		{what: "a list that fits, updated", record: wazuhtest.Record{Package: "some"}, version: "4.5", crowd: 300, then: map[string]string{"some": "9"}, fixed: true},
		{what: "a list that fits, removed", record: wazuhtest.Record{Package: "some"}, version: "4.5", crowd: 300, then: map[string]string{"some": ""}},
		{what: "Red Hat 9.8, repaired in 9.9 only", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: in99}, version: kernel98, then: map[string]string{"kernel-core": "5.14.0-687.62.1.el9_8"}},
		{what: "Red Hat 9.8, now 9.9 with the repair", record: wazuhtest.Record{OS: redHat, Package: "kernel-core", CVE: in99}, version: kernel98, then: map[string]string{"kernel-core": "5.14.0-741.38.1.el9_9"}, fixed: true, unknown: true},
		{what: "Windows 11, as far as Server 2025 needs", record: wazuhtest.Record{OS: windows11 + "1000", Package: windows11 + "1000", CVE: "CVE-2026-2901", Condition: "Package less than 10.0.26100.3000", System: true}, then: map[string]string{}, os: windows11 + "2500"},
		{what: "Server 2025, as far as it needs", record: wazuhtest.Record{OS: server2025 + "1000", Package: server2025 + "1000", CVE: "CVE-2026-2901", Condition: "Package less than 10.0.26100.2000", System: true}, then: map[string]string{}, os: server2025 + "2500", fixed: true},
		{what: "Windows 11, as far as it needs", record: wazuhtest.Record{OS: windows11 + "1000", Package: windows11 + "1000", CVE: "CVE-2026-2902", Condition: "Package less than 10.0.26100.3000", System: true}, then: map[string]string{}, os: windows11 + "3000", fixed: true},
		{what: "Server 2025, not far enough", record: wazuhtest.Record{OS: server2025 + "1000", Package: server2025 + "1000", CVE: "CVE-2026-2902", Condition: "Package less than 10.0.26100.4000", System: true}, then: map[string]string{}, os: server2025 + "3000"},
		{what: "reported nowhere for 20 days, host 1", record: wazuhtest.Record{Package: "quiet", CVE: "CVE-2026-2900"}, silent: true, then: map[string]string{}},
		{what: "reported nowhere for 20 days, host 2", record: wazuhtest.Record{Package: "quiet", CVE: "CVE-2026-2900"}, silent: true, then: map[string]string{}},
		{what: "reported nowhere for 20 days, host 3", record: wazuhtest.Record{Package: "quiet", CVE: "CVE-2026-2900"}, silent: true, then: map[string]string{}},
		{what: "Windows, a program updated", record: wazuhtest.Record{OS: oldWindows}, then: map[string]string{"app": "9"}, fixed: true},
	}
	for i := range list {
		r := &list[i].record
		r.Agent, r.Name, r.CVE, r.Type = fmt.Sprint(100+i), fmt.Sprint("host-", i), cmp.Or(r.CVE, fmt.Sprint("CVE-2026-", 2000+i)), "deb"
		if r.OS == "" {
			r.OS = "Ubuntu 22.04"
		} else if r.OS == "Ubuntu" {
			r.Type = "deb"
		} else if r.OS == redHat {
			r.Type = "rpm"
		} else {
			r.Type = "win"
		}
		if r.Package == "" {
			r.Package = "app"
		}
		if r.Package == " " {
			r.Package = ""
		}
		if r.Severity == "" {
			r.Severity, r.Score = "High", 7.5
		}
		r.Detected = time.Now().AddDate(0, 0, -30)
	}
	return list
}

// Findings that wait for their second look when the update comes. The new version must not call one fixed that is not, and
// has to call those fixed that the version before would have called so rightly.
func TestWaitingAtTheUpdate(t *testing.T) {
	everySite(t, waitingThen)
}

// The same when Wazuh drops them after the last read of the version before: only the new version sees that they are gone.
func TestGoneAtTheUpdate(t *testing.T) {
	everySite(t, goneThen)
}

// What is still reported at the update and repaired a day later: the everyday case. This version has seen it itself then.
func TestRepairedAfterTheUpdate(t *testing.T) {
	everySite(t, laterThen)
}

// The same with rounds, which carry on what the version before has stored.
func TestRepairedAfterTheUpdateWithRounds(t *testing.T) {
	everySite(t, roundsThen)
}

const (
	waitingThen = iota
	goneThen
	laterThen
	roundsThen
)

// A record of Wazuh without a package says that there can be more of them, so it matters whether a site has any.
const (
	noNameless   = "no record without a package"
	someNameless = "one record without a package stays"
	lastNameless = "the last records without a package go"
	noTrace      = "the last records without a package go, and each had a neighbour with one"
)

func everySite(t *testing.T, when int) {
	each(t, func(t *testing.T, version string) {
		for _, kind := range []string{noNameless, someNameless, lastNameless, noTrace} {
			t.Run(kind, func(t *testing.T) {
				t.Parallel()
				atTheUpdate(t, version, when, kind)
			})
		}
	})
}

func atTheUpdate(t *testing.T, version string, when int, kind string) {
	{
		s, list := newSite(t), shapes()
		if kind == noNameless {
			list = slices.DeleteFunc(list, func(x shape) bool { return x.record.Package == "" })
		}
		if kind == noTrace {
			list = slices.DeleteFunc(list, func(x shape) bool { return x.record.Package == "" && !x.named })
		}
		if kind == someNameless {
			s.agent(wazuhtest.Agent{ID: "902", Name: "stays", OS: "Ubuntu 22.04", Status: "active"})
			s.wazuh.SetProgram("902", "other", "1")
			s.wazuh.Write(wazuhtest.Record{Agent: "902", Name: "stays", OS: "Ubuntu 22.04", CVE: "CVE-2026-2999", Severity: "Low", Score: 2, Detected: time.Now()}, false)
		}
		for i := range list {
			x := &list[i]
			r := x.record
			agent := wazuhtest.Agent{ID: r.Agent, Name: r.Name, OS: r.OS, Status: "active"}
			if x.runs != "" {
				agent.Uname = uname(r.Name, x.version)
			}
			s.agent(agent)
			for n := range 25 { // so that one that is gone is no large part of the host
				more := r
				more.CVE, more.Package, more.Condition, more.System = fmt.Sprint("CVE-2026-", 3000+n), "other", "", false
				s.wazuh.SetProgram(r.Agent, "other", "1")
				s.wazuh.Write(more, false)
			}
			if r.Package != "" && !r.System {
				s.wazuh.SetProgram(r.Agent, r.Package, cmp.Or(x.version, "1"))
			}
			if x.version != "" {
				reported.Store(r.Agent+" "+r.Package, x.version)
			}
			s.wazuh.Write(r, false)
			for n := range x.crowd {
				beside := r
				beside.Agent, beside.Name = fmt.Sprint(10000+n), fmt.Sprint("crowd-", n)
				if r.OS == oldWindows {
					beside.Agent = fmt.Sprint(20000 + n)
				}
				reported.Store(beside.Agent+" "+r.Package, fmt.Sprintf(cmp.Or(x.counts, "4.4.%d"), n))
				s.agent(wazuhtest.Agent{ID: beside.Agent, Name: beside.Name, OS: r.OS, Status: "active"})
				s.wazuh.SetProgram(beside.Agent, r.Package, fmt.Sprintf(cmp.Or(x.counts, "4.4.%d"), n))
				s.wazuh.Write(beside, false)
			}
			if x.named {
				beside := r
				beside.Agent, beside.Name, beside.Package = "901", "named", "app"
				if kind == noTrace {
					beside.Agent = "050" // before the host, so that the CVE has a package from the start
					s.wazuh.Delete(r.Key(), false)
				}
				s.agent(wazuhtest.Agent{ID: beside.Agent, Name: "named", OS: r.OS, Status: "active"})
				s.wazuh.SetProgram(beside.Agent, "app", "1")
				s.wazuh.Write(beside, false)
				if kind == noTrace {
					s.wazuh.Write(r, false)
				}
			}
			if x.second != "" {
				two := r
				two.Package = x.second
				s.wazuh.SetProgram(r.Agent, two.Package, "1")
				s.wazuh.Write(two, false)
				if x.neighbour {
					for _, beside := range []wazuhtest.Record{r, two} {
						beside.Agent, beside.Name = "900", "neighbour"
						s.agent(wazuhtest.Agent{ID: "900", Name: "neighbour", OS: r.OS, Status: "active"})
						s.wazuh.SetProgram("900", beside.Package, "1")
						s.wazuh.Write(beside, false)
					}
				}
			}
		}
		if when == roundsThen {
			if !quick(this) || !quick(version) {
				t.Skip("no build of both whose rounds wait for seconds")
			}
			s.rounds, s.env["LISTEN_MINUTES"] = true, "15"
		}
		s.firstRead(version).stop()
		if when == roundsThen {
			s.nextDay(version).stop() // so that it has looked at every host more than once
		}
		if when == laterThen || when == roundsThen {
			days, _ := strconv.Atoi(cmp.Or(os.Getenv("UPGRADE_DAYS"), "1"))
			for range days {
				s.nextDay(this).stop()
			}
		}
		for i := range list {
			x := &list[i]
			r := x.record
			s.wazuh.Delete(r.Key(), false)
			if x.second != "" {
				two := r
				two.Package = x.second
				s.wazuh.Delete(two.Key(), false)
			}
			if x.neighbour {
				beside := r
				beside.Agent = "900"
				s.wazuh.SetProgram("900", r.Package, "9")
				s.wazuh.Delete(beside.Key(), false)
			}
			for name, version := range x.then {
				s.wazuh.SetProgram(r.Agent, name, version)
			}
			if x.runs != "" {
				s.agent(wazuhtest.Agent{ID: r.Agent, Name: r.Name, OS: r.OS, Status: "active", Uname: uname(r.Name, x.runs)})
			}
			if x.os != "" && x.os != r.OS {
				s.agent(wazuhtest.Agent{ID: r.Agent, Name: r.Name, OS: x.os, Status: "active"})
				for n := range 25 {
					more := r
					more.OS, more.CVE, more.Package, more.Condition, more.System = x.os, fmt.Sprint("CVE-2026-", 3000+n), "other", "", false
					s.wazuh.Write(more, false)
				}
			}
		}
		if when == waitingThen {
			s.nextDay(version).stop()
		}
		waits := s.stored()["triage_pending"]
		t.Logf("%d of %d wait", len(waits), len(list))
		longSilent := func(on *site) {
			for i := range list {
				if list[i].silent {
					_, err := on.db.Exec(t.Context(), `UPDATE triage_pending SET payload = jsonb_set(payload::jsonb, '{kept}', to_jsonb(to_char(now() - interval '20 days', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')))::text WHERE cve = $1 AND payload::jsonb ? 'kept'`, list[i].record.CVE)
					ok(t, err)
				}
			}
		}
		end := func(on *site, version string, more ...string) map[string]string {
			for range map[bool]int{false: 2, true: 4}[on.rounds] {
				on.nextDay(version, more...).stop()
			}
			longSilent(on)
			p := on.nextDay(version, more...)
			defer p.stop()
			out, has := map[string]string{}, on.stored()
			for i := range list {
				r := &list[i].record
				key := r.CVE + " " + r.Agent + "@" + r.Name
				out[key] = "waits"
				if w := has["triage_pending"][key]; w == nil {
					out[key] = "gone without a word"
				} else if inside, _ := w["payload"].(object); inside["kept"] != nil {
					out[key] = fmt.Sprintf("open again (%v %v)", inside["program"], inside["version"])
				}
				for _, table := range []string{"triage_left", "triage_changes"} {
					for _, c := range has[table] {
						if c["cve"] == r.CVE && c["host"] == r.Agent+"@"+r.Name && c["kind"] != "reopened" {
							out[key] = map[string]string{"triage_left": "left: " + fmt.Sprint(c["why"]), "triage_changes": "fixed"}[table]
						}
					}
				}
			}
			return out
		}
		before := s.copied()
		if when == laterThen || when == roundsThen {
			version = this // the one before has no part in what follows
		}
		if when == waitingThen {
			s.nextDay(this).stop()
			has := s.stored()
			var early, lost []string
			for i := range list {
				r := &list[i].record
				if r.System {
					continue // the build of the system tells, which is in no list
				}
				if removed := slices.Contains(slices.Collect(maps.Values(list[i].then)), ""); list[i].fixed && !removed {
					continue // the repaired version is there, and a part of a list can show that, too
				}
				id := r.CVE + " " + r.Agent + "@" + r.Name
				if waits[id] != nil && has["triage_pending"][id] == nil {
					lost = append(lost, list[i].what)
				}
				for _, c := range has["triage_changes"] {
					if c["cve"] == r.CVE && c["host"] == r.Agent+"@"+r.Name && c["kind"] != "reopened" {
						early = append(early, list[i].what)
					}
				}
			}
			says(t, true, "confirmed at the first read after the update", early)
			says(t, true, "does not wait any more after the first read", lost)
		}
		old, now := end(before, version), end(s, this)
		var lines, wrong, worse []string
		for i := range list {
			x := &list[i]
			id := x.record.CVE + " " + x.record.Agent + "@" + x.record.Name
			lines = append(lines, fmt.Sprintf("%-42s repaired: %-5v  %s: %-34s this: %s", x.what, x.fixed, version, old[id], now[id]))
			if !x.fixed && (now[id] == "fixed" || now[id] == "gone without a word") {
				wrong = append(wrong, x.what+"  "+string(mustJSON(waits[id]["payload"])))
			}
			if x.fixed && !x.unknown && now[id] != "fixed" && (old[id] == "fixed" || version == this) {
				worse = append(worse, x.what+": "+now[id]+"  "+string(mustJSON(waits[id]["payload"])))
			}
		}
		says(t, false, "what waited", lines)
		for i := range list {
			if r := &list[i].record; r.Package == "" {
				t.Logf("waited, %s: %s", list[i].what, mustJSON(waits[r.CVE+" "+r.Agent+"@"+r.Name]["payload"]))
			}
		}
		says(t, true, "called fixed and not repaired", wrong)
		says(t, true, "repaired, and not called so", worse)
	}
}
