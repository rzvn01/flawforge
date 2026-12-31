package app

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// What is remembered about findings is what would be worked out again, whatever has changed since: the finding, its host,
// the kernel that runs, the programs of the host, or what Wazuh reports about the CVE today.
func TestRememberedVerdicts(t *testing.T) {
	before := triage.AwayFor
	defer func() { triage.AwayFor = before }()
	triage.AwayFor = 24 * time.Hour // other tests here do without
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	used, words := 0, map[string]int{}
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 12))
		type host struct {
			os     string
			kernel *triage.Uname
			list   map[string][]string // nil: nobody asked
			today  []triage.Record
		}
		names := []string{"p0", "p1", "linux-image-6.1.0-18-amd64", "kernel", "kernel-core", "Python 3.11.4 (64-bit)", "Python 3.11.5 (64-bit)", "libssl3", "libssl3t64"}
		cves := []string{"CVE-1", "CVE-2024-0340", "CVE-2"} // Red Hat says which kernel repairs the second one
		version := func() string {
			return []string{"1.0", "1.1", "1.2", "1.3", "1.4", "6.1.76-1", "6.1.90-1", "5.14.0-427.13.1.el9_4", "5.14.0-503.11.1.el9_5"}[r.IntN(9)]
		}
		text := func() string {
			return []string{"", "Package less than 1.3", "Package less than 1.4", "Package less than 6.1.90-1", "Package equal to 1.2"}[r.IntN(5)]
		}
		system := func() string {
			return []string{"Debian GNU/Linux 12", "Ubuntu 22.04.5 LTS", "Ubuntu 24.04.1 LTS", "Red Hat Enterprise Linux 9.4", "Microsoft Windows 10 Pro 10.0.19045.5608", "Microsoft Windows 10 Pro 10.0.19045.5011"}[r.IntN(6)]
		}
		list := func() map[string][]string {
			if r.IntN(6) == 0 {
				return nil
			}
			out := map[string][]string{}
			for _, name := range names {
				if r.IntN(3) == 0 {
					out[name] = []string{version()}
				}
			}
			if r.IntN(4) == 0 {
				out[triage.PartOfList] = nil
			}
			if r.IntN(4) == 0 {
				out[triage.Several] = []string{names[r.IntN(len(names))]}
			}
			return out
		}
		record := func() triage.Record {
			return triage.Record{CVE: cves[r.IntN(3)], Severity: "High", Package: names[r.IntN(len(names))], Version: version(), Condition: text()}
		}
		programs := func(os string) (out []triage.Program) {
			for range r.IntN(3) {
				out = append(out, triage.Program{Name: names[r.IntN(len(names))], Condition: text(), Versions: version(), Noted: triage.Noted(r.IntN(4)), Guess: r.IntN(5) == 0, More: r.IntN(9) == 0, Borrowed: r.IntN(9) == 0})
			}
			if r.IntN(5) == 0 {
				out = append(out, triage.Program{Name: os, System: true, Condition: "Package less than 10.0.19045.5371", Versions: "10.0.19045.5011"})
			}
			return
		}
		hosts := make([]host, 4)
		for n := range hosts {
			hosts[n] = host{system(), nil, list(), []triage.Record{record()}}
		}
		var fixes []triage.Pending
		for n := range 12 {
			h := &hosts[n%4]
			fixes = append(fixes, triage.Pending{Change: triage.Change{CVE: cves[r.IntN(3)], Host: fmt.Sprintf("%03d@h", n%4), Severity: 1 + r.IntN(4)}, Since: now.Add(-time.Duration(r.IntN(200)) * time.Hour), Programs: programs(h.os), Family: triage.OSFamily(h.os), Grave: r.IntN(3) == 0})
		}
		remembered := &triage.Verdicts{}
		for step := range 12 {
			now = now.Add(time.Duration(r.IntN(8)) * time.Hour)
			b, lists := triage.NewBuilder(), map[string]map[string][]string{}
			for n, h := range hosts {
				id := fmt.Sprintf("%03d", n)
				to := &triage.Host{ID: id + "@h", Name: "h", OS: h.os, Agent: &triage.Agent{Status: "active", Kernel: h.kernel}}
				for i := range h.today {
					b.Add(to, &h.today[i])
				}
				if h.list != nil {
					lists[id] = h.list
				}
			}
			next := b.Finish(now)
			ask := func(_, _ []string) map[string]map[string][]string { return lists }
			if r.IntN(12) == 0 {
				ask = func(_, _ []string) map[string]map[string][]string { return nil }
			}
			run := func(v *triage.Verdicts) string {
				sure, updated, seen := (&World{Now: func() time.Time { return now }, Inv: next, Sum: &triage.Summary{}}).confirm(slices.Clone(fixes), nil, next, ask, 24*time.Hour, v, func() { used++ })
				words["sure"], words["updated"], words["seen"] = words["sure"]+len(sure), words["updated"]+len(updated), words["seen"]+len(seen)
				return fmt.Sprintf("%+v\n%+v\n%+v", describeAll(sure), describeAll(updated), describeAll(seen))
			}
			want := run(nil)
			for _, when := range []string{"before the transaction", "in it"} {
				if got := run(remembered); got != want {
					t.Fatalf("seed %d, step %d, %s: remembered\n%s\nworked out\n%s", seed, step, when, got, want)
				}
			}
			h, p := &hosts[r.IntN(4)], &fixes[r.IntN(len(fixes))]
			switch r.IntN(14) {
			case 0:
				h.os = system()
			case 1:
				h.kernel = triage.UnameOf("Linux |h |" + []string{"6.1.0-18-amd64", "5.14.0-427.13.1.el9_4.x86_64", "5.14.0-503.11.1.el9_5.x86_64"}[r.IntN(3)] + " |#1 SMP PREEMPT_DYNAMIC Debian " + version() + " (2024-11-22) |x86_64")
			case 2, 3:
				h.list = list()
			case 4, 5:
				h.today = append(h.today, record())
			case 6:
				h.today = h.today[:1]
			case 7:
				p.Shown = !p.Shown
			case 8:
				p.Program, p.Version = names[r.IntN(len(names))], version()
				if n, _ := strconv.Atoi(p.Host[:3]); len(p.Programs) > 0 && len(hosts[n].list[p.Programs[0].Name]) > 0 && r.IntN(4) > 0 {
					p.Program, p.Version = p.Programs[0].Name, hosts[n].list[p.Programs[0].Name][0] // as it was seen before
				}
			case 9:
				p.Grave = !p.Grave
			case 10:
				p.Programs = programs(h.os)
			case 11:
				p.Family = triage.OSFamily(system())
			case 12:
				if len(p.Programs) > 0 {
					p.Program = p.Programs[r.IntN(len(p.Programs))].Name // the version stays
				}
			case 13: // two CVEs of one host that differ in nothing else
				for i := range fixes {
					if q := &fixes[i]; q.Host == p.Host {
						q.Programs, q.Program, q.Version, q.Family, q.Grave = p.Programs, p.Program, p.Version, p.Family, p.Grave
					}
				}
			}
		}
	}
	if used == 0 {
		t.Error("nobody has kept the connection awake")
	}
	for what, n := range map[string]int{"sure": 300, "updated": 100, "seen": 5000} {
		if words[what] < n {
			t.Errorf("only %d %s", words[what], what)
		}
	}
}

func describeAll(list []triage.Pending) (out []string) {
	for _, p := range list {
		proof := "none"
		if p.Proof != nil {
			proof = fmt.Sprintf("%+v", reflect.ValueOf(*p.Proof))
		}
		p.Proof = nil
		out = append(out, fmt.Sprintf("%+v %s", p, proof))
	}
	return
}

// Nothing changes any more but the time, and a finding closes all the same: when the old version beside a new one has been
// missing for a day, and when the list of a new host is believed. A program that is only missing closes nothing. With what is
// remembered it closes at the same look as without.
func TestTimeAloneClosesAFinding(t *testing.T) {
	before := triage.AwayFor
	defer func() { triage.AwayFor = before }()
	triage.AwayFor = 24 * time.Hour // other tests here do without
	gone := map[string][]string{"other": {"1"}}
	beside := map[string][]string{"p": {"1.4"}, triage.Several: {"p"}}
	part := map[string][]string{"other": {"1"}, triage.PartOfList: nil}
	for _, c := range []struct {
		what  string
		list  func(look int) map[string][]string
		close int // at which look, six hours from one to the next
	}{
		{"a program that is only missing", func(int) map[string][]string { return gone }, -1},
		{"a new version beside the old one", func(int) map[string][]string { return beside }, 4},
		{"the list of a new host", func(look int) map[string][]string {
			if look < 2 {
				return part
			}
			return beside
		}, 6},
		{"a list that is never believed", func(int) map[string][]string { return part }, -1},
	} {
		for _, early := range []bool{false, true} {
			play := func(v *triage.Verdicts) (log []string, closed int) {
				began := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
				p := triage.Pending{Change: triage.Change{CVE: "CVE-1", Host: "001@h", Severity: 3, Day: "2026-12-20"}, Since: began.Add(-72 * time.Hour), Family: triage.OSFamily("Debian GNU/Linux 12"), Shown: true,
					Programs: []triage.Program{{Name: "p", Condition: "Package less than 1.3", Versions: "1.0", Noted: 1}}}
				for look := range 12 {
					now := began.Add(time.Duration(look) * 6 * time.Hour)
					b := triage.NewBuilder()
					b.Add(&triage.Host{ID: "001@h", Name: "h", OS: "Debian GNU/Linux 12", Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}, &triage.Record{CVE: "CVE-9", Severity: "High", Package: "other", Version: "1"})
					next := b.Finish(now)
					ask := func(_, _ []string) map[string]map[string][]string {
						return map[string]map[string][]string{"001": c.list(look)}
					}
					w := &World{Now: func() time.Time { return now }, Inv: next, Sum: &triage.Summary{}}
					rows, soon := []triage.Pending{p}, []triage.Pending(nil)
					if early && look < 3 {
						rows, soon = nil, rows
					}
					w.confirm(slices.Clone(rows), slices.Clone(soon), next, ask, 24*time.Hour, v, nil) // before the transaction
					sure, updated, seen := w.confirm(rows, soon, next, ask, 24*time.Hour, v, nil)
					log = append(log, fmt.Sprintf("%d: %v / %v / %v", look, describeAll(sure), describeAll(updated), describeAll(seen)))
					if len(sure) > 0 {
						return log, look
					}
					if len(seen) > 0 {
						p = seen[0]
					}
				}
				return log, -1
			}
			want, closed := play(nil)
			if closed != c.close {
				t.Errorf("%s, early %t: closed at look %d instead of %d\n%s", c.what, early, closed, c.close, strings.Join(want, "\n"))
			}
			if got, _ := play(&triage.Verdicts{}); !slices.Equal(got, want) {
				t.Errorf("%s, early %t: remembered\n%s\nworked out\n%s", c.what, early, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
}
