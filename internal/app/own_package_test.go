package app

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// ownHosts have the same flaw, each in a package of its own, and none of them has that of another one. Two of them have
// the same system.
var ownHosts = []struct{ name, os, pkg, fix string }{
	{"ubuntu-d", "Ubuntu 24.04.1 LTS", "openssl-only-d", "3.4"},
	{"ubuntu-e", "Ubuntu 24.04.1 LTS", "libssl3t64-only-e", "3.5"},
	{"rhel-8", "Red Hat Enterprise Linux 8.10", "openssl-libs", "1.1.1k-12.el8"},
	{"rhel-9", "Red Hat Enterprise Linux 9.4", "compat-openssl11", "1.1.1k-14.el9"},
}

func ownInventory(t *testing.T, now time.Time, seen map[string]time.Time) *triage.Inventory {
	t.Helper()
	b := triage.NewBuilder()
	for i, x := range ownHosts {
		h := &triage.Host{ID: fmt.Sprintf("%03d@%s", i+1, x.name), Name: x.name, OS: x.os, Group: x.name, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		b.AddHost(h)
		add := func(cve, pkg, fix string, day time.Time) {
			if err := b.Add(h, &triage.Record{CVE: cve, Severity: "Critical", Package: pkg, Version: "1.0", Condition: "Package less than " + fix, Seen: day}); err != nil {
				t.Fatal(err)
			}
		}
		add("CVE-9", "bash", "9", now.AddDate(-1, 0, 0)) // something stays on every host
		if day, ok := seen[x.name]; ok {
			add("CVE-1", x.pkg, x.fix, day)
		}
	}
	return b.Finish(now)
}

// ownUpdated says that each host has its package in the version that repairs it.
func ownUpdated(_, _ []string) map[string]map[string][]string {
	out := map[string]map[string][]string{}
	for i, x := range ownHosts {
		out[fmt.Sprintf("%03d", i+1)] = map[string][]string{x.pkg: {x.fix}, "bash": {"1.0"}}
	}
	return out
}

func others(pkg string) (out []string) {
	for _, x := range ownHosts {
		if x.pkg != pkg {
			out = append(out, x.pkg)
		}
	}
	return
}

func TestEveryOutputHasThePackageOfTheHost(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	long := now.AddDate(-1, 0, 0)
	inv := ownInventory(t, now, map[string]time.Time{"ubuntu-d": long, "ubuntu-e": long, "rhel-8": long, "rhel-9": long})
	settings := config.Standard()
	settings.Owners = map[string]string{}
	for _, x := range ownHosts {
		settings.Owners[x.name] = x.name
		settings.HostOwners = append(settings.HostOwners, triage.TeamRule{Match: x.name, Team: x.name})
	}
	w := NewWorld(inv, nil, &settings, map[string]Exploit{"CVE-1": {}}, nil, 7, 7, func() time.Time { return now })
	about := func(x any) string {
		text, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	list := func(q url.Values) *List {
		l, err := w.List(q, &User{}, false)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for i, x := range ownHosts {
		id := fmt.Sprintf("%03d@%s", i+1, x.name)
		check := func(what, text string) {
			t.Helper()
			if !strings.Contains(text, x.pkg) {
				t.Errorf("%s of %s does not name %s: %s", what, x.name, x.pkg, text)
			}
			for _, other := range others(x.pkg) {
				if strings.Contains(text, other) {
					t.Errorf("%s of %s names %s: %s", what, x.name, other, text)
				}
			}
		}
		page, err := w.HostPage(id)
		if err != nil {
			t.Fatal(err)
		}
		check("the page", about(page.CVEs))
		for _, q := range []url.Values{{"host": {id}}, {"group": {x.name}}, {"team": {x.name}}} {
			check(fmt.Sprint("the list ", q), about(list(q)))
			sheet, err := w.Table(q, &User{})
			if err != nil {
				t.Fatal(err)
			}
			check(fmt.Sprint("the export ", q), fmt.Sprint(sheet))
		}
		check("the message", about(w.Digest(x.name, 3, w.Attention(3, now, nil)).Missed.Top))
		check("the alert", about(w.Alert(x.name, []string{"CVE-1"})))
		team := x.name
		d, err := w.DraftTicket("CVE-1", &TicketRequest{Title: "t", Team: &team}, &User{}, "")
		if err != nil {
			t.Fatal(err)
		}
		d.Describe(nil, "", "")
		check("the ticket", d.Text+d.Pkg+d.Record.Pkg)

		// Filter and search as a set: this host and no other.
		for _, q := range []url.Values{{"pkg": {x.pkg}}, {"q": {x.pkg}}, {"pkg": {x.pkg}, "group": {x.name}}, {"pkg": {x.pkg}, "host": {id}}, {"q": {x.pkg}, "host": {id}}} {
			if l := list(q); l.Total != 1 || *l.Findings != 1 {
				t.Errorf("%v finds %d CVEs with %d findings, expected 1", q, l.Total, *l.Findings)
			}
		}
		for _, other := range others(x.pkg) {
			for _, q := range []url.Values{{"pkg": {other}, "group": {x.name}}, {"pkg": {other}, "host": {id}}, {"q": {other}, "host": {id}}} {
				if l := list(q); l.Total != 0 {
					t.Errorf("%v finds something", q)
				}
			}
		}
		if on, err := w.Listed("CVE-1", url.Values{"pkg": {x.pkg}}, &User{}); err != nil || !on[id] || len(on) != 4 || len(slices.Collect(func(yield func(bool) bool) {
			for _, yes := range on {
				if yes && !yield(yes) {
					return
				}
			}
		})) != 1 {
			t.Errorf("hosts of the CVE with %s: %v, %v", x.pkg, on, err)
		}
	}

	// The plan: one row for each host, with its package and version.
	sheet, err := w.PlanTable(url.Values{"take": {"50"}})
	if err != nil {
		t.Fatal(err)
	}
	got, want := map[string]string{}, map[string]string{}
	for _, row := range sheet[1:] {
		if row[15] != "bash" {
			got[row[3]] += row[15] + " " + row[2] + " " + row[10] + ";"
		}
	}
	for _, x := range ownHosts {
		want[x.name] = x.pkg + " " + x.fix + " 1;"
	}
	if !maps.Equal(got, want) {
		t.Errorf("plan: %v\nexpected %v", got, want)
	}
	for _, x := range ownHosts {
		hosts, err := w.PlanHosts(url.Values{"take": {"50"}, "update": {x.pkg}})
		if err != nil || len(hosts) != 1 || hosts[0].Name != x.name {
			t.Errorf("hosts of the update %s: %+v, %v", x.pkg, hosts, err)
		}
	}
}

// The flaw is repaired on one host and stays on the others, and then the other way round.
func TestTheHistoryHasThePackageOfTheHost(t *testing.T) {
	for _, x := range ownHosts {
		for _, turned := range []bool{false, true} {
			t.Run(fmt.Sprint(x.name, turned), func(t *testing.T) {
				db, err := store.OpenSQLite(t.Context(), ":memory:")
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				now := time.Date(2027, 3, 20, 12, 0, 0, 0, time.UTC)
				old, fresh := now.AddDate(-1, 0, 0), now.AddDate(0, 0, -3)
				all, left := map[string]time.Time{}, map[string]time.Time{}
				fixed, open := map[string]int{}, map[string]int{}
				for _, y := range ownHosts {
					day := old
					if goes := (y.name == x.name) != turned; goes {
						fixed[y.pkg] = 1
					} else {
						day = fresh
						open[y.pkg], left[y.name] = 1, day
					}
					all[y.name] = day
				}
				world := func(inv *triage.Inventory) *World {
					s := config.Standard()
					return NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return inv.Updated })
				}
				before := world(ownInventory(t, now.AddDate(0, 0, -1), all))
				for _, day := range []int{10, 1} {
					if err := before.RecordDay(t.Context(), db, now.AddDate(0, 0, -day).Format(time.DateOnly)); err != nil {
						t.Fatal(err)
					}
				}
				record := func(from *World, inv *triage.Inventory) *World {
					t.Helper()
					if _, err := from.Record(t.Context(), db, inv, 0, ownUpdated); err != nil {
						t.Fatal(err)
					}
					if err := KeepPackages(t.Context(), db, from.Inv, inv); err != nil {
						t.Fatal(err)
					}
					return world(inv)
				}
				after := record(before, ownInventory(t, now, left))
				rows, err := db.HistoryOfCVE(t.Context(), "CVE-1", 99)
				if err != nil {
					t.Fatal(err)
				}
				named := func(rows []store.Change, kind string) map[string]int {
					out := map[string]int{}
					for _, r := range rows {
						if at := slices.IndexFunc(ownHosts, func(y struct{ name, os, pkg, fix string }) bool { return y.name == r.Name }); r.Kind == kind {
							if out[r.Pkg]++; r.Pkg != ownHosts[at].pkg {
								t.Errorf("%s of %s: %q, not %q", kind, r.Name, r.Pkg, ownHosts[at].pkg)
							}
						}
					}
					return out
				}
				if got := named(rows, store.Fixed); !maps.Equal(got, fixed) {
					t.Errorf("fixed: %v, expected %v", got, fixed)
				}
				period, err := after.PeriodOf(url.Values{})
				if err != nil {
					t.Fatal(err)
				}
				m, err := after.Management(t.Context(), db, period, "", "", 730)
				if err != nil {
					t.Fatal(err)
				}
				count := func(c Causes) map[string]int {
					out := map[string]int{}
					for _, p := range c.Packages {
						if out[p.Pkg] = p.Findings; p.Hosts != p.Findings {
							t.Errorf("%s: %d findings on %d hosts", p.Pkg, p.Findings, p.Hosts)
						}
					}
					return out
				}
				if got := count(m.Fixed); !maps.Equal(got, fixed) {
					t.Errorf("fixed by package: %v, expected %v", got, fixed)
				}
				if got := count(m.New); !maps.Equal(got, open) {
					t.Errorf("new by package: %v, expected %v", got, open)
				}

				// And back again.
				record(after, ownInventory(t, now.Add(time.Hour), all))
				if rows, err = db.HistoryOfCVE(t.Context(), "CVE-1", 99); err != nil {
					t.Fatal(err)
				}
				if got := named(rows, store.Reopened); !maps.Equal(got, fixed) {
					t.Errorf("reopened: %v, expected %v", got, fixed)
				}
			})
		}
	}
}

// Changes of earlier versions have no package. They get no name, and the sums stay right.
func TestChangesWithoutAPackageAreCounted(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2027, 3, 20, 12, 0, 0, 0, time.UTC)
	inv := ownInventory(t, now, map[string]time.Time{"ubuntu-d": now.AddDate(-1, 0, 0)})
	s := config.Standard()
	w := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now })
	if err := w.RecordDay(t.Context(), db, now.AddDate(0, 0, -20).Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
	day := now.AddDate(0, 0, -2).Format(time.DateOnly)
	for host, pkg := range map[string]string{"003@rhel-8": "", "004@rhel-9": "", "002@ubuntu-e": "libssl3t64-only-e"} {
		if err := db.AddChanges(t.Context(), store.Fixed, day, []triage.Change{{CVE: "CVE-1", Host: host, Name: host, Severity: 4, Days: 1, Pkg: pkg, Proof: &triage.Proof{By: triage.Wazuh, Again: true}}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.KeepPackages(t.Context(), map[string]string{"CVE-1": "openssl-only-d"}); err != nil {
		t.Fatal(err)
	}
	period, err := w.PeriodOf(url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := w.Management(t.Context(), db, period, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	for what, c := range map[string]Causes{"fixed": m.Fixed, "new": m.New} {
		got := []string{}
		for _, p := range c.Packages {
			got = append(got, fmt.Sprint(p.Pkg, " ", p.Findings, " ", p.Hosts))
		}
		if fmt.Sprint(got) != "[libssl3t64-only-e 1 1  2 2]" || c.Findings != 3 {
			t.Errorf("%s: %q, %d in all", what, got, c.Findings)
		}
	}
	if text := fmt.Sprint(m.Table()); !strings.Contains(text, "not recorded") {
		t.Error("the file does not say that a package was not recorded")
	}
}

// One package that every host has in another version, and its repair too: the ticket names 20 of them and counts the rest.
func TestATicketNamesEveryFixedVersion(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, n := range []int{1, 3, 4, 20, 23} {
		b, info := triage.NewBuilder(), &scan.Detail{Hosts: map[string][]scan.Installed{}}
		for i := range n {
			h, fix := &triage.Host{ID: fmt.Sprint("h", i), Name: fmt.Sprint("h", i), OS: fmt.Sprintf("Debian %d", i+1)}, fmt.Sprintf("Package less than 3.%d", i)
			if err := b.Add(h, &triage.Record{CVE: "CVE-1", Severity: "High", Package: "openssl", Version: "1.0", Condition: fix, Seen: now}); err != nil {
				t.Fatal(err)
			}
			info.Hosts[h.ID] = []scan.Installed{{Pkg: "openssl", Version: "1.0", Condition: fix}}
		}
		s := config.Standard()
		w := NewWorld(b.Finish(now), nil, &s, nil, nil, 7, 7, func() time.Time { return now })
		for what, known := range map[string]*scan.Detail{"with the answer of the scanner": info, "without": nil} {
			d, err := w.DraftTicket("CVE-1", &TicketRequest{Title: "t", Team: nil}, &User{}, "")
			if err != nil {
				t.Fatal(err)
			}
			d.Describe(known, "", "me")
			// The end of the number has to follow, or 3.1 is found in 3.10.
			got := len(regexp.MustCompile(`(?i)fixed in:? 3\.\d+(,|\n)`).FindAllString(d.Text, -1))
			more := strings.Contains(d.Text, fmt.Sprintf("- and %d more, see the link below", n-20))
			if got != min(n, 20) || more != (n > 20) {
				t.Errorf("%d versions, %s: the ticket names %d\n%s", n, what, got, d.Text)
			}
		}
	}
}

// A ticket for all of them names every package with its version and its hosts.
func TestATicketOverSeveralSystems(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	seen := map[string]time.Time{}
	for _, x := range ownHosts {
		seen[x.name] = now
	}
	s := config.Standard()
	w := NewWorld(ownInventory(t, now, seen), nil, &s, nil, nil, 7, 7, func() time.Time { return now })
	d, err := w.DraftTicket("CVE-1", &TicketRequest{Title: "t", Team: nil}, &User{}, "")
	if err != nil {
		t.Fatal(err)
	}
	d.Describe(nil, "", "me")
	for _, line := range []string{" and 3 other packages on 4 hosts.", "- openssl-only-d, fixed in 3.4, 1 host\n", "- libssl3t64-only-e, fixed in 3.5, 1 host\n", "- openssl-libs, fixed in 1.1.1k-12.el8, 1 host\n", "- compat-openssl11, fixed in 1.1.1k-14.el9, 1 host\n"} {
		if !strings.Contains(d.Text, line) {
			t.Errorf("%q is missing in\n%s", line, d.Text)
		}
	}
}

// A flaw in several packages of one host is found by each of them and by no other.
func TestAFindingInSeveralPackages(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	for _, x := range []struct{ host, cve, pkg string }{
		{"one", "CVE-1", "kernel"}, {"one", "CVE-1", "kernel-core"}, {"one", "CVE-2", "kernel-core"}, {"one", "CVE-2", "kernel"},
		{"one", "CVE-3", "kernel-core"}, {"two", "CVE-1", "kernel"}, {"two", "CVE-3", "kernel-core"}, {"two", "CVE-3", "kernel"},
	} {
		h := &triage.Host{ID: x.host, Name: x.host, OS: "Red Hat Enterprise Linux 9.4"}
		if err := b.Add(h, &triage.Record{CVE: x.cve, Severity: "High", Package: x.pkg, Condition: "Package less than 5.14", Seen: now}); err != nil {
			t.Fatal(err)
		}
	}
	s := config.Standard()
	w := NewWorld(b.Finish(now), nil, &s, nil, nil, 7, 7, func() time.Time { return now })
	count := func(q url.Values) string {
		l, err := w.List(q, &User{}, false)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(l.Total, " ", *l.Findings)
	}
	for pkg, want := range map[string]string{"kernel": "3 4", "kernel-core": "3 4", "kernel-cor": "0 0"} {
		if got := count(url.Values{"pkg": {pkg}}); got != want {
			t.Errorf("%s: %s CVEs and findings, expected %s", pkg, got, want)
		}
	}
	for q, want := range map[string]string{"host=one&pkg=kernel-core": "3 3", "host=one&pkg=kernel": "2 2", "host=two&pkg=kernel-core": "1 1", "host=two&pkg=kernel": "2 2", "q=kernel-core": "3 4", "q=kernel-core&host=two": "1 1", "pkg=kernel-core&fix=yes": "3 4"} {
		values, _ := url.ParseQuery(q)
		if got := count(values); got != want {
			t.Errorf("%s: %s CVEs and findings, expected %s", q, got, want)
		}
	}
	got := map[string]int{}
	for _, p := range w.packs() {
		got[p.Pkg] = p.Findings
	}
	if !maps.Equal(got, map[string]int{"kernel": 4, "kernel-core": 4}) {
		t.Errorf("packages: %v", got)
	}
}

// A message counts one of two hosts of a team, and names the package of that one alone.
func TestAMessageNamesThePackagesThatItCounts(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	s := config.Standard()
	s.SLA.KEV = 7
	due := func(days int) time.Time { return now.AddDate(0, 0, days-7) }
	world := func(events []triage.Event, seen map[string]time.Time) *World {
		return NewWorld(ownInventory(t, now, seen), events, &s, map[string]Exploit{"CVE-1": {}}, nil, 7, 7, func() time.Time { return now })
	}
	first, second := ownHosts[0], ownHosts[1]
	digest := func(w *World) string {
		d := w.Digest(allTeams, 3, w.Attention(3, now, nil))
		pkg := func(b notify.Batch) string {
			for _, c := range b.Top {
				if c.ID == "CVE-1" {
					return c.Pkg
				}
			}
			return ""
		}
		return pkg(d.Late) + ", " + pkg(d.Missed) + ", " + pkg(d.Soon)
	}
	if got := digest(world(nil, map[string]time.Time{first.name: due(-1), second.name: due(2)})); got != first.pkg+", , "+second.pkg {
		t.Errorf("late and soon: %s", got)
	}
	if got := digest(world(nil, map[string]time.Time{first.name: due(-1), second.name: due(-9)})); got != first.pkg+", "+second.pkg+", " {
		t.Errorf("late and late for longer: %s", got)
	}
	closed := []triage.Event{{ID: "e", CVE: "CVE-1", MaxSeverity: "Critical", Listed: new(true), Scope: "host", Value: "001@" + first.name, State: "Not affected", Hosts: []string{"001@" + first.name}, At: store.Stamp(now), Actor: "a", Owner: "a", Justification: "j"}}
	if got := world(closed, map[string]time.Time{first.name: now, second.name: now}).Alert(allTeams, []string{"CVE-1"}); len(got) != 1 || got[0].Hosts != 1 || got[0].Pkg != second.pkg {
		t.Errorf("one is closed: %+v", got)
	}
}
