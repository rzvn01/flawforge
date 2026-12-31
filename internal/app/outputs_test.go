package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// oneFlaw is what each host has of one CVE. The two Ubuntu hosts have the same release and other packages; the two of Red
// Hat have the same package and other versions. The record of the last one names no package. Every host has a team and a
// group of its own.
var oneFlaw = []flawOn{
	{"001@ubu-a", "Ubuntu 22.04.4 LTS", "linux-image-5.15.0-91", "5.15.0-101.111"},
	{"002@ubu-b", "Ubuntu 22.04.4 LTS", "linux-image-5.15.0-94", "5.15.0-102.112"},
	{"003@red-8", "Red Hat Enterprise Linux 8.9", "kernel", "4.18.0-513.24"},
	{"004@red-9", "Red Hat Enterprise Linux 9.3", "kernel", "5.14.0-362.24"},
	{"005@bare", "Ubuntu 22.04.4 LTS", triage.UnknownPackage, ""},
}

type flawOn struct{ id, os, pkg, fixed string }

var (
	ofPackages = regexp.MustCompile(`linux-image-5\.15\.0-9[14]|\bkernel\b|Unknown package`)
	ofVersions = regexp.MustCompile(`5\.15\.0-10[12]\.11[12]|4\.18\.0-513\.24|5\.14\.0-362\.24`)
)

// told is what an output says about packages and versions, as a set.
func told(what *regexp.Regexp, output any) []string {
	text, ok := output.(string)
	if !ok {
		raw, _ := json.Marshal(output)
		text = string(raw)
	}
	found := what.FindAllString(text, -1)
	slices.Sort(found)
	return slices.Compact(found)
}

func newOneFlaw(t *testing.T, now time.Time, oneFlaw []flawOn) (*World, *triage.Inventory) {
	t.Helper()
	b := triage.NewBuilder()
	s := config.Standard()
	s.Owners = map[string]string{}
	for _, x := range oneFlaw {
		name := x.id[4:]
		h := &triage.Host{ID: x.id, Name: name, OS: x.os, Group: "group-" + name, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		r := triage.Record{CVE: "CVE-2026-1", Severity: "Critical", Package: x.pkg, Condition: "Package less than " + x.fixed, Seen: now.AddDate(0, 0, -8)}
		if x.fixed == "" {
			r.Package, r.Condition = "", ""
		}
		if err := b.Add(h, &r); err != nil {
			t.Fatal(err)
		}
		s.Owners["team-"+name] = "Team of " + name
		s.HostOwners = append(s.HostOwners, triage.TeamRule{Match: name, Team: "team-" + name})
	}
	s.SLA.KEV = 7 // so that all of it came past due yesterday
	inv := b.Finish(now)
	return NewWorld(inv, nil, &s, map[string]Exploit{"CVE-2026-1": {}}, nil, 7, 7, func() time.Time { return now }), inv
}

// What leaves or shows a part of the fleet names the packages and versions of these hosts, all of them and no other.
func TestEveryOutputNamesItsOwnPackages(t *testing.T) {
	t.Run("several packages", func(t *testing.T) { everyOutput(t, oneFlaw) })
	// While the CVE has one package only, that is not the one of a host whose record names none.
	t.Run("one package and none", func(t *testing.T) { everyOutput(t, []flawOn{oneFlaw[0], oneFlaw[4]}) })
}

func everyOutput(t *testing.T, oneFlaw []flawOn) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	w, inv := newOneFlaw(t, now, oneFlaw)
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = w.RecordDay(t.Context(), db, now.Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
	u := &User{Admin: true, Edit: true}
	info := &scan.Detail{Hosts: map[string][]scan.Installed{}}
	for _, x := range oneFlaw {
		if x.fixed != "" {
			info.Hosts[x.id] = []scan.Installed{{Pkg: x.pkg, Version: "1", Condition: "Package less than " + x.fixed}}
		}
	}
	type part struct {
		name          string
		hosts         []int
		query         url.Values
		team          string
		pkgs, version []string
	}
	parts := []part{{name: "all", team: allTeams, query: url.Values{}}}
	for i, x := range oneFlaw {
		parts[0].hosts = append(parts[0].hosts, i)
		name := x.id[4:]
		parts = append(parts, part{name: name + " by team", hosts: []int{i}, team: "team-" + name, query: url.Values{"team": {"team-" + name}}},
			part{name: name + " by group", hosts: []int{i}, query: url.Values{"group": {"group-" + name}}}, part{name: name + " by host", hosts: []int{i}, query: url.Values{"host": {x.id}}})
	}
	for _, p := range parts {
		for _, i := range p.hosts {
			p.pkgs = append(p.pkgs, oneFlaw[i].pkg)
			if oneFlaw[i].fixed != "" {
				p.version = append(p.version, oneFlaw[i].fixed)
			}
		}
		slices.Sort(p.pkgs)
		slices.Sort(p.version)
		p.pkgs = slices.Compact(p.pkgs)
		updates := func(what string, output any) { // for these, a host without a package has nothing to install
			t.Helper()
			want := slices.DeleteFunc(slices.Clone(p.pkgs), func(name string) bool { return name == triage.UnknownPackage })
			if got := told(ofPackages, output); !slices.Equal(got, want) {
				t.Errorf("%s, %s: packages %q, want %q", p.name, what, got, want)
			}
		}
		names := func(what string, output any) {
			t.Helper()
			got := told(ofPackages, output)
			if text, _ := json.Marshal(output); len(p.pkgs) > 3 && strings.Contains(string(text), " and 1 more") {
				got = append(got, triage.UnknownPackage) // three names are written, this one is the last
				slices.Sort(got)
			}
			if !slices.Equal(got, p.pkgs) {
				t.Errorf("%s, %s: packages %q, want %q", p.name, what, got, p.pkgs)
			}
		}
		versions := func(what string, output any) {
			t.Helper()
			if got := told(ofVersions, output); !slices.Equal(got, p.version) {
				t.Errorf("%s, %s: versions %q, want %q", p.name, what, got, p.version)
			}
		}
		with := func(more ...string) url.Values {
			q := url.Values{}
			for key, v := range p.query {
				q[key] = v
			}
			for i := 0; i < len(more); i += 2 {
				q.Set(more[i], more[i+1])
			}
			return q
		}

		list, err := w.List(with(), u, false)
		if err != nil || list.Total != 1 {
			t.Fatal(p.name, err, list)
		}
		v := list.Items[0].(Vulnerability)
		if p.team != allTeams {
			names("the list", v)
			versions("the list", v)
			sheet, _ := w.Table(with(), u)
			names("the CSV of the list", fmt.Sprint(sheet))
		} else if !v.Multiple || !slices.Contains(p.pkgs, v.Pkg) {
			t.Errorf("the list of all: %+v", v)
		}
		// Each package finds its hosts and no others.
		for _, x := range oneFlaw {
			for key, text := range map[string]string{"pkg": x.pkg, "q": strings.ToUpper(x.pkg)} {
				want := 0
				for _, i := range p.hosts {
					if oneFlaw[i].pkg == x.pkg {
						want++
					}
				}
				if found, _ := w.List(with(key, text), u, false); *found.Findings != want {
					t.Errorf("%s, %s=%s: %d findings, want %d", p.name, key, text, *found.Findings, want)
				}
			}
		}

		if p.query.Get("host") == "" {
			plan, err := w.Plan(with("take", "50"))
			if err != nil {
				t.Fatal(err)
			}
			names("the plan", plan)
			versions("the plan", plan)
			table, err := w.PlanTable(with("take", "50"))
			if err != nil {
				t.Fatal(err)
			}
			updates("the CSV of the plan", fmt.Sprint(table))
			versions("the CSV of the plan", fmt.Sprint(table))
			for _, row := range table[1:] { // each host has its own
				i := slices.IndexFunc(oneFlaw, func(x flawOn) bool { return x.id[4:] == row[3] })
				if row[2] != oneFlaw[i].fixed || row[15] != oneFlaw[i].pkg {
					t.Errorf("%s: the plan says %s %s for %s", p.name, row[15], row[2], row[3])
				}
			}
			span, err := w.PeriodOf(url.Values{})
			if err != nil {
				t.Fatal(err)
			}
			m, err := w.Management(t.Context(), db, span, with().Get("team"), with().Get("group"), 730)
			if err != nil {
				t.Fatal(err)
			}
			updates("the updates of the report", m.Next.Updates)
			versions("the updates of the report", m.Next.Updates)
			updates("the CSV of the report", fmt.Sprint(m.Table()))
		}
		if p.team == "" {
			continue
		}
		digest := w.Digest(p.team, 3, w.Attention(3, now, nil))
		if len(digest.Late.Top) != 1 {
			t.Fatalf("%s: nothing is late: %+v", p.name, digest)
		}
		names("the daily mail", digest.Message("").Text())
		names("the alert", w.Alert(p.team, []string{"CVE-2026-1"}))
		ticket, err := w.DraftTicket("CVE-2026-1", &TicketRequest{Title: "t", Team: &p.team}, u, "")
		if err != nil {
			t.Fatal(err)
		}
		ticket.Describe(info, "", "")
		names("the ticket", ticket.Text)
		names("the record of the ticket", ticket.Record)
		versions("the ticket", ticket.Text)
	}
	for i, x := range oneFlaw {
		page, err := w.HostPage(x.id)
		if err != nil {
			t.Fatal(err)
		}
		if got := told(ofPackages, page); !slices.Equal(got, []string{x.pkg}) {
			t.Errorf("the page of %s: %q", x.id, got)
		}
		if got := inv.NamesAt(0, i); !slices.Equal(got, []string{x.pkg}) {
			t.Errorf("%s: %q", x.id, got)
		}
	}

	// The list of packages, and its CSV: one row for each, with its own hosts and versions.
	packages, _ := w.List(url.Values{"kind": {"packages"}}, u, false)
	got := []string{}
	for _, item := range packages.Items {
		p := item.(*Package)
		got = append(got, fmt.Sprint(p.Pkg, " ", p.Hosts, " ", p.Findings, " ", told(ofVersions, p.FixVersions)))
	}
	slices.Sort(got)
	if want := "Unknown package 1 1 []|kernel 2 2 [4.18.0-513.24 5.14.0-362.24]|linux-image-5.15.0-91 1 1 [5.15.0-101.111]|linux-image-5.15.0-94 1 1 [5.15.0-102.112]"; len(oneFlaw) == 5 && strings.Join(got, "|") != want {
		t.Errorf("packages: %s", strings.Join(got, "|"))
	}
}

// An earlier version did not record which of the packages a host has. Until the scanner was read again, both are named
// with an "or", and a host of another release still has only its own.
func TestPackagesThatAreNotRecordedYet(t *testing.T) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	w, inv := newOneFlaw(t, now, oneFlaw[:4])
	inv.Own, inv.Sets = nil, nil
	old, err := decoded(inv)
	if err != nil {
		t.Fatal(err)
	}
	w = NewWorld(old, nil, w.Settings, w.Exploited, nil, 7, 7, w.Now)
	team := "team-ubu-a"
	ticket, err := w.DraftTicket("CVE-2026-1", &TicketRequest{Title: "t", Team: &team}, &User{}, "")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := w.HostPage("001@ubu-a")
	digest := w.Digest(team, 3, w.Attention(3, now, nil))
	both := "linux-image-5.15.0-91 or linux-image-5.15.0-94"
	for what, got := range map[string]string{"ticket": ticket.Record.Pkg, "page": page.CVEs[0].Pkg, "mail": digest.Late.Top[0].Pkg} {
		if got != both {
			t.Errorf("%s: %s", what, got)
		}
	}
	if page, _ = w.HostPage("004@red-9"); page.CVEs[0].Pkg != "kernel" {
		t.Error(page.CVEs[0].Pkg)
	}
}

// The history has no package. When a CVE can be in several, the comparison says so and does not name that of another host.
func TestFixesNameNoPackageOfAnotherHost(t *testing.T) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	w, _ := newOneFlaw(t, now, oneFlaw)
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = w.RecordDay(t.Context(), db, now.Format(time.DateOnly)); err != nil {
		t.Fatal(err)
	}
	if err = db.AddChanges(t.Context(), store.Fixed, now.Format(time.DateOnly), []triage.Change{{CVE: "CVE-2026-1", Host: "009@gone", Severity: 4, Days: 5, Proof: &triage.Proof{By: triage.Wazuh, Again: true}}}); err != nil {
		t.Fatal(err)
	}
	span, _ := w.PeriodOf(url.Values{})
	m, err := w.Management(t.Context(), db, span, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if m.Fixed.Findings != 1 || len(m.Fixed.Packages) != 1 || m.Fixed.Packages[0].Pkg != "" || !strings.Contains(fmt.Sprint(m.Table()), "Package not recorded") {
		t.Errorf("%+v", m.Fixed)
	}
	if got := told(ofPackages, m.Sentence); len(got) > 0 {
		t.Error(m.Sentence)
	}
	none := triage.Make([]triage.Host{{ID: "x", Name: "x"}}, nil)
	if err = KeepPackages(t.Context(), db, w.Inv, none); err != nil {
		t.Fatal(err)
	}
	if kept, _ := db.Packages(t.Context()); kept["CVE-2026-1"] != "" {
		t.Errorf("kept %q", kept)
	}
}

func decoded(inv *triage.Inventory) (*triage.Inventory, error) {
	data, err := triage.Encode(inv)
	if err != nil {
		return nil, err
	}
	return triage.Decode(data)
}

// A finding is kept on one host, because its program is still there, while the scanner reports the CVE on another one in
// another package, and a report has it on the first host too. The plan is for the packages of each host.
func TestThePlanOfAFindingThatIsKept(t *testing.T) {
	now := time.Date(2027, 3, 10, 12, 0, 0, 0, time.UTC)
	fleet := func(b bool) *triage.Inventory {
		made := triage.NewBuilder()
		for _, x := range []flawOn{{"001@a", "Ubuntu 22.04.4 LTS", "curl", "7.81.0-5"}, {"002@b", "Ubuntu 22.04.4 LTS", "libcurl4", "7.81.0-9"}} {
			h := &triage.Host{ID: x.id, Name: x.id[4:], OS: x.os, Group: "g", Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
			if err := made.AddHost(h); err != nil {
				t.Fatal(err)
			}
			if x.id == "001@a" || b {
				if err := made.Add(h, &triage.Record{CVE: "CVE-1", Severity: "High", Package: x.pkg, Condition: "Package less than " + x.fixed, Seen: now.AddDate(0, 0, -8)}); err != nil {
					t.Fatal(err)
				}
			}
		}
		return made.Finish(now)
	}
	prev, next := fleet(true), fleet(false)
	waiting := lost(prev, next, []triage.Change{{CVE: "CVE-1", Host: "002@b", Day: "2027-03-02", Severity: 3}})
	kept := next.Keep(waiting)
	report := triage.Join(kept, &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"}, Flaws: []triage.Flaw{{CVE: "CVE-1", Pkg: "curl", Installed: "7.81.0-1", Fixed: "7.81.0-5"}},
		Places: []triage.Place{{Host: triage.Host{ID: "002@b", Name: "b", OS: "Ubuntu 22.04.4 LTS", By: 3}, Sheets: []triage.Sheet{{Bit: 2, Family: "Ubuntu 22.04", Hits: []triage.Hit{{Code: 3 << 7, Seen: 20000}}}}}}})
	s := config.Standard()
	for what, x := range map[string]struct {
		inv  *triage.Inventory
		want string
	}{
		"kept":              {kept, "a curl 7.81.0-5|b libcurl4 7.81.0-9"},
		"kept and reported": {report, "a curl 7.81.0-5|b curl 7.81.0-5|b libcurl4 7.81.0-9"},
	} {
		w := NewWorld(x.inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now })
		table, err := w.PlanTable(url.Values{"take": {"50"}})
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, row := range table[1:] {
			for _, pkg := range strings.Split(row[15], "; ") {
				got = append(got, row[3]+" "+pkg+" "+row[2])
			}
		}
		slices.Sort(got)
		if strings.Join(got, "|") != x.want {
			t.Errorf("%s: %s, want %s", what, strings.Join(got, "|"), x.want)
		}
	}
}
