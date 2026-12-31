package app

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// One CVE is in another package on every host. What stands for one of them, or for some, must be about these alone: a
// wrong package leads to the wrong update.
func TestThePackageOfThisHost(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	today := int(now.Unix() / 86400)
	b := triage.NewBuilder()
	for _, x := range []struct{ id, os, pkg, less string }{{"001@win", "Microsoft Windows 11 Pro 10.0.22631.1", "OpenSSL (64-bit)", "3.5"}, {"002@deb", "Debian 11", "openssl", "1.1.1n"}, {"002@deb", "Debian 11", "libssl1.1", "1.1.1n"}} {
		h := &triage.Host{ID: x.id, Name: x.id[4:], OS: x.os, Group: x.id[4:], Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		if err := b.Add(h, &triage.Record{CVE: "CVE-1", Severity: "Critical", Package: x.pkg, Condition: "Package less than " + x.less, Seen: now.AddDate(-1, 0, 0)}); err != nil {
			t.Fatal(err)
		}
	}
	image := func(id string, flaw uint32) triage.Place {
		return triage.Place{Host: triage.Host{ID: id, Name: strings.TrimPrefix(id, "image:"), Kind: "image", OS: "Debian 11", Group: "Images", By: 2}, Sheets: []triage.Sheet{{Bit: 2, Family: "Debian 11", Hits: []triage.Hit{{Flaw: flaw, Code: 4*128 + 91, Seen: uint16(today - 400)}}}}}
	}
	inv := triage.Join(b.Finish(now), &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"},
		Flaws:  []triage.Flaw{{CVE: "CVE-1", Pkg: "libcrypto1.1", Installed: "1.1.1k-1", Fixed: "1.1.1n-0"}, {CVE: "CVE-1", Pkg: "dpkg-dev", Installed: "1.20.1", Fixed: "1.20.10"}},
		Places: []triage.Place{image("image:alpha", 0), image("image:nginx", 1)}})
	s := config.Standard()
	s.Owners, s.HostOwners = map[string]string{"a": "Team A"}, []triage.TeamRule{{Match: "nginx", Team: "a"}}
	w := NewWorld(inv, nil, &s, map[string]Exploit{"CVE-1": {}}, nil, 7, 7, func() time.Time { return now })

	for id, want := range map[string]string{"001@win": "OpenSSL (64-bit) true", "002@deb": "libssl1.1 and openssl true", "image:alpha": "libcrypto1.1 true", "image:nginx": "dpkg-dev true"} {
		page, err := w.HostPage(id)
		if err != nil {
			t.Fatal(err)
		}
		name, _, _ := strings.Cut(want, " true")
		name, _, _ = strings.Cut(name, " false")
		if x := page.CVEs[0]; fmt.Sprint(x.Pkg, " ", !x.Unsure) != want || len(x.Packages) == 0 {
			t.Errorf("the page of %s: %q, %+v, expected %q", id, x.Pkg, x.Packages, want)
		}
		list, err := w.List(url.Values{"host": {id}}, &User{}, false)
		if err != nil {
			t.Fatal(err)
		}
		if v := list.Items[0].(Vulnerability); v.Pkg != name || len(v.Fixes) != 1 {
			t.Errorf("the list of %s: %q, %v", id, v.Pkg, v.Fixes)
		}
	}
	if page, _ := w.HostPage("image:nginx"); fmt.Sprint(page.CVEs[0].Packages) != "[{dpkg-dev 1.20.1 1.20.10}]" {
		t.Error(page.CVEs[0].Packages)
	}
	list, _ := w.List(url.Values{"host": {"image:nginx"}}, &User{}, false)
	if fix := list.Items[0].(Vulnerability).Fixes["Debian 11"]; fix == nil || fix.Version != "1.20.10" {
		t.Errorf("another version is said to fix it: %v", fix)
	}

	// Parts of the fleet: the list, its CSV, the packages, and what is searched for.
	for query, want := range map[string]string{"asset=host&group=win": "OpenSSL (64-bit)", "group=deb": "libssl1.1", "source=Trivy": "dpkg-dev", "asset=image": "dpkg-dev"} {
		q, _ := url.ParseQuery(query)
		list, err := w.List(q, &User{}, false)
		if err != nil || len(list.Items) != 1 || list.Items[0].(Vulnerability).Pkg != want {
			t.Errorf("%s: %+v, expected %s", query, list.Items, want)
		}
		if sheet, _ := w.Table(q, &User{}); sheet[1][1] != want {
			t.Errorf("%s as CSV: %s", query, sheet[1][1])
		}
		q.Set("q", strings.ToUpper(want))
		if list, _ = w.List(q, &User{}, false); list.Total != 1 {
			t.Errorf("%s is not found by its package %s", query, want)
		}
		if q.Set("q", "openssl (64"); want != "OpenSSL (64-bit)" {
			if list, _ = w.List(q, &User{}, false); list.Total != 0 {
				t.Errorf("%s is found by the package of another host", query)
			}
		}
	}
	packages, _ := w.List(url.Values{"kind": {"packages"}, "asset": {"image"}}, &User{}, false)
	var each []string // the one image has the one, the other the other
	for _, item := range packages.Items {
		p := item.(*Package)
		each = append(each, fmt.Sprint(p.Pkg, " ", p.Hosts, " ", p.FixVersions))
	}
	if slices.Sort(each); fmt.Sprint(each) != "[dpkg-dev 1 map[Debian 11:1.20.10] libcrypto1.1 1 map[Debian 11:1.1.1n-0]]" {
		t.Errorf("packages of images: %v", each)
	}

	// Messages and tickets of a team.
	d := w.Digest("a", 3, w.Attention(3, now, nil))
	alert := w.Alert("a", []string{"CVE-1"})
	if len(d.Missed.Top) != 1 || d.Missed.Top[0].Pkg != "dpkg-dev" || len(alert) != 1 || alert[0].Pkg != "dpkg-dev" {
		t.Errorf("messages: %+v, %+v", d.Missed, alert)
	}
	team := "a"
	ticket, err := w.DraftTicket("CVE-1", &TicketRequest{Title: "t", Team: &team}, &User{}, "")
	if err != nil {
		t.Fatal(err)
	}
	ticket.Describe(&scan.Detail{Hosts: map[string][]scan.Installed{"001@win": {{Pkg: "OpenSSL (64-bit)", Condition: "Package less than 3.5"}}},
		Reports: map[string][]scan.Reported{"image:nginx": {{Installed: scan.Installed{Pkg: "dpkg-dev", Condition: "Package less than 1.20.10"}}}}}, "", "")
	if ticket.Pkg != "dpkg-dev" || ticket.Record.Pkg != "dpkg-dev" || strings.Contains(ticket.Text, "3.5") || !strings.Contains(ticket.Text, "1.20.10") {
		t.Errorf("ticket for %s: %s", ticket.Pkg, ticket.Text)
	}
	scope, _ := w.scopeOf("a", "")
	if all := w.updates(scope, 5); len(all) != 1 || all[0].Pkg != "dpkg-dev" {
		t.Errorf("report of the team: %+v", all)
	}
}

// The plan asks for the packages that a report names on each image, and not for those that another image has.
func TestThePlanOfEachImage(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	image := func(id string, flaws ...uint32) triage.Place {
		p := triage.Place{Host: triage.Host{ID: "image:" + id, Name: id, Kind: "image", OS: "Debian 11", By: 2}, Sheets: []triage.Sheet{{Bit: 2, Family: "Debian 11"}}}
		for _, f := range flaws {
			p.Sheets[0].Hits = append(p.Sheets[0].Hits, triage.Hit{Flaw: f, Code: 4*128 + 91, Seen: 20000})
		}
		return p
	}
	inv := triage.Join(nil, &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"},
		Flaws:  []triage.Flaw{{CVE: "CVE-1", Pkg: "libssl", Installed: "1.0", Fixed: "1.9"}, {CVE: "CVE-1", Pkg: "openssl", Installed: "1.0", Fixed: "1.9"}, {CVE: "CVE-1", Pkg: "node", Installed: "14.0", Fixed: "14.7"}, {CVE: "CVE-2", Pkg: "libssl", Installed: "1.0", Fixed: "1.2"}},
		Places: []triage.Place{image("a", 0), image("b", 2), image("c", 3), image("d", 1)}})
	s := config.Standard()
	w := NewWorld(inv, nil, &s, nil, nil, 7, 7, func() time.Time { return now })
	sheet, err := w.PlanTable(url.Values{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, row := range sheet[1:] {
		got[row[3]] += row[15] + " " + row[2] + ";"
	}
	if fmt.Sprint(got) != "map[a:libssl 1.9; b:node 14.7; c:libssl 1.2; d:openssl 1.9;]" {
		t.Error(got)
	}
}
