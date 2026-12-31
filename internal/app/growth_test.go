package app

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Every image can have packages that no other one has. The lists must not go through all of them for each.
func TestManyOwnPackages(t *testing.T) {
	const images, cves, more = 3000, 50, 60_000
	r := &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"}}
	place := func(id, kind string, flaws ...triage.Flaw) {
		s := triage.Sheet{Bit: 2, Family: "Debian 12"}
		for _, f := range flaws {
			s.Hits = append(s.Hits, triage.Hit{Flaw: uint32(len(r.Flaws)), Code: 3 << 7, Seen: 20000})
			r.Flaws = append(r.Flaws, f)
		}
		r.Places = append(r.Places, triage.Place{Host: triage.Host{ID: id, Name: id, Kind: kind, OS: "Debian 12"}, Sheets: []triage.Sheet{s}})
	}
	for k := range images {
		var list []triage.Flaw
		for c := range cves {
			list = append(list, triage.Flaw{CVE: fmt.Sprint("CVE-", c), Pkg: fmt.Sprint("own-", k), Installed: "1", Fixed: "2"})
		}
		place(fmt.Sprint("image:", k), "image", list...)
	}
	var list []triage.Flaw
	for k := range more {
		list = append(list, triage.Flaw{CVE: "CVE-one", Pkg: fmt.Sprintf("a-long-name-of-a-package-%06d", k), Installed: "1"})
	}
	place("host", "", list...)
	settings := config.Standard()
	began := time.Now()
	w := NewWorld(triage.Join(nil, r), nil, &settings, nil, nil, 7, 7, time.Now)
	for _, f := range []*filter{nil, {w: w, source: "Trivy", bits: 2, host: -1, today: w.today()}} {
		rows := w.packages(f, nil)
		if len(rows) != images+more { // a finding in many packages counts for each of them
			t.Fatal(len(rows), "packages")
		}
		for _, p := range rows {
			if !strings.HasPrefix(p.Pkg, "a-long") && (p.Hosts != 1 || p.CVEs != cves || p.Findings != cves || p.Fixed != cves || p.FixVersions["Debian 12"] != "2") {
				t.Fatalf("%+v", p)
			}
		}
	}
	if took := time.Since(began); took > testrace.Time(time.Minute) {
		t.Error("it takes", took)
	}
}

// An update can have a hundred thousand packages when each CVE names a thousand of them.
func TestPlanTableOfManyPackages(t *testing.T) {
	r := &triage.Reports{Scanners: []string{triage.Wazuh, "Trivy"}}
	s := triage.Sheet{Bit: 2, Family: "Debian 12"}
	for c := range 60 {
		for k := range 1000 {
			s.Hits = append(s.Hits, triage.Hit{Flaw: uint32(len(r.Flaws)), Code: 4<<7 + 91, Seen: 20000})
			r.Flaws = append(r.Flaws, triage.Flaw{CVE: fmt.Sprint("CVE-", c), Pkg: fmt.Sprintf("package-%06d", c*999+k), Installed: "1", Fixed: "2"})
		}
	}
	r.Places = []triage.Place{{Host: triage.Host{ID: "h", Name: "h", OS: "Debian 12"}, Sheets: []triage.Sheet{s}}}
	settings := config.Standard()
	w := NewWorld(triage.Join(nil, r), nil, &settings, nil, nil, 7, 7, time.Now)
	began := time.Now()
	rows, err := w.PlanTable(url.Values{})
	if err != nil || len(rows) != 2 || !strings.Contains(strings.Join(rows[1], " "), "package-000000; package-000001; ") {
		t.Fatal(len(rows), err)
	}
	if took := time.Since(began); took > testrace.Time(time.Minute) {
		t.Error("it takes", took)
	}
}
