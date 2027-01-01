package app

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/report"
)

// The other results of a host are there for whoever sees the host, the most severe first.
func TestOtherResultsOfHosts(t *testing.T) {
	all := []*assets.Asset{
		{Host: "pc1", Scanner: "Greenbone", Scanned: time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC), Other: []report.Other{{Check: "1", Title: "Weak cipher", Severity: "Low", Where: "443/tcp"}, {Check: "2", Title: "Expired certificate", Severity: "High", Where: "443/tcp"}}},
		{Host: "pc2", Scanner: "Nessus", Other: []report.Other{{Check: "15901", Title: "Expired certificate", Severity: "Medium"}}},
		{Host: "gone", Scanner: "Nessus", Other: []report.Other{{Check: "15901", Title: "Expired certificate", Severity: "Medium"}}},
	}
	w := worldOf(fixSite(true, true), config.Standard(), nil)
	rows := w.Others(all)
	for query, want := range map[string]string{
		"": "[2 15901 1]", "q=expired": "[2 15901]", "q=443": "[2 1]", "host=pc2": "[15901]", "severity=low,medium": "[15901 1]", "scanner=Nessus": "[15901]", "sort=host&direction=desc": "[15901 2 1]", "sort=severity&direction=asc": "[1 15901 2]", "q=nothing": "[]",
	} {
		q, err := url.ParseQuery(query)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, r := range OtherList(q, rows).Items {
			got = append(got, r.(OtherResult).Check)
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%q: %v, expected %s", query, got, want)
		}
	}
	if len(rows) != 3 {
		t.Error(rows)
	}
	if table := OtherTable(url.Values{}, rows); len(table) != 4 || fmt.Sprint(table[1]) != "[Expired certificate 2 High Greenbone pc1 pc1 443/tcp 2027-01-02T03:04:05.000Z]" {
		t.Error(table)
	}
	// A team sees those of its own hosts only.
	inv, from := w.Inv.Part([]bool{false, true})
	part, err := w.Part(nil, inv, from)
	if err != nil {
		t.Fatal(err)
	}
	if got := part.OwnOthers(rows); len(got) != 1 || got[0].Host != "pc2" {
		t.Error(got)
	}
}
