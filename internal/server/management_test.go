package server

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

func TestManagementReport(t *testing.T) { atNoon(t, managementReport) }

func managementReport(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	me := &person{t: t}
	readNow(t, s, "one")
	report := me.v1(s, "GET /comparison", nil, 200)
	equal(t, "the first day", report["sentence"], "Critical findings: 0, and 3 of 3 open findings are past due. There is no earlier day to compare with yet.")
	equal(t, "nothing before", report["open"].(map[string]any)["then"], nil)

	// The CVE goes, and with it the only place that knew its package.
	x.set(map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}}, nil)
	readNow(t, s, "two")
	report = me.v1(s, "GET /comparison", nil, 200)
	equal(t, "package of a CVE that is gone", report["fixed"].(map[string]any)["packages"].([]any)[0].(map[string]any)["pkg"], "openssl")
	equal(t, "team", me.v1(s, "GET /comparison?team=g-ot", nil, 200)["fixes"].(map[string]any)["fixed"], 1)
	equal(t, "group", me.v1(s, "GET /comparison?group="+url.QueryEscape(me.v1(s, "GET /summary", nil, 200)["groups"].([]any)[0].(string)), nil, 200)["open"].(map[string]any)["now"], 2)

	tomorrow := time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	for query, status := range map[string]int{"period=year": 400, "period=dates": 400, "period=dates&from=2026-02-31&to=2026-03-01": 400, "period=dates&from=2026-03-02&to=2026-03-01": 400,
		"period=dates&from=2026-03-02&to=" + tomorrow: 400, "team=nobody": 404, "group=nothing": 404, "team=g-ot&group=Ubuntu": 400, "period=quarter&team=none": 200} {
		me.v1(s, "GET /comparison?"+query, nil, status)
		if status != 200 {
			me.v1(s, "GET /exports/comparison.csv?"+query, nil, status)
		}
	}
	w := me.send(s, http.MethodGet, v1+"/exports/comparison.csv?period=30", "", nil)
	if text := w.Body.String(); w.Code != 200 || !strings.Contains(text, "Figures,Open findings,,2,") || !strings.Contains(text, "Fixed by package,openssl,") {
		t.Error(w.Code, text)
	}
}

// The demo must tell one story: what is left to explain is small, and the report has the numbers of the other pages.
func TestTheDemoAddsUp(t *testing.T) { atNoon(t, theDemoAddsUp) }

func theDemoAddsUp(t *testing.T) {
	c, problems := config.Load(environment(map[string]string{"MODE": "demo", "DEMO_DB": ":memory:"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	s, err := New(t.Context(), c)
	ok(t, err)
	t.Cleanup(s.Close)
	s.origin = publicOrigin
	now := s.now.Load()
	for _, period := range []string{"30", "month"} {
		p, err := now.PeriodOf(url.Values{"period": {period}})
		ok(t, err)
		m, err := now.Management(t.Context(), s.db, p, "", "", 730)
		ok(t, err)
		if m.Balance.All.Other == nil || max(*m.Balance.All.Other, -*m.Balance.All.Other)*10 > *m.Balance.All.Then {
			t.Errorf("%s: %+v", period, m.Balance.All)
		}
		if m.Hosts.JoinedCount+m.Hosts.LeftCount == 0 || *m.Hosts.Now-*m.Hosts.Then != m.Hosts.JoinedCount-m.Hosts.LeftCount {
			t.Errorf("%s: %+v", period, m.Hosts)
		}
	}
	me := &person{t: t}
	report, summary := me.v1(s, "GET /comparison", nil, 200), me.v1(s, "GET /summary", nil, 200)
	number := func(of map[string]any, path ...string) any {
		var v any = of
		for _, key := range path {
			v = v.(map[string]any)[key]
		}
		return v
	}
	equal(t, "past due", number(report, "overdue", "now"), summary["overdue"])
	equal(t, "fixed", number(report, "fixes", "fixed"), summary["fixed30"])
	equal(t, "critical", number(report, "critical", "now"), summary["severities"].([]any)[4])
	equal(t, "all", number(report, "balance", "all", "now"), summary["total"])
	history := summary["history"].([]any)
	week := me.v1(s, "GET /comparison?period=dates&from="+time.Now().UTC().AddDate(0, 0, -6).Format(time.DateOnly)+"&to="+today(), nil, 200)
	equal(t, "critical a week ago", number(week, "critical", "then"), history[len(history)-8].(map[string]any)["values"].([]any)[4])
	trend := me.v1(s, "GET /teams/g-ot", nil, 200)["trend"].([]any)
	week = me.v1(s, "GET /comparison?team=g-ot&period=dates&from="+time.Now().UTC().AddDate(0, 0, -6).Format(time.DateOnly)+"&to="+today(), nil, 200)
	equal(t, "a team a week ago", number(week, "open", "then"), trend[len(trend)-8].(map[string]any)["open"])
}

// BenchmarkReport measures a report on 2.6 million findings with 200,000 changes that is not in the cache yet.
func BenchmarkReport(b *testing.B) {
	now := time.Now().UTC()
	inv := newLargeIndex().inventory(now)
	for p := range inv.Seen {
		inv.Seen[p] -= uint16(p * 7919 % 90)
	}
	db, err := store.OpenSQLite(b.Context(), ":memory:")
	if err != nil {
		b.Fatal(err)
	}
	defer db.Close()
	for ago := range 40 {
		var rows []triage.Change
		for j := range 5000 {
			rows = append(rows, triage.Change{CVE: fmt.Sprint("CVE-2026-", (j*37+ago*911)%38000), Host: inv.Hosts[(j*13+ago)%1160].ID, Name: "h", Group: "Windows", Severity: 1 + j%4, Days: j % 60, OnTime: j % 2, Proof: &triage.Proof{By: triage.Wazuh, Again: true}})
		}
		for part := range slices.Chunk(rows, 40) {
			if err := db.AddChanges(b.Context(), store.Fixed, now.AddDate(0, 0, -ago).Format(time.DateOnly), part); err != nil {
				b.Fatal(err)
			}
		}
	}
	settings := config.Standard()
	settings.Owners = map[string]string{"a": "A"}
	settings.HostOwners = []triage.TeamRule{{Match: "host-1*", Team: "a"}}
	w := app.NewWorld(inv, nil, &settings, map[string]app.Exploit{"CVE-2026-1": {}}, nil, 7, 7, time.Now)
	began := time.Now()
	if err := w.RecordDay(b.Context(), db, now.AddDate(0, 0, -30).Format(time.DateOnly)); err != nil {
		b.Fatal(err)
	}
	b.Logf("recording a day: %d ms", time.Since(began).Milliseconds())
	p, err := w.PeriodOf(url.Values{})
	if err != nil {
		b.Fatal(err)
	}
	for name, team := range map[string]string{"all": "", "team": "a"} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				if _, err := w.Management(b.Context(), db, p, team, "", 730); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
