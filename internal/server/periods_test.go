package server

import (
	"errors"
	"fmt"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"

	"context"
	"testing/synctest"
)

// atNoon runs a test with a clock of its own, for one that asks for the day more than once. It begins at noon.
func atNoon(t *testing.T, test func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(26*365*24*time.Hour + 12*time.Hour)
		test(t)
	})
}

// yesterday records everything as it is for the day before, as if the app had run then.
func yesterday(t *testing.T, s *Server, ago int) {
	t.Helper()
	now, day := s.fresh(), time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly)
	ok(t, s.db.RecordTeams(t.Context(), day, now.TeamCounts()))
	ok(t, now.RecordDay(t.Context(), s.db, day))
}

func standing(t *testing.T, s *Server, day string) *store.StandingDay {
	t.Helper()
	days, err := s.db.Standings(t.Context(), "all", day, day)
	ok(t, err)
	if len(days) == 0 {
		return nil
	}
	return &days[0]
}

// The packages of CVEs that nobody reports any more stay known, whoever reported them, and no others are written.
func TestPackagesOfAllScannersAreKept(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001", "CVE-2026-0002"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	readNow(t, s, "one")
	tar := finding("CVE-2026-0005", "High", "1", "2")
	tar.Package = "tar"
	hand(t, s, "trivy", "image", "shop:1", tar, finding("CVE-2026-0001", "High", "1", "2"))
	s.fresh()
	for _, version := range []string{"two", "three"} {
		readNow(t, s, version)
	}
	kept, err := s.db.Packages(t.Context())
	ok(t, err)
	equal(t, "a round of Wazuh writes nothing about CVEs that reports have", len(kept), 0)

	yesterday(t, s, 1)
	x.set(map[string][]string{"web": {"CVE-2026-0002"}}, nil)
	readNow(t, s, "four")
	hand(t, s, "trivy", "image", "shop:1")
	kept, err = s.db.Packages(t.Context())
	ok(t, err)
	equal(t, "gone from Wazuh, then from the report", kept, map[string]string{"CVE-2026-0001": "openssl", "CVE-2026-0005": "tar"})
	me := &person{t: t}
	names := map[any]any{}
	for _, p := range me.v1(s, "GET /comparison", nil, 200)["fixed"].(map[string]any)["packages"].([]any) {
		p := p.(map[string]any)
		names[p["pkg"]] = p["kinds"]
	}
	equal(t, "in the report", names, "map[openssl:map[host:1 image:1] tar:map[image:1]]")

	// Of a removed asset too: what was fixed on it before is still in the history.
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0008", "High", "1", "2"))
	me.v1(s, "DELETE /assets/"+segment(s.reports.Load().All()[0].ID), nil, 204)
	kept, err = s.db.Packages(t.Context())
	ok(t, err)
	equal(t, "removed", kept["CVE-2026-0008"], "openssl")
}

type downScanner struct{ scan.Scanner }

func (downScanner) Read(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	return nil, errors.New("no answer")
}

// Every day ends with figures: after a report without Wazuh, after midnight, and while Wazuh does not answer.
func TestEveryDayHasFigures(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(26 * 365 * 24 * time.Hour)
		s := withoutWazuh(t, nil)
		round := func() error { return s.refresh(t.Context(), 0) }
		hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0001", "High", "1", "2"))
		ok(t, round())
		day := today()
		equal(t, "after the first report", standing(t, s, day).Findings, "[0 0 0 1 0]")
		hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0001", "High", "1", "2"), finding("CVE-2026-0002", "Low", "1", "2"))
		ok(t, round())
		equal(t, "after the second one", standing(t, s, day).Findings, "[0 1 0 1 0]")
		time.Sleep(24 * time.Hour)
		ok(t, round())
		equal(t, "the next day, without news", standing(t, s, today()).Findings, "[0 1 0 1 0]")
		equal(t, "the day before", standing(t, s, day).Findings, "[0 1 0 1 0]")
		known, err := s.db.KnownHosts(t.Context())
		ok(t, err)
		equal(t, "known since", []string{known[0].First, known[0].Last}, []string{day, today()})
		teams, err := s.db.TeamTrend(t.Context(), "none", "2000-01-01")
		ok(t, err)
		equal(t, "teams", len(teams), 2)

		// Saving that fails is tried again in the next round.
		_, err = s.db.Reports(t.Context(), "", nil)
		ok(t, err)
		hand(t, s, "trivy", "image", "shop:2", finding("CVE-2026-0001", "High", "1", "2"))
		stopped, stop := context.WithCancel(t.Context())
		stop()
		s.fresh()
		if s.saveFigures(stopped) == nil {
			t.Error("saved although it was stopped")
		}
		ok(t, round())
		equal(t, "after a failure", standing(t, s, today()).Findings, "[0 1 0 2 0]")
	})
}

func TestReportsGoOnWithoutAnAnswerOfWazuh(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "one")
	s.scanner = downScanner{s.scanner}
	// SQLite has no snapshots, so the read fails, as it does when Wazuh is down.
	if s.refresh(t.Context(), 0) == nil {
		t.Fatal("it was read")
	}
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0005", "Critical", "1", "2"))
	if s.refresh(t.Context(), 0) == nil {
		t.Fatal("it was read")
	}
	equal(t, "with the report", standing(t, s, today()).Findings, "[0 0 0 1 1]")
}

// What joins and leaves is not what gets better or worse, and the report says what it is.
func TestTheReportWithSeveralScanners(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}, "db": {"CVE-2026-0001"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0"}), ":memory:", "a")
	readNow(t, s, "one")
	hand(t, s, "nessus", "host", "late", finding("CVE-2026-0001", "Critical", "1", "2"))
	hand(t, s, "nessus", "host", "printer", finding("CVE-2026-0001", "Critical", "1", "2"))
	for _, a := range s.reports.Load().All() {
		a.Created = a.Created.AddDate(0, 0, -9)
	}
	yesterday(t, s, 1)
	me := &person{t: t}
	report := func() map[string]any {
		t.Helper()
		s.mu.Lock()
		s.use(s.build(s.inventory)) // without what is kept for five minutes
		s.mu.Unlock()
		return me.v1(s, "GET /comparison?period=dates&from="+today()+"&to="+today(), nil, 200)
	}
	hosts := func(what, want string) {
		t.Helper()
		h := report()["hosts"].(map[string]any)
		equal(t, what, []any{h["then"], h["now"], h["joinedKinds"], h["leftKinds"]}, want)
	}
	hosts("nothing happened", "[4 4 map[] map[]]")

	// Wazuh gets an agent on a host that a report knew: the same host.
	x.set(map[string][]string{"web": {"CVE-2026-0001"}, "db": {"CVE-2026-0001"}, "late": {"CVE-2026-0001"}}, nil)
	readNow(t, s, "two")
	hosts("the same host with a new ID", "[4 4 map[] map[]]")

	// Another scanner looks at hosts that were there.
	hand(t, s, "greenbone", "host", "web", finding("CVE-2026-0003", "Critical", "1", "2"), finding("CVE-2026-0004", "Critical", "1", "2"), finding("CVE-2026-0001", "High", "1", "2"))
	hosts("another scanner", "[4 4 map[] map[]]")
	equal(t, "the reason", report()["sentence"], "Critical findings rose by 2 (100%) on "+longToday()+", because Greenbone looked at 1 host for the first time; without these, their number stayed the same.")
	equal(t, "first look", report()["firstLooks"], "map[critical:2 findings:2 kinds:map[host:1] scanners:[Greenbone]]")

	var images []parser.Report
	for i := range 40 {
		images = append(images, parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: fmt.Sprint("shop:", i)}, Findings: []parser.Finding{finding("CVE-2026-0003", "Critical", "1", "2")}})
	}
	_, err := s.takeReports(t.Context(), images, handedBy{})
	ok(t, err)
	hosts("40 images", "[4 44 map[image:40] map[]]")
	equal(t, "the reason", report()["sentence"], "Critical findings rose by 42 (2100%) on "+longToday()+", because 40 images joined and Greenbone looked at 1 host for the first time; without these, their number stayed the same.")

	// Removing is no fix, and joining by hand neither.
	yesterday(t, s, 1)
	var ids []string
	for _, a := range s.reports.Load().All() {
		if a.Kind == "image" {
			ids = append(ids, a.ID)
		}
	}
	me.v1(s, "DELETE /assets", object{"ids": ids}, 204)
	hosts("images are removed", "[44 4 map[] map[image:40]]")
	equal(t, "the reason", report()["sentence"], "Critical findings fell by 40 (91%) on "+longToday()+", mostly because 40 images left, not because of fixes.")
	equal(t, "fixed", report()["fixes"].(map[string]any)["fixed"], 0)
	yesterday(t, s, 1)
	for _, a := range s.reports.Load().All() {
		if a.Name == "printer" {
			me.v1(s, "PUT /assets/"+segment(a.ID)+"/host", object{"host": "db@db"}, 204)
		}
	}
	hosts("two are one, and the images from above", "[4 3 map[] map[image:40]]")
	equal(t, "fixed", report()["fixes"].(map[string]any)["fixed"], 0)
}

func longToday() string { return time.Now().UTC().Format("2 January 2006") }

// Without Wazuh, fixing versions come from reports, also when they name one for each branch.
func TestThePlanWithoutWazuh(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	none := finding("CVE-2026-0003", "High", "1.0", "")
	none.Package = "tar"
	_, err := s.takeReports(t.Context(), []parser.Report{
		{Scanner: "nessus", Asset: parser.Asset{Kind: "host", Name: "web", OS: "Ubuntu 22.04"}, Findings: []parser.Finding{finding("CVE-2026-0001", "High", "3.0.2", "3.0.9, 3.1.1")}},
		{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: "shop:1", OS: "debian 12.8", Used: []string{"shop/Deployment/web"}}, Findings: []parser.Finding{finding("CVE-2026-0001", "Critical", "3.1.0", "3.0.9, 3.1.1"), none}},
	}, handedBy{})
	ok(t, err)
	plan := func(query string) (map[string]any, map[string]any) {
		p := me.v1(s, "GET /plan"+query, nil, 200)
		if len(p["steps"].([]any)) == 0 {
			t.Fatal(p)
		}
		return p, p["steps"].([]any)[0].(map[string]any)
	}
	p, step := plan("")
	equal(t, "hosts come first", []any{p["kind"], p["kinds"], p["hosts"], step["fixVersions"]}, "[host map[host:1 image:1] 1 map[Ubuntu 22.04:3.0.9]]")
	equal(t, "nothing is left", []any{p["scanners"], p["noFix"].(map[string]any)["findings"], p["noFix"].(map[string]any)["scanners"]}, "[[Nessus] 0 []]")
	p, step = plan("?kind=image")
	equal(t, "images", []any{p["kind"], p["hosts"], step["fixVersions"]}, "[image 1 map[Debian 12:3.1.1]]")
	equal(t, "left", []any{p["noFix"].(map[string]any)["findings"], p["noFix"].(map[string]any)["scanners"]}, "[1 [Trivy]]")
	equal(t, "where it runs", me.v1(s, "GET /plan/hosts?kind=image&update=openssl", nil, 200)["items"].([]any)[0].(map[string]any)["used"], "[shop/Deployment/web]")
	me.v1(s, "GET /plan?kind=car", nil, 400)
	mark := object{"plan": "kind=image", "update": "openssl", "owner": "me", "revision": 0}
	me.v1(s, "POST /plan/decisions", mark, 201)
	p, _ = plan("?kind=image")
	equal(t, "decided on images only", []any{p["all"].(map[string]any)["pending"], me.v1(s, "GET /plan", nil, 200)["all"].(map[string]any)["pending"]}, "[1 1]")
}

// A finding is late from midnight on. What began before belongs to the day before, wherever it is counted or saved, and
// what comes after is of the new day, also when Wazuh has not answered for hours and nobody asked.
func TestMidnight(t *testing.T) {
	atNoon(t, func(t *testing.T) {
		s, me := withoutWazuh(t, nil), &person{t: t}
		hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0001", "High", "1", "2"))
		allowed := s.base.SLA.Deadlines().Allowed(3, false, false)
		time.Sleep(time.Duration(allowed)*24*time.Hour + 12*time.Hour - time.Second)
		late := func(what, day string, want int) {
			t.Helper()
			st := standing(t, s, day)
			if st == nil {
				t.Fatalf("%s: nothing is saved for %s", what, day)
			}
			equal(t, what, st.Late[3], want)
		}
		onPages := func(what string, want int) {
			t.Helper()
			equal(t, what+", overview", me.v1(s, "GET /summary", nil, 200)["overdue"], want)
			equal(t, what+", list", me.v1(s, "GET /vulnerabilities?overdue=true", nil, 200)["total"], want)
			equal(t, what+", report", me.v1(s, "GET /comparison", nil, 200)["period"].(map[string]any)["last"], today())
		}
		before := today()
		onPages("the last second", 0)
		s.mu.Lock()
		old := s.build(s.inventory) // nobody has counted anything in it yet
		s.use(old)
		s.mu.Unlock()

		time.Sleep(2 * time.Second)
		after := today()
		equal(t, "it is", []bool{before == after, old.Day() == before}, []bool{false, true})
		n := 0
		for _, r := range old.Sum.Rows {
			n += r.Overdue
		}
		equal(t, "one state, two ways to count", []int{n, old.Standings()["all"].Late[3]}, []int{0, 0})
		ok(t, s.recordDay(t.Context(), old))
		late("saved after midnight", before, 0)
		if standing(t, s, after) != nil {
			t.Error("the new day has figures of the old one")
		}
		onPages("after midnight", 1)
		ok(t, s.refresh(t.Context(), 0))
		late("the new day", after, 1)
		late("the old day stays", before, 0)

		// Hours go by without Wazuh.
		s.scanner = downScanner{}
		time.Sleep(3 * 24 * time.Hour)
		if s.refresh(t.Context(), 0) == nil {
			t.Error("it was read")
		}
		equal(t, "the state in use", s.now.Load().Day(), after)
		onPages("days later", 1)
		equal(t, "the state after a question", s.now.Load().Day(), today())
		if standing(t, s, today()) != nil {
			t.Error("a day on which nobody could look has figures")
		}
	})
}
