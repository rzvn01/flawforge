package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

func bothSites(t *testing.T, more func(s *Server, others bool)) (a, b map[string]string, pa, pb *person, one, two *Server) {
	one, by := twoTeams(t, true)
	two, twin := twoTeams(t, false)
	more(one, true)
	more(two, false)
	one.fresh()
	two.fresh()
	return answersFor(t, one, by["tom"]), answersFor(t, two, twin["tom"]), by["tom"], twin["tom"], one, two
}

func sameAnswers(t *testing.T, a, b map[string]string) {
	wrong := 0
	for _, what := range slices.Sorted(maps.Keys(a)) {
		if a[what] == b[what] {
			continue
		}
		k := 0
		for k < min(len(a[what]), len(b[what])) && a[what][k] == b[what][k] {
			k++
		}
		cut := func(x string) string { return x[max(0, k-160):min(len(x), k+160)] }
		if wrong++; wrong < 12 {
			t.Errorf("%s\n  others: %q\n  alone:  %q", what, cut(a[what]), cut(b[what]))
		}
	}
	t.Logf("%d of %d answers differ", wrong, len(a))
}

// An image of the own team is shown as replaced because of a version that only another team has.
func TestOwnImageLine(t *testing.T) {
	img := func(tag, digest string, days int) parser.Report {
		at := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
		r := imageReport("registry.example.org/shop:"+tag, digest, at, "CVE-1", "CVE-5")
		r.Asset.Built = at
		return r
	}
	do := func(s *Server, by map[string]*person, others bool) {
		list := []object{{"match": "*shop:1.9*", "team": "g-a"}, {"match": "*shop:2*", "team": "g-a"}, {"match": "*web*", "team": "g-a"}}
		if others {
			list = append(list, object{"match": "*shop:1.10*", "team": "g-zzmark"}, object{"match": "*zzmark*", "team": "g-zzmark"})
		}
		root := by["root"]
		root.v1(s, "PATCH /settings", object{"values": object{"hostOwners": list}, "revision": root.v1(s, "GET /settings", nil, 200)["revision"]}, 200)
		reports := []parser.Report{img("1.9-alpine", "sha256:s1", 5), img("2.0", "sha256:s2", 4)}
		if others {
			reports = append(reports, img("1.10-alpine", "sha256:s3", 2))
		}
		for _, r := range reports {
			_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "ops"})
			ok(t, err)
		}
		s.fresh()
	}
	one, by := twoTeams(t, true)
	two, twin := twoTeams(t, false)
	do(one, by, true)
	do(two, twin, false)
	for _, at := range []string{"GET /hosts?q=shop", "GET /hosts?q=shop&versions=newest", "GET /summary"} {
		x, y := by["tom"].v1(one, at, nil, 200), twin["tom"].v1(two, at, nil, 200)
		if at == "GET /summary" {
			t.Logf("%s\n others %v\n alone  %v", at, x["versions"], y["versions"])
			continue
		}
		show := func(m map[string]any) (out []any) {
			for _, h := range m["items"].([]any) {
				o := h.(map[string]any)
				i := o["image"].(map[string]any)
				out = append(out, []any{o["name"], "newest", i["newest"], "older", i["older"], "unproven", i["unproven"]})
			}
			return
		}
		equal(t, at, show(x), show(y))
	}
}

// Something of others changes, and nothing of the own team: a time that the reader sees moves.
func TestOthersMoveNoTime(t *testing.T) {
	s, by := twoTeams(t, true)
	tom := by["tom"]
	get := func(at, name string) string { return tom.v1(s, "GET "+at, nil, 200)[name].(string) }
	a, b := get("/summary", "updated"), get("/about", "updated")
	time.Sleep(1100 * time.Millisecond)
	_, err := s.takeReports(t.Context(), []parser.Report{imageReport("registry.example.org/zzmark:9", "sha256:zz9", time.Now(), "CVE-1")}, handedBy{who: "zzmark"})
	ok(t, err)
	s.fresh()
	if x, y := get("/summary", "updated"), get("/about", "updated"); x != a || y != b {
		t.Errorf("a report about a host of others moved summary.updated from %s to %s, about.updated from %s to %s", a, x, b, y)
	}
}

// Edits, approvals, revocations and ended decisions about hosts of both.
func TestHistoryAsIfAlone(t *testing.T) {
	n := func(k int) *int { return &k }
	a, b, _, _, _, _ := bothSites(t, func(s *Server, others bool) {
		some := func(own []string, more ...string) []string {
			if others {
				return append(own, more...)
			}
			return own
		}
		at := func(m int) string {
			return time.Now().UTC().Add(-time.Duration(m) * time.Minute).Truncate(time.Minute).Format("2006-01-02T15:04:05.000Z")
		}
		w1, w2, z1, z2 := "web-1@web-1", "web-2@web-2", "zzmark-1@zzmark-1", "zzmark-2@zzmark-2"
		ev := func(e triage.Event) triage.Event {
			e.Severity, e.MaxSeverity, e.Owner, e.OwnerGroup, e.Name = "High", "High", "Team A", "g-a", "Op"
			if !e.Future && e.Hosts != nil {
				e.Count = n(len(e.Hosts))
			}
			return e
		}
		list := []triage.Event{
			ev(triage.Event{ID: "x1", CVE: "CVE-1", Scope: "group", Value: "web", State: "Not affected", Waiting: true, Actor: "ops", At: at(100), Hosts: some([]string{w1, w2})}),
			{ID: "x1a", CVE: "CVE-1", Scope: "group", Value: "web", State: "Approved", Approves: "x1", Actor: "boss", Name: "Boss", At: at(99)},
			ev(triage.Event{ID: "x2", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Risk accepted", Waiting: true, Actor: "ops", At: at(98), Hosts: some([]string{w2}, z1, z2)}),
			{ID: "x2a", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Approved", Approves: "x2", Actor: "boss", Name: "Boss", At: at(97)},
			ev(triage.Event{ID: "x3", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Remediation required", Actor: "ops", At: at(96), Replaces: "x2", Hosts: some([]string{w2}, z1, z2)}),
			ev(triage.Event{ID: "x4", CVE: "CVE-2", Scope: "all", Value: "*", State: "Fixed", Actor: "ops", At: at(95), FixedAt: at(95), Hosts: some([]string{w1}, z2)}),
			{ID: "x3r", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "Revoked", Revokes: "x3", Reason: "no", Actor: "boss", Name: "Boss", At: at(94)},
			ev(triage.Event{ID: "x5", CVE: "CVE-1", Scope: "selection", Value: "Selected hosts", State: "False positive", Waiting: true, Actor: "ops", At: at(93), Hosts: some([]string{w1}, z1), Expires: "2027-12-01"}),
		}
		if others {
			list = append(list, ev(triage.Event{ID: "z1", CVE: "CVE-1", Scope: "group", Value: "zzmark group", State: "Investigating", Actor: "zz", At: at(92), Hosts: []string{z1, z2}}),
				triage.Event{ID: "z1r", CVE: "CVE-1", Scope: "group", Value: "zzmark group", State: "Revoked", Revokes: "z1", Actor: "zz", At: at(91)})
		}
		ok(t, s.db.Append(t.Context(), list, len(s.db.Events()), ""))
	})
	sameAnswers(t, a, b)
	seen := 0
	for what, text := range a {
		if strings.Contains(strings.ToLower(text), "zzmark") && strings.HasPrefix(text, "200") {
			t.Errorf("mark in %s", what)
		}
		if strings.Contains(text, `"x5"`) {
			seen++
		}
	}
	if seen == 0 {
		t.Error("the new decisions are nowhere")
	}
}

// The pages themselves, for own and foreign things.
func TestPagesForTeamReaders(t *testing.T) {
	s, by := twoTeams(t, true)
	first := ""
	for _, at := range []string{"/hosts/web-1@web-1", "/hosts/zzmark-1@zzmark-1", "/hosts/none", "/teams/g-zzmark", "/vulnerabilities/CVE-ZZMARK-3", "/settings/teams"} {
		w := by["tom"].send(s, "GET", at, "", nil)
		if first == "" {
			first = w.Body.String()
		}
		if w.Code != 200 || w.Body.String() != first {
			t.Errorf("%s: %d, or another page", at, w.Code)
		}
	}
	for _, at := range []string{"/hosts/zzmark-1@zzmark-1", "/hosts/none"} {
		if w := by["tom"].send(s, "HEAD", v1+at, "", nil); w.Code != 404 {
			t.Errorf("HEAD %s: %d", at, w.Code)
		}
	}
}

// Connections whose hosts all belong to others: the same reader, without any connection and with one.
func TestConnectionsOfOthers(t *testing.T) {
	say := func(names ...string) string {
		all, _ := withToys(t, "toy-hosts", 1, names...)
		s := all[0]
		for _, name := range names {
			fetchNow(t, s, name)
		}
		s.auth.ShowTeam()
		p := &person{t: t}
		x := p.v1(s, "GET /sync", nil, 200)
		return fmt.Sprint("connections ", x["connections"], " fetches ", x["fetches"], " synced ", x["synced"] != nil && x["synced"] != "", " hosts ", p.v1(s, "GET /hosts", nil, 200)["total"])
	}
	equal(t, "sync", say("others"), say())
}
