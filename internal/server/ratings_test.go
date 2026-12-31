package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// A rating of one's own is higher than the one of the scanner and is shown beside it. Only the deadline follows it: no
// state, no figure and no decision changes, and nothing leaves the open list or counts as fixed.
func TestARatingOfOnesOwn(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "ben": "analyst", "eve": "reader", "ada": "admin"})
	ana, ben, eve := by["ana"], by["ben"], by["eve"]
	const at = "/vulnerabilities/CVE-1/ratings"
	host := func() map[string]any {
		return eve.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any)[0].(map[string]any)
	}
	// All that a decision could change, and what the scanner says.
	figures := func() string {
		sum, h := eve.v1(s, "GET /summary", nil, 200), host()
		return fmt.Sprint(sum["byStatus"], sum["revision"], sum["waiting"], sum["pendingCVEs"], h["state"], h["severity"], h["cvss"], h["owner"], h["waiting"], eve.v1(s, "GET /vulnerabilities?state=open", nil, 200)["total"],
			len(eve.v1(s, "GET /decisions?history=true", nil, 200)["items"].([]any)))
	}
	before, due := figures(), host()["due"].(string)
	word := func(i int) string { return triage.Word(triage.Levels[i]) }
	level := slices.IndexFunc(triage.Levels, func(l triage.Level) bool { return triage.Word(l) == host()["severity"] })
	if level < 1 || level > 3 {
		t.Fatal("the test needs a finding that can be rated higher and lower", level)
	}
	same, higher, lower := word(level), word(level+1), word(level-1)
	rate := func(p *person, status int, in object) map[string]any {
		t.Helper()
		return p.v1(s, "POST "+at, in, status)
	}

	// Who cannot, and what is no rating.
	why := "the service faces the internet"
	rate(eve, 403, object{"severity": higher, "scope": "all", "reason": why})
	rate(by["token"], 403, object{"severity": higher, "scope": "all", "reason": why})
	rate(ana, 400, object{"severity": higher, "scope": "all"})
	rate(ana, 400, object{"severity": higher, "scope": "all", "reason": "  "})
	rate(ana, 400, object{"severity": higher, "scope": "all", "reason": strings.Repeat("x", 1001)})
	rate(ana, 400, object{"severity": higher, "scope": "os", "reason": why})
	rate(ana, 400, object{"severity": "worst", "scope": "all", "reason": why})
	rate(ana, 400, object{"severity": "unknown", "scope": "all", "reason": why})
	rate(ana, 400, object{"severity": same, "scope": "all", "reason": why})
	rate(ana, 400, object{"severity": lower, "scope": "all", "reason": why})
	rate(ana, 409, object{"severity": higher, "scope": "selection", "hosts": []string{"nothing"}, "reason": why})
	rate(ana, 409, object{"severity": higher, "scope": "group", "value": "no such group", "reason": why})
	ana.v1(s, "POST /vulnerabilities/CVE-9/ratings", object{"severity": higher, "scope": "all", "reason": why}, 404)
	equal(t, "nothing was saved", []any{figures() == before, host()["due"], host()["rated"], len(s.db.Ratings())}, fmt.Sprint([]any{true, due, nil, 0}))

	// For chosen hosts.
	got := rate(ana, 200, object{"severity": higher, "scope": "selection", "hosts": []string{"web@web"}, "reason": why})["ratings"].([]any)
	one := got[0].(map[string]any)
	equal(t, "in force", []any{len(got), one["severity"], one["scope"], one["hosts"], one["reason"], one["name"]}, fmt.Sprint([]any{1, higher, "selection", 1, why, "ana"}))
	equal(t, "both ratings", []any{host()["rated"], host()["severity"]}, fmt.Sprint([]any{higher, same}))
	equal(t, "nothing else has changed", figures(), before)
	equal(t, "the row of the list says it", eve.v1(s, "GET /vulnerabilities?q=CVE-1", nil, 200)["items"].([]any)[0].(map[string]any)["rated"], higher)
	equal(t, "the row of another CVE does not", eve.v1(s, "GET /vulnerabilities?q=CVE-2", nil, 200)["items"].([]any)[0].(map[string]any)["rated"], nil)
	sooner := host()["due"].(string)
	if sooner >= due {
		t.Errorf("the deadline does not follow the higher rating: %s, before %s", sooner, due)
	}
	equal(t, "the panel names it", len(eve.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["ratings"].([]any)), 1)
	equal(t, "the other CVE has none", []any{eve.v1(s, "GET /vulnerabilities/CVE-2", nil, 200)["ratings"], eve.v1(s, "GET /vulnerabilities/CVE-2", nil, 200)["hosts"].([]any)[0].(map[string]any)["rated"]}, "[<nil> <nil>]")
	equal(t, "the report for management counts it", eve.v1(s, "GET /comparison?period=30", nil, 200)["rated"], 1)

	// The same again is refused, also from somebody else. A second one for all hosts counts beside it: the higher one wins.
	rate(ben, 409, object{"severity": higher, "scope": "selection", "hosts": []string{"web@web"}, "reason": "again"})
	equal(t, "still one", len(s.db.Ratings()), 1)
	if level+2 < len(triage.Levels) {
		top := word(level + 2)
		all := rate(ben, 200, object{"severity": top, "scope": "all", "reason": "worse than that"})["ratings"].([]any)
		equal(t, "two in force, and the higher one shows", []any{len(all), host()["rated"]}, fmt.Sprint([]any{2, top}))
		if host()["due"].(string) > sooner {
			t.Error("a higher rating gave more time")
		}
		ben.v1(s, "DELETE "+at+"/"+all[0].(map[string]any)["id"].(string), nil, 200)
		equal(t, "the first one counts again", []any{host()["rated"], host()["due"]}, fmt.Sprint([]any{higher, sooner}))
	}
	equal(t, "nothing else has changed", figures(), before)

	// A decision does not see it: one "up to" the rating of the scanner still covers the finding, and the finding is as
	// open or closed as without the rating.
	eve.v1(s, "DELETE "+at+"/"+one["id"].(string), nil, 403)
	by["token"].v1(s, "DELETE "+at+"/"+one["id"].(string), nil, 403)
	ana.v1(s, "DELETE "+at+"/nothing", nil, 404)
	ana.v1(s, "DELETE /vulnerabilities/CVE-2/ratings/"+one["id"].(string), nil, 404)
	left := ben.v1(s, "DELETE "+at+"/"+one["id"].(string), nil, 200)["ratings"].([]any)
	equal(t, "taken back", []any{len(left), host()["rated"], host()["due"], figures() == before}, fmt.Sprint([]any{0, nil, due, true}))
	ben.v1(s, "DELETE "+at+"/"+one["id"].(string), nil, 404)
	equal(t, "the report for management has none", eve.v1(s, "GET /comparison?period=30", nil, 200)["rated"], nil)

	// The audit trail has each step, for everybody.
	file := eve.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
	for _, line := range []string{",Rated higher,ana,local:ana,CVE-1,,web,,,,\"" + string(triage.Levels[level+1]) + ", the scanner reports " + string(triage.Levels[level]) + " at most. Reason: " + why + "\",", ",Rating taken back,ben,local:ben,CVE-1,,web,,,," + string(triage.Levels[level+1]) + " of ana is not in force any more,"} {
		if !strings.Contains(file, line) {
			t.Errorf("%q is not in the audit trail:\n%s", line, file)
		}
	}
}

// A rating cannot make a finding leave the open list or count as fixed, whatever is decided around it.
func TestARatingClosesNothing(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "analyst", "eve": "reader"})
	ana, eve := by["ana"], by["eve"]
	open := func() string {
		sum := eve.v1(s, "GET /summary", nil, 200)
		return fmt.Sprint(sum["byStatus"], eve.v1(s, "GET /vulnerabilities?state=open", nil, 200)["total"], eve.stateOf(s, "CVE-1"), eve.stateOf(s, "CVE-2"))
	}
	before := open()
	try := func(method, path string, body any) {
		data, _ := json.Marshal(body)
		ana.send(s, method, v1+path, "application/json", data)
	}
	for _, l := range triage.Levels[1:] {
		level := triage.Word(l)
		for _, in := range []object{{"scope": "all"}, {"scope": "selection", "hosts": []string{"web@web"}}, {"scope": "group", "value": "default"}} {
			in["severity"], in["reason"] = level, "tried"
			try("POST", "/vulnerabilities/CVE-1/ratings", in)
			equal(t, fmt.Sprint("after ", in), open(), before)
		}
	}
	// A decision that closes a finding counts as before with the rating, and an open finding stays open when the rating goes.
	ana.decide(s, "CVE-2", "Not affected")
	accepted := open()
	for _, l := range triage.Levels[1:] {
		try("POST", "/vulnerabilities/CVE-2/ratings", object{"severity": triage.Word(l), "scope": "all", "reason": "tried"})
	}
	equal(t, "the decision counts as before", open(), accepted)
	for _, r := range s.db.Ratings() {
		try("DELETE", "/vulnerabilities/"+r.CVE+"/ratings/"+r.ID, nil)
	}
	equal(t, "and after all of them are taken back", open(), accepted)
}

// Another replica on the same database sees it with the next question, and so does one that starts later.
func TestRatedOnAnotherReplica(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	file := filepath.Join(t.TempDir(), "db")
	me := &person{t: t}
	one := onFile(t, liveSettings(t, x, nil), file, "a")
	readNow(t, one, "one")
	two := onFile(t, liveSettings(t, x, nil), file, "b")
	readNow(t, two, "one")
	rated := func(s *Server) any {
		return me.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any)[0].(map[string]any)["rated"]
	}
	equal(t, "nothing", []any{rated(one), rated(two)}, "[<nil> <nil>]")
	id := me.v1(one, "POST /vulnerabilities/CVE-1/ratings", object{"severity": "critical", "scope": "all", "reason": "it is exposed"}, 200)["ratings"].([]any)[0].(map[string]any)["id"].(string)
	ok(t, two.db.Sync(t.Context()))
	equal(t, "both", []any{rated(one), rated(two)}, "[critical critical]")
	three := onFile(t, liveSettings(t, x, nil), file, "c")
	readNow(t, three, "one")
	equal(t, "one that starts later", rated(three), "critical")
	me.v1(two, "DELETE /vulnerabilities/CVE-1/ratings/"+id, nil, 200)
	ok(t, one.db.Sync(t.Context()))
	equal(t, "neither", []any{rated(one), rated(two)}, "[<nil> <nil>]")
}

// A raised rating reaches everybody and every list: somebody who sees only the hosts of some teams gets the same severity,
// rating and deadline for a host as all others, and the row of the list has the deadline of the panel. It fails when the
// world of a part, or the one that the server builds, leaves the ratings out.
func TestRatedForTeamReadersAndInLists(t *testing.T) {
	s, by := twoTeams(t, true)
	tom, rita, ana := by["tom"], by["rita"], by["ana"]
	hosts := func(p *person) map[string]string {
		out := map[string]string{}
		for _, h := range p.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any) {
			h := h.(map[string]any)
			out[h["name"].(string)] = fmt.Sprint(h["severity"], " ", h["rated"], " ", h["due"], " ", h["overdue"])
		}
		return out
	}
	// The earliest deadline of the hosts that somebody sees, and the one in the row of the list.
	least := func(p *person) string {
		due := ""
		for _, h := range p.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any) {
			if d, _ := h.(map[string]any)["due"].(string); d != "" && (due == "" || d < due) {
				due = d
			}
		}
		return due
	}
	row := func(p *person) any {
		return p.v1(s, "GET /vulnerabilities?q=CVE-1", nil, 200)["items"].([]any)[0].(map[string]any)["due"]
	}
	before, all := hosts(tom), hosts(rita)
	if len(before) < 2 || len(before) >= len(all) {
		t.Fatal("the test needs hosts that he sees and hosts that he does not see", len(before), len(all))
	}
	for name, was := range before {
		equal(t, name+" before", was, all[name])
	}
	equal(t, "the rows before", []any{row(tom), row(rita)}, fmt.Sprint([]any{least(tom), least(rita)}))
	first := [2]string{least(tom), least(rita)}

	ana.v1(s, "POST /vulnerabilities/CVE-1/ratings", object{"severity": "critical", "scope": "all", "reason": "it is exposed"}, 200)
	after, all := hosts(tom), hosts(rita)
	for name, now := range after {
		if now == before[name] || !strings.Contains(now, " critical ") {
			t.Errorf("%s shows no rating to a team reader: %s, before %s", name, now, before[name])
		}
		equal(t, name+" for a team reader and for everybody", now, all[name])
	}
	if least(tom) >= first[0] || least(rita) >= first[1] {
		t.Errorf("the deadline did not come sooner: %s and %s, before %v", least(tom), least(rita), first)
	}
	equal(t, "the rows of the list follow", []any{row(tom), row(rita)}, fmt.Sprint([]any{least(tom), least(rita)}))
	tom.v1(s, "POST /vulnerabilities/CVE-1/ratings", object{"severity": "critical", "scope": "all", "reason": "x"}, 403)
}

// A fix that an uploaded report proves is judged against the deadline of the higher rating, as a fix that Wazuh proves.
func TestAnUploadedFixIsJudgedWithTheRating(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	report := func(daysAgo int, cves ...string) {
		t.Helper()
		at := time.Now().UTC().AddDate(0, 0, -daysAgo)
		// Each time it is another build with a complete list of packages, so what is missing was repaired.
		r := parser.Report{Scanner: "trivy", Scanned: at, Asset: parser.Asset{Kind: "host", Name: "web", OS: "Ubuntu 22.04", Builds: []string{fmt.Sprint("sha256:", daysAgo)}}, Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
		for _, cve := range cves {
			f := finding(cve, "High", "1", "2")
			f.Package = "program of " + cve
			r.Findings = append(r.Findings, f)
			r.Packages.Put("deb", f.Package, f.Installed)
		}
		got, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
		ok(t, err)
		if got[0].Refused != "" {
			t.Fatal(got[0].Refused)
		}
	}
	settings, _ := s.settings()
	days := settings.SLA.Deadlines().Days
	high, critical := days[3], days[4]
	if critical >= high-1 {
		t.Fatal("the test needs a shorter deadline for critical findings", critical, high)
	}
	report(critical+1, "CVE-2026-1", "CVE-2026-2")
	me.v1(s, "POST /vulnerabilities/CVE-2026-1/ratings", object{"severity": "critical", "scope": "all", "reason": "it is exposed"}, 200)
	report(0)
	var got []string
	for _, cve := range []string{"CVE-2026-1", "CVE-2026-2"} {
		rows, err := s.db.ChangesOfCVE(t.Context(), cve, 5)
		ok(t, err)
		for _, c := range rows {
			onTime := c.OnTime != nil && *c.OnTime > 0
			got = append(got, fmt.Sprint(c.CVE, " ", c.Kind, " on time: ", onTime))
		}
	}
	equal(t, "late with the rating, on time without", got, "[CVE-2026-1 fixed on time: false CVE-2026-2 fixed on time: true]")
}
