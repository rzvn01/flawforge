package server

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
)

const shopWeb = "registry.example.org/shop/web"

// built hands in the report about a build that was made some days ago, on that day.
func built(t *testing.T, s *Server, name string, daysAgo int, cves ...string) {
	t.Helper()
	at := time.Now().UTC().AddDate(0, 0, -daysAgo)
	r := imageReport(name, fmt.Sprint("sha256:build-", daysAgo), at, cves...)
	r.Asset.Built = at.Add(-time.Hour)
	got, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
	ok(t, err)
	if got[0].Refused != "" {
		t.Fatal(got[0].Refused)
	}
}

func daysAgo(n int) string { return time.Now().UTC().AddDate(0, 0, -n).Format(time.DateOnly) }

// hostsWith is what the panel of a CVE says about each image: its tag, the first day, whether it is late, and the decision.
func (p *person) hostsWith(s *Server, cve string) map[string]string {
	p.t.Helper()
	out := map[string]string{}
	for _, h := range p.v1(s, "GET /vulnerabilities/"+cve, nil, 200)["hosts"].([]any) {
		h := h.(map[string]any)
		out[strings.TrimPrefix(h["name"].(string), shopWeb+":")] = fmt.Sprint(h["seen"], " ", h["overdue"], " ", h["state"])
	}
	return out
}

func (p *person) decideOn(s *Server, status int, in object) map[string]any {
	p.t.Helper()
	in["owner"] = "g-ot"
	if in["severity"] == nil {
		in["severity"] = "high"
	}
	seen := p.v1(s, "POST /decisions/preview", in, 200)
	in["fingerprint"] = seen["fingerprint"]
	return p.v1(s, "POST /decisions", in, status)
}

// Every day brings a build with the same flaw under a new tag.
func TestDailyBuilds(t *testing.T) { atNoon(t, dailyBuilds) }

func dailyBuilds(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	for day := 60; day > 0; day -= 20 {
		built(t, s, fmt.Sprint(shopWeb, ":1.4.", 60-day), day, "CVE-2026-0001")
	}
	late := daysAgo(60) + " true needs-review"
	equal(t, "the deadline goes on", me.hostsWith(s, "CVE-2026-0001"), fmt.Sprint(map[string]string{"1.4.0": late, "1.4.20": late, "1.4.40": late}))

	// A decision for any version is there for the next one, also one that is still open.
	made := me.decideOn(s, 201, object{"cve": "CVE-2026-0001", "scope": "image", "value": shopWeb, "state": "not-affected", "justification": "vulnerable_code_not_in_execute_path", "expires": time.Now().AddDate(0, 0, 30).Format(time.DateOnly)})
	equal(t, "decision", []any{made["scope"], made["value"], made["label"], made["future"], made["count"], made["covered"]}, "[image "+shopWeb+" "+shopWeb+", any version true 3 3]")
	built(t, s, shopWeb+":1.4.60", 0, "CVE-2026-0001", "CVE-2026-0002")
	built(t, s, "registry.example.org/shop/web-admin:1.4.60", 0, "CVE-2026-0001")
	got := me.hostsWith(s, "CVE-2026-0001")
	equal(t, "the next version", got["1.4.60"], daysAgo(60)+" false not-affected")
	equal(t, "another image", got["registry.example.org/shop/web-admin:1.4.60"], daysAgo(0)+" false needs-review")
	equal(t, "another flaw", me.hostsWith(s, "CVE-2026-0002")["1.4.60"], daysAgo(0)+" false needs-review")
	me.decideOn(s, 201, object{"cve": "CVE-2026-0002", "scope": "image", "value": shopWeb, "state": "remediation-required"})
	equal(t, "open work", me.hostsWith(s, "CVE-2026-0002")["1.4.60"], daysAgo(0)+" false remediation-required")

	// One for this version only wins over it, and it wins over one for the group.
	group := me.decideOn(s, 201, object{"cve": "CVE-2026-0001", "scope": "group", "value": "Images", "state": "false-positive"})
	equal(t, "the group", me.hostsWith(s, "CVE-2026-0001")["1.4.60"], daysAgo(60)+" false not-affected")
	one := me.decideOn(s, 201, object{"cve": "CVE-2026-0001", "scope": "host", "value": "image:" + shopWeb + ":1.4.60", "state": "investigating"})
	got = me.hostsWith(s, "CVE-2026-0001")
	equal(t, "one version", []string{got["1.4.60"], got["1.4.40"]}, fmt.Sprint([]string{daysAgo(60) + " true investigating", daysAgo(60) + " false not-affected"}))
	revision := func() any { return me.v1(s, "GET /summary", nil, 200)["revision"] }
	me.v1(s, fmt.Sprint("DELETE /decisions/", one["id"]), object{"reason": "", "revision": revision()}, 204)
	me.v1(s, fmt.Sprint("DELETE /decisions/", made["id"]), object{"reason": "", "revision": revision()}, 204)
	equal(t, "only the group is left", me.hostsWith(s, "CVE-2026-0001")["1.4.60"], daysAgo(60)+" false false-positive")
	me.v1(s, fmt.Sprint("DELETE /decisions/", group["id"]), object{"reason": "", "revision": revision()}, 204)

	// A fix is about one build, and a name that no image has is no scope.
	for value, state := range map[string]string{shopWeb: "fixed", shopWeb + ":1.4.60": "investigating", "": "investigating"} {
		me.v1(s, "POST /decisions/preview", object{"cve": "CVE-2026-0001", "scope": "image", "value": value, "severity": "high", "state": state, "owner": "g-ot"}, 400)
	}

	// Several at once.
	many := object{"cves": []string{"CVE-2026-0001"}, "severities": []string{"high"}, "anyVersion": true, "state": "risk-accepted", "expires": time.Now().AddDate(0, 0, 9).Format(time.DateOnly), "owner": "g-ot", "revision": revision()}
	at := "/hosts/image:" + strings.ReplaceAll(shopWeb, "/", "~1") + ":1.4.60/decisions"
	many["fingerprint"] = me.v1(s, "POST "+at+"/preview", many, 200)["fingerprint"]
	me.v1(s, "POST "+at, many, 201)
	equal(t, "all versions", me.hostsWith(s, "CVE-2026-0001")["1.4.0"], daysAgo(60)+" false risk-accepted")
	hand(t, s, "nessus", "host", "db", finding("CVE-2026-0001", "High", "1", "2"))
	many["revision"], many["fingerprint"] = revision(), ""
	me.v1(s, "POST /hosts/host:db/decisions/preview", many, 400)
}

func TestVersionsInListsAndReports(t *testing.T) { atNoon(t, versionsInListsAndReports) }

func versionsInListsAndReports(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	built(t, s, shopWeb+":1.4.1", 50, "CVE-2026-0001", "CVE-2026-0002")
	built(t, s, shopWeb+":1.4.2", 40, "CVE-2026-0001", "CVE-2026-0003")
	built(t, s, shopWeb+":latest", 40, "CVE-2026-0001", "CVE-2026-0003")
	hand(t, s, "nessus", "host", "db", finding("CVE-2026-0001", "High", "1", "2"))
	names := func(list string) string {
		var out []string
		for _, x := range me.v1(s, "GET "+list, nil, 200)["items"].([]any) {
			x := x.(map[string]any)
			out = append(out, fmt.Sprint(x["name"], " ", x["total"]))
		}
		slices.Sort(out)
		return strings.ReplaceAll(strings.Join(out, " "), shopWeb, "web")
	}
	equal(t, "all", names("/hosts"), "db 1 web:1.4.1 2 web:1.4.2 2 web:latest 2")
	equal(t, "newest", names("/hosts?versions=newest"), "db 1 web:1.4.2 2")
	equal(t, "vulnerabilities", []any{me.v1(s, "GET /vulnerabilities?q=CVE-2026-0001", nil, 200)["findings"], me.v1(s, "GET /vulnerabilities?q=CVE-2026-0001&versions=newest", nil, 200)["findings"]}, "[4 2]")
	me.v1(s, "GET /hosts?versions=older", nil, 400)
	versions := me.v1(s, "GET /summary", nil, 200)["versions"].(map[string]any)
	equal(t, "the summary says it", []any{versions["names"], versions["again"], versions["open"], versions["overdue"]}, "[1 2 4 4]")
	report := me.v1(s, "GET /comparison?period=30", nil, 200)
	equal(t, "and so does the report", report["versions"].(map[string]any)["open"], 4)

	// One fix for the image, under its name, and the page of every version has it.
	rows, err := s.db.ChangesOfCVE(t.Context(), "CVE-2026-0002", 10)
	ok(t, err)
	equal(t, "one fix", len(rows), 1)
	equal(t, "of the image", []any{rows[0].Kind, rows[0].Host, rows[0].Name, *rows[0].Days, rows[0].Day}, fmt.Sprint([]any{"fixed", "image:" + shopWeb, shopWeb + ":1.4.2", 10, daysAgo(0)}))
	for _, tag := range []string{"1.4.1", "latest"} {
		page := me.v1(s, "GET /hosts/image:"+strings.ReplaceAll(shopWeb, "/", "~1")+":"+tag+"/changes", nil, 200)
		equal(t, tag, page["total"], 1)
	}
	page := me.v1(s, "GET /hosts/image:"+strings.ReplaceAll(shopWeb, "/", "~1"), nil, 200)
	equal(t, "the link of the history leads to the newest version", []any{page["image"].(map[string]any)["newest"], len(page["versions"].([]any))}, "[true 3]")
	report = me.v1(s, "GET /comparison?period=dates&from="+daysAgo(45)+"&to="+daysAgo(0)+"&group=Images", nil, 200)
	equal(t, "the report of a group has the fix", report["fixes"].(map[string]any)["fixed"], 1)

	// It comes back.
	built(t, s, shopWeb+":1.4.3", 2, "CVE-2026-0002")
	rows, err = s.db.ChangesOfCVE(t.Context(), "CVE-2026-0002", 10)
	ok(t, err)
	equal(t, "reopened", []any{len(rows), rows[0].Kind != rows[1].Kind, rows[0].Host == rows[1].Host}, "[2 true true]")
	equal(t, "from then on", me.hostsWith(s, "CVE-2026-0002")["1.4.3"], daysAgo(2)+" false needs-review")
}

// Marking a step of the plan holds for the next build of an image.
func TestPlanForAnyVersion(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	built(t, s, shopWeb+":1", 9, "CVE-2026-0001")
	built(t, s, "registry.example.org/shop/api:1", 9, "CVE-2026-0001")
	plan := me.v1(s, "GET /plan?kind=image", nil, 200)
	in := object{"plan": "kind=image", "update": plan["steps"].([]any)[0].(map[string]any)["key"], "owner": "g-ot", "reason": "", "revision": me.v1(s, "GET /summary", nil, 200)["revision"]}
	seen := me.v1(s, "POST /plan/decisions/preview", in, 200)
	equal(t, "preview", []any{seen["cves"], seen["findings"]}, "[1 2]")
	in["fingerprint"] = seen["fingerprint"]
	equal(t, "one for each image", len(me.v1(s, "POST /plan/decisions", in, 201)["ids"].([]any)), 2)
	built(t, s, shopWeb+":2", 1, "CVE-2026-0001")
	equal(t, "the next build", me.hostsWith(s, "CVE-2026-0001")["2"], daysAgo(9)+" false remediation-required")
}

// A cluster says that one image runs in the place of another one, and nothing about their age.
func TestReplacedImageIsFixed(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	unit := func(n int, cves ...string) {
		clear(east.units)
		east.units[fmt.Sprint("web", n)] = &toyUnit{1, fmt.Sprint("shop/ReplicaSet/web-", n, "/c"), "shop/ReplicaSet/web/c", []parser.Report{imageReport(fmt.Sprint(shopWeb, ":v", n), fmt.Sprint("d", n), time.Now(), cves...)}}
		if f := fetchNow(t, s, "East"); f.Problem != "" {
			t.Fatal(f.Problem)
		}
	}
	unit(1, "CVE-1", "CVE-2")
	unit(2, "CVE-2")
	equal(t, "only the new one is there", len(s.reports.Load().All()), 1)
	equal(t, "fixed", []int{s.fixes(t, "CVE-1"), s.fixes(t, "CVE-2")}, "[1 0]")
	unit(1, "CVE-1", "CVE-2")
	rows, err := s.db.ChangesOfCVE(t.Context(), "CVE-1", 10)
	ok(t, err)
	kinds := []string{}
	for _, r := range rows {
		kinds = append(kinds, r.Kind)
	}
	slices.Sort(kinds)
	equal(t, "a rollback brings it back", kinds, "[fixed reopened]")
}

// A cluster lists no packages, so nobody can show a repair. The first day stays when the flaw comes back.
func TestGoneWithTheNewVersion(t *testing.T) { atNoon(t, goneWithTheNewVersion) }

func goneWithTheNewVersion(t *testing.T) {
	s := withoutWazuh(t, nil)
	exploit(s, "CVE-2020-0001")
	me := &person{t: t}
	bare := func(tag string, days int, cves ...string) {
		at := time.Now().UTC().AddDate(0, 0, -days)
		r := imageReport(shopWeb+":"+tag, "sha256:"+tag, at, cves...)
		r.Asset.Built, r.Packages = at.Add(-time.Hour), nil
		_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
		ok(t, err)
	}
	history := func() (out []string) {
		for _, x := range me.v1(s, "GET /hosts/image:"+strings.ReplaceAll(shopWeb, "/", "~1")+"/changes", nil, 200)["items"].([]any) {
			x := x.(map[string]any)
			out = append(out, fmt.Sprint(x["cve"], " ", x["kind"], " ", x["why"]))
		}
		return out
	}
	bare("1", 30, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	bare("2", 20, "CVE-2026-0002", "CVE-2026-0003")
	equal(t, "no fix", history(), "[CVE-2026-0001 unreported new-version]")
	equal(t, "not open", me.v1(s, "GET /vulnerabilities?versions=newest&q=CVE-2026-0001", nil, 200)["findings"], 0)
	bare("3", 5, "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003")
	// It was 10 days old when it went. The history has the day of the clock for that, which is today here.
	equal(t, "since then", me.hostsWith(s, "CVE-2026-0001")["3"], daysAgo(10)+" false needs-review")
}

// exploit loads a list of CVEs that are known to be exploited. Without one, each could be.
func exploit(s *Server, cves ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	one := *s.feeds
	one.Exploited = maps.Clone(one.Exploited)
	for _, cve := range cves {
		if one.Exploited == nil {
			one.Exploited = map[string]app.Exploit{}
		}
		one.Exploited[cve] = app.Exploit{}
	}
	s.feeds = &one
}

// Nobody knows which CVEs are exploited, or this one is. Then a finding does not leave without a proof that all was
// looked for, and a file without a list of packages shows none.
func TestImportantInTheNewVersion(t *testing.T) {
	for _, c := range []struct {
		what string
		list []string
		open int
	}{{"no list", nil, 1}, {"it is on the list", []string{"CVE-2026-0001"}, 1}, {"another one is", []string{"CVE-2020-0001"}, 0}} {
		s := withoutWazuh(t, nil)
		exploit(s, c.list...)
		for i, cves := range [][]string{{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"}, {"CVE-2026-0002", "CVE-2026-0003"}} {
			at := time.Now().UTC().AddDate(0, 0, 20*i-40) // the history has the day of the clock, so the first one lasted 20 days
			r := imageReport(fmt.Sprint(shopWeb, ":", i), fmt.Sprint("sha256:", i), at, cves...)
			r.Asset.Built, r.Packages = at.Add(-time.Hour), nil
			_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
			ok(t, err)
		}
		equal(t, c.what, (&person{t: t}).v1(s, "GET /vulnerabilities?versions=newest&q=CVE-2026-0001", nil, 200)["findings"], c.open)
		equal(t, "fixes, "+c.what, s.fixes(t, "CVE-2026-0001"), 0)
		// A third version has it again. Whether it stayed or left, the deadline goes on.
		at := time.Now().UTC().AddDate(0, 0, -2)
		r := imageReport(shopWeb+":2", "sha256:2", at, "CVE-2026-0001")
		r.Asset.Built, r.Packages = at.Add(-time.Hour), nil
		_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
		ok(t, err)
		if day := strings.Fields((&person{t: t}).hostsWith(s, "CVE-2026-0001")["2"])[0]; day >= daysAgo(2) {
			t.Errorf("%s: its deadline started anew on %s", c.what, day)
		}
	}
}

// The newer version has the package as before, so what it does not say any more stays open.
func TestSilentVersion(t *testing.T) {
	s := withoutWazuh(t, nil)
	me := &person{t: t}
	built(t, s, shopWeb+":1", 9, "CVE-2026-0001", "CVE-2026-0002")
	at := time.Now().UTC().AddDate(0, 0, -3)
	r := imageReport(shopWeb+":2", "sha256:2", at, "CVE-2026-0002")
	r.Asset.Built = at.Add(-time.Hour)
	r.Packages.Put("deb", "program of CVE-2026-0001", "1")
	_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "test", at: at})
	ok(t, err)
	equal(t, "still open", me.v1(s, "GET /vulnerabilities?versions=newest&q=CVE-2026-0001", nil, 200)["findings"], 1)
	image := me.v1(s, "GET /hosts/image:"+strings.ReplaceAll(shopWeb, "/", "~1")+":1", nil, 200)["image"].(map[string]any)
	equal(t, "and it says so", []any{image["older"], image["newest"], image["unproven"]}, "[false false 1]")
	equal(t, "no entry", me.v1(s, "GET /vulnerabilities/CVE-2026-0001/changes", nil, 200)["total"], 0)
}

// An image that the settings do not show any more can still run, so a newer version is no proof.
func TestHiddenImageIsNotFixed(t *testing.T) {
	for _, hidden := range []bool{false, true} {
		on, of := withToys(t, "toy-images", 1, "East")
		s, east := on[0], of["East"]
		now := time.Now()
		east.pushed = map[string]time.Time{"old": now.Add(-48 * time.Hour), "new": now.Add(time.Hour)}
		east.units["old"] = &toyUnit{1, "shop/Pod/a/c", "", []parser.Report{imageReport(shopWeb+":1", "d1", now, "CVE-1")}}
		fetchNow(t, s, "East")
		east.units["new"] = &toyUnit{1, "shop/Pod/b/c", "", []parser.Report{imageReport(shopWeb+":2", "d2", now)}}
		fetchNow(t, s, "East")
		equal(t, "the old one still runs", s.fixes(t, "CVE-1"), 0)
		delete(east.units, "old")
		fetchNow(t, s, "East")
		book := &connect.Book{}
		_, err := s.db.LoadBlob(t.Context(), bookBlob("trivy"), book)
		ok(t, err)
		for _, k := range book.Units {
			if !k.Gone.IsZero() {
				k.Gone = k.Gone.Add(-2 * connect.GoneAfter)
				if hidden {
					k.Reads = "other settings"
				}
			}
		}
		ok(t, s.db.SaveBlob(t.Context(), bookBlob("trivy"), book))
		fetchNow(t, s, "East")
		if hidden { // its findings leave first, with a word in the history, and then the image
			equal(t, "open", (&person{t: t}).v1(s, "GET /vulnerabilities?q=CVE-1", nil, 200)["findings"], 0)
			fetchNow(t, s, "East")
		}
		equal(t, "it is gone", s.asset(shopWeb+":1") == nil, true)
		equal(t, "fixed", s.fixes(t, "CVE-1") == 1, !hidden)
	}
}

// When only the times of a registry are news, no report is read again, and nothing is fixed because of it.
func TestTimesOfARegistry(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	for i, cves := range [][]string{{"CVE-1", "CVE-2"}, {"CVE-1"}} {
		tag := fmt.Sprint(i + 1)
		east.units[tag] = &toyUnit{1, "", "", []parser.Report{imageReport(shopWeb+":"+tag, "d"+tag, time.Now().AddDate(0, 0, i-5), cves...)}}
	}
	fetchNow(t, s, "East")
	older := func(tag string) bool {
		inv := s.fresh().Inv
		return inv.Hosts[inv.Host("image:"+shopWeb+":"+tag)].Image.Older
	}
	equal(t, "no one knows", older("1"), false)
	gets := east.gets
	east.pushed = map[string]time.Time{"1": time.Now().AddDate(0, 0, -9), "2": time.Now().AddDate(0, 0, -8)}
	for range 2 {
		fetchNow(t, s, "East")
	}
	equal(t, "now it is known", []any{older("1"), older("2"), east.gets - gets, s.fixes(t, "CVE-2")}, "[true false 0 0]")
	seen := func(tag string) int {
		inv := s.fresh().Inv
		return int(inv.Seen[inv.Finding(inv.CVE("CVE-1"), inv.Host("image:"+shopWeb+":"+tag))])
	}
	equal(t, "the first day too", seen("2"), seen("1"))
}
