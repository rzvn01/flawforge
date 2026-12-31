package server

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// trivyFile is a report about shop/web:3 without a list of packages.
func trivyFile(digest string, cves ...string) []byte {
	list := []object{}
	for _, x := range cves {
		cve, severity, _ := strings.Cut(x, " ")
		list = append(list, object{"VulnerabilityID": cve, "PkgName": "program-of-" + strings.ToLower(cve), "InstalledVersion": "3.0.1", "FixedVersion": "3.0.9", "Severity": severity})
	}
	data, _ := json.Marshal(object{"SchemaVersion": 2, "ArtifactName": "shop/web:3", "ArtifactType": "container_image",
		"Metadata": object{"ImageID": "sha256:" + strings.Repeat(digest, 64), "RepoTags": []string{"shop/web:3"}, "RepoDigests": []string{"shop/web@sha256:" + strings.Repeat(digest, 64)}},
		"Results":  []object{{"Target": "shop/web:3 (debian 12.8)", "Class": "os-pkgs", "Type": "debian", "Vulnerabilities": list}}})
	return data
}

// Somebody with the right to close findings can say that a report has all there is. Then critical and exploited ones leave
// without a list of packages, but never as fixed, and the audit trail says who did it and how many they were. A token never
// says it, whoever made it.
func TestWhoSaysThatAReportIsComplete(t *testing.T) {
	const stays, leaves = "", "unreported new-version"
	for _, c := range []struct{ approval, who, want string }{
		{"off", "admin", leaves}, {"off", "analyst", leaves}, {"off", "token of an admin", stays},
		{"analyst", "admin", leaves}, {"analyst", "analyst", stays}, {"analyst", "token of an admin", stays},
		{"admin", "admin", leaves}, {"admin", "analyst", stays}, {"admin", "token of an admin", stays},
	} {
		what := c.who + ", approval " + c.approval
		s, by := withPeople(t, map[string]string{"ada": "admin", "ben": "analyst"})
		s.base.Approval = c.approval
		exploit(s, "CVE-2026-0002")
		who := map[string]*person{"admin": by["ada"], "analyst": by["ben"]}[c.who]
		if who == nil {
			who = &person{t: t, bearer: by["ada"].v1(s, "POST /tokens", object{"name": "build", "days": 5, "kind": "reports"}, 201)["token"].(string)}
		}
		send := func(p *person, query string, file []byte) {
			t.Helper()
			if w := p.send(s, http.MethodPost, v1+"/reports"+query, "application/octet-stream", file); w.Code != 200 {
				t.Fatalf("%s: %d %s", what, w.Code, w.Body)
			}
		}
		rest := []string{"CVE-2026-0008 LOW", "CVE-2026-0009 LOW"}
		send(by["ada"], "", trivyFile("a", append(rest, "CVE-2026-0001 CRITICAL", "CVE-2026-0002 HIGH", "CVE-2026-0003 HIGH")...))
		send(who, "?complete=true", trivyFile("b", rest...))
		for cve, want := range map[string]string{"CVE-2026-0001": c.want, "CVE-2026-0002": c.want, "CVE-2026-0003": leaves} {
			rows, err := s.db.HistoryOfCVE(t.Context(), cve, 9)
			ok(t, err)
			got := []string{}
			for _, r := range rows {
				got = append(got, r.Kind+" "+r.Why)
			}
			equal(t, what+", "+cve, strings.Join(got, "; "), want)
			equal(t, what+", "+cve+" is open", slices.Contains(s.openOn("shop/web:3"), cve), want == stays)
		}
		if c.want == stays {
			continue
		}
		name, trail := map[string]string{"admin": "ada", "analyst": "ben"}[c.who], by["ada"].send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
		number, line := regexp.MustCompile(`(?i)\b2\b[^,;]*(critical|exploited)`), ""
		for l := range strings.Lines(trail) {
			if strings.Contains(l, "shop/web:3") && strings.Contains(l, name) {
				line += l
			}
		}
		if !number.MatchString(line) {
			t.Errorf("%s: the audit trail does not say that %s let 2 critical or exploited findings of shop/web:3 go: %q", what, name, line)
		}
	}
}

// The page offers to send a file again as complete, after an answer that says what the file did not have. The same file has
// to do the same then as when it is sent as complete at once.
func TestSentAgainAsComplete(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ada": "admin"})
	exploit(s, "CVE-2026-0002")
	rest := []string{"CVE-2026-0008 LOW", "CVE-2026-0009 LOW"}
	send := func(query string, file []byte) {
		t.Helper()
		if w := by["ada"].send(s, http.MethodPost, v1+"/reports"+query, "application/octet-stream", file); w.Code != 200 {
			t.Fatalf("%q: %d %s", query, w.Code, w.Body)
		}
	}
	send("", trivyFile("a", append(rest, "CVE-2026-0001 CRITICAL", "CVE-2026-0002 HIGH")...))
	next := trivyFile("b", rest...)
	send("", next)
	equal(t, "after the first sending", s.openOn("shop/web:3"), "[CVE-2026-0001 CVE-2026-0002 CVE-2026-0008 CVE-2026-0009]")
	send("?complete=true", next)
	equal(t, "after the second", s.openOn("shop/web:3"), "[CVE-2026-0008 CVE-2026-0009]")
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		rows, err := s.db.HistoryOfCVE(t.Context(), cve, 9)
		ok(t, err)
		if len(rows) != 1 || rows[0].Kind != "unreported" || rows[0].Why != "new-version" {
			t.Errorf("%s: %+v", cve, rows)
		}
	}
}

// The entry is for administrators, counts no other findings, and is not there when nothing important has left.
func TestTheEntryAboutACompleteReport(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ada": "admin", "rita": "reader"})
	send := func(query string, file []byte) {
		t.Helper()
		if w := by["ada"].send(s, http.MethodPost, v1+"/reports"+query, "application/octet-stream", file); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
	}
	exploit(s, "CVE-2026-0009")
	trail := func(who string) string {
		return by[who].send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
	}
	send("", trivyFile("a", "CVE-2026-0001 CRITICAL", "CVE-2026-0002 HIGH", "CVE-2026-0003 LOW", "CVE-2026-0004 LOW"))
	send("?complete=true", trivyFile("b", "CVE-2026-0001 CRITICAL", "CVE-2026-0003 LOW", "CVE-2026-0004 LOW"))
	if text := trail("ada"); strings.Contains(text, "sent as complete,") {
		t.Errorf("an entry about a finding that was never critical or exploited:\n%s", text)
	}
	send("?complete=true", trivyFile("c", "CVE-2026-0003 LOW", "CVE-2026-0004 LOW"))
	want := `Report sent as complete,ada,local:ada,,,shop/web:3,,,,"Trivy: 1 critical, known exploited or unrated finding left without proof of a fix",`
	if text := trail("ada"); strings.Count(text, want) != 1 {
		t.Errorf("the trail has no %q:\n%s", want, text)
	}
	s.feeds.Exploited = nil
	send("", trivyFile("d", "CVE-2026-0003 LOW", "CVE-2026-0004 LOW", "CVE-2026-0005 HIGH"))
	send("?complete=true", trivyFile("e", "CVE-2026-0003 LOW", "CVE-2026-0004 LOW"))
	if text := trail("ada"); !strings.Contains(text, "The list of exploited ones was not loaded, so every finding counts as one") {
		t.Errorf("without the list of exploited ones:\n%s", text)
	}
	// Everybody may see who brought a report, like who decided something.
	if text := trail("rita"); strings.Contains(text, "Report sent as complete") || strings.Contains(text, "left without proof of a fix") || !strings.Contains(text, "reports sent as complete: 2. The file of an administrator has them") {
		t.Errorf("a reader sees:\n%s", text)
	}
}
