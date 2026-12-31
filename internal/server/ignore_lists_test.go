package server

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Who may change the list of what a scanner leaves out has perhaps no right here. So where decisions need approval, it takes
// nothing grave out of the open findings, whoever brings it, unless a person with the right says that the report is complete.
func TestIgnoreListsAndApproval(t *testing.T) {
	complete := handedBy{who: "Root", complete: true}
	senders := map[string]handedBy{"a token": script(""), "an analyst": {who: "Ann", analyst: true}, "an administrator": {who: "Root"},
		"a connection": {who: "FlawForge", from: []string{"one"}}, "an administrator, complete": complete}
	for name, way := range waysOut {
		if !strings.HasPrefix(name, "ignored") {
			continue
		}
		for who, by := range senders {
			for _, approval := range []string{"off", "analyst", "admin"} {
				for _, exploited := range []bool{false, true} {
					w := newWays(t, approval, map[bool]string{false: "Critical", true: "High"}[exploited], exploited)
					way(w, by)
					what := name + ", " + who + ", approval " + approval
					if approval == "off" || by.complete {
						equal(t, what, w.gone(), "unreported: "+triage.WhyIgnored)
						continue
					}
					equal(t, what, w.gone(), "")
					if name != "ignored in a newer tag" {
						equal(t, what+": why it is open", w.why(), triage.WhyIgnored)
					}
				}
				w := newWays(t, approval, "High", false)
				way(w, by)
				equal(t, name+", "+who+", approval "+approval+", not grave", w.gone(), "unreported: "+triage.WhyIgnored)
			}
		}
	}
}

// The same holds for a report that gives an image its right name. When something leaves, the history has a line.
func TestRightNamesAndApproval(t *testing.T) {
	way := waysOut["the right name for an image with a wrong one"]
	for _, approval := range []string{"off", "analyst", "admin"} {
		for who, by := range map[string]handedBy{"an administrator": {who: "Root"}, "an administrator, complete": {who: "Root", complete: true}, "a connection": {who: "FlawForge", from: []string{"one"}}} {
			w := newWays(t, approval, "Critical", false)
			if by.from == nil {
				way(w, by)
			} else {
				w.take(by, used(w.image("nginx:nginx:1.16.1", "sha256:a", w.with())))
				ok(t, w.changeReports(t.Context(), by, func(c *assets.Change, h *assets.Handed) error { // as Apply in connections.go does it
					h.From = by.from
					r := used(w.image("nginx:1.16.1", "sha256:b", w.without()))
					if _, err := c.Take(&r, h); err != nil {
						return err
					}
					a := c.Get(w.asset("nginx:nginx:1.16.1").ID)
					c.Renamed(a, c.Named(a, "nginx:1.16.1"), h)
					return nil
				}))
			}
			why, what := w.gone(), who+", approval "+approval
			switch {
			case approval != "off" && !by.complete:
				equal(t, what, why, "")
			case why == "without a word", strings.HasPrefix(why, "fixed"), by.complete && why == "":
				t.Errorf("%s: %q", what, why)
			}
		}
	}
}

// An administrator sees how many ignored ones leave before sending the report as complete, and the audit trail has them.
func TestIgnoredAndComplete(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ada": "admin"})
	s.base.Approval = "analyst"
	exploit(s, "CVE-2026-0002")
	send := func(query string, file []byte) int {
		t.Helper()
		w := by["ada"].send(s, http.MethodPost, v1+"/reports"+query, "application/octet-stream", file)
		var out struct{ Assets []struct{ Critical int } }
		ok(t, json.Unmarshal(w.Body.Bytes(), &out))
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		return out.Assets[0].Critical
	}
	rest := []string{"CVE-2026-0008 LOW", "CVE-2026-0009 LOW"}
	send("", trivyFile("a", append(rest, "CVE-2026-0001 CRITICAL", "CVE-2026-0002 HIGH")...))
	var x map[string]any
	ok(t, json.Unmarshal(trivyFile("a", rest...), &x))
	hidden := []object{}
	for _, cve := range []string{"CVE-2026-0001", "CVE-2026-0002"} {
		hidden = append(hidden, object{"Type": "vulnerability", "Status": "ignored", "Source": ".trivyignore", "Finding": object{"VulnerabilityID": cve, "PkgName": "program-of-" + strings.ToLower(cve), "InstalledVersion": "3.0.1", "Severity": "CRITICAL"}})
	}
	x["Results"].([]any)[0].(map[string]any)["ExperimentalModifiedFindings"] = hidden
	file, err := json.Marshal(x)
	ok(t, err)
	equal(t, "the number in the first answer", send("", file), 2)
	open := s.openOn("shop/web:3")
	equal(t, "both are still open", slices.Contains(open, "CVE-2026-0001") && slices.Contains(open, "CVE-2026-0002"), true)
	send("?complete=true", file)
	equal(t, "after the second sending", s.openOn("shop/web:3"), "[CVE-2026-0008 CVE-2026-0009]")
	trail := by["ada"].send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String()
	if !slices.ContainsFunc(slices.Collect(strings.Lines(trail)), func(l string) bool {
		return strings.Contains(l, "shop/web:3") && strings.Contains(l, "ada") && strings.Contains(l, "2 critical")
	}) {
		t.Error("the audit trail does not have it:", trail)
	}
}
