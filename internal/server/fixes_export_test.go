package server

import (
	rows "encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The file of the fixes has the rows of the list beside it, whatever the list is filtered and sorted by.
func TestTheFixesExportIsTheList(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader"})
	ago := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(time.DateOnly) }
	proof := &triage.Proof{By: triage.Wazuh, Again: true}
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, ago(1), []triage.Change{{CVE: "CVE-3", Host: "a", Name: "web", Severity: 2, Days: 9, OnTime: 1, Proof: proof}}))
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, ago(3), []triage.Change{{CVE: "CVE-1", Host: "b", Name: "app", Severity: 4, Days: 2, OnTime: 1, Proof: proof}}))
	ok(t, s.db.AddChanges(t.Context(), store.Reopened, ago(2), []triage.Change{{CVE: "CVE-2", Host: "c", Name: "db", Severity: 3}}))
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, ago(60), []triage.Change{{CVE: "CVE-4", Host: "a", Name: "web", Severity: 1, Days: 30, Proof: proof}}))
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, ago(4), []triage.Change{{CVE: "CVE-2", Host: "c", Name: "db", Severity: 3, Days: 1, OnTime: 1, Proof: proof}, {CVE: "CVE-5", Host: "c", Name: "db", Severity: 3, Days: 1, OnTime: 1}}))

	list, file := api[v1+"/remediation/changes"][http.MethodGet], api[v1+"/exports/remediation.csv"][http.MethodGet]
	asked := []string{"", "days=90", "change=fixed", "change=reopened", "change=fixed&days=90&sort=severity&direction=asc"}
	for _, p := range list.params {
		if p.name == "limit" || p.name == "offset" {
			continue
		}
		at := slices.IndexFunc(file.params, func(q param) bool { return q.name == p.name })
		if at < 0 || !slices.Equal(file.params[at].words, p.words) {
			t.Errorf("the export does not take %s as the list does", p.name)
		}
		if p.name == "sort" {
			for _, word := range p.words {
				asked = append(asked, "days=90&sort="+word, "days=90&sort="+word+"&direction=asc")
			}
		}
	}
	for _, q := range asked {
		var want, got []string
		for _, x := range by["ana"].v1(s, "GET /remediation/changes?"+q, nil, 200)["items"].([]any) {
			want = append(want, x.(map[string]any)["cve"].(string))
		}
		w := by["ana"].send(s, http.MethodGet, v1+"/exports/remediation.csv?"+q, "", nil)
		equal(t, "status of "+q, w.Code, 200)
		all, err := rows.NewReader(strings.NewReader(w.Body.String())).ReadAll()
		ok(t, err)
		for _, r := range all[1:] {
			got = append(got, r[2])
		}
		equal(t, q, got, want)
	}
}

// The list, its file and the number above it agree on what a fix is, and a fix that does not count says why.
func TestTheListOfFixesNamesWhatDoesNotCount(t *testing.T) {
	s, by := withPeople(t, map[string]string{"ana": "reader"})
	ago := func(days int) string { return time.Now().UTC().AddDate(0, 0, -days).Format(time.DateOnly) }
	proof := &triage.Proof{By: triage.Wazuh, Again: true}
	one := func(cve string, proof *triage.Proof) triage.Change {
		return triage.Change{CVE: cve, Host: "a", Name: "web", Severity: 3, Days: 9, OnTime: 1, Proof: proof}
	}
	ok(t, s.db.AddChanges(t.Context(), store.Fixed, ago(5), []triage.Change{one("CVE-1", proof), one("CVE-2", proof), one("CVE-3", nil)}))
	ok(t, s.db.AddChanges(t.Context(), store.Reopened, ago(2), []triage.Change{one("CVE-2", nil)}))

	month := by["ana"].v1(s, "GET /remediation", nil, 200)
	equal(t, "figures", fmt.Sprint(month["fixed"], month["reopened"], month["cameBack"], month["unproven"], month["ontime"], month["medianDays"]), "1 1 1 1 1 9")
	for q, want := range map[string]string{
		"sort=cve&direction=asc": "CVE-1 fixed true, CVE-2 reopened <nil>, CVE-2 found-again <nil>, CVE-3 no-record <nil>",
		"change=fixed":           "CVE-1 fixed true",
		"change=reopened":        "CVE-2 reopened <nil>",
	} {
		var got []string
		for _, x := range by["ana"].v1(s, "GET /remediation/changes?"+q, nil, 200)["items"].([]any) {
			r := x.(map[string]any)
			got = append(got, fmt.Sprint(r["cve"], " ", r["kind"], " ", r["ontime"]))
		}
		equal(t, q, strings.Join(got, ", "), want)
	}
	file := by["ana"].send(s, http.MethodGet, v1+"/exports/remediation.csv?sort=cve&direction=asc", "", nil).Body.String()
	for _, want := range []string{"Fixed,CVE-1,web,,High,9,yes", "Not counted as fixed: found again later,CVE-2,web,,High,,", "Not counted as fixed: no record of what was seen,CVE-3,web,,High,,"} {
		if !strings.Contains(file, want) {
			t.Errorf("the file has no %q:\n%s", want, file)
		}
	}
}
