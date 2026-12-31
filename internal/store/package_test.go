package store

import (
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// The package was not noted in the first days. Those changes stay in the history and in every sum.
func TestChangesWithoutAPackage(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	for _, host := range []string{"1", "2"} {
		ok(t, s.exec(ctx, "INSERT INTO triage_changes(day,cve,host,kind,severity,days,ontime,name,grp,at) VALUES ('2027-01-05','CVE-1',$1,'fixed',4,1,1,'n','Web','')", host))
	}
	row := triage.Change{CVE: "CVE-1", Host: "3", Severity: 4, Name: "n", Pkg: "openssl", Why: triage.WhyIgnored, Proof: &triage.Proof{By: triage.Wazuh, Again: true}}
	ok(t, s.AddChanges(ctx, Fixed, "2027-01-05", []triage.Change{row}))
	ok(t, s.AddLeft(ctx, "2027-01-06", []triage.Change{row}))
	got := map[string]string{}
	for _, c := range must(s.HistoryOfCVE(ctx, "CVE-1", 9))(t) {
		got[c.Host+c.Kind] = c.Pkg
	}
	equal(t, "packages", got, map[string]string{"1fixed": "", "2fixed": "", "3fixed": "openssl", "3unreported": "openssl"})
	// That version kept no record of what was seen, so its fixes do not count.
	all := Span{First: "2027-01-01", Last: "2027-01-31"}
	equal(t, "sums", must(s.CVESums(ctx, all))(t), []CVESum{{"CVE-1", "openssl", 4, 1}})
	equal(t, "hosts", must(s.FixedOn(ctx, all, []string{"", "openssl"}))(t), map[string]map[string]int{"openssl": {"host": 1}})
}

// Only what Wazuh found again can be lost between two reads of Wazuh. What a report brought back goes with the report.
func TestWhoFoundItAgain(t *testing.T) {
	s, ctx := must(OpenSQLite(t.Context(), ":memory:"))(t), t.Context()
	defer s.Close()
	const day = "2027-01-05"
	for host, by := range map[string][]string{"wazuh": {triage.Wazuh}, "report": {"Trivy"}, "not noted": {""}, "both": {triage.Wazuh, "Trivy"}, "both the other way": {"Trivy", triage.Wazuh}} {
		for _, name := range by {
			ok(t, s.AddChanges(ctx, Reopened, day, []triage.Change{{CVE: "CVE-1", Host: host, Severity: 4, Name: "n", By: name}}))
		}
	}
	got := map[string]bool{}
	for _, c := range must(s.SeenAgainSince(ctx, day))(t) {
		got[c.Host] = true
	}
	equal(t, "of Wazuh", got, map[string]bool{"wazuh": true, "not noted": true, "both": true, "both the other way": true})
	by := map[string]string{}
	for _, c := range must(s.HistoryOfCVE(ctx, "CVE-1", 9))(t) {
		by[c.Host] = c.By
	}
	equal(t, "the history", by, map[string]string{"wazuh": "Wazuh", "report": "Trivy", "not noted": "", "both": "Wazuh", "both the other way": "Wazuh"})
}
