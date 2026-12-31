package server

import (
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Somebody has looked at what nobody reports any more. That closes it, until somebody reports it again: then it is open
// with its first day, or has the decision from before.
func TestCheckWhatNobodyReports(t *testing.T) {
	s, me := withoutWazuh(t, nil), &person{t: t}
	// It is the same build each time, so nothing can have been repaired.
	scan := func(found ...parser.Finding) {
		t.Helper()
		_, err := s.takeReports(t.Context(), []parser.Report{{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: "shop:1", Builds: []string{"sha256:1"}}, Findings: found}}, handedBy{who: "test"})
		ok(t, err)
	}
	var all []parser.Finding
	for _, id := range []string{"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003", "CVE-2026-0004"} {
		f := finding(id, "High", "1", "2")
		f.Package = "p-" + id // each is a package of its own
		all = append(all, f)
	}
	scan(all...)
	me.decide(s, "CVE-2026-0001", "False positive")
	scan(all[3])

	equal(t, "on the overview", me.v1(s, "GET /summary", nil, 200)["unreported"], 2)
	const list = "/vulnerabilities?state=open&unreported=true"
	found := me.v1(s, "GET "+list, nil, 200)
	equal(t, "in the list", found["findings"], 2)
	hosts := me.v1(s, "GET /hosts?unreported=true", nil, 200)["items"].([]any)
	equal(t, "of the image", hosts[0].(map[string]any)["unreported"], 2)
	me.v1(s, "POST /decisions/preview", object{"cve": "CVE-2026-0004", "scope": "all", "value": "*", "severity": "all", "state": "no-longer-reported", "owner": "g-ot"}, 400)

	check := object{"list": "state=open", "owner": "g-ot", "reason": "Looked at the image", "revision": 1}
	seen := me.v1(s, "POST /decisions/unreported/preview", check, 200)
	equal(t, "CVEs", seen["cves"], 2)
	check["fingerprint"] = seen["fingerprint"]
	saved := me.v1(s, "POST /decisions/unreported", check, 201)
	equal(t, "decided", me.stateOf(s, "CVE-2026-0002"), string(triage.Checked))
	equal(t, "still decided as before", me.stateOf(s, "CVE-2026-0001"), "False positive")
	equal(t, "left to do", me.v1(s, "GET /summary", nil, 200)["unreported"], 0)
	me.v1(s, "POST /decisions/undo", object{"ids": saved["ids"]}, 204)
	equal(t, "undone", me.stateOf(s, "CVE-2026-0002"), "Needs review")

	check["revision"] = len(s.db.Events())
	check["list"] = "unreported=yes"
	delete(check, "fingerprint")
	me.v1(s, "POST /decisions/unreported", check, 201)
	first := s.now.Load().Inv
	day := first.Seen[first.Finding(first.CVE("CVE-2026-0002"), 0)]
	scan(all[0], all[1], all[3])
	equal(t, "reported again", me.stateOf(s, "CVE-2026-0002"), "Needs review")
	equal(t, "reported again, with an earlier decision", me.stateOf(s, "CVE-2026-0001"), "False positive")
	equal(t, "still missing", me.stateOf(s, "CVE-2026-0003"), string(triage.Checked))
	again := s.now.Load().Inv
	equal(t, "first day", again.Seen[again.Finding(again.CVE("CVE-2026-0002"), 0)], day)

	// Missing once more, it has to be checked once more.
	time.Sleep(5 * time.Millisecond) // times are kept in milliseconds, and in the same one the check would still hold
	scan(all[3])
	equal(t, "missing again", me.stateOf(s, "CVE-2026-0002"), "Needs review")

	// Another process reads the same.
	other, err := store.OpenSQLite(t.Context(), ":memory:")
	ok(t, err)
	defer other.Close()
	ok(t, other.Append(t.Context(), s.db.Events(), 0, ""))
	ok(t, other.Sync(t.Context()))
	equal(t, "state in memory", other.Events()[len(other.Events())-1].State, triage.Checked)
}
