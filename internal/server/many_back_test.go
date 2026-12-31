package server

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

func signDirect(t *testing.T, s *Server, pkg string) string {
	t.Helper()
	w := s.fresh().World
	m := &app.Many{Choice: triage.Choice{Package: pkg, Severity: "High"}, Owner: "Ops", Expires: inDays(20), Reason: "Replaced soon"}
	p, list, err := w.PreviewMany(m)
	ok(t, err)
	if p.Count == 0 {
		t.Fatalf("nothing on the list: %+v", p)
	}
	m.Fingerprint = p.Fingerprint
	e, err := w.SaveMany(m, list, &app.User{Name: "Ann", Actor: "ann", Edit: true})
	ok(t, err)
	n, _ := w.SetsSeen()
	ok(t, s.db.AppendSets(t.Context(), []triage.SetEntry{*e}, n, w.Events.Len(), ""))
	return e.ID
}

func holdsOf(s *Server, id string) int {
	return s.fresh().OneManySet(id, &app.User{Actor: "ann"}).Holds
}

// Build A is signed. Build B repairs it, and build A is put back. The history has the fix and the return under the ID of the
// image without its tag, and the decision has the ID with the tag.
func TestManyAndAnImagePutBack(t *testing.T) {
	for _, noted := range []bool{true, false} {
		atNoon(t, func(t *testing.T) {
			s := withoutWazuh(t, nil)
			at := time.Now()
			give := func(digest string, built time.Time, cves ...string) {
				t.Helper()
				time.Sleep(time.Second) // the next look of the read loop is 10 seconds away
				r := imageReport("shop/web:1", digest, time.Now(), cves...)
				r.Asset.Built = built
				if len(cves) == 0 {
					r.Packages.Put("deb", "program of CVE-2026-1", "2")
				}
				_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "x"})
				ok(t, err)
			}
			give("sha256:a", at.Add(-48*time.Hour), "CVE-2026-1")
			knowing(s)
			id := signDirect(t, s, "program of CVE-2026-1")
			equal(t, "signed", holdsOf(s, id), 1)
			give("sha256:b", at.Add(-24*time.Hour))
			t.Logf("with build b it holds %d; history %v", holdsOf(s, id), recorded(t, s, "CVE-2026-1"))
			if noted {
				ok(t, s.keepBack(t.Context()))
			}
			give("sha256:a", at.Add(time.Hour), "CVE-2026-1")
			ok(t, s.keepBack(t.Context()))
			t.Logf("noted in between %v: history %v", noted, recorded(t, s, "CVE-2026-1"))
			equal(t, fmt.Sprint("build a again, noted in between: ", noted), holdsOf(s, id), 0)
		})
	}
}

// Two lists of exploited CVEs within one round of the read loop: known, and not any more.
func TestManyExploitedBetweenTwoLooks(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}), nil), ":memory:", "a")
	readNow(t, s, "one")
	knowing(s)
	me := &person{t: t}
	id := me.sign(s, manyOf(nil))
	knowing(s, "CVE-1")
	equal(t, "exploited", me.stateOf(s, "CVE-1"), "Needs review")
	knowing(s)
	ok(t, s.keepBack(t.Context()))
	equal(t, "back is for good", holdsOf(s, id), 1)
}

// A finding leaves without a proof on the day of the signature, and is there again. Another one left on that day before it was
// signed: that says nothing about the decision.
func TestManyAndWhatLeftOnTheDayOfTheSignature(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}), nil), ":memory:", "a")
	readNow(t, s, "one")
	knowing(s)
	left := func(cve string) {
		t.Helper()
		ok(t, s.db.AddLeft(t.Context(), today(), []triage.Change{{CVE: cve, Host: s.now.Load().Inv.Hosts[0].ID, Severity: 3, Name: "web", Why: "x"}}))
		ok(t, s.db.Sync(t.Context()))
	}
	left("CVE-2")
	me := &person{t: t}
	id := me.sign(s, manyOf(nil))
	left("CVE-1")
	equal(t, "holds", holdsOf(s, id), 1)
	equal(t, "left and found again", me.stateOf(s, "CVE-1"), "Needs review")
	equal(t, "left before the signature", me.stateOf(s, "CVE-2"), "Risk accepted")
}
