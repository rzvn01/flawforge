package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/triage"
)

func (s *manySite) approveAs(id string, u *User) *ManyPreview {
	s.t.Helper()
	w := s.look()
	today := w.OneManySet(id, u).Today
	e, err := w.ApproveMany(id, today.Fingerprint, u)
	if err != nil {
		s.t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	return today
}

// Asked as High, Medium on the day of the approval: the approver signs "Medium". High afterwards is higher than what was signed.
func TestManyApprovedAsMediumDoesNotHoldHigh(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
	m := openssl()
	m.Choice.Severity = "High"
	id := s.sign(m)
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 })
	today := s.approveAs(id, bob)
	t.Logf("the approver was shown by severity %v", today.Levels)
	if today.Levels[3] != 0 {
		t.Fatal("setup")
	}
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
	s.is("CVE-1", 0, review)
}

// The approver is shown Medium; when it is rated High afterwards it has to come back.
func TestManyApprovedLowerThanAsked(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
	m := openssl()
	m.Choice.Severity = "High"
	id := s.sign(m)
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 })
	today := s.look().OneManySet(id, bob).Today
	t.Logf("the approver sees by severity %v", today.Levels)
	if today.Levels[3] != 0 {
		t.Fatal("setup")
	}
	e, err := s.look().ApproveMany(id, today.Fingerprint, bob)
	if err != nil {
		t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	s.is("CVE-1", 0, taken)
	s.now = s.now.AddDate(0, 0, 3)
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
	s.is("CVE-1", 0, review)
}

// The approver is told "no fix known, they come back as soon as one is".
func TestManyApprovedWithoutAFixEndsWithOne(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	fix := func(yes bool) {
		for _, h := range []int{0, 1} {
			s.flawAt("CVE-1", h, func(f *flaw) { f.fix = yes })
		}
	}
	fix(true)
	id := s.sign(openssl())
	before := s.look().OneManySet(id, bob).Today.NoFix
	fix(false)
	today := s.approveAs(id, bob)
	t.Logf("no fix known: %d when asked, %d shown to the approver", before, today.NoFix)
	fix(true)
	s.is("CVE-1", 0, review)
}

// The approver is shown "no fix known, comes back as soon as one is"; then one is known.
func TestManyApprovedWhileNoFixWasKnown(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	s.found = nil
	s.add("CVE-1", 0, "openssl", 2, true)
	id := s.sign(openssl())
	s.flawAt("CVE-1", 0, func(f *flaw) { f.fix = false })
	today := s.look().OneManySet(id, bob).Today
	t.Logf("the approver sees noFix=%d of %d", today.NoFix, today.Count)
	if today.NoFix != 1 {
		t.Fatal("setup")
	}
	e, err := s.look().ApproveMany(id, today.Fingerprint, bob)
	if err != nil {
		t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	s.is("CVE-1", 0, taken)
	s.now = s.now.AddDate(0, 0, 3)
	s.flawAt("CVE-1", 0, func(f *flaw) { f.fix = true })
	s.is("CVE-1", 0, review)
}

// Asked with two packages, the approver sees one, and the second one comes afterwards.
func TestManyApprovedWithOnePackageDoesNotHoldTwo(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	s.flawAt("CVE-1", 0, func(f *flaw) { f.fix = true })
	s.add("CVE-1", 0, "zlib", 2, true)
	id := s.sign(openssl())
	s.found = s.found[:len(s.found)-1]
	s.approveAs(id, bob)
	s.is("CVE-1", 0, taken)
	s.add("CVE-1", 0, "zlib", 2, true)
	s.is("CVE-1", 0, review)
}

// Somebody decided for a group; one of its hosts moved, or its system has another point release. The decision is in force and names the host.
func TestManyAndADecisionWhoseHostMoved(t *testing.T) {
	for _, state := range []triage.State{"Investigating", "Remediation required", "Risk accepted"} {
		for _, scope := range []string{"group", "os"} {
			s := newManySite(t)
			value := map[string]string{"group": "Test", "os": "Ubuntu 22.04"}[scope]
			s.events = []triage.Event{{ID: "e", CVE: "CVE-1", Scope: scope, Value: value, Hosts: []string{s.hosts[0].ID, s.hosts[1].ID}, State: state, MaxSeverity: "Critical", Severity: "Critical", Actor: "bob", At: s.now.AddDate(0, 0, -5).Format(timeText), Expires: "2027-04-01"}}
			before := s.look()
			p, _, err := before.PreviewMany(openssl())
			if err != nil {
				t.Fatal(err)
			}
			if scope == "group" {
				s.hosts[0].Group = "Live"
			} else {
				s.hosts[0].OS = "Ubuntu 22.04.5"
			}
			q, _, err := s.look().PreviewMany(openssl())
			if err != nil {
				t.Fatal(err)
			}
			s.sign(openssl())
			if got := s.stateOn(s.look(), "CVE-1", 0); got == taken || q.Count != p.Count {
				t.Errorf("%s by %s: %d on the list before, %d after; now %s (left out %v)", state, scope, p.Count, q.Count, got, q.Left)
			}
		}
	}
}

// Fixed, noted, found again: it is open. What do the record, its file and the message say?
func TestManySaysWhatWasFoundAgain(t *testing.T) {
	s := newManySite(t)
	id := s.sign(openssl())
	s.now = s.now.AddDate(0, 0, 1)
	was := s.flawAt("CVE-1", 0, nil)
	s.look()
	s.now = s.now.AddDate(0, 0, 1)
	was.seen = s.now
	s.found = append(s.found, was)
	s.is("CVE-1", 0, review)
	w := s.look()
	rows, _ := w.SetTable(id)
	for _, r := range rows {
		if r[0] == "CVE-1" && r[2] == s.hosts[0].ID && r[10] == "No longer reported" {
			t.Errorf("open and awaiting review, but the file says %q", r[10])
		}
	}
	if g := w.Digest(allTeams, 7, w.Attention(7, s.now, nil)); len(g.Back) == 0 {
		t.Error("the message says nothing about it")
	}
}

// A host moves into a group; the choice did not name one. The report about that group counts its accepted findings.
func TestManyInTheReportOfAGroup(t *testing.T) {
	s := newManySite(t)
	s.sign(openssl())
	s.hosts[0].Group = "Live"
	w := s.look()
	n := w.Inv.Exactly(s.hosts[0].ID)
	has := make([]bool, len(w.Inv.Hosts))
	has[n] = true
	sc := &scope{Kind: "group", ID: "Live", has: has}
	day := w.today()
	p := &ReportPeriod{First: isoDay(day - 5), Last: isoDay(day), first: day - 5, last: day}
	c := w.choices(p, sc)
	a := w.acceptedNow(sc, "")
	t.Logf("accepted findings in Live: %d, accepted risks listed: %d", a.Findings, c.RiskCount)
	if a.Findings > 0 && c.RiskCount == 0 {
		t.Error("the report counts accepted findings and names no decision")
	}
}

// Six reasons came back, the message names five and does not say that there are more.
func TestManyInTheMessageIsNotCut(t *testing.T) {
	s := newManySite(t)
	var ids []string
	for k := range 7 {
		s.add(fmt.Sprintf("CVE-10%d", k), 0, fmt.Sprintf("pkg%d", k), 2, false)
		m := openssl()
		m.Choice.Package = fmt.Sprintf("pkg%d", k)
		ids = append(ids, s.sign(m))
	}
	for k := range ids {
		s.exploited[fmt.Sprintf("CVE-10%d", k)] = Exploit{Added: "2027-03-01"}
	}
	s.now = s.now.Add(time.Hour)
	w := s.look()
	m := w.Digest(allTeams, 7, w.Attention(7, s.now, nil)).Message("https://x")
	found := false
	for _, x := range m.Sections {
		if x.Head == "7 accepted findings came back and await review" {
			found = len(x.Lines) == 7
		}
	}
	if !found {
		t.Errorf("7 came back, and the message says %+v", m.Sections)
	}
	long := (&notify.Digest{Team: allTeams, Name: "All", Back: make([]string, 12), CameBack: 1200}).Message("https://x").Sections[0]
	if long.Head != "1,200 accepted findings came back and await review" || len(long.Lines) != 11 || long.Lines[10] != "And 2 more reasons: the page has all of them" {
		t.Errorf("a long message: %+v", long)
	}
}

// The first message of all fails to go out: what came back must be in the next one.
func TestManyWhenTheFirstMessageFails(t *testing.T) {
	s := newManySite(t)
	s.sign(openssl())
	s.now = s.now.Add(time.Hour)
	s.exploited["CVE-1"] = Exploit{Added: "2027-03-01"}
	w := s.look()
	told := w.TellAll(nil, s.now, map[string]bool{allTeams: true})
	s.now = s.now.Add(20 * time.Hour)
	w = s.look()
	if d := w.Digest(allTeams, 7, w.Attention(7, s.now, told)); len(d.Back) == 0 {
		t.Error("nobody ever hears that accepted findings came back")
	}
}
