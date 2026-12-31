package server

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// played is a Wazuh whose answer a test makes up.
type played struct {
	list func() *triage.Inventory
}

func (x *played) Read(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	return x.list(), nil
}
func (x *played) Detail(context.Context, string) (*scan.Detail, error) { return nil, nil }

type wz struct {
	id, name, group, cve, sev string
}

func listOf(rows ...wz) func() *triage.Inventory {
	return func() *triage.Inventory {
		b := triage.NewBuilder()
		for _, r := range rows {
			h := &triage.Host{ID: r.id + "@" + r.name, Name: r.name, OS: "Ubuntu 22.04", Group: r.group, Agent: &triage.Agent{Status: "active", LastSeen: stamp()}}
			if err := b.Add(h, &triage.Record{CVE: r.cve, Severity: triage.Level(r.sev), Package: "openssl", Version: "3.0.1", Condition: "Package less than 3.0.9", Seen: time.Now().Add(-240 * time.Hour)}); err != nil {
				panic(err)
			}
		}
		return b.Finish(time.Now())
	}
}

func stateAt(s *Server, cve, host string) string {
	now := s.fresh()
	i, n := now.Inv.CVE(cve), now.Inv.Exactly(host)
	if i < 0 || n < 0 || now.Inv.Finding(i, n) < 0 {
		return "not there"
	}
	p := now.Inv.Finding(i, n) - int(now.Inv.First[i])
	if on := now.Sum.Applied[i]; on != nil && on[p] != nil {
		return string(on[p].State)
	}
	return "Needs review"
}

// theHost is a report of Trivy about a host with these CVEs, all in one package. Without any, the package is updated.
func theHost(name string, cves ...string) parser.Report {
	r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: name, OS: "Ubuntu 22.04"}, Scanned: time.Now(), Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
	for _, cve := range cves {
		r.Findings = append(r.Findings, finding(cve, "High", "1", "2"))
		r.Packages.Put("deb", "openssl", "1")
	}
	if len(cves) == 0 {
		r.Packages.Put("deb", "openssl", "2")
	}
	return r
}

func noneCameBack(t *testing.T, s *Server) {
	t.Helper()
	ok(t, s.db.Sync(t.Context()))
	for _, e := range s.db.Sets() {
		if len(e.Back) > 0 {
			t.Errorf("noted as back: %+v", e.Back)
		}
	}
}

func twoOnOneFile(t *testing.T) (a, b *Server) {
	c := liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0", "OWNER_GROUPS": "", "HOST_OWNERS": ""})
	file := filepath.Join(t.TempDir(), "db")
	return onFile(t, c, file, "a"), onFile(t, c, file, "b")
}

// A replica that has not read what Wazuh says now answers a request after a finding was signed there. It does not know that
// finding, and that is no reason to take it off the list.
func TestManyOnAReplicaWithAnOlderRead(t *testing.T) {
	a, b := twoOnOneFile(t)
	one, two := listOf(wz{"001", "web", "x", "CVE-1", "High"}), listOf(wz{"001", "web", "x", "CVE-1", "High"}, wz{"001", "web", "x", "CVE-2", "High"})
	later := &played{one}
	a.scanner, b.scanner = &played{one}, later
	for _, s := range []*Server{a, b} {
		readNow(t, s, "0")
		knowing(s)
	}
	time.Sleep(5 * time.Millisecond)
	a.scanner = &played{two}
	readNow(t, a, "1")
	signDirect(t, a, "openssl")

	(&person{t: t}).v1(b, "GET /summary", nil, 200)
	b.tend(t.Context())
	noneCameBack(t, a)

	time.Sleep(5 * time.Millisecond)
	later.list = two
	readNow(t, b, "1")
	b.tend(t.Context())
	noneCameBack(t, a)
	equal(t, "on the one that was behind", stateAt(b, "CVE-2", "001@web"), "Risk accepted")
	equal(t, "on the other", stateAt(a, "CVE-2", "001@web"), "Risk accepted")
}

// The same for a report of another scanner that a replica has not read yet.
func TestManyOnAReplicaWithOlderReports(t *testing.T) {
	a, b := twoOnOneFile(t)
	for _, s := range []*Server{a, b} {
		s.scanner = &played{listOf(wz{"001", "other", "x", "CVE-7", "High"})}
		readNow(t, s, "0")
	}
	hand := func(cves ...string) {
		t.Helper()
		_, err := a.takeReports(t.Context(), []parser.Report{theHost("box", cves...)}, handedBy{who: "x"})
		ok(t, err)
	}
	hand("CVE-1")
	ok(t, b.syncReports(t.Context()))
	time.Sleep(10 * time.Millisecond)
	hand("CVE-1", "CVE-2")
	knowing(a)
	knowing(b)
	signDirect(t, a, "openssl")

	ok(t, b.db.Sync(t.Context())) // what a request does first
	b.fresh()
	b.tend(t.Context())
	noneCameBack(t, a)

	ok(t, b.syncReports(t.Context()))
	b.tend(t.Context())
	noneCameBack(t, a)
	equal(t, "on the one that was behind", stateAt(b, "CVE-2", "host:box"), "Risk accepted")
	equal(t, "on the other", stateAt(a, "CVE-2", "host:box"), "Risk accepted")
}

// Two hosts of reports were joined by mistake. Whichever is separated, what was signed for each of them is its own again.
func TestManyJoinedByMistake(t *testing.T) {
	for _, name := range []string{"box", "other"} {
		s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0", "OWNER_GROUPS": "", "HOST_OWNERS": ""}), ":memory:", "a")
		s.scanner = &played{listOf()}
		readNow(t, s, "0")
		hand := func(name string) {
			t.Helper()
			time.Sleep(5 * time.Millisecond)
			_, err := s.takeReports(t.Context(), []parser.Report{theHost(name, "CVE-1")}, handedBy{who: "x"})
			ok(t, err)
			s.tend(t.Context())
		}
		hand("box")
		knowing(s)
		signDirect(t, s, "openssl")
		hand("other") // nobody has signed for this one
		equal(t, "signed", stateAt(s, "CVE-1", "host:box"), "Risk accepted")
		equal(t, "not signed", stateAt(s, "CVE-1", "host:other"), "Needs review")

		me := &person{t: t}
		me.v1(s, "PUT /assets/"+s.asset("other").ID+"/host", object{"host": "host:box"}, 204)
		me.v1(s, "DELETE /assets/"+s.asset(name).ID+"/host", nil, 204)
		s.tend(t.Context())
		equal(t, name+" separated, signed", stateAt(s, "CVE-1", "host:box"), "Risk accepted")
		equal(t, name+" separated, not signed", stateAt(s, "CVE-1", "host:other"), "Needs review")
		equal(t, name+" separated, box", s.asset("box").Host, "host:box")
		equal(t, name+" separated, other", s.asset("other").Host, "host:other")
	}
}

// A host of a report is joined with one of Wazuh, the finding is repaired there and found again, and they are separated.
func TestManyRepairedWhileJoined(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0", "OWNER_GROUPS": "", "HOST_OWNERS": ""}), ":memory:", "a")
	s.scanner = &played{listOf(wz{"001", "other", "x", "CVE-7", "High"})}
	readNow(t, s, "0")
	hand := func(cves ...string) {
		t.Helper()
		time.Sleep(5 * time.Millisecond)
		_, err := s.takeReports(t.Context(), []parser.Report{theHost("box", cves...)}, handedBy{who: "x"})
		ok(t, err)
		s.tend(t.Context())
	}
	hand("CVE-1")
	knowing(s)
	signDirect(t, s, "openssl")
	equal(t, "signed", stateAt(s, "CVE-1", "host:box"), "Risk accepted")

	me, id := &person{t: t}, s.asset("box").ID
	me.v1(s, "PUT /assets/"+id+"/host", object{"host": "001@other"}, 204)
	hand()
	equal(t, "repaired", stateAt(s, "CVE-1", "001@other"), "not there")
	hand("CVE-1")
	me.v1(s, "DELETE /assets/"+id+"/host", nil, 204)
	s.tend(t.Context())
	equal(t, "separated", stateAt(s, "CVE-1", "host:box"), "Needs review")
}

// An asset is removed and handed in again right away. Nobody signed for what is handed in then.
func TestManyAssetRemovedAndHandedInAgain(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0", "OWNER_GROUPS": "", "HOST_OWNERS": ""}), ":memory:", "a")
	s.scanner = &played{listOf(wz{"001", "other", "x", "CVE-7", "High"})}
	readNow(t, s, "0")
	hand := func() {
		t.Helper()
		_, err := s.takeReports(t.Context(), []parser.Report{theHost("box", "CVE-1")}, handedBy{who: "x"})
		ok(t, err)
	}
	hand()
	knowing(s)
	id := signDirect(t, s, "openssl")
	me := &person{t: t}
	me.v1(s, "DELETE /assets/"+s.asset("box").ID, nil, 204)
	hand() // no round of the server in between
	equal(t, "uploaded again", stateAt(s, "CVE-1", "host:box"), "Needs review")
	equal(t, "what stayed", stateAt(s, "CVE-7", "001@other"), "Risk accepted")
	equal(t, "the decision holds", me.v1(s, "GET /decision-sets/"+id, nil, 200)["holds"], 1)
	if set := s.db.Sets(); len(set) < 2 || len(set[len(set)-1].Back) == 0 {
		t.Errorf("nothing says that it came back: %+v", set)
	}
}
