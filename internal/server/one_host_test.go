package server

import (
	"fmt"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
)

// scanOf is what one task of a connection says about the host at an address. Only a task that signs in knows its ID.
func scanOf(address, id, name string, at time.Time, cves ...string) parser.Report {
	r := hostReport(address, at, cves...)
	r.Asset.ID, r.Asset.Name = id, name
	if id == "" {
		r.NoSignIn = "It did not sign in."
	}
	return r
}

// named are the stored assets with a name, each with what is open on its host.
func (s *Server) named(name string) (out []string) {
	for _, a := range s.reports.Load().All() {
		if a.Name == name {
			out = append(out, fmt.Sprint(a.Own, " ", s.openOn(name)))
		}
	}
	return out
}

// proofs are the sentences with which a finding counts as fixed, each with the name of its host.
func (s *Server) proofs(t *testing.T, cve string) (out []string) {
	t.Helper()
	rows, err := s.db.ChangesOfCVE(t.Context(), cve, 1000)
	ok(t, err)
	for _, r := range rows {
		if r.Kind != "fixed" {
			continue
		}
		all, err := s.db.HistoryOfHost(t.Context(), r.Host, 1000, r.Host)
		ok(t, err)
		for _, h := range all {
			if h.CVE == cve && h.Kind == "fixed" {
				out = append(out, h.Name+": "+h.Proof.String())
			}
		}
	}
	return out
}

const reused = "10.0.0.5" // the address that two machines have, one after the other

// A host that one task scans with sign-in and another one without is one asset under its name, in whatever order the two
// scans come and however far apart they are. Nothing that one of them still finds leaves.
func TestOneHostWithAndWithoutSignIn(t *testing.T) {
	start := time.Now().Add(-40 * 24 * time.Hour)
	day := 24 * time.Hour
	for name, order := range map[string][]string{"signed in first": {"signed", "plain"}, "signed in later": {"plain", "signed"}} {
		t.Run(name, func(t *testing.T) {
			on, of := withToys(t, "toy-hosts", 1, "Office")
			s, y := on[0], of["Office"]
			scan := func(task string, at time.Time, version int) {
				t.Helper()
				if task == "signed" {
					y.units[task] = &toyUnit{version: version, list: []parser.Report{scanOf(reused, "id-alpha", "alpha", at, "CVE-2026-1")}}
				} else {
					y.units[task] = &toyUnit{version: version, list: []parser.Report{scanOf(reused, "", "", at, "CVE-2026-2")}}
				}
				if f := fetchNow(t, s, "Office"); f.Problem != "" {
					t.Fatal(f.Problem)
				}
			}
			scan(order[0], start, 1)
			scan(order[1], start.Add(10*day), 1)
			for i, task := range []string{"plain", "signed", "plain"} {
				equal(t, "assets", len(s.reports.Load().All()), 1)
				equal(t, "alpha", s.named("alpha"), "[id-alpha [CVE-2026-1 CVE-2026-2]]")
				scan(task, start.Add(time.Duration(11+i)*day), 2+i)
			}
			equal(t, "assets", len(s.reports.Load().All()), 1)
			equal(t, "alpha", s.named("alpha"), "[id-alpha [CVE-2026-1 CVE-2026-2]]")
			equal(t, "fixed", len(s.proofs(t, "CVE-2026-1"))+len(s.proofs(t, "CVE-2026-2")), 0)
		})
	}
}
