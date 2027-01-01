package report

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// HostScan makes the report about one host from the answers of a network scanner that has no file for it.
type HostScan struct {
	b *builder
	e *entry
}

// HostSeen is what the scanner says about the host and about how it looked.
type HostSeen struct {
	Scanner, Version  string
	ID, Name, Address string
	OS                string
	Scanned           time.Time
	Finished          string // "yes", "no", or "" when nobody knows
	Answered          bool
	Rights            []string
	RightsKnown       bool
	Method            string
	NoSignIn, Partial string
	MACs, Agents      []string
	Ports             []string // that answered: "443/tcp"
	Names             []string // that the machine itself has told, not those of the DNS
}

// NewHostScan begins a report.
func NewHostScan(s *HostSeen) *HostScan {
	b := newBuilder()
	e, _ := b.start(s.Scanner) // the first one always fits
	e.Version, e.Scanned, e.Method, e.NoSignIn, e.Partial = s.Version, s.Scanned, b.short(s.Method), s.NoSignIn, s.Partial
	e.Asset = Asset{Kind: "host", ID: s.ID, Name: s.Name, Address: s.Address, OS: s.OS}
	l := &e.Look
	l.Finished, l.Rights, l.RightsKnown = s.Finished, s.Rights, s.RightsKnown
	for _, p := range s.Ports {
		number, protocol, _ := strings.Cut(p, "/")
		l.port(number, protocol)
	}
	slices.Sort(l.Ports)
	if s.Answered {
		l.Host = "answered"
	}
	for kind, list := range map[string][]string{"mac": s.MACs, "agent": s.Agents, "name": s.Names, "os": {systemFamily(s.OS)}} {
		for _, value := range list {
			b.machine(&l.Machine, kind, value)
		}
	}
	slices.Sort(l.Machine)
	return &HostScan{b, e}
}

// Has notes a program that is there. Such a list proves versions, and never that something is gone.
func (h *HostScan) Has(name, version string) { h.b.installed(h.e, "", name, version) }

// Flaw adds a finding for each CVE. One that somebody there accepted is noted as left out.
func (h *HostScan) Flaw(cves []string, f Finding, severity string, cvss float64, accepted bool) error {
	var ids []string // all of them: one check can be about many CVEs
	for _, s := range cves[:min(len(cves), 1000)] {
		if id := cveID(s); id != "" && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	if accepted {
		h.b.ignored(h.e, ids, ByCheck+cmp.Or(f.Check, NoCheck))
		return nil
	}
	if len(ids) == 0 {
		h.e.skip(append([]string{byCheck(f.Check)}, cves[:min(len(cves), 5)]...)...)
		rank := level(severity)
		if s := score(cvss); s != nil {
			rank = fromScore(s)
		}
		h.b.other(h.e, Other{f.Check, f.Title, rank, f.Where})
		return nil
	}
	if f.Score = score(cvss); f.Score != nil {
		f.Severity = fromScore(f.Score)
	} else {
		f.Severity = level(severity)
	}
	f.Links, f.Cut = h.b.links(f.Links)
	f.Check = cmp.Or(h.b.short(f.Check), NoCheck)
	for _, id := range ids {
		f.CVE = id
		if err := h.b.add(h.e, f); err != nil {
			return err
		}
	}
	return nil
}

// Retested notes a check that has surely looked again in these places and not found its CVEs, see Retest.
func (h *HostScan) Retested(check string, cves []string, at time.Time, places ...string) {
	for _, s := range cves {
		if id := cveID(s); id != "" && len(h.e.Retested) < mostListed {
			h.e.Retested = append(h.e.Retested, Retest{h.b.short(id), h.b.short(check), at, places})
			h.b.kept += 72
		}
	}
}

// Report is what was said about the host.
func (h *HostScan) Report() (*Report, error) {
	err := h.b.place(h.e)
	return &h.b.reports()[0], err
}
