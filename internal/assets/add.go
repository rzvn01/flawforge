package assets

import (
	"fmt"
	"slices"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// add takes the findings of a script about something that a connection of the same scanner fetches. The connection looks
// after it: nothing that it has found is closed or replaced, only what it does not have is new. What came this way is
// judged with its next report like everything else.
func (c *Change) add(r *report.Report, a, old *Asset, h *Handed, out Result) (Result, error) {
	out.ID, out.Host, out.Scanners = old.ID, old.Host, []string{}
	out.Skipped, out.NoCVE = a.Skipped, slices.Clone(a.NoCVE) // what the report itself left out
	for _, b := range c.at(old.Host) {
		out.Scanners = append(out.Scanners, b.Scanner)
	}
	const why = "FlawForge fetches this from %s by itself, so a token only adds findings: nothing is closed or replaced"
	if out.Stays = fmt.Sprintf(why, old.Scanner); a.Build != "" && old.Build != "" && !hasBuild(old.Build, a, nil) {
		out.Findings, out.Stays = old.Findings, out.Stays+". The report is about another build than the one that was fetched, so nothing of it was taken"
		return out, nil
	}
	if err := c.fits(r, nil); err != nil {
		return out, err
	}
	stored, err := h.Texts(old.ID)
	if err != nil {
		return out, err
	}
	texts := map[string]*Text{}
	if mine := c.texts[old.ID]; mine != nil {
		stored = mine
	}
	if stored != nil {
		if err := unpack(stored, &texts); err != nil {
			return out, err
		}
	}
	room := mostTexts
	for _, t := range texts {
		room -= t.size()
	}
	flaws := c.set.book.all()
	before, has := marks(flaws, old), map[uint32]bool{}
	for _, hit := range old.hits {
		has[hit.Flaw] = true
	}
	hits, more := slices.Clone(old.hits), map[string]mark{}
	day := uint16(a.Scanned.Unix() / 86400)
	for i := range r.Findings {
		f := &r.Findings[i]
		flawed := flawOf(f)
		if !cveID.MatchString(flawed.CVE) {
			out.Skipped, out.NoCVE = out.Skipped+1, noCVE(out.NoCVE, flawed.CVE)
			continue
		}
		if _, known := before[flawed.CVE]; known {
			continue
		}
		flaw := c.set.book.note(flawed)
		if has[flaw] {
			continue
		}
		has[flaw] = true
		hit := triage.Hit{Flaw: flaw, Code: code(f), Seen: day}
		if a.NoSignIn == "" {
			hit.Code |= triage.SignedIn
		}
		hits = append(hits, hit)
		more[flawed.CVE] = mark{code: max(more[flawed.CVE].code, hit.Rating()), seen: day, pkg: firstName(more[flawed.CVE].pkg, flawed.Pkg)}
		if texts[flawed.CVE] == nil {
			texts[flawed.CVE] = &Text{}
		}
		texts[flawed.CVE].add(f, flawed.Pkg, &room)
	}
	r.Findings = nil
	out.New, out.Findings = len(more), old.Findings+len(more)
	if len(more) == 0 {
		return out, nil
	}
	if len(hits) > mostFindings {
		return out, fmt.Errorf("With what was fetched, it would have more than %d findings", mostFindings)
	}
	packed, err := pack(texts)
	if err != nil {
		return out, err
	}
	if c.hits += len(hits) - len(old.hits); c.hits > MostHits {
		c.hits -= len(hits) - len(old.hits)
		return out, errHits
	}
	next := *old
	next.hits, next.Findings = hits, out.Findings
	c.put(&next, old)
	c.saved -= len(c.texts[old.ID])
	c.texts[old.ID] = packed
	c.saved += len(c.texts[old.ID])
	c.handed = h
	c.level(old.Host, h.Wazuh)
	if old.Kind == Host {
		host := describe(h.Wazuh.Bare(), c.at(old.Host), scanners(c.now), h.GroupOf)
		elsewhere := map[string]mark{}
		for _, b := range c.at(old.Host) {
			if b.ID != old.ID {
				for cve, m := range marks(c.set.book.all(), b) {
					elsewhere[cve] = m
				}
			}
		}
		for cve, m := range more {
			_, other := elsewhere[cve]
			if _, wazuh := h.Wazuh.WazuhHas(cve, old.Host); !other && !wazuh {
				c.Reopened = append(c.Reopened, triage.Change{Day: h.Now.UTC().Format("2006-01-02"), CVE: cve, Host: host.ID, Name: host.Name, Group: host.Group, Severity: int(m.code >> 7), Pkg: m.pkg, By: old.Scanner})
			}
		}
	}
	return out, nil
}
