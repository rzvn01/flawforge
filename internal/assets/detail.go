package assets

import (
	"cmp"
	"slices"
	"strings"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/triage"
)

// mostRead is from how many reports the texts about a CVE are read. The installed versions are known for all.
const mostRead = 10

// mostRows is how many packages on hosts an answer has.
const mostRows = 100_000

const leftOut = "FlawForge left out texts about this CVE, because a report has more of them than it keeps. The report itself has them."

// Detail returns what the reports say about a CVE, or nil when none has it. Texts reads the texts of an asset.
func (s *Set) Detail(cve string, texts func(id string) ([]byte, error)) (*scan.Detail, error) {
	about := map[uint32]*scan.Reported{}
	for i, f := range s.flaws {
		if f.CVE == cve {
			about[uint32(i)] = &scan.Reported{Installed: scan.Installed{Pkg: f.Pkg, Version: f.Installed}, Fixed: f.Fixed, NoFix: f.NoFix}
		}
	}
	rows := 0
	if len(about) == 0 {
		return nil, nil
	}
	d, read := &scan.Detail{Links: []string{}, Hosts: map[string][]scan.Installed{}, Reports: map[string][]scan.Reported{}}, 0
	cut := "" // the scanner
	for _, a := range s.all {
		var found []scan.Reported
		for _, h := range a.hits {
			if f := about[h.Flaw]; f != nil {
				one := *f
				one.Scanner = a.Scanner
				one.Condition = triage.FixText(one.Version, one.Fixed, triage.OrderOf(a.OS))
				found = append(found, one)
			}
		}
		if found == nil {
			continue
		}
		if rows += len(found); rows > mostRows {
			d.Truncated = true
			break
		}
		if read < mostRead {
			read++
			data, err := texts(a.ID)
			if err != nil {
				return nil, err
			}
			var t *Text
			if data != nil {
				if t, err = textOf(data, cve); err != nil {
					return nil, err
				}
			}
			if t != nil {
				t.tell(d, a.Scanner)
				if t.Cut && cut == "" {
					cut = a.Scanner
				}
				for i := range found {
					found[i].Where = t.Where[found[i].Pkg]
				}
			}
		}
		d.Reports[a.Host] = append(d.Reports[a.Host], found...)
	}
	if read == 0 {
		return nil, nil // only an earlier report had it
	}
	if cut != "" {
		d.Description, d.Source = strings.TrimSpace(d.Description+"\n\n"+leftOut), cmp.Or(d.Source, cut)
	}
	return d, nil
}

// PackagesOf returns what the reports say about the packages of one host, by CVE.
func (s *Set) PackagesOf(host string) map[string][]scan.Reported {
	out := map[string][]scan.Reported{}
	for _, a := range s.all {
		if a.Host != host {
			continue
		}
		for _, h := range a.hits {
			f := &s.flaws[h.Flaw]
			out[f.CVE] = append(out[f.CVE], scan.Reported{Installed: scan.Installed{Pkg: f.Pkg, Version: f.Installed, Condition: triage.FixText(f.Installed, f.Fixed, triage.OrderOf(a.OS))}, Fixed: f.Fixed, NoFix: f.NoFix, Scanner: a.Scanner})
		}
	}
	return out
}

// Behind returns what the reports say about one finding: each version of a package for itself, and where it was found.
// Texts reads the texts of an asset.
func (s *Set) Behind(cve, host string, texts func(id string) ([]byte, error)) (out []scan.Reported, err error) {
	for _, a := range s.all {
		if a.Host != host {
			continue
		}
		from := len(out)
		for _, h := range a.hits {
			if f := &s.flaws[h.Flaw]; f.CVE == cve {
				out = append(out, scan.Reported{Installed: scan.Installed{Pkg: f.Pkg, Version: f.Installed, Condition: triage.FixText(f.Installed, f.Fixed, triage.OrderOf(a.OS))}, Fixed: f.Fixed, NoFix: f.NoFix, Scanner: a.Scanner, Kept: h.Code&triage.Kept != 0})
			}
		}
		if len(out) == from {
			continue
		}
		data, err := texts(a.ID)
		if err != nil {
			return nil, err
		}
		if data == nil {
			continue
		}
		t, err := textOf(data, cve)
		if err != nil {
			return nil, err
		}
		if t != nil {
			for i := from; i < len(out); i++ {
				out[i].Where = t.Where[out[i].Pkg]
			}
		}
	}
	return out, nil
}

func (t *Text) tell(d *scan.Detail, scanner string) {
	if text := cmp.Or(t.Description, t.Title); d.Description == "" && text != "" {
		d.Description, d.Source = text, scanner
	}
	d.Published = cmp.Or(d.Published, t.Published)
	if d.CVSS == nil && t.Score != nil {
		d.CVSS = &scan.CVSS{Base: *t.Score}
	}
	for _, link := range t.Links {
		if len(d.Links) < mostLinks && !slices.Contains(d.Links, link) {
			d.Links = append(d.Links, link)
		}
	}
}

// Merge adds what the reports say to what Wazuh says. Either may be nil. Neither is changed.
func Merge(wazuh, reports *scan.Detail) *scan.Detail {
	if wazuh == nil || reports == nil {
		return cmp.Or(wazuh, reports)
	}
	d := *wazuh
	if d.Description == "" {
		d.Description, d.Source = reports.Description, reports.Source
	}
	d.Published, d.CVSS = cmp.Or(d.Published, reports.Published), cmp.Or(d.CVSS, reports.CVSS)
	d.Links = slices.Clone(d.Links)
	for _, link := range reports.Links {
		if !slices.Contains(d.Links, link) {
			d.Links = append(d.Links, link)
		}
	}
	d.Reports, d.Truncated = reports.Reports, d.Truncated || reports.Truncated
	return &d
}

// ScannerName writes a scanner as its maker does.
func ScannerName(name string) string {
	if known, ok := scannerNames[strings.ToLower(name)]; ok {
		return known
	}
	return name
}
