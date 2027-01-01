package report

import (
	"slices"
	"strings"
)

// MostNoCVE is how many entries without a CVE a report names. All of them are counted.
const MostNoCVE = 20

// longestName is how long the name of an entry without a CVE can be.
const longestName = 64

// skip counts an entry that is left out because it has no CVE, and notes what the scanner calls it instead: the first
// of the names that is not empty. One without any name is only counted.
func (r *Report) skip(names ...string) {
	r.Skipped++
	for _, n := range names {
		if n = clip(oneLine(n), longestName); n != "" {
			r.noCVE(n)
			return
		}
	}
}

// noCVE notes one name. The list is never shared: a report is copied while several are put together.
func (r *Report) noCVE(name string) {
	if len(r.NoCVE) < MostNoCVE && !slices.Contains(r.NoCVE, name) {
		r.NoCVE = append(r.NoCVE[:len(r.NoCVE):len(r.NoCVE)], strings.Clone(name))
	}
}

// skipped takes over what another report about the same asset left out.
func (r *Report) skipped(o *Report) {
	r.Skipped += o.Skipped
	for _, n := range o.NoCVE {
		r.noCVE(n)
	}
	r.others(o.Other...)
}

// byCheck names an entry of a scanner that knows it by the ID of a check.
func byCheck(id string) string {
	if id == "" {
		return ""
	}
	return ByCheck + id
}

// Other is what a scanner found that is no flaw with a number: an expired certificate, a weak cipher, a default password.
type Other struct {
	Check    string `json:"check"`
	Title    string `json:"title"`
	Severity string `json:"severity,omitempty"`
	Where    string `json:"where,omitempty"`
}

// MostOther is how many of them a report keeps. All of them are counted in Skipped.
const MostOther = 200

// other keeps an entry that skip counts. One without a title says nothing to anybody.
func (b *builder) other(e *entry, o Other) {
	o = Other{b.text(clip(oneLine(o.Check), longestName), longestName), b.short(o.Title), o.Severity, b.short(o.Where)}
	if o.Title != "" {
		e.others(o)
		b.kept += 120
	}
}

// others takes each only once: a file can have several scans of one host.
func (r *Report) others(list ...Other) {
	for _, o := range list {
		if len(r.Other) < MostOther && !slices.Contains(r.Other, o) {
			r.Other = append(r.Other[:len(r.Other):len(r.Other)], o)
		}
	}
}
