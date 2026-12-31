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
}

// byCheck names an entry of a scanner that knows it by the ID of a check.
func byCheck(id string) string {
	if id == "" {
		return ""
	}
	return ByCheck + id
}
