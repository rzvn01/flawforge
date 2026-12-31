package report

import "time"

// Alerted makes the report about one repository from the Dependabot alerts that GitHub lists for it. GitHub does not say
// which version is installed, so there is none, and no list of packages that could prove anything.
type Alerted struct {
	b       *builder
	e       *entry
	judged  [][2]string
	present map[[2]string]bool // was called fixed
}

// NewAlerted begins a report.
func NewAlerted(name string) *Alerted {
	b := newBuilder()
	e, _ := b.start("dependabot") // the first one always fits
	e.Asset = Asset{Kind: "app", Name: name, Builds: []string{NoBuild}}
	return &Alerted{b: b, e: e, present: map[[2]string]bool{}}
}

// NewInspected begins a report about an instance or an image of AWS Inspector. Its findings name the versions that are
// installed, but there is no list of all packages, and none of the builds but the digest of an image.
func NewInspected(a Asset) *Alerted {
	b := newBuilder()
	e, _ := b.start("inspector") // the first one always fits
	if e.Asset = a; a.Kind == "host" {
		b.machine(&e.Look.Machine, "os", systemFamily(a.OS))
	}
	return &Alerted{b: b, e: e, present: map[[2]string]bool{}}
}

// Advisory is what one alert says.
type Advisory struct {
	CVE, Package, Installed, Fixed, Manifest, Title, Description, Severity string
	Score                                                                  float64
	Published                                                              time.Time
	Links                                                                  []string
	Name                                                                   string // what the source calls an alert without a CVE
}

// Flaw adds an alert. An alert without a CVE is counted, and named by what the source calls it.
func (r *Alerted) Flaw(a Advisory) error {
	ids, also := flawIDs([]string{a.CVE, a.Name})
	if len(ids) == 0 {
		r.e.skip(a.CVE, a.Name)
		return nil
	}
	f := Finding{Also: also, Package: a.Package, Installed: a.Installed, Fixed: a.Fixed, Where: a.Manifest, Severity: level(a.Severity), Score: score(a.Score), Title: a.Title, Description: a.Description, Published: SaneTime(a.Published)}
	f.Links, f.Cut = r.b.links(a.Links)
	for _, id := range ids {
		f.CVE = id
		if err := r.b.add(r.e, f); err != nil {
			return err
		}
	}
	return nil
}

// Dismissed notes an alert that somebody dismissed on GitHub and that is to be left out.
func (r *Alerted) Dismissed(cve, pkg string) { r.judged = append(r.judged, [2]string{cve, pkg}) }

// Closed notes an alert that GitHub calls fixed. That is no proof of a repair, so a dismissed alert about the same must not
// take the finding away either.
func (r *Alerted) Closed(cve, pkg string) { r.present[[2]string{cve, pkg}] = true }

// Report is what was said about the repository.
func (r *Alerted) Report() (*Report, error) {
	for _, x := range r.judged {
		if !r.present[x] {
			ids, _ := flawIDs([]string{x[0]})
			r.b.ignored(r.e, ids, x[1])
		}
	}
	err := r.b.place(r.e)
	return &r.b.reports()[0], err
}
