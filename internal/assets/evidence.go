package assets

import (
	"cmp"
	"encoding/json"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unique"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// View is what a report says about how it looked at an asset. It is stored with the asset, because whether something was
// repaired is often judged later, from another report. The packages themselves are read when they are needed: List names
// them, see Handed.PackagesOf.
type View struct {
	At       time.Time    `json:"at,omitzero"`
	Scanner  string       `json:"scanner,omitempty"`
	Builds   []string     `json:"builds,omitempty"`  // see report.Asset
	Fetched  bool         `json:"fetched,omitempty"` // from a connection, so several builds can be in it
	Platform string       `json:"platform,omitempty"`
	Method   string       `json:"method,omitempty"`
	Look     report.Look  `json:"look,omitzero"`
	NoSignIn string       `json:"noSignIn,omitempty"`
	Name     string       `json:"name,omitempty"`
	Address  string       `json:"address,omitempty"`
	Own      string       `json:"own,omitempty"` // the ID that the scanner gives it
	OS       string       `json:"os,omitempty"`
	Kinds    []string     `json:"kinds,omitempty"`  // of packages
	Worth    report.Worth `json:"worth,omitempty"`  // of the list of packages
	List     string       `json:"list,omitempty"`   // names the stored packages
	Whole    bool         `json:"whole,omitempty"`  // somebody has said that nothing was left out
	Bound    bool         `json:"bound,omitempty"`  // by somebody who may not close findings, see voice.go
	Sure     report.Sorts `json:"sure,omitempty"`   // what the source has looked for, as its other reports show
	Checks   checks       `json:"checks,omitempty"` // of a scanner from the network: which of its checks found what
	Ports    checks       `json:"ports,omitempty"`  // the same by the port on which it was found
	Looks    []string     `json:"looks,omitempty"`  // of a fetched report, see Handed.Looks
	Out      []string     `json:"out,omitempty"`    // what its scanner was told to leave out, see report.Report.Ignored
	Not      string       `json:"not,omitempty"`    // why this scan did not look well enough to say that something is gone, see triage.Why…
}

// checks are the CVEs that each check has found, by the ID of the check. What came without an ID is under "".
type checks map[string][]string

func (c *checks) add(check, cve string) {
	if *c == nil {
		*c = checks{}
	}
	if report.WasCut(check) || check == report.NoCheck {
		check = "" // nobody knows all of them
	}
	check = unique.Make(clean(check, 100)).Value()
	if of := (*c)[check]; len(of) == 0 || of[len(of)-1] != cve {
		(*c)[check] = append(of, unique.Make(cve).Value())
	}
}

// note adds what a report says, which can be several checks.
func (c *checks) note(all, cve string) {
	for check := range strings.SplitSeq(all, ", ") {
		c.add(check, cve)
	}
}

var portIn = regexp.MustCompile(`(?:^|, )(\d+/(?:tcp|udp))\b`)

// at notes the ports in the place of a finding: "443/tcp /login, 8443/tcp".
func (c *checks) at(where, cve string) {
	for _, m := range portIn.FindAllStringSubmatch(where, -1) {
		c.add(m[1], cve)
	}
	if report.WasCut(where) {
		c.add("", cve)
	}
}

// UnmarshalJSON keeps each text once for all hosts: they share nearly all of them.
func (c *checks) UnmarshalJSON(data []byte) error {
	var all map[string][]string
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	*c = nil
	for check, cves := range all {
		for _, cve := range cves {
			c.add(check, cve)
		}
	}
	return nil
}

// byCVE returns the checks by CVE.
func (c checks) byCVE() map[string][]string {
	out := map[string][]string{}
	for check, cves := range c {
		for _, cve := range cves {
			out[cve] = append(out[cve], check)
		}
	}
	return out
}

// only returns the view with the checks of some CVEs.
func (v *View) only(cves map[string]bool) *View {
	if len(v.Checks)+len(v.Ports) == 0 {
		return v
	}
	one := *v
	one.Checks, one.Ports = nil, nil
	for port, all := range v.Ports {
		for _, cve := range all {
			if cves[cve] {
				one.Ports.add(port, cve)
			}
		}
	}
	for check, all := range v.Checks {
		for _, cve := range all {
			if cves[cve] {
				one.Checks.add(check, cve)
			}
		}
	}
	return &one
}

// view makes the view of a report.
func view(a *Asset, r *report.Report) *View {
	v := &View{At: a.Scanned, Scanner: a.Scanner, Fetched: a.From != nil, Builds: a.Builds, Platform: a.Platform, Method: a.Method, Look: r.Look, NoSignIn: a.NoSignIn, Name: a.Name, Address: a.Address, Own: a.Own, OS: a.OS}
	v.Look.Machine, v.Look.Rights = shorten(v.Look.Machine), shorten(v.Look.Rights)
	v.Look.Limited, v.Look.Feed = clean(v.Look.Limited, 300), clean(v.Look.Feed, 60)
	if p := r.Packages; p != nil {
		v.Worth = p.Worth
		for _, place := range p.Kinds {
			if kind := report.KindOf(place); kind != "" && !slices.Contains(v.Kinds, kind) {
				v.Kinds = append(v.Kinds, kind)
			}
		}
		v.Kinds = shorten(v.Kinds)
	}
	if r.Partial != "" || v.Look.Host == "silent" || v.Look.Finished == "no" {
		v.Not = triage.WhyNotLooked
	}
	return v
}

func shorten(list []string) (out []string) {
	for _, s := range list[:min(len(list), 100)] {
		out = append(out, clean(s, 200))
	}
	return out
}

// versionsIn splits what earlier versions of the app stored in one text: "1.0, 2.0".
func versionsIn(installed string) iter.Seq[string] { return strings.SplitSeq(installed, ", ") }

// index has the positions of the hits of an asset, sorted by CVE. Going through all of them for each CVE would take minutes
// for a large report, while everybody else waits for the lock.
type index struct {
	flaws []triage.Flaw
	hits  []triage.Hit
	order []uint32
}

func (c *Change) index(a *Asset) *index {
	x := &index{c.set.book.all(), a.hits, make([]uint32, len(a.hits))}
	for i := range x.order {
		x.order[i] = uint32(i)
	}
	slices.SortFunc(x.order, func(i, j uint32) int {
		return cmp.Or(strings.Compare(x.flaws[x.hits[i].Flaw].CVE, x.flaws[x.hits[j].Flaw].CVE), cmp.Compare(i, j))
	})
	return x
}

// of calls do for the hits of a CVE in their order, until it returns false.
func (x *index) of(cve string) func(do func(*triage.Hit) bool) {
	return func(do func(*triage.Hit) bool) {
		at, _ := slices.BinarySearchFunc(x.order, cve, func(i uint32, cve string) int { return strings.Compare(x.flaws[x.hits[i].Flaw].CVE, cve) })
		for ; at < len(x.order) && x.flaws[x.hits[x.order[at]].Flaw].CVE == cve && do(&x.hits[x.order[at]]); at++ {
		}
	}
}

// missing describes a finding of an asset as it was seen last. X is the index of that asset.
func (c *Change) missing(a *Asset, x *index, cve string) *triage.Missing {
	m := &triage.Missing{CVE: cve, Source: a.Scanner}
	var quiet *triage.Quiet
	if c.handed != nil {
		quiet = c.handed.Calm
	}
	for h := range x.of(cve) {
		f := &x.flaws[h.Flaw]
		m.Grave = m.Grave || a.Once[cve] || quiet.Never(cve, int(h.Rating()>>7))
		if f.Pkg == "" {
			m.More = true // it is somewhere else too, and nobody says where
			continue
		}
		fixed := f.Fixed
		if strings.Contains(f.Installed, ", ") {
			fixed = "" // nobody knows which of them it is for, or whether all have one
		}
		for v := range versionsIn(f.Installed) {
			if slices.ContainsFunc(m.Packages, func(p triage.Flawed) bool { return p.Name == f.Pkg && p.Version == v }) {
				continue
			}
			if len(m.Packages) == mostPackages {
				m.More = true
				return m
			}
			// Trivy names the fixed versions of all branches, the others only that of the branch that is installed.
			m.Packages = append(m.Packages, triage.Flawed{Name: f.Pkg, Version: v, Fixed: fixed, Branch: a.Scanner != "Trivy"})
		}
	}
	if len(m.Packages) == mostPackages {
		m.More = true // Take leaves out what is above the limit
	}
	return m
}

const mostBeside = 20 // versions of one package

// beside adds the other versions of each package that were there when the finding was seen last. They did not take the
// place of the one with the flaw. Lost has them for a finding that has been missing for longer.
func (c *Change) beside(m *triage.Missing, a *Asset, load func() (*report.Packages, error)) error {
	if l := a.Lost[m.CVE]; l != nil {
		for i := range m.Packages {
			m.Packages[i].Beside = l.Beside[m.Packages[i].Name]
		}
		return nil
	}
	if a.View == nil {
		return nil
	}
	list := c.then[a.View]
	if list == nil {
		listed, err := load()
		if err != nil {
			return err
		}
		list = c.withShown(a, listed)
		if c.then == nil {
			c.then = map[*View]*report.Packages{}
		}
		c.then[a.View] = list
	}
	for i := range m.Packages {
		p := &m.Packages[i]
		for _, v := range list.Of(p.Name) {
			if len(p.Beside) >= mostBeside && slices.Contains(p.Beside, report.Cut) {
				break // that says it all, and there can be thousands
			}
			if slices.ContainsFunc(m.Packages, func(q triage.Flawed) bool { return q.Name == p.Name && q.Version == v }) {
				continue
			}
			if v == report.NoVersion || len(p.Beside) == mostBeside {
				v = report.Cut // there were more, and nobody knows which
			}
			if !slices.Contains(p.Beside, v) {
				p.Beside = append(p.Beside, v)
			}
		}
	}
	return nil
}

// asThen returns the packages of a report as it was before this change, also when there is a new one now.
func (c *Change) asThen(a *Asset) func() (*report.Packages, error) {
	return func() (*report.Packages, error) {
		if g := c.given[a.ID]; g != nil && g.view == a.View {
			return g.packages, nil
		}
		return c.stored(a, c.handed)
	}
}

// placesLike does the same with the files that the texts of the report before name, for one whose list has no places.
func placesLike(list *report.Packages, m *triage.Missing, text *Text) (out []string) {
	if text == nil {
		return nil
	}
	for i := range m.Packages {
		files := text.Where[m.Packages[i].Name]
		if len(files) == 0 || len(files) == 5 { // there can have been more
			return nil
		}
		for file := range strings.SplitSeq(strings.Join(files, ", "), ", ") {
			at := list.PlacesLike(file)
			if len(at) == 0 {
				return nil
			}
			for _, place := range at {
				if !slices.Contains(out, place) {
					out = append(out, place)
				}
			}
		}
	}
	return out
}

// moved returns where the packages of a finding are now. Where they were and nobody has looked again, they can be too, and
// so can a copy of a library that the scanner can be silent about.
func moved(before []string, list *report.Packages, m *triage.Missing) []string {
	now := placesOf(list, m)
	if now == nil {
		return before
	}
	was := map[string]int{}
	for _, place := range before {
		was[place]++
		named := 0
		for _, other := range now {
			if other == place {
				named++
			}
		}
		if !slices.Contains(list.Kinds, place) || named < was[place] && list.CanHide([]string{place}) {
			now = append(now, place)
		}
	}
	return now
}

// placesOf returns where the packages of a finding are in a list, or nil when nobody knows it of each. A folder that has one
// in several files is named as many times.
func placesOf(list *report.Packages, m *triage.Missing) (out []string) {
	for i := range m.Packages {
		at := list.Places(m.Packages[i].Name)
		if len(at) == 0 {
			return nil
		}
		for _, place := range at {
			named := 0
			for _, other := range out {
				if other == clean(place, 300) {
					named++
				}
			}
			for range list.CopiesIn(m.Packages[i].Name, place) - named {
				out = append(out, clean(place, 300))
			}
		}
	}
	if len(out) > 100 {
		return nil
	}
	return out
}

// evidence says what a later look at an asset proves about what an earlier one had found. List are the packages of the
// later one, or nil. Before is nil when nobody knows how the earlier one looked: then only packages can prove something.
func evidence(now, before *View, list *report.Packages) *triage.Evidence {
	if before == nil {
		before = &View{}
	}
	e := &triage.Evidence{By: now.Scanner, Scan: cmp.Or(now.List, now.At.UTC().Format(time.RFC3339)), At: now.At, Packages: list, Release: triage.SameRelease(before.OS, now.OS), Order: triage.OrderOf(now.OS), Network: FromNetwork(now.Scanner)}
	if list != nil && now.Not != "" && list.Worth == report.Complete {
		some := *list
		some.Worth = report.Unknown // of a scan that broke off
		e.Packages = &some
	}
	if now.Fetched && now.Builds != nil && now.Not != "" {
		e.Packages = nil // it can lack a build that another cluster runs, and these are the packages of the others
	}
	if e.NotLooked = now.looked(before); e.NotLooked == "" {
		e.Looked = true
	}
	if now.Builds == nil && before.Builds == nil {
		e.Thing, e.ThingWhy = now.same(before)
		return e
	}
	e.Thing = triage.Yes // images and apps have their names only
	switch why, changed := now.changed(before); {
	case why == triage.WhyPlatform:
		e.Thing, e.ThingWhy = triage.No, why
	case changed && slices.ContainsFunc(now.Builds, func(b string) bool { return slices.Contains(before.Builds, b) }):
		// Several builds were in use, and one of those is still there. What is missing can have been in that one.
	case changed:
		e.Build = triage.No
	case why == triage.WhySameBuild:
		e.Build, e.ThingWhy = triage.Yes, why
	}
	return e
}

// looked returns why a scan could have missed what the one before has found, or nothing.
func (v *View) looked(before *View) string {
	network := FromNetwork(v.Scanner)
	switch {
	case v.Not != "":
		return v.Not
	case before.At.IsZero():
		return triage.WhyUnproven // nobody knows how the one before has looked
	case network && (v.Look.Host != "answered" || v.Look.Finished != "yes"):
		return triage.WhyNotLooked
	case !asWide(v.Method, before.Method) || network && v.Method == "":
		return triage.WhyMethod
	case v.Look.Feed < before.Look.Feed:
		return triage.WhyMethod
	case v.NoSignIn != "" && before.NoSignIn == "":
		return triage.WhyRights
	case v.Look.Limited != "" && v.Look.Limited != before.Look.Limited:
		return triage.WhyRights
	case before.Look.RightsKnown && (!v.Look.RightsKnown || slices.ContainsFunc(before.Look.Rights, func(r string) bool { return !slices.Contains(v.Look.Rights, r) })):
		return triage.WhyRights
	}
	return ""
}

// asWide tells whether a scan had all the parts of the one before, with the same settings. More of them do no harm.
func asWide(now, before string) bool {
	parts := strings.Split(now, " + ")
	return now == before || before != "" && now != "" && !slices.ContainsFunc(strings.Split(before, " + "), func(p string) bool { return !slices.Contains(parts, p) })
}

// same tells whether two looks were at the same machine. What a host says about itself is a hint and no proof, so an ID
// alone is not enough when the address is another one.
func (v *View) same(before *View) (s triage.Sameness, why string) {
	common := 0
	for _, kind := range append(slices.Clone(report.MachineKinds), "os:") {
		if len(report.MarksOf(v.Look.Machine, kind)) == 0 || len(report.MarksOf(before.Look.Machine, kind)) == 0 {
			continue
		}
		if report.OtherMarks(v.Look.Machine, before.Look.Machine, kind) {
			return triage.No, triage.WhyMachine
		}
		// The ID of an agent is what the host says itself, so it shows nothing about another address.
		if kind != "os:" && (kind != "agent:" || v.Address == before.Address) {
			common++
		}
	}
	if v.OS != "" && before.OS != "" && systemOf(v.OS) != "" && systemOf(before.OS) != "" && systemOf(v.OS) != systemOf(before.OS) {
		return triage.No, triage.WhyMachine
	}
	if v.Address != "" && before.Address != "" && v.Address != before.Address && common == 0 {
		return triage.No, triage.WhyMachine
	}
	if v.Address == "" && before.Address == "" && v.Name != "" && v.Own == before.Own && oneName(v.Name, before.Name) {
		return triage.Yes, "" // a scanner that only knows names
	}
	if common > 0 || v.Address != "" && v.Address == before.Address && (v.Own != "" && v.Own == before.Own || oneName(v.Name, before.Name)) {
		return triage.Yes, ""
	}
	return triage.Unknown, ""
}

// oneName tells whether two names are the same, when one of them can be without its domain. The connections ask the same
// before they put two scans of one address together.
func oneName(a, b string) bool { return report.OneName(a, b) }

// systemOf is the family of a system in the words of a scanner, or nothing when it is only a guess.
func systemOf(os string) string {
	os = strings.ToLower(os)
	for _, x := range []struct{ word, family string }{{"windows", "windows"}, {"linux", "linux"}, {"ubuntu", "linux"}, {"debian", "linux"}, {"red hat", "linux"}, {"centos", "linux"}, {"suse", "linux"}, {"alma", "linux"}, {"rocky", "linux"},
		{"alpine", "linux"}, {"fedora", "linux"}, {"macos", "apple"}, {"mac os", "apple"}, {"freebsd", "bsd"}, {"openbsd", "bsd"}, {"esxi", "vmware"}, {"cisco", "cisco"}} {
		if strings.Contains(os, x.word) {
			return x.family
		}
	}
	return ""
}

// changed tells whether an image or app is another one than before, and if not, why.
func (v *View) changed(before *View) (why string, yes bool) {
	as := func(v *View) *Asset {
		a := &Asset{Kind: Image, Builds: v.Builds, Platform: v.Platform}
		if v.Fetched {
			a.From = []string{""}
		}
		return a
	}
	return as(v).changed(as(before))
}

// Packages reads a stored list.
func Packages(data []byte) (*report.Packages, error) {
	if data == nil {
		return nil, nil
	}
	p := &report.Packages{}
	return p, unpack(data, p)
}

// given is what a report brought that is not kept in memory.
type given struct {
	view     *View
	packages *report.Packages
	ignored  map[string]bool           // see report.Report.Ignored
	retested map[string]*report.Retest // by CVE and check
}

// lookedAgain tells whether the scanner itself says that all checks that had found a CVE have looked for it again, after
// the report that had it, and everywhere where it was. Another check of the same CVE says nothing about what these had found,
// and another port nothing about the first one.
func (g *given) lookedAgain(cve string, checks, ports []string, seen *View) bool {
	if g == nil || len(checks) == 0 || seen.At.IsZero() {
		return false
	}
	var at []string
	for _, check := range checks {
		x := g.retested[cve+" "+check]
		if check == "" || x == nil || !x.At.After(seen.At) {
			return false
		}
		at = append(at, x.Places...)
	}
	if len(ports) == 0 {
		return slices.Contains(at, "")
	}
	return !slices.ContainsFunc(ports, func(port string) bool { return port == "" || !slices.Contains(at, port) })
}

// judge asks what became of a finding. What the scanner was told to leave out in some packages is not repaired there, and
// says nothing about the others.
// A scanner from the network leaves out what a check has found, so these have to be all the checks that had found it.
func (g *given) judge(m *triage.Missing, e *triage.Evidence, checks []string) triage.Outcome {
	if g == nil || len(g.ignored) == 0 {
		return triage.Judge(m, e)
	}
	if e.Network {
		e.Ignored = len(checks) > 0 && !slices.ContainsFunc(checks, func(check string) bool { return check == "" || !g.ignored[m.CVE+" "+report.ByCheck+check] })
		return triage.Judge(m, e)
	}
	rest := slices.DeleteFunc(slices.Clone(m.Packages), func(p triage.Flawed) bool { return g.ignored[m.CVE+" "+p.Name] })
	if e.Ignored = g.ignored[m.CVE] || len(rest) == 0 && len(m.Packages) > 0 && !m.More; e.Ignored || len(rest) == len(m.Packages) {
		return triage.Judge(m, e)
	}
	others := *m
	others.Packages = rest
	o := triage.Judge(&others, e)
	if o.Word == triage.FateFixed {
		o.Word, o.Why = triage.FateUnreported, triage.WhyIgnored
	}
	return o
}

// lookedForAll tells whether a report shows that no filter has left out a finding of an earlier one: it has others of such
// a severity or a lower one, others without a fix when this one had none, and looked at the same kinds of packages. Its
// source can show the first two with other reports, and somebody can say it. X is the index of the earlier one.
func (c *Change) lookedForAll(had, now *Asset, x *index, m *triage.Missing, list *report.Packages) bool {
	if now.View.Whole {
		return true
	}
	shown := c.shows(now)
	level := 0
	for h := range x.of(m.CVE) {
		level = max(level, int(h.Rating()>>7))
	}
	if shown&(report.Severity(level+1)-1) == 0 {
		return false
	}
	fixable := len(m.Packages) > 0 && !slices.ContainsFunc(m.Packages, func(p triage.Flawed) bool { return p.Fixed == "" })
	if !fixable && shown&report.WithoutFix == 0 {
		return false
	}
	if len(m.Kinds) > 0 && list != nil && list.Worth == report.Complete {
		if slices.ContainsFunc(m.Packages, func(p triage.Flawed) bool { return m.Unseen(&p, list) }) {
			return false // the scanner can have left it out without a word
		}
		return !slices.ContainsFunc(m.Kinds, func(before string) bool {
			if !report.OfSystem(before) { // another folder says nothing about the one that had it
				return !list.Covers([]string{before})
			}
			return !slices.ContainsFunc(list.Kinds, report.OfSystem) // the image can have another system now
		})
	}
	// Without lists only the same source tells: it looks at all images in the same way.
	return slices.ContainsFunc(now.From, func(id string) bool { return slices.Contains(had.From, id) })
}

// withShown adds the packages that a report names in its findings: they are there, whatever its list says.
func (c *Change) withShown(a *Asset, listed *report.Packages) *report.Packages {
	p := &report.Packages{Worth: report.Affected}
	if listed != nil {
		one := *listed
		p, one.Versions = &one, maps.Clone(listed.Versions)
	}
	flaws := c.set.book.all()
	p.AddAll(func(add func(name, version string) bool) { // the list of the report stays as it is
		for _, h := range a.hits {
			if f := &flaws[h.Flaw]; h.Code&triage.Kept == 0 && f.Pkg != "" && f.Installed != "" {
				for v := range versionsIn(f.Installed) {
					if !add(f.Pkg, v) {
						return
					}
				}
			}
		}
	})
	return p
}

// packagesOf returns the packages that the last report of an asset lists, from this change or stored, or nil.
func (c *Change) packagesOf(a *Asset, h *Handed) (*report.Packages, error) {
	if g := c.given[a.ID]; g != nil {
		return g.packages, nil
	}
	return c.stored(a, h)
}

// stored is the list that was saved with the last report of an asset.
func (c *Change) stored(a *Asset, h *Handed) (*report.Packages, error) {
	if a.View == nil || a.View.List == "" || h.PackagesOf == nil {
		return nil, nil
	}
	return h.PackagesOf(a.ID, a.View.List)
}

// shows tells which sorts of findings a report has or could have, so that no filter took them away.
func (c *Change) shows(now *Asset) report.Sorts {
	flaws := c.set.book.all()
	shown, ok := c.shown[now]
	if !ok {
		for _, h := range now.hits {
			if h.Code&triage.Kept == 0 {
				shown |= report.Severity(int(h.Rating() >> 7))
				if flaws[h.Flaw].Fixed == "" {
					shown |= report.WithoutFix
				}
			}
		}
		if c.shown == nil {
			c.shown = map[*Asset]report.Sorts{}
		}
		c.shown[now] = shown
	}
	return shown | now.View.Sure
}
