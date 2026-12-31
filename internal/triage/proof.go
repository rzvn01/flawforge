package triage

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// A finding that is missing in what a scanner says stays open until Judge accepts a proof. Nothing else decides that
// something is fixed, for reports and for Wazuh. That nobody answered, that a list is not there, or that time has passed
// is no input here, so it can never be taken for a proof.

// Fate is what became of a finding that is missing.
type Fate uint8

const (
	FateOpen       Fate = iota // nothing shows a repair, so it is still there as far as anybody knows
	FateFixed                  // it is proven that the flaw is not there any more
	FateNewVersion             // the thing is another one now and the scanner looked, but nobody shows the package
	FateUnreported             // the scanner itself says that it leaves it out
)

// Missing is a finding as it was seen last.
type Missing struct {
	CVE, Source string
	Gone        time.Time // of the first complete reading without it
	Packages    []Flawed
	Grave       bool     // critical, not rated, or exploited as far as anybody knows: only a proof or a person closes it, see Quiet.Never
	Guess       bool     // these are the packages of other hosts, and nobody knows whether it had one: they can only show that it is open
	More        bool     // it had more packages than these, so nothing is proven by what is missing
	Kinds       []string // where its packages were in the last list that had it, see report.Packages. Nil: nobody knows
}

// Flawed is a package with the flaw.
type Flawed struct {
	Name, Version string
	Fixed         string // the versions that repair it, when the scanner names them, with ", " between them
	Branch        bool   // Fixed is only for the branch of Version, and nobody knows about the others
	// Other versions of it that were there too, without the flaw. They did not take its place.
	Beside []string
}

// Present is a package that is there now.
type Present struct{ Name, Version string }

// Sameness says whether two things are the same.
type Sameness uint8

const (
	Unknown Sameness = iota
	Yes
	No
)

// Evidence is what one scan or reading says about one host, image or app.
type Evidence struct {
	By   string    // the scanner
	Scan string    // which report or reading
	At   time.Time // when it looked

	// The packages that are there. One that is named proves its version; only a complete list proves that one is gone.
	Packages *report.Packages
	// The names that were asked for, when a source is asked and does not send everything. Nil: all.
	Asked map[string]bool
	// Packages that are most likely the next version of one with another name: "Python 3.11.5" for "Python 3.11.4".
	Related map[string][]Present

	Release  Sameness // of the distribution, see SameRelease
	Order    Order    // in which the system compares the versions of its packages. A package with a known format has its own
	Thing    Sameness // whether it is the same host, image name or app at all
	Build    Sameness // of an image or app: whether it is the same build. Hosts have none, for them it stays Unknown
	Newer    Sameness // of another build: whether it is newer than the one that had the finding. An older one proves nothing
	ThingWhy string   // of Thing No, or of Build Yes

	Looked    bool   // it finished, reached the host, and could see at least what the scan before could, with the same settings
	NotLooked string // why not, see Why…
	All       bool   // it is shown, and not only likely, that no filter has left the finding out
	Network   bool   // the scanner looks for flaws and not for packages, so looking again is all it can do
	Ignored   bool   // it found the flaw and was told to leave it out
	// Of a scanner from the network: whether the check that found it still exists. One that was withdrawn finds nothing
	// either, and hardly any report says so.
	Check Sameness
	// Of a finding in a service: whether the port answered. One that is stopped during the scan has no flaw to be found.
	Silent bool

	// Of a package that is a kernel: why the one that runs is not surely repaired, or empty when it is. A new one does
	// nothing until the host is started again. WhyKernel: the one before runs. WhyKernelSeen: nobody can tell which one runs.
	// WhyNewVersion: it is known, but no version is named that repairs it.
	Running map[string]string

	// Holds tells whether a version of a package has the flaw. The name is the one that is there now. Nil: by Fixed alone.
	Holds func(of *Flawed, now Present) (has, sure bool)
}

// Outcome is the answer, with everything that has to be stored to explain it later.
type Outcome struct {
	Word  Fate
	Why   string // of every word but FateFixed
	Proof Proof
	// The program has made a mistake, so nobody has judged at all. Then the finding does not leave after the quiet days either.
	Failed bool
}

// Proof is stored with every finding that leaves.
type Proof struct {
	By   string    `json:"by,omitempty"`
	Scan string    `json:"scan,omitempty"`
	At   time.Time `json:"at,omitzero"`
	Seen []Seen    `json:"seen,omitempty"`
	// A network scanner looked again and did not find it.
	Again bool `json:"again,omitempty"`
	// So many complete scans did not find it since then. That is no repair.
	Scans int       `json:"scans,omitempty"`
	Since time.Time `json:"since,omitzero"`
	// The version in which Red Hat says that it is repaired, when its list decided. See redhat9.go.
	Limit string `json:"limit,omitempty"`
	// A repaired version of a library was seen, but the scanner leaves out the files whose version it cannot read, so an
	// old copy under another name would not be in its report.
	Unread bool `json:"unread,omitempty"`
	// Of a finding that is open again: the program that is back in the list of its host, and the day on which it was closed.
	Back   string `json:"back,omitempty"`
	Closed string `json:"closed,omitempty"`
}

// String is the proof in words, or nothing.
func (p *Proof) String() string {
	if p == nil {
		return ""
	}
	if p.Back != "" {
		return p.Back + " is back in the list of this host; closed on " + p.Closed + " because the program was missing"
	}
	var parts []string
	for i, s := range p.Seen {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more packages", len(p.Seen)-i))
			break
		}
		switch {
		case s.Now == "":
			parts = append(parts, strings.TrimSpace(s.Name+" "+s.Before)+" is gone")
		default:
			parts = append(parts, strings.TrimSpace(s.Name+" "+s.Before)+" is now "+s.Now)
		}
	}
	if p.Limit != "" {
		parts = append(parts, "Red Hat: repaired in "+p.Limit)
	}
	if p.Again {
		parts = append(parts, "a new scan with the same settings did not find it")
	}
	if p.Scans > 0 {
		parts = append(parts, fmt.Sprintf("not found by %d scans since %s", p.Scans, p.Since.UTC().Format(time.DateOnly)))
	}
	if p.Unread {
		parts = append(parts, "an old copy whose version cannot be read, such as a renamed file, would not be in the report")
	}
	text := strings.Join(parts, "; ")
	if p.By != "" && text != "" {
		text += " (" + p.By
		if !p.At.IsZero() {
			text += ", " + p.At.UTC().Format(time.DateOnly)
		}
		text += ")"
	}
	return text
}

// Seen is a package before and after. An empty Now means that it is gone.
type Seen struct {
	Name   string `json:"name"`
	Before string `json:"before,omitempty"`
	Now    string `json:"now,omitempty"`
}

// judge is Judge without the net below it.
func judge(m *Missing, e *Evidence) Outcome {
	open := func(why string) Outcome { return Outcome{Word: FateOpen, Why: why} }
	switch {
	case e == nil:
		return open(WhyNotLooked)
	case !m.Gone.IsZero() && e.At.Before(m.Gone):
		return open(WhyEarlier)
	case e.Thing == No:
		return open(orWhy(e.ThingWhy, WhyMachine))
	case e.Ignored:
		return Outcome{Word: FateUnreported, Why: WhyIgnored, Proof: Proof{By: e.By, Scan: e.Scan, At: e.At}}
	case e.Build == Yes:
		return open(orWhy(e.ThingWhy, WhySameBuild))
	case e.Newer == No:
		return open(WhyOlder)
	}
	proof := Proof{By: e.By, Scan: e.Scan, At: e.At}
	why, proven := "", len(m.Packages) > 0 && !m.More
	var updated []Seen // of those where nobody can tell whether the new version has the flaw
	for i := range m.Packages {
		p := &m.Packages[i]
		seen, bad := e.judge(p, m)
		if bad == "" {
			proof.Seen = append(proof.Seen, seen...)
			continue
		}
		proven, updated = false, append(updated, seen...)
		if weight(bad) > weight(why) {
			why = bad
		}
	}
	if weight(why) >= weight(WhyStill) {
		return open(why) // it is there with the flaw, whatever else is true
	}
	// Perhaps its record named none, and then a repair of these says nothing. A flaw of the kernel is always in a package of
	// it: there it is enough that the one that runs is repaired.
	if m.Guess && slices.ContainsFunc(m.Packages, func(p Flawed) bool { return !IsKernel(p.Name) }) {
		if why == "" || why == WhyNewVersion || why == WhyKernelSeen {
			why = WhyNotNoted
		}
		return open(why)
	}
	switch {
	case proven && e.Thing != Yes:
		return open(WhyUnproven) // it can be the package of another machine
	case proven:
		proof.Unread = e.Packages.CanHide(m.Kinds)
		return Outcome{Word: FateFixed, Proof: proof}
	case !e.Looked:
		return open(orWhy(e.NotLooked, WhyNotLooked))
	case e.Network && e.Thing == Yes && e.Silent:
		return open(WhyPort)
	case e.Network && e.Thing == Yes && e.Check != Yes:
		return open(WhyCheck)
	case e.Network && e.Thing == Yes && why != WhyUnclear:
		proof.Again = true
		return Outcome{Word: FateFixed, Proof: proof}
	case why == WhyKernelSeen, why == WhyNewVersion:
		proof.Seen = append(proof.Seen, updated...)
		switch {
		case !m.Grave:
			return Outcome{Word: FateNewVersion, Why: why, Proof: proof}
		case why == WhyNewVersion:
			why = WhyUpdated
		}
		return Outcome{Word: FateOpen, Why: why, Proof: proof}
	case e.Build == No, why == WhyUnclear && e.higher(m):
		proof.Seen = append(proof.Seen, updated...)
		switch {
		case m.Grave && e.Build != No:
			return Outcome{Word: FateOpen, Why: WhyUpdated, Proof: proof}
		case m.Grave && !e.All:
			if e.Packages == nil || e.Packages.Worth != report.Complete {
				return open(WhyNoPackages)
			}
			return open(WhyNotAll)
		}
		return Outcome{Word: FateNewVersion, Why: WhyNewVersion, Proof: proof}
	}
	switch {
	case why != "":
		return open(why)
	case len(m.Packages) == 0:
		return open(WhyNoPackage)
	}
	return open(WhyUnproven)
}

func orWhy(why, usual string) string {
	if why == "" {
		return usual
	}
	return why
}

// weight orders the reasons: of several packages, the one that says most counts.
func weight(why string) int {
	return slices.Index([]string{"", WhyNewVersion, WhyKernelSeen, WhyNoList, WhyNotListed, WhyUnclear, WhyStill, WhyKernel, WhyFlawed}, why)
}

// judge looks for one package. It returns what became of it, or why that proves nothing.
func (e *Evidence) judge(p *Flawed, m *Missing) (seen []Seen, why string) {
	seen, why = e.inList(p, m)
	switch runs := e.Running[p.Name]; {
	case runs == WhyKernel && (why == "" || why == WhyUnclear):
		return nil, WhyKernel
	case runs != "" && runs != WhyKernel && why == "":
		return seen, runs
	}
	return seen, why
}

func (e *Evidence) inList(p *Flawed, m *Missing) (seen []Seen, why string) {
	if e.Packages == nil && len(e.Related[p.Name]) == 0 {
		return nil, WhyNoList
	}
	if report.WasCut(p.Name) || report.WasCut(p.Version) {
		return nil, WhyUnclear // nobody knows its whole name or all of its versions
	}
	if e.Packages.Has(p.Name, p.Version) {
		return nil, WhyStill
	}
	for _, now := range e.there(p, m) {
		if now.Name == p.Name && slices.Contains(p.Beside, now.Version) && !report.WasCut(now.Version) {
			continue
		}
		if now.Name == p.Name && now.Version == p.Version {
			return nil, WhyStill
		}
		if e.Packages.OtherKind(p.Name, m.Kinds) {
			why, seen = WhyUnclear, append(seen, Seen{p.Name, p.Version, now.said(p.Name)})
			continue
		}
		has, sure := e.holds(p, now, m)
		switch {
		case has:
			return nil, WhyFlawed // sure or not
		case !sure:
			why = WhyUnclear
		}
		seen = append(seen, Seen{p.Name, p.Version, now.said(p.Name)})
	}
	if !e.Packages.Covers(m.Kinds) && (len(p.Beside) > 0 || m.several(p.Name) || e.Packages.Elsewhere(p.Name, m.Kinds)) {
		return nil, WhyNotListed // the one that is named can be another one of them
	}
	if why == "" && len(seen) > 0 && e.Packages != nil && !e.Packages.Covers(m.Kinds) && (len(seen) > 1 || !e.ofSystem(p) || !onlyOne(p.Name, p.Version) || slices.ContainsFunc(e.there(p, m), func(now Present) bool { return !onlyOne(now.Name, now.Version) })) {
		return nil, WhyNotListed // it can have come beside the one with the flaw, and nothing says that that one is gone
	}
	if why == "" && m.Unseen(p, e.Packages) {
		return nil, WhyNotListed // the scanner says nothing about one that it could not read
	}
	if why != "" || len(seen) > 0 {
		return seen, why
	}
	if m.More || e.Asked != nil && !e.Asked[p.Name] || !e.Packages.Lacks(p.Name, m.Kinds, p.Beside...) {
		return nil, WhyNotListed
	}
	return []Seen{{Name: p.Name, Before: p.Version}}, ""
}

var (
	revision = regexp.MustCompile(`-r?\d{1,5}(?:[^\d].*)?$`) // "3.0.7-27.el9_4", "1.36.1-r15"
	pseudo   = regexp.MustCompile(`\d{14}-`)                 // a commit of Go, "0.0.0-20220722155237-1a2b3c"
)

// onlyOne tells whether a package can be there in one version only, as those of a system: its version ends with the
// revision of the package. Libraries can be there in any number of versions, and so can kernels.
func onlyOne(name, version string) bool {
	return revision.MatchString(version) && !pseudo.MatchString(version) && !strings.HasPrefix(name, "kernel")
}

// several tells whether the flaw was in more than one version of a package.
func (m *Missing) several(name string) bool { return m.versions(name) > 1 }

// Unseen tells whether a list lacks a package that the scanner can have left out without a word.
func (m *Missing) Unseen(p *Flawed, list *report.Packages) bool {
	return list.Unseen(p.Name, m.Kinds, m.versions(p.Name)+len(p.Beside))
}

func (m *Missing) versions(name string) (n int) {
	for i := range m.Packages {
		if m.Packages[i].Name == name {
			n++
		}
	}
	return n
}

func (e *Evidence) there(p *Flawed, m *Missing) (out []Present) {
	for _, v := range e.Packages.Of(p.Name) {
		out = append(out, Present{p.Name, v})
	}
	if e.Related == nil && len(out) == 0 && e.Packages.Covers(m.Kinds) {
		return successors(p.Name, e.Packages.Versions)
	}
	return append(out, e.Related[p.Name]...)
}

// successors are packages that most likely took the place of one that has its whole version in the name, or that was
// renamed when Debian changed the size of its times.
func successors(name string, list map[string][]string) (out []Present) {
	add := func(other string) {
		for _, v := range list[other] {
			out = append(out, Present{other, v})
		}
	}
	if add(name + "t64"); len(out) > 0 || !wholeVersion.MatchString(name) {
		return out
	}
	base := WithoutNumbers(name)
	for _, other := range slices.Sorted(maps.Keys(list)) {
		if wholeVersion.MatchString(other) && WithoutNumbers(other) == base {
			add(other)
		}
	}
	return out
}

func (i Present) said(name string) string {
	if i.Name == name {
		return i.Version
	}
	return strings.TrimSpace(i.Name + " " + i.Version)
}

func (e *Evidence) holds(p *Flawed, now Present, m *Missing) (has, sure bool) {
	if now.Version == report.NoVersion {
		return false, false
	}
	if e.Holds != nil {
		return e.Holds(p, now)
	}
	if p.Fixed == "" || now.Version == "" || report.WasCut(now.Version) {
		return false, false
	}
	// The fixed versions of all that were there side by side: any of them can be what this one was before.
	var texts []string
	branch := p.Branch
	for i := range m.Packages {
		if m.Packages[i].Name != p.Name {
			continue
		}
		for v := range strings.SplitSeq(m.Packages[i].Fixed, ",") {
			if v = strings.TrimSpace(v); report.WasCut(v) {
				return false, false
			} else if text := "Package less than " + v; v != "" && !slices.Contains(texts, text) {
				texts = append(texts, text)
				branch = branch && !sameMain(v, now.Version)
			}
		}
	}
	other := e.otherLimits(p, now)
	switch compare(now.Version, texts, e.orderOf(p.Name, m)) {
	case flawed:
		if other && e.Release == No {
			return false, false
		}
		return !branch, !branch
	case fixed:
		return false, !branch && !other
	}
	return false, false
}

// orderOf tells how the versions of a package are compared: by its format, when the lists say it, and else by the system.
// When the lists name several formats, nobody knows which one it is.
func (e *Evidence) orderOf(name string, m *Missing) Order {
	places := e.Packages.Places(name)
	if len(places) == 0 {
		places = m.Kinds
	}
	out, some := e.Order, false
	for _, place := range places {
		o := Numbers // of a library, which has a place of its own
		if report.OfSystem(place) {
			o, _ = OrderOfKind(report.KindOf(place))
		} else if report.KindOf(place) == "" {
			o = e.Order
		}
		if some && o != out {
			return AnyOrder
		}
		out, some = o, true
	}
	return out
}

// higher tells whether every package that is there has a version that is higher in front of the suffix of its build, or a
// higher build for the same release of a distribution, which is how these deliver repairs. That is a sign that something
// was updated, and no more.
func (e *Evidence) higher(m *Missing) bool {
	for i := range m.Packages {
		p := &m.Packages[i]
		all := e.there(p, m)
		if len(all) == 0 || slices.ContainsFunc(all, func(now Present) bool { return e.otherLimits(p, now) }) { // the next release has other versions, with flaws of its own
			return false
		}
		for _, now := range all {
			before, after := numbers(plainVersion(p.Version)), numbers(plainVersion(now.Version))
			if report.WasCut(p.Version) || report.WasCut(now.Version) || len(before) == 0 || len(after) == 0 {
				return false
			}
			if n := slices.Compare(after, before); n < 0 || n == 0 && !newerBuild(p.Version, now.Version, e.orderOf(p.Name, m), e.Release == Yes) {
				return false
			}
		}
	}
	return true
}
