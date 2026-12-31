package triage

import (
	"cmp"
	"iter"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Program is what a finding can come from: a package, and what the scanner says about the versions that have the flaw.
type Program struct {
	// Only hosts with another system say so. Their limits do not count here, and nobody knows whether the package has this
	// name here at all: linux-image-6.8.0-31-generic is on no Red Hat, so it cannot be "gone" there.
	Borrowed  bool   `json:"borrowed,omitempty"`
	Name      string `json:"name"`
	Condition string `json:"condition,omitempty"`
	Others    string `json:"others,omitempty"`   // see Condition
	Versions  string `json:"versions,omitempty"` // that had the finding, also the one of this host
	Noted     Noted  `json:"noted,omitempty"`    // what is missing in Versions
	System    bool   `json:"system,omitempty"`   // it is the operating system, which no list of programs has
	More      bool   `json:"more,omitempty"`     // there are others after it, which are not kept
	// An earlier version stored the finding and did not note its package. These are the ones that other hosts with the same
	// system name, so it is one of them, or it had none. See Missing.Guess.
	Guess bool `json:"guess,omitempty"`
}

// Installed asks which versions of the named programs are on the agents. An agent that nobody knows anything about at
// the moment is missing in the answer. The answer is nil when there are no lists of programs at all.
type Installed func(agents, names []string) map[string]map[string][]string

// mostPrograms are kept for a finding. A few CVEs concern dozens of packages, such as those with the version of the
// kernel in their name, and nobody knows which of them a host has.
const mostPrograms = 500

// leastRoom is for a few versions of each package.
const leastRoom = 100

// SaysUnnamed tells whether a waiting finding had a record without a package, as far as it was noted.
func (p *Pending) SaysUnnamed() bool {
	return WithoutPackage(p.Packages) || slices.ContainsFunc(p.Programs, func(x Program) bool { return x.Name == unknownPackage })
}

// WithoutPackage tells whether a record of the finding had no package, by what was noted for it.
func WithoutPackage(noted []string) bool { return slices.Contains(noted, unknownPackage) }

// NoProgram is for a finding of which nobody can say where it comes from.
func NoProgram() []Program { return []Program{{Name: unknownPackage, System: true}} }

// Renewed joins what an earlier version has noted for a finding with what the inventory knows now. Nothing that was noted
// is forgotten: when others have repaired a package, the inventory does not name it any more, and it has to be repaired
// here too.
func (inv *Inventory) Renewed(cve string, h *Host, noted []Program) []Program {
	out := inv.ProgramsOf(cve, h)
	borrowed := len(out) > 0 && out[0].Borrowed
	if borrowed && len(noted) > 0 {
		out = nil // only other systems have it now, and what was noted says more
	}
	for _, x := range noted {
		if at := slices.IndexFunc(out, func(y Program) bool { return y.Name == x.Name }); at >= 0 && (out[at].Condition != "" || x.Condition == "") {
			out[at].More = out[at].More || x.More
			out[at].join(&x, OSFamily(h.OS))
			continue
		}
		// A record without a package got the limits of other systems, and they prove nothing here.
		x.Borrowed = x.Borrowed || borrowed && slices.ContainsFunc(inv.words(cve), func(k Condition) bool { return k.Pkg == x.Name && k.Text == x.Condition })
		out = append(out, x)
	}
	return out
}

// join adds what was noted for a finding to what is known now. The version of its host is among those that were noted. When
// they were left out, nobody may take the list of today for all of them. What was said about the versions then holds too.
func (program *Program) join(noted *Program, family string) {
	if noted.Versions == "" || leftOut(noted.Versions, noted.Noted) {
		program.Versions, program.Noted = "", noted.Noted
	} else {
		list := append(linesOf(program.Versions), linesOf(noted.Versions)...)
		slices.Sort(list)
		// Without a mark, what was noted is a whole list. See canBeAmong.
		program.Versions, program.Noted = strings.Join(slices.Compact(list), "\n"), max(program.Noted, noted.Noted, notedAll)
	}
	w := Words{Family: family, Text: program.Condition, Others: program.Others}
	for _, text := range (&Words{Text: noted.Condition, Others: noted.Others}).texts() {
		w.say(text)
	}
	program.Condition, program.Others = w.Text, w.Others
}

// ProgramsOf returns where a CVE can come from on a host, or nil when the CVE is not known.
func (inv *Inventory) ProgramsOf(cve string, h *Host) (out []Program) {
	from := inv.everybody()
	k := from.CVE(cve)
	if k < 0 {
		return nil
	}
	c := from.CVEs[k]
	i, n, p := inv.CVE(cve), inv.Host(h.ID), -1 // the finding of this very host
	if i >= 0 {
		if c.Pkg = inv.CVEs[i].Pkg; n >= 0 {
			p = inv.Finding(i, n)
		}
	}
	// A record of this very host had no package. Then the others can only help to look.
	defer func() {
		if p >= 0 && len(out) > 0 {
			last := &out[len(out)-1]
			last.More, last.Guess = last.More || inv.Nameless(p), !inv.Recorded(p)
		}
	}()
	room := 2000 // for versions: hundreds of thousands of findings can wait at once
	family := OSFamily(h.OS)
	// What the scanner said about this very host counts, and nothing else.
	var own []string
	kept := false
	if n >= 0 {
		kept = inv.Hosts[n].Kept
		if p >= 0 && !inv.Nameless(p) {
			own = inv.NamesAt(i, p)
		}
	}
	// Hosts with the same system know best, then those whose packages have the same limits, and the others know only names.
	for round := range 3 {
		for _, k := range c.Conditions {
			if same := k.Family == "" || sameLimits(k.Family, family); round == 0 && k.Family != family || round == 1 && !same || own != nil && !slices.Contains(own, k.Pkg) {
				continue
			}
			if len(out) == mostPrograms {
				out[len(out)-1].More = true
				break
			}
			p := Program{Name: k.Pkg, Condition: k.Text, Others: k.Others, System: k.System || aboutSystem(k.Pkg, h.OS)}
			if round == 2 && !p.System {
				if slices.ContainsFunc(out, func(x Program) bool { return x.Name == p.Name }) {
					continue
				}
				p.Condition, p.Others, p.Borrowed = "", "", true
			} else {
				// Each package gets a little, and what one does not need is for the next.
				p.Versions, p.Noted = k.versionsFor(max(room, leastRoom), kept)
				room -= len(p.Versions)
			}
			out = append(out, p)
		}
		if len(out) > 0 {
			return out
		}
	}
	return []Program{{Name: c.Pkg, System: aboutSystem(c.Pkg, h.OS)}}
}

// lone is the package that a finding came from when nothing else is possible, or nothing.
func lone(list []Program) string {
	if len(list) != 1 || list[0].Borrowed || list[0].More || list[0].Guess || list[0].Name == unknownPackage {
		return ""
	}
	return list[0].Name
}

// Known names the package of a finding that an earlier version noted as gone, when only one is possible. Without the system
// on which it was found, it may be the package of another host.
func (p *Pending) Known() string {
	if p.Pkg == "" && p.Family != "" {
		if len(p.Packages) > 0 && !p.nameless() {
			return p.Packages[0]
		}
		return lone(p.Programs)
	}
	return p.Pkg
}

// systemName is the name of an operating system without its release.
func systemName(os string) string {
	if at := version.FindStringIndex(os); at != nil {
		os = os[:at[0]]
	}
	return strings.ToLower(strings.TrimSpace(os))
}

// Left is a program that is still installed after its finding went.
type Left struct {
	Name, Version string
	Why           string   // for people who check it
	Proof         *Proof   // what was seen, when the finding is gone
	Runs          bool     // it is the kernel that runs, and not a package
	Reason        string   // of Updated, see Why…
	Limit         string   // the version that repairs it, when Red Hat says so, see redhat9.go
	Missing       []string // the programs of a proof that are not there any more, or whose earlier version is not
	// Of WhySignedIn: another program from which the finding can have come is there, in a version without the flaw.
	Repaired   bool
	SideBySide string // see Pending.SideBySide
}

// RemovalProves brings back the rule of earlier versions, where a program that was missing for long enough on Linux or macOS
// counted as removed. Only tests set it: to have what those versions recorded, and to test what is known about lists.
var RemovalProves = false

// Verdict says what the programs on a host tell about a finding that the scanner does not report any more.
type Verdict uint8

const (
	Gone    Verdict = iota // the program is surely in a version without the flaw, or another one took its place
	There                  // it is there in a version with the flaw, so the finding must be true
	Unsure                 // it is there, but nothing proves that this version does not have the flaw
	System                 // the finding has no package, so nothing can tell
	Unasked                // nothing is known about the host at the moment
	NoList                 // there are no lists of programs
	InPart                 // the list of the host may be incomplete, and what is in it does not decide
	Updated                // it is there in a higher version, and nobody can tell whether that one has the flaw
)

// StillThere asks once about all of these findings and calls each with the verdict about every one of them, and with the
// program that is there. The hold of a host ends with it, and a fix is confirmed with it. Now is the inventory in which
// they are missing: a finding that another host still has, with the same program in the same version, is true here too.
func StillThere(missing iter.Seq[*Pending], now *Inventory, installed Installed, each func(p *Pending, v Verdict, left Left)) {
	StillThereAs(missing, now, installed, nil, each)
}

// StillThereAs is StillThere with the verdicts that are remembered, or nil.
func StillThereAs(missing iter.Seq[*Pending], now *Inventory, installed Installed, before *Verdicts, each func(p *Pending, v Verdict, left Left)) {
	agents, names, h := map[string]bool{}, map[string]bool{}, &heard{}
	for p := range missing {
		p.markSystemsOrNot(now, h)
		if len(p.Programs) == 0 {
			agents[AgentID(p.Host)] = true
		}
		for _, all := range h.besides(p, now) {
			for k := range all {
				names[all[k].Name] = true
			}
		}
		for _, program := range p.Programs {
			if !program.System && !h.oddName(program.Name) {
				agents[AgentID(p.Host)], names[program.Name] = true, true
				if kernelOfRedHat.MatchString(program.Name) {
					names["kernel-core"] = true // the kernel itself, see redhat9.go
				}
				if name := longTime(program.Name); name != "" {
					names[name] = true
				}
			}
		}
	}
	var lists map[string]map[string][]string
	if installed != nil && len(agents) > 0 {
		lists = installed(slices.Collect(maps.Keys(agents)), slices.Collect(maps.Keys(names)))
	}
	if now != nil {
		lists = now.oneSpelling(lists, names)
	}
	with := before.with(now, lists, h)
	for p := range missing {
		v, left := with.verdict(p)
		each(p, v, left)
	}
	before.forget()
}

// oneSpelling has the programs of Windows under the names of the findings. The same program is "ExampleVnc" for one source and
// "ExampleVNC" for the next, and it did not go because of that. On other systems, the names of packages are exact.
func (inv *Inventory) oneSpelling(lists map[string]map[string][]string, names map[string]bool) map[string]map[string][]string {
	spelled := map[string][]string{}
	for name := range names {
		low := strings.ToLower(name)
		spelled[low] = append(spelled[low], name)
	}
	out, own := lists, false
	for n := range inv.Hosts {
		id := AgentID(inv.Hosts[n].ID)
		list := lists[id]
		if len(list) == 0 || !isWindows(inv.Hosts[n].OS) {
			continue
		}
		var next map[string][]string
		for name, versions := range list {
			for _, other := range spelled[strings.ToLower(name)] {
				if other == name {
					continue
				}
				if next == nil {
					next = maps.Clone(list) // somebody else has the same list
				}
				next[other] = slices.Concat(next[other], versions)
				if several := next[Several]; slices.Contains(several, name) {
					next[Several] = append(slices.Clip(several), other)
				}
			}
		}
		if next == nil {
			continue
		}
		if !own {
			out, own = maps.Clone(lists), true
		}
		out[id] = next
	}
	return out
}

// sameLimits tells whether the packages of two families of systems have the same versions and limits: those of Windows are
// the same everywhere, and every release of a Linux system has its own.
func sameLimits(a, b string) bool {
	return a == b || strings.Contains(strings.ToLower(a), "windows") && strings.Contains(strings.ToLower(b), "windows")
}

// said is what is known about the versions of a package that have a CVE: from the time when the finding was there, and now.
type said struct {
	os            string // of the host, as in OSFamily
	texts         []string
	found         []string // of these, what was said when the finding was there
	before, today []string // versions with which it was and is reported
	works         bool     // the comparison is right for most of these, each with what was said at its time
}

func (p *Pending) said(program *Program, open []Condition, family string, h *heard) (out said) {
	out.os = family
	text, now := Words{Family: family, Text: program.Condition, Others: program.Others}, Words{Family: family}
	found := text.texts()
	if p.upgraded(family) {
		text = now // these are the limits of the packages of the earlier release
	} else {
		out.found = found
	}
	out.before = linesOf(program.Versions)
	for i := range open {
		c := &open[i]
		if c.Pkg != program.Name || c.SaidBy()&ByWazuh == 0 {
			continue
		}
		// The same package has other versions and other limits on another release of a system. Those of Windows are the
		// same everywhere.
		if sameLimits(c.Family, family) {
			out.today = append(out.today, linesOf(c.Versions)...)
			for _, t := range c.texts() {
				text.say(t)
				now.say(t)
			}
		}
	}
	out.texts = text.texts()
	out.works = h.credit(out.before, found, OrderOf(family))+h.credit(out.today, now.texts(), OrderOf(family)) >= 0
	return out
}

// verdict collects what is known about the programs of the host and has Judge decide. Nothing else decides about a fix.
func (p *Pending) verdict(now *Inventory, lists map[string]map[string][]string) (Verdict, Left) {
	return p.verdictWith(now, lists, nil)
}

func (p *Pending) verdictWith(now *Inventory, lists map[string]map[string][]string, heard *heard) (Verdict, Left) {
	p.markSystems(now, heard)
	if _, listed := lists[AgentID(p.Host)]; lists != nil && !listed && !slices.ContainsFunc(p.Programs, func(x Program) bool { return x.System || x.Name == unknownPackage }) {
		return Unasked, Left{} // whatever else is known, only the list can tell
	}
	os, family := "", ""
	var uname *Uname
	var at time.Time
	var open []Condition // what is reported now
	if now != nil {
		at = now.Updated
		if n := now.Host(p.Host); n >= 0 {
			os = now.Hosts[n].OS
			family = OSFamily(os)
			at = now.ReadAt(&now.Hosts[n])
			if a := now.Hosts[n].Agent; a != nil {
				uname = a.Kernel
			}
		}
		open = now.words(p.CVE)
	}
	windows, order := strings.Contains(strings.ToLower(os), "windows"), OrderOf(os)
	list, listed := lists[AgentID(p.Host)]
	whole := list // with its marks
	list = onlyPrograms(list)

	m := &Missing{CVE: p.CVE, Source: Wazuh, Grave: p.Grave}
	e := &Evidence{By: Wazuh, At: at, Thing: Yes, Looked: true, Related: map[string][]Present{}, Running: map[string]string{}, Release: Yes, Order: order}
	if p.upgraded(family) {
		e.Release = No
	}
	var kernel Left // that runs with the flaw
	if listed {
		// The names that are not in the answer were asked for too.
		e.Packages = &report.Packages{Versions: list, Worth: report.Complete, All: true}
	}
	programs := map[string]*Program{}
	unchanged := map[string]bool{} // still the version with which it was reported, and no limit says more about it. Another host can: see today
	systems, all, limit := 0, p.Programs, ""
	if isRedHat9(os) && slices.ContainsFunc(all, func(x Program) bool { return kernelOfRedHat.MatchString(x.Name) }) {
		if limit = redHat9().limits[p.CVE].highest; limit != "" && len(list["kernel-core"]) > 0 && !slices.ContainsFunc(all, func(x Program) bool { return x.Name == "kernel-core" }) {
			all = append(slices.Clip(all), Program{Name: "kernel-core"}) // the kernel itself, also when the finding names only packages beside it
		}
	}
	for i := range all {
		x := &all[i]
		switch {
		case x.Name == unknownPackage:
			systems++
			continue // nobody knows what it was
		case x.System:
			if systems++; programs[systemKey] == nil {
				programs[systemKey] = x
				m.Packages = append(m.Packages, Flawed{Name: systemKey, Version: p.buildBefore(buildIn(os))})
				e.Related[systemKey] = []Present{{os, buildIn(os)}}
			}
			continue
		}
		m.Guess, m.More = m.Guess || x.Guess && !p.Shown, m.More || x.More || x.Borrowed || OddName(x.Name)
		of := Flawed{Name: x.Name}
		if p.Program == x.Name || p.Program == "" && len(p.Programs) == 1 {
			of.Version = p.Version // when somebody asked before
		}
		// Without a limit, an update can only be seen: every version that is there is higher than all that had the finding.
		if of.Version == "" && (p.upgraded(family) || !limited(heard.said(p, x, open, family, order).texts)) {
			of.Version = x.highest(p.upgraded(family), order)
		}
		if limit != "" && kernelOfRedHat.MatchString(x.Name) {
			of.Version = "" // the list of Red Hat decides about every version, also about one with which it was reported
		}
		if of.Version != "" && !limited(heard.said(p, x, open, family, order).texts) {
			unchanged[x.Name] = slices.Contains(list[x.Name], x.highest(p.upgraded(family), order))
		}
		programs[x.Name] = x
		m.Packages = append(m.Packages, of)
		if listed {
			e.Related[x.Name] = p.successors(x, list, *heard.said(p, x, open, family, order), windows)
			if !windows && IsKernel(x.Name) {
				versions, other := uname.runs(x.Name)
				if other {
					continue
				}
				repaired, has, known := len(versions) > 0, len(versions) > 0, len(versions) > 0
				for _, v := range versions {
					a, _ := heard.holds(p, x, Present{x.Name, v}, heard.said(p, x, open, family, order), order)
					repaired, has, known = repaired && a == fixed, has && a == flawed, known && a != unclear
				}
				switch {
				case repaired:
					e.Running[x.Name] = ""
				case has: // also with live patches: that their tools are installed does not say what they have repaired
					e.Running[x.Name] = WhyKernel
					kernel = Left{Name: "kernel", Version: uname.Release, Why: "the host still runs it", Runs: true, Limit: limit}
				case limit != "" && len(versions) > 0: // such as one for longer support
					e.Running[x.Name] = WhyKernel
					kernel = Left{Name: "kernel", Version: uname.Release, Why: "it runs, and can have a repair of its own", Limit: limit}
				case len(versions) == 1 && !known:
					e.Running[x.Name] = WhyNewVersion // it is known, and no version is named that repairs it
				default:
					e.Running[x.Name] = WhyKernelSeen
				}
			}
		}
	}
	// What is there with the flaw, or where nobody can tell. The first with the flaw counts.
	var left Left
	worst := fixed
	e.Holds = func(of *Flawed, now Present) (has, sure bool) {
		var answer answer
		other := false
		var why string
		if of.Name == systemKey {
			answer, why = p.system(os, open)
		} else {
			about := heard.said(p, programs[of.Name], open, family, order)
			answer, why = heard.holds(p, programs[of.Name], now, about, order)
			// It can have been there beside the one that is gone, or it took its place. Only a version that is surely repaired
			// makes no difference.
			if windows && now.Name != of.Name && answer == flawed && !related(programs[of.Name], now, about.before) {
				answer, why, other = unclear, "another main version of "+of.Name+" is there, and nobody knows whether it took its place", true
			}
		}
		if answer == flawed && worst != flawed || answer == unclear && worst == fixed {
			worst, left = answer, Left{Name: now.Name, Version: now.Version, Why: why}
			if other {
				left.Reason = WhyOtherMain
			}
			if kernelOfRedHat.MatchString(now.Name) {
				left.Limit = limit
			}
		}
		return answer == flawed, answer != unclear
	}
	if len(m.Packages) == 0 && systems > 0 {
		return System, Left{}
	}
	got, hidden := Judge(m, e), false
	if got.Word == FateFixed || got.Word == FateNewVersion {
		worst, left, missing := p.stillIn(now, whole, open, family, order, heard)
		switch hidden = missing; {
		case worst == flawed:
			return There, left
		case got.Word == FateNewVersion: // that is no fix anyway
		case worst == unclear:
			return Unsure, left
		}
	}
	switch got.Word {
	case FateFixed:
		// That a program is missing, and nothing took its place, proves no removal. Wazuh can lose any part of a list, for good
		// and without a word: a list that was cut and one from which something was removed look the same. And it reads the programs
		// and store apps of a user of Windows only while that user is signed in, so a missing one can be back on the next morning.
		if (windows || !RemovalProves) && slices.ContainsFunc(got.Proof.Seen, func(s Seen) bool { return s.Now == "" }) {
			if why := partly(whole); why == WhyWazuh5 || why != "" && !windows {
				return InPart, Left{Reason: why} // it can be whole tomorrow; one of Wazuh 5 never shows a removal
			}
			return Unsure, Left{Version: "unknown", Reason: WhySignedIn, Missing: got.Proof.Removed(), Repaired: slices.ContainsFunc(got.Proof.Seen, func(s Seen) bool { return s.Now != "" }), Why: "its program is not in the list any more, but nothing shows that it was removed: Wazuh can lose a part of a list"}
		}
		if hidden { // another package can be in the part that is missing
			return InPart, Left{Reason: cmp.Or(partly(whole), WhyPart)}
		}
		left.Proof = proofOf(&got, programs, os)
		left.Proof.Limit = limit
		return Gone, left
	case FateNewVersion:
		if got.Why == WhyNewVersion && p.OfSystem() { // only a limit of its own line shows that a build is new enough
			left.Proof, left.Reason = proofOf(&got, programs, os), WhyUpdated
			return Unsure, left
		}
		if got.Why == WhyNewVersion && left.Limit != "" {
			return Unsure, left // Red Hat says which version it takes, and this one is none that is surely repaired
		}
		if got.Why == WhyNewVersion && p.Silent(os) { // there is a new kernel, and Wazuh would say nothing in any case
			left.Proof, left.Reason = proofOf(&got, programs, os), WhyUpdated
			left.Why = "Wazuh does not report flaws of this kernel any more once a fix is published, and no version is known that repairs it"
			return Unsure, left
		}
		if left.Proof, left.Reason = proofOf(&got, programs, os), got.Why; got.Why == WhyKernelSeen {
			left.Proof.Limit = limit
		}
		return Updated, left
	default:
		switch got.Why {
		case WhyKernel:
			if !kernel.Runs {
				return Unsure, kernel // nobody can tell whether the one that runs has it
			}
			return There, kernel
		case WhyUpdated, WhyKernelSeen: // too important to leave without a proof
			if got.Why == WhyUpdated && left.Limit != "" {
				return Unsure, left
			}
			left.Proof, left.Reason = proofOf(&got, programs, os), got.Why
			if got.Why == WhyKernelSeen {
				left.Proof.Limit = limit
			}
			return Unsure, left
		}
		if got.Why == WhyStill && worst != flawed {
			// The version of an earlier look is there. That look has asked whether it has the flaw, and this one must say the same.
			for _, x := range m.Packages {
				if x.Version == "" || !e.Packages.Has(x.Name, x.Version) || unchanged[x.Name] && !heard.among(order, heard.said(p, programs[x.Name], open, family, order).today, x.Version) {
					continue
				}
				for _, v := range list[x.Name] {
					e.Holds(&x, Present{x.Name, v})
				}
			}
		}
		switch {
		case worst == flawed:
			return There, left
		case worst == unclear:
			if strings.HasPrefix(left.Why, notAllNoted) {
				left.Reason = WhyNotAllNoted
			}
			return Unsure, left
		case got.Why == WhyStill:
			for _, x := range m.Packages {
				if x.Version != "" {
					return Unsure, Left{Name: x.Name, Version: x.Version, Why: "nothing has changed since it was looked at before"}
				}
			}
		case lists == nil && len(m.Packages) > 0:
			return NoList, Left{}
		case !listed:
			return Unasked, Left{}
		case len(m.Packages) == 0:
			return Unsure, Left{Version: "unknown", Why: "the finding does not say which program it was"}
		case got.Why == WhyNotNoted:
			return Unsure, Left{Version: "unknown", Reason: got.Why, Why: "an earlier version did not note which program it was, or whether there was one"}
		case worst == fixed:
			return Unsure, Left{Version: "unknown", Reason: WhyNoPackage, Why: "it can have come from other packages than these"}
		}
		return Unsure, left
	}
}

// proofOf completes what was seen with the names and versions that people know.
func proofOf(got *Outcome, programs map[string]*Program, os string) *Proof {
	for i := range got.Proof.Seen {
		x := &got.Proof.Seen[i]
		// Wazuh notes the versions of all hosts together. With one, it is that of this host.
		if lines := linesOf(programs[x.Name].Versions); x.Before == "" && len(lines) == 1 {
			x.Before = lines[0]
		}
		if x.Name == systemKey {
			x.Name = strings.TrimSpace(strings.TrimSuffix(os, buildIn(os)))
			x.Now = buildIn(os)
		}
	}
	return &got.Proof
}

// upgraded tells whether the host has another release of its system than when the finding was there. The packages and
// limits of Windows are the same in all releases.
func (p *Pending) upgraded(family string) bool {
	return p.Family != "" && family != "" && p.Family != family && !strings.Contains(strings.ToLower(family), "windows")
}

// limited tells whether a text names the version that repairs a flaw, or the one that has it.
func limited(texts []string) bool {
	return slices.ContainsFunc(texts, func(t string) bool { return FixedIn(t) != nil || sameVersion.MatchString(t) })
}

// highest is the highest version that had the finding, or nothing when a higher one can be missing. In a long list, those
// below their limit can be missing without a word: on another release of the system, the limits of before stand for them.
func (program *Program) highest(upgraded bool, o Order) (out string) {
	versions := linesOf(program.Versions)
	if program.Noted > notedAll || leftOut(program.Versions, program.Noted) {
		return ""
	}
	if upgraded && len(program.Versions) >= leastRoom/2 {
		for _, text := range (&Words{Text: program.Condition, Others: program.Others}).texts() {
			if bound := FixedIn(text); bound != nil {
				versions = append(versions, bound.Version)
			}
		}
	}
	for _, v := range versions {
		if out == "" || o.Rank(v, out) > 0 {
			out = v
		}
	}
	return out
}

// buildBefore is the highest build of the same branch of the system that had the finding, or nothing.
func (p *Pending) buildBefore(now string) (out string) {
	mine := numbers(now)
	for _, x := range p.Programs {
		if !x.System {
			continue
		}
		for _, v := range append(linesOf(x.Versions), buildIn(x.Name)) {
			if n := numbers(v); len(n) == len(mine) && len(n) > 3 && slices.Equal(n[:3], mine[:3]) && (out == "" || slices.Compare(n, numbers(out)) > 0) {
				out = v
			}
		}
	}
	return out
}

// systemKey stands for the operating system among the programs of a finding.
const systemKey = "\x00system"

// notAllNoted begins the answer about a version that would count as repaired, if all versions with the flaw were known.
const notAllNoted = "nobody noted all versions that had the CVE, so this one can be among them: "

// holds tells whether a program that is there has the flaw.
func (p *Pending) holds(program *Program, now Present, about said, order Order, h *heard) (answer, string) {
	if a, why, _, known := redHatHolds(about.os, p.CVE, now.Name, now.Version, about.today); known {
		return a, why
	}
	answer, why := h.stateWhen(now.Name, now.Version, about.texts, about.works, order), "compared with the versions that have the flaw"
	// What was said when the finding was there holds for it, whatever is said about others today.
	if answer == fixed && len(about.found) > 0 && h.stateWhen(now.Name, now.Version, about.found, about.works, order) == flawed {
		answer, why = flawed, "compared with what was said when the finding was there: "+strings.Join(about.found, ", ")
	}
	switch {
	case answer == fixed && !(order == Numbers && h.among(order, about.today, now.Version)) && (h.among(order, about.before, now.Version) || h.among(order, about.today, now.Version)):
		// It can be the one that was there all the time. Then nothing was repaired, and the comparison or the limit is wrong.
		// It can also be an update, when a record of another host is left from before its own. Nobody can tell.
		answer, why = unclear, "the CVE was reported for this version, although it should not have the flaw: "+strings.Join(about.texts, ", ")
	case answer == fixed && now.Name == program.Name && program.canBeAmong(now.Version, about.texts, order):
		answer, why = unclear, notAllNoted+strings.Join(about.texts, ", ")
	case h.among(order, about.today, now.Version):
		answer, why = flawed, "the CVE is reported for this version now"
	case answer != fixed && h.among(order, about.before, now.Version):
		answer, why = flawed, "the CVE was reported for this version"
	case answer == unclear:
		why = "this version cannot be compared with: " + strings.Join(about.texts, ", ")
	}
	if now.Name != program.Name {
		why = "it took the place of " + program.Name + "; " + why
	}
	return answer, why
}

// successors are the programs with the same name apart from its numbers: Windows has "Python 3.11.5 (64-bit)" after the
// update of "Python 3.11.4 (64-bit)", so the old name is gone and nothing is repaired. One of another main version can have
// been there all the time, see related.
func (p *Pending) successors(program *Program, list map[string][]string, about said, windows bool) (out []Present) {
	if name := longTime(program.Name); !windows && name != "" && len(list[program.Name]) == 0 && len(list[name]) > 0 {
		for _, v := range list[name] {
			out = append(out, Present{name, v})
		}
		return out
	}
	base := WithoutNumbers(program.Name)
	if windows {
		base = Alike(program.Name)
	}
	if len(list[program.Name]) > 0 || !windows && !wholeVersion.MatchString(program.Name) {
		return nil
	}
	for _, other := range slices.Sorted(maps.Keys(list)) {
		if other == program.Name || windows && Alike(other) != base || !windows && (WithoutNumbers(other) != base || !wholeVersion.MatchString(other)) {
			continue
		}
		for _, v := range list[other] {
			out = append(out, Present{other, v})
		}
	}
	return out
}

// related tells whether a program with another name has the main version of the one before, in its name or as its version.
func related(program *Program, now Present, before []string) bool {
	main := map[uint64]bool{}
	for _, v := range append(versionsIn(program.Name), before...) {
		if n := numbers(plainVersion(v)); len(n) > 0 {
			main[n[0]] = true
		}
	}
	for _, x := range append(versionsIn(now.Name), now.Version) {
		if n := numbers(plainVersion(x)); len(n) > 0 && main[n[0]] {
			return true
		}
	}
	return len(main) == 0
}

// longTime is what Debian and Ubuntu call a library since 2024, when they gave it a longer number for the time: libssl3
// became libssl3t64 with the upgrade to the next release, and nothing was removed.
func longTime(name string) string {
	if !strings.HasPrefix(name, "lib") || strings.HasSuffix(name, "t64") {
		return ""
	}
	return name + "t64"
}

// OddName tells whether a name is one that nobody asks for: the pattern for its other versions would be too much for the
// indexer, and one question is about the programs of many hosts. What comes from it stays open. In the pattern, a number is
// any text, and a character that cannot be read is any character: behind a number, each of these takes twice the work, and
// more in a long name. OpenSearch 2.19 takes every pattern within these limits.
func OddName(name string) bool {
	unreadable := strings.Count(name, "\uFFFD")
	return len(name) > 300 || len(numbersInName.FindAllStringIndex(name, 13)) > 12 || unreadable > 5 || unreadable > 0 && len(name) > 100
}

var numbersInName = regexp.MustCompile(`\d+(?:[._]\d+)*`)

// wholeVersion is in the names of packages that change them with every update, such as linux-image-6.1.0-18-amd64. The
// number in python3.11 only tells it from python3, which can be there beside it and did not take its place.
var wholeVersion = regexp.MustCompile(`\d+(?:[._]\d+){2,}`)

// WithoutNumbers is a name with a mark in place of each number.
func WithoutNumbers(name string) string { return numbersInName.ReplaceAllString(name, "#") }

// severalNumbers are a range of years or versions, as in "2015-2019".
var severalNumbers = regexp.MustCompile(`#(?:\s*[-–]\s*#)+`)

// architecture is the kind of processor in the name of a program.
var architecture = regexp.MustCompile(`\s*\((?:x#|x#_#|amd#|arm#|#-bit|#bit)\)`)

// Alike is what the names of a program on Windows have in common: no numbers, a range of them like a single one, no kind of
// processor and no capitals. "Example 2015 (x86) - 14.0.1" becomes "Example 2015-2019 (x86) - 14.28.2" with an update.
func Alike(name string) string {
	name = architecture.ReplaceAllString(strings.ToLower(WithoutNumbers(name)), "")
	return severalNumbers.ReplaceAllString(name, "#")
}

// system looks at the build of the operating system. No list of programs has it.
func (p *Pending) system(os string, open []Condition) (answer, string) {
	var known, texts, otherKnown, otherTexts []string
	build := buildIn(os)
	add := func(name, versions, text, others string) {
		switch {
		case name == unknownPackage:
		case oneKind(name, os):
			known = append(append(known, buildIn(name)), linesOf(versions)...)
			texts = append(append(texts, text), linesOf(others)...)
		case standsIn(p.CVE, name, os, build):
			otherKnown = append(append(otherKnown, buildIn(name)), linesOf(versions)...)
			otherTexts = append(append(otherTexts, text), linesOf(others)...)
		}
	}
	for _, x := range p.Programs {
		add(x.Name, x.Versions, x.Condition, x.Others)
	}
	for i := range open {
		if c := &open[i]; c.SaidBy()&ByWazuh != 0 {
			add(c.Pkg, c.Versions, c.Text, c.Others)
		}
	}
	depth := lineOf(os, build)
	lent := !limitsLine(texts, build, depth, false)
	if from, to := sameUpdates(os, build); lent && from != "" {
		for _, v := range known {
			if strings.HasPrefix(v, from) {
				otherKnown = append(otherKnown, to+v[len(from):])
			}
		}
		for _, text := range texts {
			if strings.Contains(text, from) {
				otherTexts = append(otherTexts, strings.ReplaceAll(text, from, to))
			}
		}
	}
	if lent {
		known, texts = append(known, otherKnown...), append(texts, otherTexts...)
	}
	a, why := systemState(build, known, texts, depth)
	if a == fixed && lent && limitsLine(otherTexts, build, depth, true) {
		// "Less than" for the one kind can be "less than or equal to" for the other.
		a, why = unclear, "exactly the build that repairs the other kind of Windows, and nothing says so for this one"
	}
	return a, why
}

var sameVersion = regexp.MustCompile(`(?i)equal to ([0-9][\w.+:~-]*)`)
