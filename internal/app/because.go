package app

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Why one host has one CVE, for whoever has to believe it or to prove the opposite. Everything here is something that a
// scanner has said, or it is among what nobody knows. FlawForge does not judge whether the scanner is right.

// Behind is one package behind a finding, in one version. What is empty is not known.
type Behind struct {
	Scanner string      `json:"scanner"`
	Pkg     string      `json:"pkg"`
	Version string      `json:"version" about:"The installed one."`
	Fix     *triage.Fix `json:"fix" about:"The first version without the flaw, or with exact false the last one with it."`
	Fixed   string      `json:"fixed,omitempty" about:"The fixed version as the scanner writes it."`
	NoFix   string      `json:"noFix,omitempty" about:"The reason the scanner gives for having no fixed version."`
	Rule    string      `json:"rule,omitempty" about:"The rule of Wazuh for the versions with the flaw, in its own words."`
	Source  string      `json:"source,omitempty" about:"Whose word the limit is, when the scanner names somebody else."`
	Where   []string    `json:"where,omitempty" about:"Files, layers or ports in which the scanner found it."`
	Kept    bool        `json:"kept,omitempty" about:"The last report of this scanner does not have it any more."`
}

// LastLook is when a scanner last looked at a host.
type LastLook struct {
	Scanner string  `json:"scanner"`
	At      *string `json:"at" about:"Of Wazuh: when FlawForge last asked it. Otherwise when the scan was made."`
	Agent   string  `json:"agentSeen,omitempty" about:"Of Wazuh: the last sign of life of the agent."`
	Limits  string  `json:"limits,omitempty" about:"Why this look may not have seen everything."`
}

// Because is why one host has one CVE.
type Because struct {
	CVE      string       `json:"cve"`
	Host     string       `json:"host" about:"ID of the host."`
	Name     string       `json:"name"`
	Kind     string       `json:"kind" about:"host, image or app."`
	Group    string       `json:"group"`
	OS       string       `json:"os"`
	State    triage.State `json:"state"`
	Seen     string       `json:"seen" about:"The day of the first detection. The deadline counts from it."`
	Scanners []string     `json:"scanners"`
	Packages []Behind     `json:"packages" about:"One item for each version and scanner."`
	Unsure   bool         `json:"packagesUnsure,omitempty" about:"It comes from at least one of the packages, but nobody says from which."`
	Looks    []LastLook   `json:"looks"`
	Stale    *string      `json:"stale" about:"Why what is known about the host may be old."`
	Lost     *lostView    `json:"lost,omitempty"`
	Closes   []string     `json:"closes" about:"What would close it, in sentences."`
	Unknown  []string     `json:"unknown" about:"What nobody has said, in sentences."`
}

// Because tells why a host has a CVE. Found is what the scanners say about it, and silent that Wazuh reports it but did
// not say everything. Looked is when Wazuh was last asked for news, and confirm how long something has to be gone from it.
func (w *World) Because(cve, host string, found []Behind, silent bool, looked time.Time, confirm time.Duration) (*Because, error) {
	i, n := w.Inv.CVE(cve), w.hostOf(host)
	p := -1
	if i >= 0 && n >= 0 {
		p = w.Inv.Finding(i, n)
	}
	if p < 0 {
		return nil, fail(notFound, "This host does not have this vulnerability, or not any more")
	}
	_, exploited := w.Exploited[cve]
	h, x := &w.Inv.Hosts[n], w.finding(i, p, w.today(), exploited)
	b := &Because{CVE: cve, Host: h.ID, Name: h.Name, Kind: kindOf(h), Group: h.Group, OS: h.OS, State: triage.States[x.state], Seen: isoDay(int(w.Inv.Seen[p])), Scanners: w.Inv.Names(w.Inv.Of(p)),
		Packages: append([]Behind{}, found...), Looks: w.looks(p, looked), Stale: w.outOfDate(h), Lost: w.lost(p), Closes: []string{}, Unknown: []string{}}
	unknown := func(text string) { b.Unknown = append(b.Unknown, text) }

	// What Wazuh does not say now can still be in the inventory: the package, and what was said about its versions.
	if byWazuh := func(x Behind) bool { return x.Scanner == triage.Wazuh }; w.Inv.Of(p)&triage.ByWazuh != 0 && !slices.ContainsFunc(b.Packages, byWazuh) {
		list, sure := w.Inv.PackagesOf(n)(i)
		names := w.Inv.NamesAt(i, p)
		for _, one := range list {
			if named := slices.Contains(names, one.Name); len(names) > 0 && !named || one.Name == triage.UnknownPackage || slices.ContainsFunc(b.Packages, func(x Behind) bool { return x.Pkg == one.Name }) {
				continue // a report has said it
			}
			rule := w.ruleFor(i, one.Name, h)
			b.Packages = append(b.Packages, Behind{Scanner: triage.Wazuh, Pkg: one.Name, Version: one.Version, Rule: rule, Fix: triage.FixedIn(rule)})
		}
		b.Unsure = !sure
		switch {
		case silent:
			unknown("Wazuh does not answer at the moment, so the installed version is missing here. Try again in some minutes.")
		case b.Lost != nil:
			unknown("Wazuh no longer reports it, so it does not say which version it was about.")
		default:
			unknown("Wazuh answers, but has no record of this finding at the moment, so the installed version is missing here. The next read shows whether it is gone.")
		}
	} else if silent {
		unknown("Wazuh did not say everything about it at the moment, so there can be more packages than here. Try again in some minutes.")
	}
	// A package that is there twice stands here twice.
	slices.SortStableFunc(b.Packages, func(x, y Behind) int {
		return cmp.Or(strings.Compare(x.Pkg, y.Pkg), triage.CompareNumeric(x.Version, y.Version), strings.Compare(x.Scanner, y.Scanner))
	})
	if len(b.Packages) == 0 {
		unknown("No scanner names a package.")
	}
	if b.Unsure {
		unknown("Wazuh does not say which of these packages it is.")
	}
	places := 0
	for k := range b.Packages {
		places += len(b.Packages[k].Where)
	}
	if places == 0 && len(b.Packages) > 0 {
		unknown("No scanner says where on the host it is.")
	}
	for _, x := range twice(b.Packages) {
		unknown(x.Scanner + " found several versions of " + x.Pkg + " and does not say which one is in which of these places.")
	}
	b.Closes = w.closes(b, h, x.applied, confirm)
	return b, nil
}

// twice returns the packages of which a scanner names several versions, all with the same places.
func twice(list []Behind) (out []Behind) {
	for i, x := range list {
		same := func(y Behind) bool { return y.Scanner == x.Scanner && y.Pkg == x.Pkg }
		if len(x.Where) < 2 || slices.IndexFunc(list, same) != i {
			continue
		}
		if slices.ContainsFunc(list[i+1:], func(y Behind) bool { return same(y) && slices.Equal(y.Where, x.Where) }) {
			out = append(out, x)
		}
	}
	return out
}

// ruleFor is what Wazuh says about the versions of a package on the system of a host.
func (w *World) ruleFor(cve int, pkg string, h *triage.Host) string {
	family := triage.OSFamily(h.OS)
	for _, k := range w.Inv.CVEs[cve].Conditions {
		if k.Pkg == pkg && k.Family == family && k.SaidBy()&triage.ByWazuh != 0 {
			return k.Text
		}
	}
	return ""
}

// looks says when each scanner that has the finding, or had it, last looked at its host.
func (w *World) looks(p int, looked time.Time) []LastLook {
	h, out := &w.Inv.Hosts[w.Inv.On[p]], []LastLook{}
	names := w.Inv.Names(w.Inv.Of(p))
	if l := w.Inv.Lost(p); l != nil && l.By != "" && !slices.Contains(names, l.By) {
		names = append(names, l.By)
	}
	for _, name := range names {
		look := LastLook{Scanner: name}
		if name == triage.Wazuh {
			if !looked.IsZero() {
				look.At = optionalTime(looked)
			}
			look.Agent = value(h.Agent).LastSeen
			out = append(out, look)
			continue
		}
		some := false
		for _, r := range w.sightings(h) {
			if r.Scanner != name {
				continue
			}
			some = true
			out = append(out, LastLook{Scanner: name, At: optionalTime(r.Scanned), Limits: cmp.Or(r.Partial, r.NoSignIn)})
		}
		if !some {
			out = append(out, look)
		}
	}
	return out
}

func optionalTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	text := t.UTC().Format(timeText)
	return &text
}

// closes says what would close a finding. It follows the rules in package triage and does not promise more than they do.
func (w *World) closes(b *Because, h *triage.Host, by *triage.Event, confirm time.Duration) (out []string) {
	say := func(text string) {
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	if by != nil && slices.Index(triage.States, by.State) > triage.LastOpen {
		text := "A decision closes it now: " + by.State.Shown()
		if owner := cmp.Or(by.Owner, w.Settings.Owners[by.OwnerGroup]); owner != "" {
			text += ", owner " + owner
		}
		if by.Expires != "" {
			text += ", until " + by.Expires
		}
		say(text + ". The decision repairs nothing: without it, the finding is open again.")
	}
	if b.Lost != nil {
		say("No scanner reports it any more, but that is no proof of a fix.")
	}
	host := kindOf(h) == assetKinds[0]
	for _, x := range b.Packages {
		if x.Pkg == "" {
			continue
		}
		verb := "Install "
		if !host {
			verb = "Build the " + kindOf(h) + " with "
		}
		switch {
		case x.Fix != nil && x.Fix.Exact:
			say(verb + x.Pkg + " " + x.Fix.Version + " or later.")
		case x.Fix != nil:
			say(verb + "a version of " + x.Pkg + " after " + x.Fix.Version + ". " + x.Scanner + " does not name the first one without the flaw.")
		case x.Fixed != "":
			say(x.Scanner + " writes about " + x.Pkg + ": fixed in " + x.Fixed + ".")
		case !slices.ContainsFunc(b.Packages, func(y Behind) bool { return y.Pkg == x.Pkg && y.Fix != nil }):
			say("No scanner names a version of " + x.Pkg + " without the flaw. Removing " + x.Pkg + " repairs it too.")
		}
	}
	scanners := slices.Clone(b.Scanners)
	if b.Lost != nil && b.Lost.By != "" && !slices.Contains(scanners, b.Lost.By) {
		scanners = append(scanners, b.Lost.By)
	}
	for _, name := range scanners {
		switch {
		case name == triage.Wazuh:
			after := "When Wazuh no longer reports it"
			if confirm > 0 {
				after = "When Wazuh has not reported it for " + several(int(confirm.Hours()), "hour")
			}
			if h.Windows() {
				say(after + ", FlawForge closes it if the list of programs shows a version without the flaw. That the program is missing in the list proves nothing on Windows.")
			} else {
				say(after + ", FlawForge closes it if the list of programs does not have the package any more, or has it without the flaw.")
			}
		case assets.ProvesNothing(name):
			say("What " + name + " does not list any more never counts as fixed here, because it does not say that it has looked again. After the repair, a person closes it.")
		case assets.FromNetwork(name):
			say("FlawForge closes it when " + name + " has looked again in the same way, with the same rights, and has not found it.")
		default:
			say("FlawForge closes it when the next complete report of " + name + " does not have it any more and shows a fix, such as the package in a version without the flaw.")
		}
	}
	if len(scanners) > 1 {
		say("It stays open as long as one of them reports it: " + listed(scanners) + ".")
	}
	if by == nil || slices.Index(triage.States, by.State) <= triage.LastOpen {
		say("A person can close it with a decision, for example when the scanner is wrong.")
	}
	return out
}
