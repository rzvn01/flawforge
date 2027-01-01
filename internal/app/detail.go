package app

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// waitingFor is the decision or edit that waits for approval on a host, shown next to what is in force there.
type waitingFor struct {
	State triage.State `json:"state"`
	By    string       `json:"by" about:"The name of who asks. Empty when only the account is known."`
	Actor string       `json:"actor" about:"The account of who asks."`
	Edit  bool         `json:"edit"`
}

func waitingView(e *triage.Event) *waitingFor {
	return &waitingFor{e.State, e.Name, e.Actor, e.Replaces != ""}
}

// since says who marked a finding as fixed that no scanner confirmed, and when.
type since struct {
	At    string `json:"at"`
	By    string `json:"by" about:"The name of who marked it as fixed. Empty when only the account is known."`
	Actor string `json:"actor" about:"The account of who marked it."`
}

// doubt is the mark on a finding that no scanner confirmed in time, or nil.
func (w *World) doubt(cve, host int) *since {
	e := w.Sum.Doubt(cve, host)
	if e == nil {
		return nil
	}
	return &since{e.At, e.Name, e.Actor}
}

// lostView says why a finding is still open that Wazuh does not report any more.
type lostView struct {
	Since   string `json:"since"`             // the day on which Wazuh lost it
	Program string `json:"program,omitempty"` // that is still installed, with its version
	Sure    bool   `json:"sure"`              // this version surely has the flaw; otherwise nobody can tell
	Checked bool   `json:"checked"`           // the programs of the host were looked at since then
	Limit   string `json:"limit,omitempty"`   // the version that repairs it, when Red Hat says so
	Runs    bool   `json:"runs,omitempty" about:"The program is the kernel that the host still runs. The one that is installed does not have the flaw."`

	Flawed string `json:"flawed,omitempty" about:"What the list of programs last showed in a version that surely has the flaw."`

	// Of a report: which scanner, why it is still open, see triage.Why…, and how many scans have looked for it since.
	By    string `json:"by,omitempty"`
	Why   string `json:"why,omitempty"`
	Scans int    `json:"scans,omitempty"`
	Seen  string `json:"seen,omitempty"` // of what was updated: from which version to which

	Beside string `json:"beside,omitempty" about:"The version with the flaw was beside another one on the host, and is only missing since. A newer version alone does not show that it was replaced."`

	Missing string `json:"missing,omitempty" about:"The day since which the list of programs of a Windows host does not have the program any more. That is no repair: Wazuh sees the programs of a user only while that user is signed in."`
}

// lost tells about a finding, by its position, that is only open because nothing proves a repair.
func (w *World) lost(at int) *lostView {
	l := w.Inv.Lost(at)
	if l == nil {
		return nil
	}
	p := l.Waiting
	if p == nil {
		return &lostView{Since: l.Since.UTC().Format(time.DateOnly), By: l.By, Why: l.Why, Scans: l.Scans, Seen: l.Seen}
	}
	v := &lostView{Since: p.Day, Program: p.Program, Sure: p.Sure, Checked: !p.Kept.IsZero(), Runs: p.Runs, Limit: p.Limit, Flawed: flawedNow(l)}
	if v.Why = p.Why; p.Why != "" {
		v.Seen = p.Proof.String()
	}
	if p.Why == triage.WhyOtherMain && len(p.Programs) > 0 {
		v.Seen = cmp.Or(p.Known(), p.Programs[0].Name) // the one that is gone
	}
	if p.Why == triage.WhySignedIn && p.Away > 0 {
		v.Seen, v.Missing = strings.ReplaceAll(p.AwayOf, "\n", ", "), time.Unix(p.Away, 0).UTC().Format(time.DateOnly)
	}
	if p.Why == triage.WhySignedIn {
		v.Beside = p.SideBySide
	}
	if p.Program != "" {
		v.Program = nameAndVersion(p.Program, p.Version)
	}
	// What was seen since then, although the finding is not due yet.
	switch {
	case p.Program == "":
	case p.Away > 0 && slices.Contains(strings.Split(p.AwayOf, "\n"), p.Program):
		v.Program, v.Limit, v.Runs, v.Sure = "", "", false, false // it is not in the list any more
	case p.Present != "":
		v.Program, v.Runs, v.Sure = p.Present, false, p.Sure || p.Flawed == p.Present
	}
	return v
}

// markedBy names who said that a finding is fixed which nobody reports any more.
func (w *World) markedBy(e *triage.Event, lost *lostView) string {
	if e.State != "Fixed" || lost == nil {
		return ""
	}
	return w.person(e.Name, e.Actor, false)
}

// flawedNow names the program with the flaw that the list of programs last showed.
func flawedNow(l *triage.Loss) string {
	if l == nil || l.Waiting == nil {
		return ""
	}
	p := l.Waiting
	if p.Flawed == "" && p.Sure && p.Program != "" { // of an earlier version
		return nameAndVersion(p.Program, p.Version)
	}
	return p.Flawed
}

// nameAndVersion names a program. On Windows, many have the version in their name.
func nameAndVersion(name, version string) string {
	if strings.HasSuffix(name, version) {
		return name
	}
	return name + " " + version
}

// CVEHost is one host in the panel of a CVE.
type CVEHost struct {
	triage.Host
	Code          int          `json:"code"`
	Rated         triage.Level `json:"rated,omitempty" about:"The rating of your own, where somebody rated it higher than the scanner. The deadline follows it."`
	Seen          string       `json:"seen"`
	Due           *string      `json:"due"`
	Overdue       bool         `json:"overdue"`
	State         triage.State `json:"state"`
	Owner         string       `json:"owner,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	Justification string       `json:"justification,omitempty"`
	Expires       string       `json:"expires,omitempty"`
	Rule          bool         `json:"rule,omitempty"`
	By            *DecidedBy   `json:"by,omitempty" about:"Who made the decision that counts here, and when."`
	OwnerGroup    string       `json:"ownerGroup,omitempty"`
	Waiting       *waitingFor  `json:"waiting,omitempty"`
	Team          *string      `json:"team"`
	Stale         *string      `json:"stale"`
	Context       *factsView   `json:"context"`
	Unconfirmed   *since       `json:"unconfirmed,omitempty"`
	MarkedBy      string       `json:"markedBy,omitempty" about:"Who has marked it as fixed, when nobody reports it any more."`
	Raised        bool         `json:"raised,omitempty"`
	Superseded    bool         `json:"closedBefore,omitempty" about:"A decision had closed this, a newer one counted instead and has ended. While decisions need approval, the old one does not come back by itself."`
	Overtaken     *string      `json:"exploitedLater,omitempty" about:"The CVE is known to be exploited since this day, or empty when the list does not say, and nothing says that this was known at the decision. An accepted risk awaits review again then."`
	Repairable    bool         `json:"fixedLater,omitempty" about:"The risk was accepted while no fix was known, and one is known now. So it awaits review again."`
	Scanners      []string     `json:"scanners"`
	Lost          *lostView    `json:"lost,omitempty"`
	NoFix         string       `json:"noFix,omitempty"` // no update removes it: the reason, one of triage.NoFixes
	Taken         *Holder      `json:"taken,omitempty" about:"Who takes care of it. That is no decision."`
	Many          *ManyRef     `json:"acceptedWith,omitempty" about:"The one decision for many findings that holds here."`
}

// Statuses say how far an entry of the history got.
var Statuses = []triage.Status{"Active", "Awaiting approval", "Edited later", "Revoked", "Rejected or withdrawn", "Expired", "Expired without approval", "Approval", "Revocation"}

// Approval is who put a decision in force. The name is what the person or an administrator chose; the account is certain.
type Approval struct {
	Actor string `json:"actor"`
	Name  string `json:"name"`
	At    string `json:"at"`
	Same  bool   `json:"same,omitempty" about:"Both accounts have the same name or mail address, so it can be the same person."`
}

func approvalOf(e, of *triage.Event) *Approval {
	return &Approval{e.Actor, e.Name, e.At, sameName(e, of)}
}

// sameName tells whether an approval can be one of the same person with another account.
func sameName(e, of *triage.Event) bool {
	return e.SamePerson || of != nil && e.Actor != of.Actor && e.Name != "" && strings.EqualFold(strings.Join(strings.Fields(e.Name), " "), strings.Join(strings.Fields(of.Name), " "))
}

// Record is an entry of the history of a CVE.
type Record struct {
	triage.Event
	Hosts      []string      `json:"hosts,omitempty"` // names are sent instead
	Label      string        `json:"label,omitempty"`
	HostNames  []string      `json:"hostNames,omitzero"`
	ApprovedBy string        `json:"approvedBy,omitempty"`
	Approval   *Approval     `json:"approval,omitempty"`
	Status     triage.Status `json:"status"`
	Names      []string      `json:"names,omitzero"`   // of the first hosts
	Covered    int           `json:"covered,omitzero"` // how many hosts it was about
	Same       []string      `json:"same,omitempty" about:"Only of a decision for chosen hosts that is over: the IDs of those that still have the vulnerability, to decide on them again."`
	Reach
}

// What the history of one CVE names: the first hosts of each decision, and of the latest decisions only.
const (
	mostHostNames = 100
	mostAllNames  = 5000
)

// Detail is the panel of one CVE.
type Detail struct {
	ID       string    `json:"id"`
	Pkg      string    `json:"pkg"`
	Multiple bool      `json:"multiple,omitempty"`
	Hosts    []CVEHost `json:"hosts"`
	KEV      *Exploit  `json:"kev"`
	EPSS     *EPSS     `json:"epss"`
	History  []Record  `json:"history"`
	// The ratings of your own in force, see ratings.go.
	Ratings []OwnRating `json:"ratings,omitempty"`
}

// Detail answers the panel of one CVE.
func (w *World) Detail(id string) (*Detail, error) {
	i := w.Inv.CVE(id)
	if i < 0 {
		return nil, fail(notFound, "Nothing in the inventory has this CVE")
	}
	c, today := &w.Inv.CVEs[i], w.today()
	exploit, exploited := w.Exploited[id]
	d := &Detail{ID: id, Hosts: []CVEHost{}, History: w.history(id), Ratings: w.OwnRatings(id)}
	d.Pkg, d.Multiple = w.listing(i, nil).name(c)
	if exploited {
		d.KEV = &exploit
	}
	if p, ok := w.Chance[id]; ok {
		d.EPSS = p.unpack()
	}
	asked, inSets := map[string]*triage.Event{}, w.askedInSets()
	for _, e := range w.Sum.Waiting {
		if e.CVE != id {
			continue
		}
		for _, host := range e.Hosts {
			if asked[host] == nil {
				asked[host] = e
			}
		}
	}
	holding := w.holders()
	for p := int(w.Inv.First[i]); p < int(w.Inv.First[i+1]); p++ {
		x := w.finding(i, p, today, exploited)
		h := CVEHost{Taken: holding.at(i, x.host), Host: w.Inv.Hosts[x.host], Code: int(w.Inv.Code[p]), Seen: isoDay(int(w.Inv.Seen[p])), Due: dueDay(x.due), Overdue: x.late, State: triage.States[x.state],
			Stale: w.outOfDate(&w.Inv.Hosts[x.host]), Context: w.factsView(x.host), Raised: slices.Contains(w.Sum.Raised[i], uint32(x.host)), Superseded: slices.Contains(w.Sum.Superseded[i], uint32(x.host)), Overtaken: w.overtaken(i, x.host, x.applied), Repairable: w.repairable(i, x.host), Scanners: w.Inv.Names(w.Inv.Of(p)), Lost: w.lost(p)}
		h.Rated = w.ownLevel(i, x.host, x.level)
		if r := w.left()[p]; !r.fixable() {
			h.NoFix = triage.NoFixes[r-1]
		}
		if e := x.applied; e != nil {
			h.Owner, h.Reason, h.Justification, h.Expires, h.Rule, h.OwnerGroup = e.Owner, e.Reason, e.Justification, e.Expires, e.Future, e.OwnerGroup
			h.MarkedBy, h.By = w.markedBy(e, h.Lost), w.decidedBy(e)
		}
		if team := w.teams[x.host]; team != "" {
			h.Team = &team
		}
		h.Many, h.Waiting = w.manyRef(x.applied), inSets[uint32(p)]
		if e := asked[h.ID]; e != nil {
			h.Waiting = waitingView(e)
		}
		h.Unconfirmed = w.doubt(i, x.host)
		d.Hosts = append(d.Hosts, h)
	}
	slices.SortStableFunc(d.Hosts, func(a, b CVEHost) int { return cmp.Or(b.Code-a.Code, triage.CompareText(a.Name, b.Name)) })
	return d, nil
}

func (w *World) history(id string) []Record {
	revoked, replaced, approved := map[string]bool{}, map[string]bool{}, map[string]*triage.Event{}
	var own []*triage.Event
	for _, e := range w.Events.All() {
		if e.CVE != id {
			continue
		}
		own = append(own, e)
		if e.Revokes != "" {
			revoked[e.Revokes] = true
		}
	}
	// Newest first, so that the first approval counts when there are several.
	slices.Reverse(own)
	for _, e := range own {
		if e.Approves != "" {
			approved[e.Approves] = e
		}
	}
	for _, e := range own {
		if e.Replaces != "" && (!e.Waiting || approved[e.ID] != nil) {
			replaced[e.Replaces] = true
		}
	}
	out, room := make([]Record, 0, len(own)), mostAllNames
	saved := make(map[string]*triage.Event, len(own))
	for _, e := range own {
		saved[e.ID] = e
	}
	for _, e := range own {
		// An approval and a revocation are about the hosts of the decision that they answer.
		about := cmp.Or(saved[cmp.Or(e.Approves, e.Revokes)], e)
		r := Record{Event: *e, Covered: len(about.Hosts)}
		r.Scope, r.Value = about.Scope, about.Value
		r.Label, r.HostNames = w.public(about)
		if room -= len(r.HostNames); room < 0 {
			r.HostNames = []string{}
		}
		by := approved[e.ID]
		if by != nil {
			r.ApprovedBy, r.Approval = cmp.Or(by.Name, by.Actor), approvalOf(by, e)
		}
		asking, over := e.Waiting && by == nil, triage.Ended(e, w.Now())
		switch {
		case e.Approves != "":
			r.Status = "Approval"
		case e.Revokes != "":
			r.Status = "Revocation"
		case revoked[e.ID] && asking:
			r.Status = "Rejected or withdrawn"
		case revoked[e.ID]:
			r.Status = "Revoked"
		case asking && over:
			r.Status = "Expired without approval"
		case asking:
			r.Status = "Awaiting approval"
		case replaced[e.ID]:
			r.Status = "Edited later"
		case over:
			r.Status = "Expired"
		default:
			r.Status = "Active"
		}
		if r.Status == "Active" || r.Status == "Awaiting approval" {
			r.Reach = w.reach(e, r.Status == "Active")
		}
		if about.Hosts != nil {
			r.Names = []string{}
		}
		if i := w.Inv.CVE(id); i >= 0 && !e.Future && (e.Scope == "host" || e.Scope == "selection") && (r.Status == "Revoked" || r.Status == "Expired") && len(e.Hosts) <= room {
			for _, host := range e.Hosts {
				if n := w.Inv.Host(host); n >= 0 && w.Inv.Finding(i, n) >= 0 {
					r.Same = append(r.Same, host)
				}
			}
			room -= len(r.Same)
		}
		for _, host := range about.Hosts[:max(0, min(len(about.Hosts), mostHostNames, room))] {
			r.Names = append(r.Names, w.hostName(host))
		}
		room -= len(r.Names)
		out = append(out, r)
	}
	return out
}

// HostCVE is one CVE on the page of a host.
type HostCVE struct {
	ID            string       `json:"id"`
	Waiting       *waitingFor  `json:"waiting,omitempty"`
	Pkg           string       `json:"pkg" about:"The packages on this host, for people. With several that it can come from, there is an or between them."`
	Code          int          `json:"code"`
	State         triage.State `json:"state"`
	Owner         string       `json:"owner,omitempty"`
	Justification string       `json:"justification,omitempty"`
	Unconfirmed   *since       `json:"unconfirmed,omitempty"`
	MarkedBy      string       `json:"markedBy,omitempty" about:"As in the list of the hosts of a CVE."`
	Raised        bool         `json:"raised,omitempty"`
	Superseded    bool         `json:"closedBefore,omitempty" about:"A decision had closed this, a newer one counted instead and has ended. While decisions need approval, the old one does not come back by itself."`
	Overtaken     *string      `json:"exploitedLater,omitempty" about:"As in the list of the hosts of a CVE."`
	Repairable    bool         `json:"fixedLater,omitempty" about:"As in the list of the hosts of a CVE."`
	Expires       string       `json:"expires,omitempty"`
	Rule          bool         `json:"rule,omitempty"`
	By            *DecidedBy   `json:"by,omitempty" about:"Who made the decision that counts here, and when."`
	KEV           bool         `json:"kev"`
	EPSS          *EPSS        `json:"epss"`
	Seen          string       `json:"seen"`
	Due           *string      `json:"due"`
	Overdue       bool         `json:"overdue"`
	Scanners      []string     `json:"scanners"`
	Lost          *lostView    `json:"lost,omitempty"`
	Many          *ManyRef     `json:"acceptedWith,omitempty" about:"The one decision for many findings that holds here."`

	Packages []triage.HostPackage `json:"packages" about:"The packages on this host that it comes from."`
	Unsure   bool                 `json:"packagesUnsure,omitempty" about:"It comes from at least one of the packages, but Wazuh does not say here from which."`
}

// packageText names the packages behind a finding.
func packageText(list []triage.HostPackage, sure bool) string {
	var names []string
	for _, p := range list {
		if !slices.Contains(names, p.Name) {
			names = append(names, p.Name)
		}
	}
	return joinNames(names, sure)
}

// joinNames writes up to three names.
func joinNames(names []string, sure bool) string {
	if len(names) == 0 {
		return triage.UnknownPackage
	}
	const most = 3
	if len(names) > most {
		names = append(names[:most:most], strconv.Itoa(len(names)-most)+" more")
	}
	last, between := len(names)-1, " and "
	if !sure {
		between = " or "
	}
	if last == 0 {
		return names[0]
	}
	return strings.Join(names[:last], ", ") + between + names[last]
}

// HostDeadlines are the days of a host that a rule gives other ones, before the share of business-critical hosts.
type HostDeadlines struct {
	Rule string               `json:"rule,omitempty" about:"The rule that gave them. Missing for people who see only the hosts of their teams."`
	Days map[triage.Level]int `json:"days"`
	KEV  int                  `json:"kev"`
}

func (w *World) deadlinesOf(n int) *HostDeadlines {
	d := w.own[n]
	if d == nil {
		return nil
	}
	out := &HostDeadlines{Days: map[triage.Level]int{}, KEV: d.Exploited}
	for i, level := range triage.Levels {
		out.Days[level] = d.Days[i]
	}
	// A part of the inventory has no rules and no numbers of them.
	if n < len(w.ruleOf) && w.ruleOf[n] > 0 {
		r := w.Settings.DeadlineRules[w.ruleOf[n]-1]
		who := "hosts " + r.Match
		if r.Team != "" {
			who = "owner team " + w.TeamName(r.Team)
		}
		out.Rule = "rule " + strconv.Itoa(w.ruleOf[n]) + " (" + who + ")"
	}
	return out
}

// HostPage is everything about one host.
type HostPage struct {
	HostRow
	Team     *string   `json:"team"`
	TeamName *string   `json:"teamName"`
	CVEs     []HostCVE `json:"cves"`
	Support  []Support `json:"support" about:"Until when its system, and programs with a finding on Windows, are repaired."`
	// How much of the open work is due before the host can next be patched.
	BeforeWindow *int `json:"beforeWindow"`
	// Its own deadlines, when a rule gives it other days than the normal ones.
	Deadlines *HostDeadlines `json:"deadlines,omitempty"`
	// The Wazuh servers that know it, when there are several.
	Servers []string `json:"servers,omitempty" about:"The Wazuh servers that know it, when there are several."`
	// What scanners handed in about it.
	Reports []triage.Sighting `json:"reports,omitempty"`
	// Of an image: all of them, the newest first.
	Versions []ImageVersion `json:"versions,omitempty" about:"Of an image: its versions, the newest first, up to 100."`
	// Which kernel runs, and what only a restart removes. Nil without a finding in a kernel.
	Kernel *kernelView `json:"kernel,omitempty" about:"Of a host with a finding in a kernel: which kernel runs, and what only a restart removes."`
}

// HostPage answers the page of one host.
func (w *World) HostPage(id string) (*HostPage, error) {
	n := w.hostOf(id)
	if kind := kindOfID(id); n < 0 && kind != assetKinds[0] {
		return nil, fail(notFound, "This "+kind+" is not in the inventory. No scanner lists it any more, or it was removed. Look for another version of it under Hosts.")
	}
	if n < 0 {
		return nil, fail(notFound, "This host is not in the inventory. It may have been removed, or enrolled again under a new ID: look for its name under Hosts.")
	}
	id = w.Inv.Hosts[n].ID // it may have had another one
	page := &HostPage{HostRow: w.hostRow(w.Sum.Hosts[w.byHost[n]]), CVEs: []HostCVE{}, Reports: w.sightings(&w.Inv.Hosts[n]), Versions: w.versionsOf(n)}
	page.Deadlines = w.deadlinesOf(n)
	page.TeamName, page.Support = page.HostRow.Team, append([]Support{}, w.ends()[n]...)
	page.Servers, _ = w.serversOf(&w.Inv.Hosts[n])
	if team := w.teams[n]; team != "" {
		page.Team = &team
	}
	asked := map[string]*waitingFor{}
	for _, e := range w.Sum.Waiting {
		if slices.Contains(e.Hosts, id) {
			asked[e.CVE] = waitingView(e)
		}
	}
	today, packages, inSets := w.today(), w.Inv.PackagesOf(n), w.askedInSets()
	for i := range w.Inv.CVEs {
		p := w.Inv.Finding(i, n)
		if p < 0 {
			continue
		}
		c := &w.Inv.CVEs[i]
		_, exploited := w.Exploited[c.ID]
		x := w.finding(i, p, today, exploited)
		row := HostCVE{ID: c.ID, Waiting: asked[c.ID], Code: int(w.Inv.Code[p]), State: triage.States[x.state], KEV: exploited, Seen: isoDay(int(w.Inv.Seen[p])), Due: dueDay(x.due), Overdue: x.late,
			Unconfirmed: w.doubt(i, n), Raised: slices.Contains(w.Sum.Raised[i], uint32(n)), Superseded: slices.Contains(w.Sum.Superseded[i], uint32(n)), Overtaken: w.overtaken(i, n, x.applied), Repairable: w.repairable(i, n), Scanners: w.Inv.Names(w.Inv.Of(p)), Lost: w.lost(p)}
		found, sure := packages(i)
		row.Pkg, row.Packages, row.Unsure = packageText(found, sure), append([]triage.HostPackage{}, found...), !sure
		if row.Waiting == nil {
			row.Waiting = inSets[uint32(p)]
		}
		if e := x.applied; e != nil {
			row.Many = w.manyRef(e)
			row.Owner, row.Justification, row.Expires, row.Rule = e.Owner, e.Justification, e.Expires, e.Future
			row.MarkedBy, row.By = w.markedBy(e, row.Lost), w.decidedBy(e)
		}
		if chance, ok := w.Chance[c.ID]; ok {
			row.EPSS = chance.unpack()
		}
		page.CVEs = append(page.CVEs, row)
	}
	late := func(c HostCVE) int {
		if c.Overdue {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(page.CVEs, func(a, b HostCVE) int {
		return cmp.Or(late(b)-late(a), b.Code-a.Code, triage.CompareText(a.ID, b.ID))
	})
	page.Kernel = w.kernelOf(n, page.CVEs)
	if next := triage.NextWindow(w.facts[n].Window, w.Now()); next != "" {
		before := 0
		for _, c := range page.CVEs {
			if c.Due != nil && *c.Due < next {
				before++
			}
		}
		page.BeforeWindow = &before
	}
	return page, nil
}
