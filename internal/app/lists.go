package app

import (
	"cmp"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/triage"
)

// HostRow is one row of the host list.
type HostRow struct {
	triage.Host
	Total    int        `json:"total"`
	Pending  int        `json:"pending"`
	Critical int        `json:"critical"`
	Top      int        `json:"top"`
	Overdue  int        `json:"overdue"`
	Open     int        `json:"open"`
	Lost     int        `json:"unreported,omitempty"` // open, although nobody reports them any more
	Team     *string    `json:"team"`
	Stale    *string    `json:"stale"`
	Context  *factsView `json:"context"`
	Scanners []string   `json:"scanners"`
	Reported *string    `json:"reported,omitempty"` // the time of the latest report
	// The system of the host when Wazuh reports no flaw of it on any host.
	Unchecked string `json:"uncheckedSystem,omitempty"`
	// The same when there are only a few hosts with it. All of them can have every update.
	Unsure string `json:"unsureSystem,omitempty"`
	// Wazuh has no list of its programs, so there is nothing that it could check.
	NoPrograms bool `json:"noPrograms,omitempty"`
	// A package that every system needs and that is missing in the list of its programs, so that the list has lost a part;
	// "*" when no package of the system is left in it.
	ListLost string `json:"listLost,omitempty"`
	// A program that Wazuh reported on the host while the list of its programs did not have it, and the day on which the list
	// is believed again when that has an end.
	ListWithout      string `json:"listWithout,omitempty"`
	ListWithoutUntil string `json:"listWithoutUntil,omitempty"`
	// Findings are about a version that the host does not have any more, and nothing is reported for one that has findings on
	// most other hosts.
	ReportedOld *MisfitView `json:"reportedOld,omitempty"`
	NotJudged   *MisfitView `json:"notJudged,omitempty"`
	KernelGap   bool        `json:"kernelGap,omitempty" about:"Red Hat Enterprise Linux 9 or CentOS Stream 9: Wazuh stops reporting a flaw of its kernel once there is a fixed one, so some can be missing."`
	// Open findings of which the repaired kernel is installed while the host still runs the one before.
	Restart int `json:"restart,omitempty" about:"Open findings that only a restart removes: the fixed kernel is installed, and the host still runs the one before. FlawForge shows this and never restarts anything."`
}

func (w *World) hostRow(s triage.HostSum) HostRow {
	h := HostRow{Host: w.Inv.Hosts[s.N], Scanners: w.Inv.Names(w.Inv.Hosts[s.N].SeenBy()), Reported: reported(&w.Inv.Hosts[s.N]), Total: s.Total, Pending: s.Pending, Critical: s.Critical, Top: s.Top, Overdue: s.Overdue, Open: s.Open, Lost: w.lostOn[s.N], Stale: w.outOfDate(&w.Inv.Hosts[s.N]), Context: w.factsView(s.N),
		Unchecked: w.holes()[s.N], Unsure: w.faint()[s.N], NoPrograms: w.Inv.WithoutPrograms(&w.Inv.Hosts[s.N]), ListLost: w.Inv.ListLost(&w.Inv.Hosts[s.N]), ListWithout: w.Inv.ListWithout(&w.Inv.Hosts[s.N]).Name, ListWithoutUntil: w.Inv.ListWithout(&w.Inv.Hosts[s.N]).Until,
		ReportedOld: misfitView(w.Inv.ReportedOld(&w.Inv.Hosts[s.N])), NotJudged: w.notJudged(&w.Inv.Hosts[s.N]), KernelGap: w.Inv.Hosts[s.N].KernelGap()}
	h.Restart = w.restart()[s.N]
	if name := w.Settings.Owners[w.teams[s.N]]; name != "" {
		h.Team = &name
	}
	return h
}

func (w *World) hosts(q url.Values, u *User, search string) []HostRow {
	group, team, agent, fact, mine := q.Get("group"), q.Get("team"), q.Get("agent"), q.Get("context"), q.Get("mine") == "yes"
	source, kind, newest := q.Get("source"), q.Get("asset"), q.Get("versions") == "newest"
	unreported, ends, product := q.Get("unreported") == "yes", q.Get("support"), q.Get("product")
	scan := q.Get("scan")
	restart, system, window := q.Get("restart") == "yes", q.Get("system"), q.Get("window")
	var software []bool
	if pkg := q.Get("software"); pkg != "" {
		software = w.withSoftware(pkg, q.Get("version"))
	}
	rows, by := []HostRow{}, columnsIn(q)
	for _, s := range w.Sum.Hosts {
		if software != nil && !software[s.N] {
			continue
		}
		if unreported && w.lostOn[s.N] == 0 || ends+product != "" && !w.hasSupport(s.N, ends, product) {
			continue
		}
		if system != "" && w.onSystem()[s.N] != system || window != "" && w.facts[s.N].Window != window {
			continue
		}
		if restart && w.restart()[s.N] == 0 {
			continue
		}
		h, own := &w.Inv.Hosts[s.N], w.teams[s.N]
		if source != "" && h.SeenBy()&w.Inv.Bit(source) == 0 || kind != "" && kindOf(h) != kind || newest && h.Again() {
			continue
		}
		if group != "" && h.Group != group || team == "none" && own != "" || team != "" && team != "none" && own != team ||
			mine && (own == "" || !slices.Contains(u.Groups, own)) || !contains(search, h.Name, h.OS, h.Group) {
			continue
		}
		if scan != "" && w.scanOf(s.N) != scan {
			continue
		}
		switch agent {
		case "":
		case "nodata", "no-data":
			if s.Total > 0 || h.HadFindings {
				continue
			}
		case "system-unchecked":
			if w.holes()[s.N] == "" {
				continue
			}
		case "list-incomplete":
			if !w.Inv.ListInPart(h) {
				continue
			}
		case "findings-old":
			if w.Inv.ReportedOld(h).N == 0 {
				continue
			}
		case "not-judged":
			if w.Inv.NotJudged(h).N == 0 {
				continue
			}
		case "kernel-gap":
			if !h.KernelGap() {
				continue
			}
		case "stale":
			if w.outOfDate(h) == nil {
				continue
			}
		default:
			if h.Agent == nil || triage.Word(h.Agent.Status) != triage.Word(agent) {
				continue
			}
		}
		if f := w.facts[s.N]; fact == "critical" && !f.Critical || fact == "exposed" && !f.Exposed || fact == "control" && f.Control == "" || fact == "window" && f.Window == "" {
			continue
		}
		rows = append(rows, w.hostRow(s))
	}
	rows = columns.Narrow(rows, by, hostSays)
	dir := direction(q)
	order := func(first func(a, b *HostRow) int) {
		slices.SortStableFunc(rows, func(a, b HostRow) int { return cmp.Or(dir*first(&a, &b), triage.CompareText(a.Name, b.Name)) })
	}
	text := func(get func(*HostRow) string) {
		order(func(a, b *HostRow) int { return triage.CompareNumeric(get(a), get(b)) })
	}
	number := func(get func(*HostRow) int) { order(func(a, b *HostRow) int { return get(a) - get(b) }) }
	switch q.Get("sort") {
	case "name":
		text(func(h *HostRow) string { return h.Name })
	case "group":
		text(func(h *HostRow) string { return h.Group })
	case "os":
		text(func(h *HostRow) string { return h.OS })
	case "kind":
		text(func(h *HostRow) string { return kindOf(&h.Host) })
	case "reported":
		text(func(h *HostRow) string { return value(h.Reported) })
	case "team":
		text(func(h *HostRow) string { return value(h.Team) })
	case "agent":
		text(func(h *HostRow) string { return string(value(h.Agent).Status) })
	case "seen":
		text(func(h *HostRow) string { return value(h.Agent).LastSeen })
	case "total":
		number(func(h *HostRow) int { return h.Total })
	case "critical":
		number(func(h *HostRow) int { return h.Critical })
	case "pending":
		number(func(h *HostRow) int { return h.Pending })
	case "unreported":
		number(func(h *HostRow) int { return h.Lost })
	case "overdue":
		number(func(h *HostRow) int { return h.Overdue })
	case "scanner":
		text(func(h *HostRow) string { return strings.Join(h.Scanners, ", ") })
	case "restart":
		number(func(h *HostRow) int { return h.Restart })
	}
	return rows
}

// Package is one row of the package list: what is in it. A finding in several packages counts for each of them.
type Package struct {
	Pkg      string  `json:"pkg"`
	CVEs     int     `json:"cves"`
	Hosts    int     `json:"hosts"`
	Findings int     `json:"findings"`
	Pending  int     `json:"pending"`
	Critical int     `json:"critical"`
	Overdue  int     `json:"overdue"`
	KEV      int     `json:"kev"`
	Top      int     `json:"top"`
	Due      *string `json:"due"`
	// Per operating system family, the highest version that fixes one of the CVEs. It closes all with a known fix.
	FixVersions map[string]string `json:"fixVersions"`
	Fixed       int               `json:"fixed"`
	NoFix       int               `json:"noFix"`
	Scanners    []string          `json:"scanners"`
	Kinds       map[string]int    `json:"kinds"` // the hosts, images and apps behind Hosts
	// Some findings are listed under it. The others of an update, such as kernel-core beside kernel, only repeat them.
	listed bool
	// What the update takes care of, without the CVEs that have no known fix.
	Fixes struct {
		Pending  int `json:"pending"`
		Critical int `json:"critical"`
		Overdue  int `json:"overdue"`
		// Of the pending ones, those whose CVE is known to be exploited.
		Exploited int `json:"exploited"`
	} `json:"fixes"`
}

// byRisk puts the update first that the patch plan would take first, as far as one package alone can tell.
func byRisk(a, b *Package) int {
	x, y := &a.Fixes, &b.Fixes
	return cmp.Or(y.Exploited-x.Exploited, y.Critical-x.Critical, y.Overdue-x.Overdue, y.Pending-x.Pending, triage.CompareText(a.Pkg, b.Pkg))
}

// under is a row of the summary on the list of one package.
type under struct{ row, pkg int }

// byPackage returns the rows with each package that they are in, those of one package after the other. So one mark
// for each host is enough, and not one for each host and package.
func (w *World) byPackage() (order []under, names []string) {
	number := map[string]int{}
	order = make([]under, 0, len(w.Sum.Rows))
	for i, r := range w.Sum.Rows {
		add := func(pkg string) {
			n, ok := number[pkg]
			if !ok {
				n = len(names)
				number[pkg], names = n, append(names, pkg)
			}
			order = append(order, under{i, n})
		}
		if own := w.apart()[r.CVE]; own != nil {
			for _, pkg := range own.all {
				add(pkg)
			}
		} else {
			add(w.Inv.CVEs[r.CVE].Pkg)
		}
	}
	slices.SortStableFunc(order, func(a, b under) int { return cmp.Compare(a.pkg, b.pkg) })
	return
}

// part is what a list of packages can be about: what one scanner reports, one kind of assets, or only the newest version of
// each image. The empty one is everything.
type part struct {
	scanner uint8
	kind    string
	newest  bool
}

// packed returns the packages of a part. They are kept, because every page and order of the list needs all of them.
func (w *World) packed(at part) []*Package {
	if at == (part{}) {
		return w.packs()
	}
	made, _ := w.parts.LoadOrStore(at, sync.OnceValue(func() []*Package {
		f := &filter{w: w, bits: at.scanner, asset: at.kind, newest: at.newest, host: -1, today: w.today()}
		if at.scanner != 0 {
			f.source = w.Inv.Names(at.scanner)[0]
		}
		return w.packages(f, &at)
	}))
	return made.(func() []*Package)()
}

// packages lists them all, or with a filter only those with findings that pass, with the figures of these. The filter can be
// that of a part, whose repairs are kept.
func (w *World) packages(f *filter, of *part) []*Package {
	type gathering struct {
		*Package
		due, first int // the first row
		by         uint8
	}
	own := &filter{w: w, host: -1, today: w.today()} // for a CVE that is not in the same package everywhere
	if f != nil {
		*own = *f
		own.pkg = ""
	}
	type version struct{ family, text string }
	compared := map[version]bool{} // of the package
	var repairs map[string]map[string]string
	if of != nil {
		if known, ok := w.repairs.Load(*of); ok { // no decision changes them
			repairs = known.(map[string]map[string]string)
		}
	}
	var all []*gathering
	last, among := -1, w.Inv.Among() // package
	left := w.left()
	var here []int                      // the findings of a row, when they are not all of a CVE
	on := make([]int, len(w.Inv.Hosts)) // the last package that was counted there, from 1
	order, names := w.byPackage()
	for _, x := range order {
		r := w.Sum.Rows[x.row]
		c, apart := &w.Inv.CVEs[r.CVE], w.apart()[r.CVE] != nil
		pass := f
		here = here[:0]
		var fixed triage.Row
		if apart { // all of it in one pass
			pass = own
			clearRow(&r)
			clearRow(&fixed)
			w.apart()[r.CVE].in(names[x.pkg], func(p int) {
				y, ok := own.passes(r.CVE, p, r.Exploited)
				if !ok || own.in != nil && !own.in[y.host] {
					return
				}
				here = append(here, p)
				w.count(&r, p, y)
				if left[p].fixable() {
					w.count(&fixed, p, y)
				}
			})
			if r.Total == 0 {
				continue
			}
		} else if pass != nil {
			if r = pass.recount(r); r.Total == 0 {
				continue
			}
		}
		if last != x.pkg {
			last = x.pkg
			clear(compared)
			all = append(all, &gathering{Package: &Package{Pkg: names[x.pkg], FixVersions: map[string]string{}, Kinds: map[string]int{}}, due: triage.Never, first: x.row})
		}
		p := all[len(all)-1]
		if x := w.apart()[r.CVE]; !p.listed {
			p.listed = x == nil || x.listed(p.Pkg)
		}
		look := func(at int) {
			n := w.Inv.On[at]
			if !apart && pass != nil && (!pass.from(r.CVE, at) || pass.in != nil && !pass.in[n]) {
				return
			}
			p.by |= w.Inv.Of(at)
			if !apart && pass != nil {
				here = append(here, at)
			}
			if on[n] != len(all) {
				on[n] = len(all)
				p.Hosts++
				p.Kinds[kindOf(&w.Inv.Hosts[n])]++
			}
		}
		if apart {
			for _, at := range here {
				look(at)
			}
		} else {
			for at := int(w.Inv.First[r.CVE]); at < int(w.Inv.First[r.CVE+1]); at++ {
				look(at)
			}
		}
		if !apart {
			fixed = w.fixed(r, pass)
		}
		if fixed.Total > 0 {
			p.Fixed++
			p.Fixes.Pending += fixed.Pending
			p.Fixes.Critical += fixed.Critical
			p.Fixes.Overdue += fixed.Overdue
			if r.Exploited {
				p.Fixes.Exploited += fixed.Pending
			}
		} else {
			p.NoFix++
		}
		known := c.Fixes
		if repairs != nil {
			known = nil
		} else if pass != nil { // only the versions for their systems count
			known = among.Fixes(r.CVE, p.Pkg, slices.Values(here))
		}
		for family, f := range known {
			if f == nil || !f.Exact || compared[version{family, f.Version}] {
				continue
			}
			compared[version{family, f.Version}] = true
			if p.FixVersions[family] == "" || triage.OrderOf(family).Rank(f.Version, p.FixVersions[family]) > 0 {
				p.FixVersions[family] = f.Version
			}
		}
		p.CVEs++
		p.Findings += r.Total
		p.Pending += r.Pending
		p.Critical += r.Critical
		p.Overdue += r.Overdue
		if r.Exploited {
			p.KEV++
		}
		p.Top, p.due = max(p.Top, r.Top), min(p.due, r.Due)
	}
	slices.SortStableFunc(all, func(a, b *gathering) int { return cmp.Compare(a.first, b.first) })
	out := make([]*Package, 0, len(all))
	for _, p := range all {
		if out = append(out, p.Package); repairs != nil {
			p.FixVersions = repairs[p.Pkg]
		}
		p.Due, p.Scanners = dueDay(p.due), w.Inv.Names(p.by)
	}
	if of != nil && repairs == nil {
		repairs = make(map[string]map[string]string, len(out))
		for _, p := range out {
			repairs[p.Pkg] = p.FixVersions
		}
		w.repairs.Store(*of, repairs)
	}
	return out
}

func (w *World) packageList(q url.Values, search string) []*Package {
	rows, at := []*Package{}, part{w.Inv.Bit(q.Get("source")), q.Get("asset"), q.Get("versions") == "newest"}
	var all []*Package
	// Nothing comes from a scanner that nobody knows, or is of an unknown kind. An address can say anything, and what is
	// packed is kept.
	if (at.scanner != 0 || q.Get("source") == "") && (at.kind == "" || slices.Contains(assetKinds, at.kind)) {
		all = w.packed(at)
	}
	for _, p := range all {
		if contains(search, p.Pkg) {
			rows = append(rows, p)
		}
	}
	rows = columns.Narrow(rows, columnsIn(q), packageSays)
	key, dir := cmp.Or(q.Get("sort"), "overdue"), direction(q)
	figure := func(p *Package) int {
		switch key {
		case "overdue":
			return p.Overdue
		case "pending":
			return p.Pending
		case "critical":
			return p.Critical
		case "hosts":
			return p.Hosts
		case "cves":
			return p.CVEs
		case "kev":
			return p.KEV
		case "severity":
			return p.Top
		}
		return 0
	}
	words := func(p *Package) (string, bool) {
		switch key {
		case "scanner":
			return strings.Join(p.Scanners, ", "), true
		case "due":
			return value(p.Due), true
		case "version": // of several systems, the first one by name; what has none comes last
			for _, os := range slices.Sorted(maps.Keys(p.FixVersions)) {
				return p.FixVersions[os], true
			}
			return "", true
		}
		return "", false
	}
	slices.SortStableFunc(rows, func(a, b *Package) int {
		if key == "pkg" {
			return dir * triage.CompareText(a.Pkg, b.Pkg)
		}
		if x, ok := words(a); ok {
			y, _ := words(b)
			if x == "" || y == "" {
				return cmp.Or(btoi(x == "")-btoi(y == ""), triage.CompareText(a.Pkg, b.Pkg))
			}
			return cmp.Or(dir*triage.CompareNumeric(x, y), b.Pending-a.Pending, triage.CompareText(a.Pkg, b.Pkg))
		}
		return cmp.Or(dir*(figure(a)-figure(b)), b.Pending-a.Pending, triage.CompareText(a.Pkg, b.Pkg))
	})
	return rows
}

// Decision is an entry of the history as the pages show it.
type Decision struct {
	triage.Event
	Hosts       []string  `json:"hosts,omitempty"` // never sent: a decision can cover thousands
	Label       string    `json:"label,omitempty"`
	HostNames   []string  `json:"hostNames,omitzero"`
	Active      bool      `json:"active"`
	Approval    *Approval `json:"approval,omitempty"`
	Waiting     bool      `json:"waiting"`
	EditWaiting bool      `json:"editWaiting"`
	KEV         bool      `json:"kev" about:"Its CVE is known to be exploited."`
	Pkg         string    `json:"pkg,omitempty" about:"The package that its CVE is listed under."`
	Covered     *int      `json:"covered"`
	Reach
	Overdue     *int   `json:"overdue"`
	Unconfirmed *int   `json:"unconfirmed"`
	Empty       *Empty `json:"empty,omitempty" about:"Why it covers nothing now, when it is in force and does not."`
	// A marked fix that the scanner confirmed: it stopped reporting the finding on every host that the decision names.
	Confirmed bool    `json:"confirmed"`
	Due       *string `json:"due"`
	// For decisions that wait for approval.
	Own        bool   `json:"own,omitempty"`
	MayApprove bool   `json:"mayApprove,omitempty"`
	Before     *terms `json:"before,omitempty"`
	Outdated   bool   `json:"outdated,omitempty"`

	Many *SetFigures `json:"many,omitempty" about:"Only for one decision about many findings: it has no CVE, value says what was chosen, and its id is that of a decision set."`
}

type terms struct {
	State   triage.State `json:"state"`
	Expires string       `json:"expires"`
}

func (w *World) hostName(id string) string {
	if n := w.Inv.Host(id); n >= 0 {
		return w.Inv.Hosts[n].Name
	}
	return id
}

// public leaves out the hosts of a decision and names what it applies to instead.
func (w *World) public(e *triage.Event) (label string, names []string) {
	switch e.Scope {
	case "host":
		label = w.hostName(e.Value)
	case "image":
		label = e.Value + ", any version"
	case "selection":
		names = []string{}
		for _, id := range e.Hosts[:min(100, len(e.Hosts))] {
			names = append(names, w.hostName(id))
		}
	}
	return
}

func (w *World) decision(e *triage.Event, active bool) Decision {
	d := Decision{Event: *e, Active: active}
	d.Label, d.HostNames = w.public(e)
	_, d.KEV = w.Exploited[e.CVE]
	if i := w.Inv.CVE(e.CVE); i >= 0 {
		d.Pkg = w.Inv.CVEs[i].Pkg
	}
	for _, x := range w.Sum.Waiting {
		d.Waiting = d.Waiting || x.ID == e.ID
		d.EditWaiting = d.EditWaiting || active && x.Replaces == e.ID
	}
	if active || d.Waiting {
		d.Reach = w.reach(e, active)
	}
	if active {
		s := w.Sum.ByEvent[e.ID]
		if s == nil {
			s = &triage.EventSum{Due: triage.Never}
		}
		d.Covered, d.Overdue, d.Unconfirmed, d.Due = &s.Covered, &s.Overdue, &s.Unconfirmed, dueDay(s.Due)
		d.Confirmed = e.State == "Fixed" && !e.Future && s.Covered == 0 && s.Unconfirmed == 0 && !w.gap[e.ID] && w.gone(e)
	}
	return d
}

// gone tells whether the finding of a decision is not reported any more on any host that the decision names. A fix that
// covers nothing is not enough for that: another decision can count instead, or the finding is rated higher since. A host
// that is not there any more was not confirmed by anybody, and a decision that names no host has nothing to confirm.
func (w *World) gone(e *triage.Event) bool {
	i := w.Inv.CVE(e.CVE)
	for _, id := range e.Hosts {
		if n := w.Inv.Host(id); n < 0 || i >= 0 && w.Inv.Finding(i, n) >= 0 {
			return false
		}
	}
	return len(e.Hosts) > 0
}

// aboutHost tells whether a decision is about a host that is searched for by its name. A part of the name finds what was
// decided for this host or for chosen hosts. The whole name also finds what holds there because of a group, a system or a
// rule: with a part, every such decision would be on the list.
func (w *World) aboutHost(search string) func(*triage.Event) bool {
	named, whole := map[string]bool{}, []int{}
	for n := range w.Inv.Hosts {
		h := &w.Inv.Hosts[n]
		if name := strings.ToLower(h.Name); search != "" && strings.Contains(name, search) {
			named[h.ID] = true
			if name == search {
				whole = append(whole, n)
			}
		}
	}
	return func(e *triage.Event) bool {
		if len(named) == 0 {
			return false
		}
		if e.Scope == "host" || e.Scope == "selection" {
			return named[e.Value] || slices.ContainsFunc(e.Hosts, func(id string) bool { return named[id] })
		}
		return slices.ContainsFunc(whole, func(n int) bool {
			if h := &w.Inv.Hosts[n]; !e.Future {
				return slices.Contains(e.Hosts, h.ID)
			} else if i := w.Inv.CVE(e.CVE); i < 0 || !triage.Matches(h, e.Scope, e.Value) {
				return false
			} else {
				p := w.Inv.Finding(i, n)
				return p >= 0 && int(w.Inv.Code[p]>>7) <= slices.Index(triage.Levels, e.MaxSeverity) && (e.Halves() || !w.Inv.Half(p))
			}
		})
	}
}

func (w *World) decisions(q url.Values, u *User, search string) []Decision {
	about, nothing := w.aboutHost(search), q.Get("covers") == "nothing"
	found := func(e *triage.Event) bool {
		return (!nothing || w.coversNothing(e)) && contains(search, e.CVE, e.Value, e.Owner, e.Reason, string(e.State), e.Actor, e.Name) || (!nothing || w.coversNothing(e)) && about(e)
	}
	rows := []Decision{}
	many := func(asks bool, fits func(d *Decision) bool) {
		for _, d := range w.setDecisions(search, u, asks) {
			if (!nothing || d.Active && *d.Covered == 0) && fits(&d) {
				rows = append(rows, d)
			}
		}
	}
	switch kind := q.Get("kind"); kind {
	case "mine":
		if q.Get("open") == "" { // nothing in them is open
			many(false, func(d *Decision) bool { return d.OwnerGroup != "" && slices.Contains(u.Groups, d.OwnerGroup) })
		}
		for _, e := range w.Sum.Active {
			late := value(w.Sum.ByEvent[e.ID]).Overdue > 0
			open := slices.Index(triage.States, e.State) <= triage.LastOpen
			if e.OwnerGroup == "" || !slices.Contains(u.Groups, e.OwnerGroup) || q.Get("open") == "yes" && !open || q.Get("open") == "late" && !late || !found(e) {
				continue
			}
			rows = append(rows, w.decision(e, true))
		}
		slices.SortStableFunc(rows, func(a, b Decision) int {
			due := func(d Decision) string { return cmp.Or(value(d.Due), "9999") }
			return cmp.Or(*b.Overdue-*a.Overdue, strings.Compare(due(a), due(b)), triage.CompareText(a.CVE, b.CVE))
		})
	case "expiring":
		days, _ := whole(q.Get("days"))
		limit := isoDay(w.today() + min(365, max(1, cmp.Or(days, 14))))
		var ending []*triage.Event
		for _, e := range w.Sum.Active {
			if e.Expires != "" && e.Expires <= limit && found(e) {
				ending = append(ending, e)
			}
		}
		slices.SortStableFunc(ending, func(a, b *triage.Event) int {
			return cmp.Or(strings.Compare(a.Expires, b.Expires), triage.CompareText(a.CVE, b.CVE))
		})
		for _, e := range ending {
			rows = append(rows, w.decision(e, true))
		}
		many(false, func(d *Decision) bool { return d.Expires != "" && d.Expires <= limit })
		slices.SortStableFunc(rows, func(a, b Decision) int { return strings.Compare(a.Expires, b.Expires) })
	case "waiting":
		many(true, func(d *Decision) bool { return d.MayApprove || q.Get("approve") != "yes" })
		// Oldest first.
		for _, e := range w.Sum.Waiting {
			if !found(e) {
				continue
			}
			d := w.decision(e, false)
			w.asking(&d, e, u)
			if q.Get("approve") == "yes" && (!d.MayApprove || d.Outdated) {
				continue
			}
			rows = append(rows, d)
		}
	default:
		if kind != "rules" {
			many(false, func(*Decision) bool { return true })
		}
		active := map[string]bool{}
		for _, e := range w.Sum.Active {
			active[e.ID] = true
		}
		saved := map[string]*triage.Event{}
		if q.Get("audit") == "yes" {
			for _, e := range w.Events.All() {
				saved[e.ID] = e
			}
		}
		for i := w.Events.Len() - 1; i >= 0; i-- {
			e := w.Events.At(i)
			if (q.Get("audit") == "yes" || active[e.ID] && e.Future == (kind == "rules")) && found(e) {
				d := w.decision(e, active[e.ID])
				if of := saved[cmp.Or(e.Approves, e.Revokes)]; of != nil { // it is about the hosts of the decision that it answers
					d.Scope, d.Value = of.Scope, of.Value
					d.Label, d.HostNames = w.public(of)
				}
				rows = append(rows, d)
			}
		}
	}
	w.approvals(rows)
	return orderBy(columns.Narrow(rows, columnsIn(q), decisionSays), q, decisionColumns)
}

// approvals adds who approved the decisions that needed it. The first approval counts.
func (w *World) approvals(rows []Decision) {
	by := map[string]*triage.Event{}
	for _, e := range w.Events.All() {
		if e.Approves != "" && by[e.Approves] == nil {
			by[e.Approves] = e
		}
	}
	for i := range rows {
		if e := by[rows[i].ID]; e != nil {
			rows[i].Approval = approvalOf(e, &rows[i].Event)
		}
	}
}
