package app

import (
	"cmp"
	"crypto/sha256"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/rzvn01/flawforge/internal/columns"
	"github.com/rzvn01/flawforge/internal/triage"
)

// List is one page of rows and the figures that go with it.
type List struct {
	Total int `json:"total"`
	// With a filter on: findings by state and severity under every filter except the state and severity themselves.
	Scope *[9][5]int `json:"scope,omitempty"`
	Risk  *Risk      `json:"risk,omitempty"`
	// The hosts of the listed CVEs added up.
	Findings *int  `json:"findings,omitempty"`
	Items    []any `json:"items"`
}

// Risk holds the number behind each switch. It follows every filter except the switch itself.
type Risk struct {
	Overdue int `json:"overdue"`
	KEV     int `json:"kev"`
	Mine    int `json:"mine"`
	// Findings that an update removes, and those that none does, by the reason that a scanner gives.
	Fixable int            `json:"fixable"`
	NoFix   map[string]int `json:"noFix"`
	Taken   int            `json:"taken" about:"Findings that the person who asks has taken."`
	// Behind the filters unconfirmed and unreported, and behind why=only-while-signed-in.
	Unconfirmed int `json:"unconfirmed" about:"Findings that were marked as fixed and that a scanner still reports."`
	Unreported  int `json:"unreported" about:"Findings that nobody reports any more and that are not proven to be fixed."`
	Unlisted    int `json:"unlisted" about:"Those of them whose program is not in the list of its host any more."`
}

// whole reads the number at the start of a text, as a browser does. ok is false when there is none.
func whole(text string) (n int, ok bool) {
	text = strings.TrimSpace(text)
	end := 0
	for end < len(text) && (text[end] >= '0' && text[end] <= '9' || end == 0 && (text[end] == '-' || text[end] == '+')) {
		end++
	}
	n, err := strconv.Atoi(text[:end])
	return n, err == nil
}

func pageSize(q url.Values) int {
	if n, ok := whole(q.Get("limit")); ok {
		return min(500, max(1, n))
	}
	return 25
}

func pageOf[T any](rows []T, q url.Values, all bool) []T {
	if all {
		return rows
	}
	from, _ := whole(q.Get("offset"))
	from = min(max(0, from), len(rows))
	return rows[from:min(len(rows), from+pageSize(q))]
}

func boxed[T any](rows []T) []any {
	out := make([]any, len(rows))
	for i, r := range rows {
		out[i] = r
	}
	return out
}

func contains(q string, texts ...string) bool {
	for _, t := range texts {
		if strings.Contains(strings.ToLower(t), q) {
			return true
		}
	}
	return false
}

func direction(q url.Values) int {
	if q.Get("direction") == "asc" {
		return 1
	}
	return -1
}

// List answers one list of the pages. With all, it returns every row, for exports.
func (w *World) List(q url.Values, u *User, all bool) (*List, error) {
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))
	switch q.Get("kind") {
	case "assets":
		rows := w.hosts(q, u, search)
		return &List{Total: len(rows), Items: boxed(pageOf(rows, q, all))}, nil
	case "packages":
		rows := w.packageList(q, search)
		return &List{Total: len(rows), Items: boxed(pageOf(rows, q, all))}, nil
	case "mine", "expiring", "waiting", "events", "rules":
		rows := w.decisions(q, u, search)
		page := pageOf(rows, q, all)
		for i := range page {
			page[i].Empty = w.empty(&page[i].Event)
		}
		return &List{Total: len(rows), Items: boxed(page)}, nil
	}
	return w.vulnerabilities(q, u, search, all, false)
}

// filter is what a list of vulnerabilities is narrowed to.
type filter struct {
	w                                       *World
	search, group, pkg, team                string
	source, asset                           string // a scanner, a kind
	bits                                    uint8  // of the scanner
	host                                    int    // -1 for all
	levels                                  uint8  // one bit for each, 0 for all
	states                                  uint16 // the same
	lost                                    string // "yes", or why it is not fixed: only what nobody reports any more
	exploited, overdue, unconfirmed, isMine bool
	any                                     bool            // one of exploited, overdue and isMine is enough
	apart                                   bool            // the figures of these three are each for itself
	base                                    map[string]bool // teams without isMine
	fixes                                   fixFilter
	teams, mine                             map[string]bool // teams is nil for all
	step                                    string          // what only is about
	today                                   int
	marked                                  int                                        // CVE + 1 that marks is about
	marks                                   []uint32                                   // per host: CVE + 1 when its fix is not confirmed
	critical                                bool                                       // only business-critical hosts
	exposed                                 bool                                       // only those reachable from the internet
	newest                                  bool                                       // see triage.Host.Again
	window                                  string                                     // only hosts with this maintenance window
	system                                  string                                     // only hosts with this system, see systemID
	in                                      []bool                                     // only these hosts, or nil
	only                                    []uint64                                   // a bit for each finding of a step of the plan, or nil
	packages                                func(cve int) ([]triage.HostPackage, bool) // of the one host
	fitsOf                                  labelsOf                                   // see fits
	fitting                                 []bool
	heldBy, me                              string // who has taken it, and who asks
	holding                                 *holding
	among                                   *triage.Among
	table                                   bool         // for a file, which has fewer columns than the page has facts
	columns                                 string       // the filters in the headings
	inColumns                               map[int]bool // the CVEs that they let through, or nil for all
}

func (w *World) newFilter(q url.Values, u *User, search string) (*filter, error) {
	on := func(key string) bool { return q.Get(key) == "yes" }
	f := &filter{w: w, heldBy: q.Get("taken"), me: u.Actor, holding: w.holders(), search: search, group: q.Get("group"), pkg: q.Get("pkg"), team: q.Get("team"), source: q.Get("source"), bits: w.Inv.Bit(q.Get("source")), asset: q.Get("asset"), host: -1,
		levels: triage.LevelBits(q.Get("severity")), states: triage.StateBits(q.Get("state")),
		exploited: on("kev"), overdue: on("overdue"), fixes: fixFilterOf(q.Get("fix")), unconfirmed: on("unconfirmed"), isMine: on("mine"), mine: map[string]bool{}, today: w.today()}
	if id := q.Get("host"); id != "" {
		if f.host = w.Inv.Host(id); f.host < 0 {
			return nil, fail(http.StatusBadRequest, "Unknown host")
		}
	}
	for _, g := range u.Groups {
		f.mine[g] = true
	}
	set := 0
	for _, on := range []bool{f.exploited, f.overdue, f.isMine} {
		if on {
			set++
		}
	}
	f.any = q.Get("match") == "any" && set > 1
	f.apart = q.Get("match") == "any" && set > 0
	// The user's own teams, one team, or the hosts without one. Both together: that team, if it is one of their own.
	switch {
	case f.team == "none":
		f.base = map[string]bool{"": true}
	case f.team != "":
		f.base = map[string]bool{f.team: true}
	}
	if f.teams = f.base; f.isMine && !f.any {
		f.teams = map[string]bool{}
		for g := range f.mine {
			if f.team == "" || g == f.team {
				f.teams[g] = true
			}
		}
	}
	f.columns = q.Get("columns")
	f.exposed, f.lost, f.critical, f.window, f.system, f.newest = on("exposed"), cmp.Or(q.Get("why"), q.Get("unreported")), on("critical"), q.Get("window"), q.Get("system"), q.Get("versions") == "newest"
	var err error
	if f.only, err = w.planned(q); f.only != nil {
		f.step = strings.Join([]string{q.Get("update"), q.Get("unfixed"), q.Get("take"), q.Get("first"), q.Get("of"), q.Get("find"), q.Get("risk")}, "\x01")
	}
	return f, err
}

// risky tells whether the filters on risk let a finding through: those that are set, or one of them.
func (f *filter) risky(exploited, late bool, team string) bool {
	if f.any {
		return f.exploited && exploited || f.overdue && late || f.isMine && team != "" && f.mine[team]
	}
	return (!f.exploited || exploited) && (!f.overdue || late)
}

func (f *filter) hasState(state int) bool { return f.states == 0 || f.states&(1<<state) != 0 }
func (f *filter) hasLevel(level int) bool { return f.levels == 0 || f.levels&(1<<level) != 0 }

// cve tells whether a CVE can be on the list at all.
func (f *filter) cve(i int) bool {
	c := &f.w.Inv.CVEs[i]
	apart := f.w.apart()[i]
	if f.host >= 0 {
		if from, to := f.span(i); from == to {
			return false
		}
	} else if apart == nil {
		if f.search != "" && !contains(f.search, c.ID, c.Pkg) || f.pkg != "" && c.Pkg != f.pkg {
			return false
		}
	} else if f.search != "" && !contains(f.search, append(slices.Clone(apart.all), c.ID)...) || f.pkg != "" && apart.has(f.pkg) == nil {
		return false
	}
	return (!f.unconfirmed || f.w.Sum.Unconfirmed[i] != nil) && (f.lost == "" || f.w.Inv.HasLost(i))
}

// place tells whether the filters on hosts let a host through. Teams are checked apart.
func (f *filter) place(cve, host int) bool {
	return (f.host < 0 || host == f.host) && (f.group == "" || f.w.Inv.Hosts[host].Group == f.group) &&
		(f.in == nil || f.in[host]) && (!f.critical || f.w.facts[host].Critical) && (!f.exposed || f.w.facts[host].Exposed) && (!f.newest || !f.w.Inv.Hosts[host].Again()) && (f.window == "" || f.w.facts[host].Window == f.window) && (f.system == "" || f.w.onSystem()[host] == f.system) &&
		(!f.unconfirmed || f.isUnconfirmed(cve, host))
}

// from tells whether every filter lets a finding through that is not about its host or what is decided about it.
func (f *filter) from(cve, p int) bool { return f.reported(p) && f.found(cve, p) }

// reported tells whether the filters on what nobody reports any more let a finding through.
func (f *filter) reported(p int) bool { return f.lost == "" || f.isLost(p) }

// found tells whether the filters on scanners, kinds, packages and steps of the plan let a finding through.
func (f *filter) found(cve, p int) bool {
	return (f.only == nil || f.only[p/64]&(1<<(p%64)) != 0) && f.named(cve, p) && (f.source == "" || f.w.Inv.Of(p)&f.bits != 0) && (f.asset == "" || kindOf(&f.w.Inv.Hosts[f.w.Inv.On[p]]) == f.asset)
}

func (f *filter) isLost(p int) bool {
	l := f.w.Inv.Lost(p)
	return l != nil && (f.lost == "yes" || f.lost == l.Reason())
}

func (f *filter) isUnconfirmed(cve, host int) bool {
	if f.marks == nil {
		f.marks = make([]uint32, len(f.w.Inv.Hosts))
	}
	if f.marked != cve+1 {
		f.marked = cve + 1
		for _, n := range f.w.Sum.Unconfirmed[cve] {
			f.marks[n] = uint32(cve + 1)
		}
	}
	return f.marks[host] == uint32(cve+1)
}

// span is the range of positions to look at: one finding when the list is about one host.
func (f *filter) span(cve int) (from, to int) {
	if f.host >= 0 {
		p := f.w.Inv.Finding(cve, f.host)
		if p < 0 {
			return 0, 0
		}
		return p, p + 1
	}
	return int(f.w.Inv.First[cve]), int(f.w.Inv.First[cve+1])
}

// each calls do for the findings of a CVE that pass every filter.
func (f *filter) each(cve int, do func(p int, x finding)) {
	_, exploited := f.w.Exploited[f.w.Inv.CVEs[cve].ID]
	from, to := f.span(cve)
	look := func(p int) {
		if x, ok := f.passes(cve, p, exploited); ok {
			do(p, x)
		}
	}
	if x := f.w.apart()[cve]; x != nil && f.pkg != "" && f.host < 0 {
		// Only those of the package. A CVE can have thousands of packages, and each of them is asked for.
		x.in(f.pkg, look)
		return
	}
	for p := from; p < to; p++ {
		look(p)
	}
}

type figures struct {
	scope [9][5]int
	risk  Risk
}

// count adds up the findings for the numbers next to the filters. The answers are kept: they are asked for with every
// page of a list, and all findings have to be looked at.
func (f *filter) count() *figures {
	own := make([]string, 0, len(f.mine))
	for g := range f.mine {
		own = append(own, g)
	}
	slices.Sort(own)
	// What is searched for can be long, and the answers are kept.
	held := ""
	if f.heldBy != "" {
		held = strings.Join([]string{f.heldBy, f.me, f.holding.of.Mark}, "\x01")
	}
	key := sha256.Sum256([]byte(strings.Join(append([]string{held, strconv.Itoa(f.today), f.search, strconv.Itoa(f.host), f.group, f.pkg, f.team, strconv.Itoa(int(f.states)), f.source, f.asset, strconv.Itoa(int(f.levels)),
		strconv.FormatBool(f.exploited), strconv.FormatBool(f.overdue), strconv.Itoa(int(f.fixes)), strconv.FormatBool(f.unconfirmed), strconv.FormatBool(f.isMine), strconv.FormatBool(f.any), strconv.FormatBool(f.apart), strconv.FormatBool(f.critical), strconv.FormatBool(f.exposed), strconv.FormatBool(f.newest), f.window, f.system, f.lost, f.step, f.columns}, own...), "\x00")))
	if known, ok := f.w.counted.Load(key); ok {
		return known.(*figures)
	}
	n, left, reasons := &figures{}, f.w.left(), make([]int, len(triage.NoFixes)+1)
	for i := range f.w.Inv.CVEs {
		if !f.cve(i) || f.inColumns != nil && !f.inColumns[i] {
			continue
		}
		_, exploited := f.w.Exploited[f.w.Inv.CVEs[i].ID]
		hit, lost, doubted := false, f.w.Inv.HasLost(i), f.w.Sum.Unconfirmed[i] != nil
		from, to := f.span(i)
		for p := from; p < to; p++ {
			host := int(f.w.Inv.On[p])
			team := f.w.teams[host]
			inTeams, own := f.teams == nil || f.teams[team], team != "" && f.mine[team]
			base := inTeams
			if f.apart {
				base = f.base == nil || f.base[team]
			}
			var loss *triage.Loss
			if lost {
				loss = f.w.Inv.Lost(p)
			}
			// The filter can ask for another reason, and the figure of this one does not follow it.
			reported, unlisted := f.reported(p), loss != nil && loss.Reason() == triage.WhySignedIn
			if !base && !own || !reported && !unlisted || !f.found(i, p) || !f.place(i, host) || !f.held(i, host) {
				continue
			}
			x := f.w.finding(i, p, f.today, exploited)
			picked := f.hasState(x.state) && f.hasLevel(x.level)
			listed := f.risky(exploited, x.late, team)
			fits, shown := f.fixes.has(left[p]), inTeams && picked && listed
			if unlisted && shown && fits {
				n.risk.Unlisted++
			}
			if !reported {
				continue
			}
			if shown {
				reasons[left[p]]++
			}
			if !fits {
				continue
			}
			if shown && loss != nil {
				n.risk.Unreported++
			}
			if shown && doubted && f.isUnconfirmed(i, host) {
				n.risk.Unconfirmed++
			}
			if own && picked && (listed || f.apart) {
				n.risk.Mine++
			}
			if !base {
				continue
			}
			if inTeams && listed {
				n.scope[x.state][x.level]++
			}
			if x.late && picked && (f.apart || !f.exploited || exploited) {
				n.risk.Overdue++
			}
			hit = hit || exploited && picked && (f.apart || !f.overdue || x.late)
		}
		if hit {
			n.risk.KEV++
		}
	}
	n.risk.Fixable, n.risk.NoFix = reasons[0], byReason(reasons[1:])
	// Every text that is searched for has an answer of its own, so there is a limit.
	if f.w.asked.Add(1) > 200 {
		f.w.counted.Clear()
		f.w.asked.Store(1)
	}
	f.w.counted.Store(key, n)
	return n
}

// Vulnerability is one row of the list.
type Vulnerability struct {
	ID                string                 `json:"id"`
	Pkg               string                 `json:"pkg"`
	Multiple          bool                   `json:"multiple,omitempty"`
	Top               int                    `json:"top"`
	PendingTop        int                    `json:"pendingTop"`
	Total             int                    `json:"total"`
	Pending           int                    `json:"pending"`
	Critical          int                    `json:"critical"`
	Mask              int                    `json:"mask"`
	StatusMask        int                    `json:"statusMask"`
	Overdue           int                    `json:"overdue"`
	Due               *string                `json:"due"`
	PendingDue        *int                   `json:"pendingDue"`
	PendingOverdue    int                    `json:"pendingOverdue"`
	ImportantCritical int                    `json:"importantCritical"`
	KEV               bool                   `json:"kev"`
	EPSS              *EPSS                  `json:"epss"`
	Fixes             map[string]*triage.Fix `json:"fixes"`
	Evaluating        int                    `json:"evaluating"`
	AllHosts          int                    `json:"allHosts,omitempty"`
	Counts            *[5]int                `json:"counts,omitempty"`
	Scanners          []string               `json:"scanners,omitempty"` // in lists: of the findings that are counted
	NoFix             int                    `json:"noFix,omitempty"`    // in lists: on how many hosts no update removes it
	NoFixWhy          string                 `json:"noFixWhy,omitempty"` // the reason, one of triage.NoFixes
	Kinds             map[string]int         `json:"kinds,omitempty"`    // how many hosts, images and apps
	Taken             *HeldBy                `json:"taken,omitempty"`
	Rated             triage.Level           `json:"rated,omitempty"` // the highest rating of one's own on an open finding, where it is above the scanner
}

func (w *World) row(r triage.Row) Vulnerability {
	c := &w.Inv.CVEs[r.CVE]
	v := Vulnerability{ID: c.ID, Pkg: c.Pkg, Top: r.Top, PendingTop: r.PendingTop, Total: r.Total, Pending: r.Pending, Critical: r.Critical, Mask: r.Mask, StatusMask: r.StatusMask,
		Overdue: r.Overdue, Due: dueDay(r.Due), PendingOverdue: r.PendingOverdue, ImportantCritical: r.ImportantCritical, KEV: r.Exploited, Fixes: c.Fixes, Evaluating: c.Evaluating}
	if v.Fixes == nil {
		v.Fixes = map[string]*triage.Fix{}
	}
	if r.PendingDue != triage.Never {
		v.PendingDue = &r.PendingDue
	}
	if p, ok := w.Chance[c.ID]; ok {
		v.EPSS = p.unpack()
	}
	v.AllHosts = int(w.Inv.First[r.CVE+1] - w.Inv.First[r.CVE])
	v.Rated = w.highestOwn(r.CVE)
	return v
}

func (w *World) vulnerabilities(q url.Values, u *User, search string, all, table bool) (*List, error) {
	f, err := w.newFilter(q, u, search)
	if err != nil {
		return nil, err
	}
	f.table = table
	rows := w.rowsFor(f, q)
	out := &List{Total: len(rows), Findings: new(int), Items: []any{}}
	for _, r := range rows {
		*out.Findings += r.Total
	}
	if !all {
		if err := f.fitColumns(q, u); err != nil {
			return nil, err
		}
		n := f.count()
		risk := n.risk // the rest is kept for others
		risk.Taken = f.countMine()
		out.Risk = &risk
		if search != "" || f.exploited || f.pkg != "" || f.host >= 0 || f.group != "" || f.teams != nil || f.overdue || f.fixes != 0 || f.unconfirmed || f.narrow() || f.columns != "" {
			out.Scope = &n.scope
		}
	}
	return w.pageOfRows(f, q, rows, all, out), nil
}

// narrow tells whether the list is only about a part of the hosts or findings.
func (f *filter) narrow() bool {
	return f.source+f.asset+f.window+f.system+f.lost+f.heldBy != "" || f.critical || f.exposed || f.newest || f.any || f.only != nil
}

// facets are the filters that have a figure of their own beside each choice.
var facets = []string{"state", "severity", "kev", "overdue", "mine", "match", "fix", "unconfirmed", "unreported", "why", "taken"}

// fitColumns works out which CVEs the filters in the headings let through when no choice beside the list is made, so that
// the figures there also count what another choice would bring.
func (f *filter) fitColumns(q url.Values, u *User) error {
	if f.columns == "" {
		return nil
	}
	without := url.Values{}
	for name, values := range q {
		if !slices.Contains(facets, name) {
			without[name] = values
		}
	}
	all, err := f.w.newFilter(without, u, f.search)
	if err != nil {
		return err
	}
	f.inColumns = map[int]bool{}
	for _, r := range f.w.rowsFor(all, without) {
		f.inColumns[r.CVE] = true
	}
	return nil
}

// rowsFor are the rows that the filters let through, in the order of the list.
func (w *World) rowsFor(f *filter, q url.Values) []triage.Row {
	narrow := f.narrow()
	// Without a filter on hosts, the hosts that await review have figures of their own.
	queue := f.host < 0 && f.group == "" && f.levels == 0 && f.states == 1 && f.teams == nil && !narrow
	source := w.Sum.Rows
	if queue {
		source = w.Sum.Queue
	}
	rows := make([]triage.Row, 0, len(source))
	recount := f.overdue || f.fixes != 0 || f.unconfirmed || narrow || !queue && (f.host >= 0 || f.levels != 0 || f.states != 0 || f.group != "" || f.teams != nil)
	for _, r := range source {
		if !f.cve(r.CVE) || f.levels != 0 && r.Mask&int(f.levels) == 0 || f.states != 0 && r.StatusMask&int(f.states) == 0 || !f.any && (f.exploited && !r.Exploited || f.overdue && r.Overdue == 0) {
			continue
		}
		if recount || (f.search != "" || f.pkg != "") && w.apart()[r.CVE] != nil {
			r = f.recount(r)
			if r.Total == 0 {
				continue
			}
		}
		rows = append(rows, r)
	}
	rows = columns.Narrow(rows, columnsOf(q, ""), f.says())
	w.sortRows(rows, q, f)
	return rows
}

// pageOfRows adds the rows of one page with everything that they show.
func (w *World) pageOfRows(f *filter, q url.Values, rows []triage.Row, all bool, out *List) *List {
	left := w.left()
	var counted []int
	for _, r := range pageOf(rows, q, all) {
		v := w.row(r)
		v.Counts, v.Kinds = new([5]int), map[string]int{}
		by, reason := uint8(0), remedy(0)
		var names listing
		kind, many := "", 0
		counted = counted[:0]
		f.each(r.CVE, func(p int, x finding) {
			counted = append(counted, p)
			names.add(w, r.CVE, p)
			v.Counts[x.level]++
			if k := kindOf(&w.Inv.Hosts[x.host]); k != kind { // those of one kind mostly follow each other
				if many > 0 {
					v.Kinds[kind] += many
				}
				kind, many = k, 0
			}
			many++
			by |= w.Inv.Of(p)
			if r := left[p]; !r.fixable() {
				v.NoFix++
				reason = max(reason, r)
			}
			if h := f.holding.at(r.CVE, x.host); h != nil {
				if v.Taken == nil {
					v.Taken = &HeldBy{Names: []string{}}
				}
				v.Taken.add(h, f.me)
			}
		})
		if many > 0 {
			v.Kinds[kind] += many
		}
		if v.NoFix > 0 {
			v.NoFixWhy = triage.NoFixes[reason-1]
		}
		v.Scanners = w.Inv.Names(by)
		v.name(f, r.CVE, &names, counted)
		out.Items = append(out.Items, v)
	}
	return out
}

// recount limits the figures of a row to the findings the filters let through.
func (f *filter) recount(r triage.Row) triage.Row {
	clearRow(&r)
	f.each(r.CVE, func(p int, x finding) { f.w.count(&r, p, x) })
	return r
}

func clearRow(r *triage.Row) {
	r.Total, r.Pending, r.Top, r.Critical, r.Overdue, r.Due = 0, 0, 0, 0, 0, triage.Never
}

// count adds a finding to the figures of a row.
func (w *World) count(r *triage.Row, p int, x finding) {
	if x.state == 0 {
		r.Pending++
		if x.level == 4 {
			r.Critical++
		}
	}
	r.Due = min(r.Due, x.due)
	if x.late {
		r.Overdue++
	}
	r.Total++
	r.Top = max(r.Top, int(w.Inv.Code[p]))
}

// passes tells whether the filters let a finding through, and what is decided about it.
func (f *filter) passes(cve, p int, exploited bool) (x finding, ok bool) {
	host := int(f.w.Inv.On[p])
	if !f.from(cve, p) || !f.remedied(p) || !f.place(cve, host) || !f.held(cve, host) || f.teams != nil && !f.teams[f.w.teams[host]] || !f.hasLevel(int(f.w.Inv.Code[p]>>7)) {
		return
	}
	x = f.w.finding(cve, p, f.today, exploited)
	return x, f.hasState(x.state) && f.risky(exploited, x.late, f.w.teams[host])
}

func (w *World) sortRows(rows []triage.Row, q url.Values, f *filter) {
	dir := direction(q)
	by := func(f func(a, b triage.Row) int) { slices.SortStableFunc(rows, f) }
	id := func(r triage.Row) string { return w.Inv.CVEs[r.CVE].ID }
	switch q.Get("sort") {
	case "hosts":
		by(func(a, b triage.Row) int { return dir * (a.Total - b.Total) })
	case "score":
		by(func(a, b triage.Row) int { return dir * (a.Top&127 - b.Top&127) })
	case "id":
		by(func(a, b triage.Row) int { return dir * triage.CompareNumeric(id(a), id(b)) })
	case "pkg":
		pkg := make(map[int]string, len(rows))
		for _, r := range rows {
			pkg[r.CVE] = f.listedUnder(r.CVE)
		}
		by(func(a, b triage.Row) int { return dir * triage.CompareNumeric(pkg[a.CVE], pkg[b.CVE]) })
	case "epss":
		chance := func(r triage.Row) Probability {
			if p, ok := w.Chance[id(r)]; ok {
				return p
			}
			return -1
		}
		by(func(a, b triage.Row) int { return dir * cmp.Compare(chance(a), chance(b)) })
	case "severity":
		by(func(a, b triage.Row) int { return dir * (a.Top - b.Top) })
	case "critical", "high", "medium", "low", "unknown":
		level := slices.Index([]string{"unknown", "low", "medium", "high", "critical"}, q.Get("sort"))
		n := make(map[int]int, len(rows))
		for _, r := range rows {
			f.each(r.CVE, func(_ int, x finding) {
				if x.level == level {
					n[r.CVE]++
				}
			})
		}
		by(func(a, b triage.Row) int { return dir * (n[a.CVE] - n[b.CVE]) })
	case "scanner":
		names := make(map[int]string, len(rows))
		for _, r := range rows {
			seen := uint8(0)
			f.each(r.CVE, func(p int, _ finding) { seen |= w.Inv.Of(p) })
			names[r.CVE] = strings.Join(w.Inv.Names(seen), ", ")
		}
		by(func(a, b triage.Row) int { return dir * triage.CompareText(names[a.CVE], names[b.CVE]) })
	case "due":
		by(func(a, b triage.Row) int { return cmp.Or(dir*cmp.Compare(a.Due, b.Due), b.Overdue-a.Overdue) })
	default:
		by(func(a, b triage.Row) int { return triage.Priority(w.Inv, a, b) })
	}
}
