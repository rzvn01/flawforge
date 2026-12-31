package app

import (
	"cmp"
	"context"
	"math/bits"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	mostPackages  = 5
	reportUpdates = 3
	mostRisks     = 8
	mostNames     = 4
)

// Management is the report for people who decide about time and money: two dates compared, why the numbers changed, and
// what to do next.
type Management struct {
	Period   *ReportPeriod `json:"period"`
	Scope    *scope        `json:"scope"`
	Made     string        `json:"made"`
	Sentence string        `json:"sentence"`
	// Whose data is old, in sentences: the numbers can only be as new as what they are made of.
	Sources []string `json:"sources,omitempty"`
	// The first day of which something is known, when that is inside the period or after it.
	Since *string `json:"since"`
	// The first day on which it was noted which hosts were scanned, for the package of evidence.
	ScansSince string `json:"scansSince,omitempty"`

	Open      Compared `json:"open"`
	Critical  Compared `json:"critical"`
	Exploited Compared `json:"exploited"`
	Overdue   Compared `json:"overdue"`
	// The hosts today whose figures lack the flaws of their system, null when there are none.
	Unchecked *Unchecked `json:"unchecked"`
	// The hosts today whose figures can lack flaws of the kernel.
	KernelGap int `json:"kernelGap,omitempty"`
	// How many of the hosts were scanned lately, today.
	Coverage *Coverage `json:"coverage"`
	// Reports whose findings the figures do not have, or nil.
	Unreadable *LackingReports `json:"unreadable,omitempty"`

	// How the open findings at the start became those at the end, in parts and in words.
	Parts *Parts `json:"parts,omitempty"`
	Why   string `json:"why,omitempty"`
	// Sentences about rules that changed in this time and move a number without any work, such as the deadlines.
	Rules []string `json:"rules,omitempty"`
	// The same with the values of the configuration.
	allRules []string
	// Critical counts findings with and without a decision; these of them are open.
	CriticalOpen *int     `json:"criticalOpen"`
	Accepted     Accepted `json:"accepted"`
	// Open findings today that somebody rated higher than the scanners do, see ratings.go.
	Rated int `json:"rated,omitempty"`

	Balance Balance         `json:"balance"`
	Fixes   Fixes           `json:"fixes"`
	Repairs *Repairs        `json:"repairs"`
	Fixed   Causes          `json:"fixed"`
	New     Causes          `json:"new"`
	Hosts   HostChange      `json:"hosts"`
	Looks   FirstLooks      `json:"firstLooks"`
	Choices Choices         `json:"decisions"`
	Next    Next            `json:"next"`
	Trend   []store.TeamDay `json:"trend"`
	// What of today's figures is there more than once, when the period ends today.
	Versions *Versions `json:"versions,omitempty" about:"How much of today's figures is about older versions of images, or about other tags of the same build. Missing without images, and when the period does not end today."`

	then, now        *store.Standing // at the ends of Open, as far as recorded
	gone, unreported int             // see countLost
}

// Compared is one figure at both ends. An end that nobody recorded is nil. The days are those of the figures.
type Compared struct {
	Then    *int    `json:"then"`
	Now     *int    `json:"now"`
	ThenDay *string `json:"thenDay"`
	NowDay  *string `json:"nowDay"`
}

// Balance leads from the findings at the start to those at the end.
type Balance struct {
	ThenDay *string `json:"thenDay"`
	NowDay  *string `json:"nowDay"`
	Levels  []Moves `json:"levels"` // by severity
	All     Moves   `json:"all"`
	// New findings on hosts that joined in this time.
	OnJoined int `json:"onJoined"`
}

// Moves are the findings of one severity: then + new + reopened - fixed + other = now. Fixed are those of Repairs.
type Moves struct {
	Then     *int `json:"then"`
	New      int  `json:"new"`
	Reopened int  `json:"reopened"`
	Fixed    int  `json:"fixed"`
	// The rest: hosts that joined or left, findings that nobody reports any more, those that got another severity, and fixes that do not count. Nil when it is not known.
	Other *int `json:"other"`
	Now   *int `json:"now"`
}

// Fixes says how well the deadlines were met, with the sums of Repairs.
type Fixes struct {
	Fixed      int  `json:"fixed"`
	OnTime     int  `json:"ontime"`
	MedianDays *int `json:"medianDays"`
	Reopened   int  `json:"reopened"`
}

// Causes are the packages behind most of the changes.
type Causes struct {
	Packages []Cause `json:"packages"`
	// The other packages, and their findings.
	More         int `json:"more"`
	MoreFindings int `json:"moreFindings"`
	Findings     int `json:"findings"`
	Critical     int `json:"critical"`
}

// FirstLooks are new findings on known hosts that came with the first report of another scanner about them. They were
// most likely there before.
type FirstLooks struct {
	Scanners []string       `json:"scanners"`
	Kinds    map[string]int `json:"kinds"` // of what they looked at
	Findings int            `json:"findings"`
	Critical int            `json:"critical"`
}

// Cause is what one package has to do with it. Pkg is empty for CVEs that were gone before packages were remembered.
type Cause struct {
	Pkg      string         `json:"pkg"`
	Hosts    int            `json:"hosts"` // with images and apps
	Kinds    map[string]int `json:"kinds"`
	Findings int            `json:"findings"`
	Critical int            `json:"critical"`
	CVEs     int            `json:"cves"`
	Top      string         `json:"top"` // the CVE with the most findings
}

// HostChange says which hosts, images and apps came and went.
type HostChange struct {
	Compared
	Kinds       map[string]int `json:"kinds"` // today
	JoinedKinds map[string]int `json:"joinedKinds"`
	LeftKinds   map[string]int `json:"leftKinds"`
	Joined      []string       `json:"joined"` // some of the names
	JoinedCount int            `json:"joinedCount"`
	Left        []string       `json:"left"`
	LeftCount   int            `json:"leftCount"`
	// What the hosts that joined have now, and what those that left had.
	JoinedFindings int `json:"joinedFindings"`
	JoinedCritical int `json:"joinedCritical"`
	LeftFindings   int `json:"leftFindings"`
	// Of the images: those that are only another version of one that was there before, or that is still there.
	JoinedVersions int `json:"joinedVersions" about:"Of those that joined: new versions of images that were there before."`
	LeftVersions   int `json:"leftVersions" about:"Of those that left: versions of images that are still there."`
	LeftCritical   int `json:"leftCritical"`
}

// Choices are the decisions of the period.
type Choices struct {
	Made    int          `json:"made"`
	ByState []StateCount `json:"byState"`
	// Accepted risks that were in force at the end of the time, whenever that was decided: known exploited first, then the most severe.
	Risks     []Risked `json:"risks"`
	RiskCount int      `json:"riskCount"`
}

type StateCount struct {
	State triage.State `json:"state"`
	N     int          `json:"n"`
}

// Risked is an accepted risk.
type Risked struct {
	CVE string `json:"cve"`
	Pkg string `json:"pkg"`
	// The highest severity that it covers.
	Severity  triage.Level `json:"severity"`
	Exploited bool         `json:"kev"`
	Applies   string       `json:"applies"`
	Hosts     int          `json:"hosts"`
	Expires   string       `json:"expires"`
	Owner     string       `json:"owner"`
	By        *DecidedBy   `json:"by" about:"Who accepted it, and who approved that."`
	// Of one decision for many findings, which has no CVE.
	Many *ManyRef `json:"many,omitempty"`
}

// Next is what to do now, whatever the period is.
type Next struct {
	// The first steps of the patch plan, and whether they are for hosts, images or apps.
	Kind  string `json:"kind"`
	Steps []Step `json:"steps"`
	// Packages in the same order, each counted alone. For scripts.
	Updates   []*Package     `json:"updates"`
	Open      [5]int         `json:"open"`
	Overdue   [5]int         `json:"overdue"`
	LateHosts int            `json:"lateHosts"`
	LateKinds map[string]int `json:"lateKinds"`
	Oldest    int            `json:"oldest"` // days past due
	TopHosts  []TopHost      `json:"topHosts"`
	Support   []SupportCount `json:"support"`
	Work      Work           `json:"work"`
}

// Management compares the two ends of a period. The history of the changes goes back keepDays at most.
func (w *World) Management(ctx context.Context, db *store.Store, p *ReportPeriod, team, group string, keepDays int) (*Management, error) {
	s, err := w.scopeOf(team, group)
	if err != nil {
		return nil, err
	}
	m := &Management{Period: p, Scope: s, Made: store.Stamp(w.Now())}
	begin, err := m.compare(ctx, w, db, keepDays)
	if err != nil {
		return nil, err
	}
	if m.ScansSince, err = db.ScansSince(ctx); err != nil {
		return nil, err
	}
	span := store.Span{First: p.First, Last: p.Last}
	if s.has != nil {
		span.Hosts = []string{}
		for n := range w.Inv.Hosts {
			if s.has[n] {
				if span.Hosts = append(span.Hosts, w.Inv.Hosts[n].ID); w.Inv.Hosts[n].Image != nil {
					span.Hosts = append(span.Hosts, historyID(&w.Inv.Hosts[n]))
				}
			}
		}
		slices.Sort(span.Hosts)
		span.Hosts = slices.Compact(span.Hosts)
		if s.Kind == "group" {
			// A host that is gone counts for the group it was in. It has no team any more, like on the page Teams.
			gone, err := db.ChangedHosts(ctx, p.First, s.ID)
			if err != nil {
				return nil, err
			}
			for _, id := range gone {
				if w.hostOf(id) < 0 {
					span.Hosts = append(span.Hosts, id)
				}
			}
		}
	}
	if err := m.repairTimes(ctx, w, db, span, begin); err != nil {
		return nil, err
	}
	if err := m.changes(ctx, w, db, span, begin); err != nil {
		return nil, err
	}
	since := isoDay(p.first - 1)
	if m.Open.ThenDay != nil {
		since = *m.Open.ThenDay
	}
	m.Accepted = w.acceptedNow(s, since)
	m.Rated = w.countRated(s.holds)
	if err := m.explain(ctx, w, db, begin); err != nil {
		return nil, err
	}
	if m.Rules, m.allRules, err = w.changedRules(ctx, db, s, since, p.Last); err != nil {
		return nil, err
	}
	m.Choices = w.choices(p, s)
	m.Next, m.Unchecked, m.KernelGap = w.next(s), w.unchecked(s.has), w.kernelGap(s.has)
	m.Coverage = w.coverage(s.has)
	if p.last == w.today() {
		m.Versions = w.versions(s.holds)
	}
	m.Sentence = m.headline(begin)
	m.Sources = w.oldSources(s)
	return m, nil
}

// ForAdmins is the report with what only administrators see. The report itself is for everybody.
func (m *Management) ForAdmins() *Management {
	out := *m
	out.Rules = m.allRules
	return &out
}

func total(by *[5]int) (n int) {
	for _, x := range by {
		n += x
	}
	return
}

func compared[T any](x pair[T], figure func(*T) int) (c Compared) {
	if x.now != nil {
		c.Now, c.NowDay = new(figure(x.now)), new(isoDay(x.to))
	}
	if x.then != nil {
		c.Then, c.ThenDay = new(figure(x.then)), new(isoDay(x.from))
	}
	return
}

// compare fills in the figures at both ends and the line between them. It returns the first day with any figures.
func (m *Management) compare(ctx context.Context, w *World, db *store.Store, keepDays int) (begin int, err error) {
	p, today := m.Period, w.today()
	live := w.stands()[m.Scope.key]
	if live == nil {
		live = &store.Standing{Unreadable: w.Unreadable}
		if len(w.Exploited) > 0 {
			live.Exploited = new(int)
		}
	}
	from := isoDay(p.first - 1 - gap)
	days, err := db.Standings(ctx, m.Scope.key, from, p.Last)
	if err != nil {
		return 0, err
	}
	first, err := db.Beginning(ctx)
	if err != nil {
		return 0, err
	}
	begin = today
	if d, ok := dayNumber(first); ok {
		begin = max(d, today-keepDays)
	}
	if begin > p.first {
		m.Since = new(isoDay(begin))
	}

	var severities series[[5]int]
	var open, late, exploited, hosts series[int]
	// Before the days were recorded with everything, there were only the findings of the fleet by severity, and what is
	// open and past due per team.
	whole := map[string]bool{}
	for _, d := range days {
		whole[d.Day] = true
	}
	if m.Scope.Kind == allTeams {
		old, err := db.TrendBetween(ctx, from, p.Last)
		if err != nil {
			return 0, err
		}
		for _, d := range old {
			if !whole[d.Date] && len(d.Values) == 5 {
				severities.add(d.Date, [5]int(d.Values))
			}
		}
	}
	if m.Scope.Kind != "group" {
		old, err := db.TeamTrend(ctx, m.Scope.ID, from)
		if err != nil {
			return 0, err
		}
		for _, d := range old {
			if !whole[d.Day] && d.Day <= p.Last {
				open.add(d.Day, d.Open)
				late.add(d.Day, d.Overdue)
			}
		}
	}
	for _, d := range days {
		severities.add(d.Day, d.Findings)
		open.add(d.Day, total(&d.Open))
		late.add(d.Day, total(&d.Late))
		hosts.add(d.Day, d.Hosts)
		if d.Exploited != nil {
			exploited.add(d.Day, *d.Exploited)
		}
	}
	severities.sort()
	open.sort()
	late.sort()

	same := func(n *int) int { return *n }
	levels := severities.compare(p, &live.Findings, today)
	m.Critical = compared(levels, func(by *[5]int) int { return by[criticalLevel] })
	m.Open = compared(open.compare(p, new(total(&live.Open)), today), same)
	m.Overdue = compared(late.compare(p, new(total(&live.Late)), today), same)
	m.Exploited = compared(exploited.compare(p, live.Exploited, today), same)
	for i := range days {
		if m.Open.ThenDay != nil && days[i].Day == *m.Open.ThenDay {
			m.then = &days[i].Standing
		}
		if m.Open.NowDay != nil && days[i].Day == *m.Open.NowDay {
			m.now = &days[i].Standing
		}
	}
	if p.last == today {
		m.now = live
	}
	m.Unreadable = unreadable(m.then, m.now)
	if m.now != nil {
		m.CriticalOpen = &m.now.Open[criticalLevel]
	}
	m.Hosts.Compared = compared(hosts.compare(p, &live.Hosts, today), same)
	m.Hosts.Kinds = map[string]int{}
	for n := range w.Inv.Hosts {
		if m.Scope.holds(n) {
			m.Hosts.Kinds[kindOf(&w.Inv.Hosts[n])]++
		}
	}

	all := compared(levels, total)
	m.Balance.Levels = make([]Moves, 5)
	m.Balance.ThenDay, m.Balance.NowDay = all.ThenDay, all.NowDay
	m.Balance.All.Then, m.Balance.All.Now = all.Then, all.Now
	for i := range m.Balance.Levels {
		one := compared(levels, func(by *[5]int) int { return by[i] })
		m.Balance.Levels[i].Then, m.Balance.Levels[i].Now = one.Then, one.Now
	}

	m.Trend = []store.TeamDay{}
	for i, d := range open {
		if d.day >= p.first-1 && d.day <= p.last && d.day != today {
			m.Trend = append(m.Trend, store.TeamDay{Day: isoDay(d.day), Open: d.value, Overdue: late[i].value})
		}
	}
	if p.last == today {
		m.Trend = append(m.Trend, store.TeamDay{Day: isoDay(today), Open: total(&live.Open), Overdue: total(&live.Late)})
	}
	return begin, nil
}

func (s series[T]) sort() {
	slices.SortStableFunc(s, func(a, b dated[T]) int { return a.day - b.day })
}

// tally gathers the changes of one package.
type tally struct {
	Cause
	by map[string]int // findings per CVE
}

type tallies map[string]*tally

func (t tallies) add(pkg, cve string, level, n int) {
	x := t[pkg]
	if x == nil {
		x = &tally{Cause{Pkg: pkg, Kinds: map[string]int{}}, map[string]int{}}
		t[pkg] = x
	}
	x.by[cve] += n
	x.Findings += n
	if level == criticalLevel {
		x.Critical += n
	}
}

// causes picks the packages with the most critical changes. hosts says on how many hosts each of them was.
func (t tallies) causes(hosts func(packages []string) (map[string]map[string]int, error)) (c Causes, err error) {
	order := make([]*tally, 0, len(t))
	for _, x := range t {
		order = append(order, x)
		c.Findings += x.Findings
		c.Critical += x.Critical
	}
	unknown := func(x *tally) int {
		if x.Pkg == "" {
			return 1
		}
		return 0
	}
	slices.SortFunc(order, func(a, b *tally) int {
		return cmp.Or(unknown(a)-unknown(b), b.Critical-a.Critical, b.Findings-a.Findings, triage.CompareText(a.Pkg, b.Pkg), cmp.Compare(a.Pkg, b.Pkg))
	})
	c.Packages = []Cause{}
	shown := min(mostPackages, len(order))
	for _, x := range order[shown:] {
		c.More++
		c.MoreFindings += x.Findings
	}
	packages := make([]string, shown)
	for i, x := range order[:shown] {
		packages[i] = x.Pkg
	}
	on, err := hosts(packages)
	if err != nil {
		return c, err
	}
	for _, x := range order[:shown] {
		for kind, n := range on[x.Pkg] {
			x.Hosts += n
			x.Kinds[kind] = n
		}
		x.CVEs = len(x.by)
		for cve, n := range x.by {
			if most := x.by[x.Top]; x.Top == "" || n > most || n == most && cve < x.Top {
				x.Top = cve
			}
		}
		c.Packages = append(c.Packages, x.Cause)
	}
	return
}

// changes finds the packages behind the fixes, and counts what is new.
func (m *Management) changes(ctx context.Context, w *World, db *store.Store, span store.Span, begin int) error {
	fixed := tallies{}
	if m.Repairs.From != nil {
		sums, err := db.CVESums(ctx, span)
		if err != nil {
			return err
		}
		for _, c := range sums {
			fixed.add(c.Pkg, c.CVE, c.Severity, c.N)
		}
	}
	var err error
	if m.Fixed, err = fixed.causes(func(packages []string) (map[string]map[string]int, error) { return db.FixedOn(ctx, span, packages) }); err != nil {
		return err
	}
	if err := m.found(ctx, w, db, span, begin); err != nil {
		return err
	}
	if err := m.countLost(ctx, db, span, begin); err != nil {
		return err
	}

	b := &m.Balance
	// A first day inside the period that is not the first of all comes from an update of the app: changes go back
	// further than the figures, so the two do not add up.
	fits := m.fits(&Compared{Then: b.All.Then, Now: b.All.Now, ThenDay: b.ThenDay}, begin)
	settle := func(x *Moves) {
		if fits && x.Then != nil && x.Now != nil {
			x.Other = new(*x.Now - *x.Then - x.New - x.Reopened + x.Fixed)
		}
	}
	for i := range b.Levels {
		x := &b.Levels[i]
		settle(x)
		b.All.New += x.New
		b.All.Reopened += x.Reopened
		b.All.Fixed += x.Fixed
	}
	settle(&b.All)
	return nil
}

// found counts the findings that were first detected in the period: those that are there now, and those fixed since.
func (m *Management) found(ctx context.Context, w *World, db *store.Store, span store.Span, begin int) error {
	p := m.Period
	// What was there on the first day of the history belongs to the figures of that day.
	first := max(p.first, begin+1)
	back, err := db.ReopenedSince(ctx, p.First)
	if err != nil {
		return err
	}
	returned := map[string]bool{}
	for x := range back {
		returned[x.CVE] = true
	}
	joined, err := m.moved(ctx, w, db)
	if err != nil {
		return err
	}
	fresh, looks := tallies{}, w.firstLooks(p)
	// is tells whether the finding at a position is new in the period.
	is := func(cve string, some bool, i uint32) bool {
		n, day := int(w.Inv.On[i]), int(w.Inv.Seen[i])
		return day >= first && day <= p.last && m.Scope.holds(n) && !(some && (back[store.Pair{CVE: cve, Host: w.Inv.Hosts[n].ID}] || back[store.Pair{CVE: cve, Host: historyID(&w.Inv.Hosts[n])}]))
	}
	for i := range w.Inv.CVEs {
		c := &w.Inv.CVEs[i]
		var by [5]int
		apart := w.apart()[i] != nil
		some := returned[c.ID]
		for q := w.Inv.First[i]; q < w.Inv.First[i+1]; q++ {
			if is(c.ID, some, q) {
				if level := w.Inv.Code[q] >> 7; apart {
					m.Balance.Levels[level].New++
					fresh.add(w.packageAt(i, int(q)), c.ID, int(level), 1)
				} else {
					by[level]++
				}
				if joined != nil && joined[w.Inv.On[q]] {
					m.Balance.OnJoined++
				} else if looks != nil {
					looks.count(int(q))
				}
			}
		}
		for level, n := range by {
			if n > 0 {
				m.Balance.Levels[level].New += n
				fresh.add(c.Pkg, c.ID, level, n)
			}
		}
	}
	m.Looks = looks.result()
	reach := w.today() - p.first
	past, err := db.Passings(ctx, span, reach)
	if err != nil {
		return err
	}
	within := func(day string, days int) bool {
		d, _ := dayNumber(day)
		return d-days >= first && d-days <= p.last
	}
	for _, x := range past {
		if within(x.Day, x.Days) {
			m.Balance.Levels[x.Severity].New += x.N
			fresh.add(x.Pkg, x.CVE, x.Severity, x.N)
		}
	}
	m.New, err = fresh.causes(func(packages []string) (map[string]map[string]int, error) {
		on, gone, out := map[string][]uint64{}, map[[2]string]bool{}, map[string]map[string]int{}
		for _, pkg := range packages {
			out[pkg] = map[string]int{}
		}
		note := func(pkg string, n int) {
			if on[pkg] == nil {
				on[pkg] = make([]uint64, len(w.Inv.Hosts)/64+1)
			}
			on[pkg][n/64] |= 1 << (n % 64)
		}
		for i := range w.Inv.CVEs {
			id := w.Inv.CVEs[i].ID
			if !slices.ContainsFunc(w.packagesOf(i), func(pkg string) bool { return out[pkg] != nil }) {
				continue
			}
			for q := w.Inv.First[i]; q < w.Inv.First[i+1]; q++ {
				if own := w.packageAt(i, int(q)); out[own] != nil && is(id, returned[id], q) {
					note(own, int(w.Inv.On[q]))
				}
			}
		}
		times, err := db.PassingHosts(ctx, span, reach, packages)
		for _, t := range times {
			if !within(t.Day, t.Days) {
				continue
			}
			if n := w.hostOf(t.Host); n >= 0 {
				note(t.Pkg, n)
			} else if key := [2]string{t.Pkg, t.Host}; !gone[key] {
				gone[key] = true
				out[t.Pkg][kindOfID(t.Host)]++
			}
		}
		for pkg, hosts := range on {
			for k, x := range hosts {
				for ; x != 0; x &= x - 1 {
					out[pkg][kindOf(&w.Inv.Hosts[k*64+bits.TrailingZeros64(x)])]++
				}
			}
		}
		return out, err
	})
	return err
}

// moved finds the hosts that joined and left. A host with the name of another one is the same machine, enrolled again.
func (m *Management) moved(ctx context.Context, w *World, db *store.Store) (joined []bool, err error) {
	h := &m.Hosts
	h.Joined, h.Left, h.JoinedKinds, h.LeftKinds = []string{}, []string{}, map[string]int{}, map[string]int{}
	if h.Then == nil || h.Now == nil {
		return nil, nil
	}
	known, err := db.KnownHosts(ctx)
	if err != nil {
		return nil, err
	}
	live := *h.NowDay == isoDay(w.today())
	in := func(k *store.KnownHost, day string) bool { return k.First <= day && k.Last >= day }
	noted := map[string]bool{}
	came, went := map[string]store.HostDay{}, map[string]store.HostDay{}
	mine := func(k *store.HostDay) bool {
		if n := w.Inv.Host(k.ID); n >= 0 {
			return m.Scope.holds(n)
		}
		return m.Scope.Kind == allTeams || m.Scope.Kind == "team" && k.Team == m.Scope.ID || m.Scope.Kind == "group" && k.Group == m.Scope.ID
	}
	for i := range known {
		k := &known[i]
		noted[k.ID] = true
		if !mine(&k.HostDay) {
			continue
		}
		before, after := in(k, *h.ThenDay), in(k, *h.NowDay)
		if live {
			after = w.Inv.Host(k.ID) >= 0
		}
		if after && !before {
			came[k.ID] = k.HostDay
		}
		if before && !after {
			went[k.ID] = k.HostDay
		}
	}
	if live {
		for n := range w.Inv.Hosts {
			if x := &w.Inv.Hosts[n]; !noted[x.ID] && m.Scope.holds(n) {
				came[x.ID] = store.HostDay{ID: x.ID, Name: x.Name}
			}
		}
	}
	names := map[string]string{}
	for id, k := range went {
		names[k.Name] = id
	}
	for id, k := range came {
		if old, ok := names[k.Name]; ok {
			delete(came, id)
			delete(went, old)
		}
	}
	of := func(name string) string { image, _ := report.Repository(name); return image }
	before, after := map[string]bool{}, map[string]bool{}
	for i := range known {
		if k := &known[i]; kindOfID(k.ID) == "image" {
			before[of(k.Name)] = before[of(k.Name)] || in(k, *h.ThenDay)
			after[of(k.Name)] = after[of(k.Name)] || !live && in(k, *h.NowDay)
		}
	}
	for n := range w.Inv.Hosts {
		if x := w.Inv.Hosts[n].Image; live && x != nil {
			after[x.Name] = true
		}
	}
	for id, k := range came {
		if kindOfID(id) == "image" && before[of(k.Name)] {
			h.JoinedVersions++
		}
	}
	for id, k := range went {
		if kindOfID(id) == "image" && after[of(k.Name)] {
			h.LeftVersions++
		}
	}
	joined = make([]bool, len(w.Inv.Hosts))
	for id, k := range came {
		h.Joined = append(h.Joined, k.Name)
		h.JoinedKinds[kindOfID(id)]++
		if n := w.Inv.Host(id); n >= 0 {
			joined[n] = true
		}
	}
	for id, k := range went {
		h.Left = append(h.Left, k.Name)
		h.LeftKinds[kindOfID(id)]++
		h.LeftFindings += k.Findings
		h.LeftCritical += k.Critical
	}
	for q, n := range w.Inv.On {
		if joined[n] && int(w.Inv.Seen[q]) <= m.Period.last {
			h.JoinedFindings++
			if w.Inv.Code[q]>>7 == criticalLevel {
				h.JoinedCritical++
			}
		}
	}
	shorten := func(names []string) ([]string, int) {
		slices.SortFunc(names, triage.CompareText)
		return names[:min(mostNames, len(names))], len(names)
	}
	h.Joined, h.JoinedCount = shorten(h.Joined)
	h.Left, h.LeftCount = shorten(h.Left)
	return joined, nil
}

// eventsUntil are the decisions that were saved before a moment.
func (w *World) eventsUntil(end time.Time) triage.History {
	n, last := 0, store.Stamp(end)
	for n < w.Events.Len() && w.Events.At(n).At < last {
		n++
	}
	return w.Events.Until(n)
}

// choices lists what was decided. A decision that needs approval counts from its approval.
func (w *World) choices(p *ReportPeriod, s *scope) (c Choices) {
	c.ByState, c.Risks = []StateCount{}, []Risked{}
	end := time.Unix(int64(p.last+1)*86400, 0).UTC()
	active := w.Sum.Active
	if p.last < w.today() {
		// What was in force at that time, whatever was decided later.
		active, _ = triage.Active(w.eventsUntil(end), end.Add(-time.Second))
	}
	approved := map[string]string{}
	for _, e := range w.Events.All() {
		if e.Approves != "" {
			approved[e.Approves] = e.At
		}
	}
	inTime := func(e *triage.Event) bool {
		at := e.At
		if e.Waiting {
			at = approved[e.ID]
		}
		return len(at) >= 10 && at[:10] >= p.First && at[:10] <= p.Last
	}
	mine := func(*triage.Event) bool { return true }
	switch s.Kind {
	case "team":
		mine = func(e *triage.Event) bool {
			_, known := w.Settings.Owners[e.OwnerGroup]
			return e.OwnerGroup == s.ID || s.ID == noTeam && !known
		}
	case "group":
		mine = func(e *triage.Event) bool { return w.touches(e, s) }
	}
	counts := map[triage.State]int{}
	for _, e := range w.Events.All() {
		if e.State != "" && e.Revokes == "" && e.Approves == "" && inTime(e) && mine(e) {
			counts[e.State]++
			c.Made++
		}
	}
	c.Risks = append(c.Risks, w.riskedSets(p, s, end, func(e *triage.Event) bool { return s.Kind == "team" && mine(e) }, func(at string) {
		if len(at) >= 10 && at[:10] >= p.First && at[:10] <= p.Last {
			counts[accepted]++
			c.Made++
		}
	})...)
	for _, state := range triage.States {
		if n := counts[state]; n > 0 {
			c.ByState = append(c.ByState, StateCount{state, n})
		}
	}
	for _, e := range active {
		if e.State != "Risk accepted" || !mine(e) {
			continue
		}
		_, names := w.public(e)
		now, reach := p.last == w.today(), Reach{}
		if now {
			reach = w.reach(e, true)
		}
		r := Risked{CVE: e.CVE, Applies: w.appliesTo(e, now, &reach), Expires: e.Expires, Owner: cmp.Or(e.Owner, w.Settings.Owners[e.OwnerGroup]), By: w.decidedBy(e), Hosts: len(e.Hosts)}
		if len(names) > 0 && len(e.Hosts) == 1 {
			r.Applies = names[0]
		}
		if st := w.Sum.ByEvent[e.ID]; st != nil && p.last == w.today() {
			r.Hosts = st.Covered
		}
		if i := w.Inv.CVE(e.CVE); i >= 0 {
			applied, first := w.Sum.Applied[i], int(w.Inv.First[i])
			r.Pkg = w.listing(i, func(p int) bool { return applied != nil && applied[p-first] == e }).pkg(&w.Inv.CVEs[i])
		}
		r.Severity = cmp.Or(e.MaxSeverity, e.Severity)
		_, r.Exploited = w.Exploited[e.CVE]
		c.Risks = append(c.Risks, r)
	}
	slices.SortStableFunc(c.Risks, func(a, b Risked) int {
		return cmp.Or(compareBool(b.Exploited, a.Exploited), slices.Index(triage.Levels, b.Severity)-slices.Index(triage.Levels, a.Severity), b.Hosts-a.Hosts, strings.Compare(a.Expires, b.Expires), strings.Compare(b.CVE, a.CVE))
	})
	c.RiskCount = len(c.Risks)
	c.Risks = c.Risks[:min(mostRisks, len(c.Risks))]
	return
}

func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if a {
		return 1
	}
	return -1
}

// touches tells whether a decision is about a host of a scope.
func (w *World) touches(e *triage.Event, s *scope) bool {
	if !e.Future {
		return slices.ContainsFunc(e.Hosts, func(id string) bool { n := w.Inv.Host(id); return n >= 0 && s.holds(n) })
	}
	for n := range w.Inv.Hosts {
		if s.holds(n) && triage.Matches(&w.Inv.Hosts[n], e.Scope, e.Value) {
			return true
		}
	}
	return false
}

// next is what to do today.
func (w *World) next(s *scope) (x Next) {
	if live := w.stands()[s.key]; live != nil {
		x.Open, x.Overdue = live.Open, live.Late
	}
	x.LateKinds = map[string]int{}
	for _, h := range w.Sum.Hosts {
		if h.Overdue > 0 && s.holds(h.N) {
			x.LateHosts++
			x.LateKinds[kindOf(&w.Inv.Hosts[h.N])]++
		}
	}
	today := w.today()
	for _, r := range w.Sum.Rows {
		if r.Overdue == 0 || r.Due >= today-x.Oldest {
			continue
		}
		if s.has == nil {
			x.Oldest = today - r.Due
			continue
		}
		for p := int(w.Inv.First[r.CVE]); p < int(w.Inv.First[r.CVE+1]); p++ {
			if s.has[w.Inv.On[p]] {
				if f := w.finding(r.CVE, p, today, r.Exploited); f.late {
					x.Oldest = max(x.Oldest, today-f.due)
				}
			}
		}
	}
	x.TopHosts, x.Support = w.latest(mostPackages, s.holds), w.supportIn(s.holds)
	x.Work = w.work(s.holds)
	x.Updates = w.updates(s, reportUpdates)
	x.Kind, x.Steps = w.firstSteps(s, reportUpdates)
	return
}

// firstSteps are the first steps of the patch plan for a part of the fleet, as the page of the plan shows them. A plan
// is about one kind: hosts when there are any.
func (w *World) firstSteps(s *scope, most int) (kind string, steps []Step) {
	kind = assetKinds[0]
	for _, k := range slices.Backward(assetKinds) {
		if slices.ContainsFunc(w.Sum.Hosts, func(h triage.HostSum) bool { return s.holds(h.N) && kindOf(&w.Inv.Hosts[h.N]) == k }) {
			kind = k
		}
	}
	q := url.Values{"asset": {kind}}
	if s.Kind != allTeams {
		q.Set(s.Kind, s.ID)
	}
	plan, err := w.Plan(q)
	if err != nil {
		return kind, []Step{}
	}
	return plan.Kind, plan.Steps[:min(most, len(plan.Steps))]
}

// updates returns the packages whose update helps most.
func (w *World) updates(s *scope, most int) []*Package {
	all := w.packs()
	if s.has != nil {
		all = w.packages(&filter{w: w, host: -1, today: w.today(), in: s.has}, nil)
	}
	out := []*Package{}
	for _, p := range all {
		if p.listed && p.Fixes.Pending > 0 {
			out = append(out, p)
		}
	}
	slices.SortStableFunc(out, byRisk)
	return out[:min(most, len(out))]
}
