package app

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// life is a finding from the day it appeared to the day it went, as this test lives through it.
type life struct {
	*plainFinding
	born, end int
	back      bool // it was there before and had been fixed
	came      int  // the severity on the first day
	how       string
	inTime    bool
	fates     map[int]fate // what the decisions made of it on a day, see fateOn
	wazuh, by bool         // whether Wazuh and the other scanner report it
}

// past is a fleet that changes every day, with a note of everything that happened.
type past struct {
	*fleet
	db     *store.Store
	begin  int
	hosts  []*triage.Host
	on     map[string][2]int // first and last day of a host
	lives  []*life
	levels map[string]map[int][5]int // findings per scope and day
	open   map[string]map[int][3]int // open, past due and exploited
	count  map[string]map[int]int    // hosts
	closed map[string]map[int][2]int // risk accepted, and closed by another decision
	conf   []Configured              // the settings since the first day
	// With a second scanner, which also looks at images. Nil without one.
	set     *assets.Set
	wazuh   *triage.Inventory
	scanned map[*triage.Host]bool
}

const stays = "CVE-2027-9999" // on every host, because a host without findings may just not report

func newPast(t *testing.T, seed uint64, days int) *past {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	f := &fleet{r: rand.New(rand.NewPCG(seed, 11)), now: time.Date(2028, 1, 3+int(seed), 10, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	f.settings.Owners = map[string]string{"a": "Team A", "b": "Team B"}
	f.settings.HostOwners = []triage.TeamRule{{Match: "web", Team: "a"}, {Match: "h*3", Team: "b"}}
	f.settings.HostContext = []triage.FactRule{{Match: "h-1*", Critical: true}}
	f.settings.SLA.Days = map[triage.Level]int{"Critical": 5, "High": 10, "Medium": 20, "Low": 40, "Unknown": 40}
	for i := range 30 {
		if f.r.IntN(5) == 0 {
			f.exploited[fmt.Sprintf("CVE-2027-%04d", i)] = Exploit{Added: "2027-01-01"}
		}
	}
	p := &past{fleet: f, db: db, on: map[string][2]int{}, levels: map[string]map[int][5]int{}, open: map[string]map[int][3]int{}, count: map[string]map[int]int{}, closed: map[string]map[int][2]int{}}
	p.begin = int(f.now.Unix() / 86400)
	if seed%2 == 1 {
		p.set, p.scanned = assets.Empty(), map[*triage.Host]bool{}
	}
	for range 9 {
		p.join("")
	}
	var before *World
	for d := range days {
		if d > 0 {
			f.now = f.now.AddDate(0, 0, 1)
		}
		p.day(t, before, d == 0)
		before = f.world()
		if err := before.RecordDay(t.Context(), db, f.now.Format(time.DateOnly)); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func (p *past) join(name string) *triage.Host {
	i := len(p.on)
	h := &triage.Host{ID: fmt.Sprintf("%03d", i), Name: cmp.Or(name, fmt.Sprintf("h-%d", i)), Group: pick(p.r, "web", "db", "Other"), OS: "Ubuntu 22.04"}
	h.ID += "@" + h.Name
	if p.set != nil && name == "" && p.r.IntN(3) == 0 {
		h.Kind, h.ID = "image", "image:"+h.Name
	}
	if p.set != nil {
		p.scanned[h] = h.Kind != "" || p.r.IntN(2) == 0
	}
	p.hosts = append(p.hosts, h)
	p.on[h.ID] = [2]int{int(p.now.Unix() / 86400), 0}
	p.appear(h, stays, 1)
	return h
}

func (p *past) at(cve string, h *triage.Host) *life {
	for _, x := range p.lives {
		if x.end == 0 && x.cve == cve && x.host == h {
			return x
		}
	}
	return nil
}

func (p *past) appear(h *triage.Host, cve string, level int) {
	if p.at(cve, h) != nil {
		return
	}
	today := int(p.now.Unix() / 86400)
	who := p.r.IntN(3)
	x := &life{wazuh: h.Kind == "" && (!p.scanned[h] || who > 0 || cve == stays), by: p.scanned[h] && (h.Kind != "" || who < 2), plainFinding: &plainFinding{cve: cve, host: h, level: level, score: 50, seen: today, team: triage.TeamOf(p.settings.HostOwners, h), pkg: "pkg-" + cve[len(cve)-1:], fix: true}, born: today, came: level}
	if p.set != nil {
		x.pkg = "pkg-" + cve // a list of packages shows for each flaw alone that it was repaired
	}
	_, x.kev = p.exploited[cve]
	for _, old := range p.lives {
		if old.cve == cve && old.host == h {
			if old.end == today {
				return // it cannot go and come back between two reads
			}
			x.back = true
		}
	}
	p.lives = append(p.lives, x)
}

func (p *past) day(t *testing.T, before *World, first bool) {
	r, today := p.r, int(p.now.Unix()/86400)
	for _, x := range p.lives {
		if x.end > 0 || x.cve == stays {
			continue
		}
		switch r.IntN(40) {
		case 0, 1:
			days := p.settings.SLA.Days[triage.Levels[x.level]]
			if x.kev {
				days = min(days, p.settings.SLA.KEV)
			}
			if strings.HasPrefix(x.host.Name, "h-1") {
				days = max(1, (days*p.settings.SLA.CriticalShare+99)/100)
			}
			x.end, x.how, x.inTime = today, "fixed", today-x.seen <= days
		case 2:
			x.level = r.IntN(5)
		}
	}
	for range r.IntN(8) {
		p.appear(pick(r, p.hosts...), fmt.Sprintf("CVE-2027-%04d", r.IntN(30)), r.IntN(5))
	}
	if !first && r.IntN(12) == 0 {
		h := pick(r, p.hosts...)
		p.hosts = slices.DeleteFunc(p.hosts, func(x *triage.Host) bool { return x == h })
		p.on[h.ID] = [2]int{p.on[h.ID][0], today - 1}
		for _, x := range p.lives {
			if x.host == h && (x.end == 0 || x.end == today) {
				x.end, x.how = today, "left" // nobody sees what was fixed since the last read
			}
		}
		p.lives = slices.DeleteFunc(p.lives, func(x *life) bool { return x.born == x.end })
		// Enrolled again under another number. With a report about it, it would go on as the same host.
		if h.Kind == "" && !p.scanned[h] && r.IntN(3) == 0 {
			p.join(h.Name)
		}
	}
	if !first && r.IntN(10) == 0 {
		h := p.join("")
		for range r.IntN(9) {
			p.appear(h, fmt.Sprintf("CVE-2027-%04d", r.IntN(30)), r.IntN(5))
		}
	}

	b := triage.NewBuilder()
	for _, h := range p.hosts {
		if h.Kind == "" {
			b.AddHost(h)
		}
	}
	p.found = nil
	for _, x := range p.lives {
		if x.end > 0 {
			continue
		}
		p.found = append(p.found, x.plainFinding)
		if !x.wazuh {
			continue
		}
		score := float64(x.score) / 10
		b.Add(x.host, &triage.Record{CVE: x.cve, Severity: triage.Levels[x.level], Score: &score, Package: x.pkg, Version: "1.1", Condition: "Package less than 1.2", Seen: time.Unix(int64(x.seen)*86400, 0)})
	}
	next := b.Finish(p.now)
	if p.inv = next; p.set != nil {
		p.report(t, before, next)
	} else if before != nil {
		if _, err := before.Record(t.Context(), p.db, p.inv, 0, allUpdated); err != nil {
			t.Fatal(err)
		}
		if err := KeepPackages(t.Context(), p.db, before.Inv, p.inv); err != nil {
			t.Fatal(err)
		}
	}
	p.markLost()
	for range r.IntN(3) {
		now := p.now
		p.act()
		p.now = now
	}
	if len(p.conf) == 0 || p.conf[len(p.conf)-1].Settings.Approval != p.settings.Approval {
		p.conf = append(p.conf, Configured{At: store.Stamp(p.now), Settings: p.settings})
	}
	p.judge()
	for _, scope := range []string{"all", "team:a", "team:b", "team:none", "group:web", "group:db", "group:Other"} {
		var by [5]int
		var open [3]int
		var closed [2]int
		for _, x := range p.found {
			if !inScope(scope, x.host, x.team) {
				continue
			}
			by[x.level]++
			if x.state < 3 {
				open[0]++
				if x.late {
					open[1]++
				}
				if x.kev {
					open[2]++
				}
			} else if triage.States[x.state] == "Risk accepted" {
				closed[0]++
			} else {
				closed[1]++
			}
		}
		hosts := 0
		for _, h := range p.hosts {
			if inScope(scope, h, triage.TeamOf(p.settings.HostOwners, h)) {
				hosts++
			}
		}
		if p.levels[scope] == nil {
			p.levels[scope], p.open[scope], p.count[scope], p.closed[scope] = map[int][5]int{}, map[int][3]int{}, map[int]int{}, map[int][2]int{}
		}
		p.closed[scope][today] = closed
		p.levels[scope][today], p.open[scope][today], p.count[scope][today] = by, open, hosts
	}
}

// report records the read of Wazuh and then the reports of the other scanner about everything it looks at, like the
// server does.
func (p *past) report(t *testing.T, before *World, next *triage.Inventory) {
	t.Helper()
	ctx := t.Context()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	save := func(c *assets.Change) {
		c.Settle()
		had, err := p.db.WithFixes(ctx, c.Arrived())
		must(err)
		c.Back(had)
		c.Reopened, err = p.db.FixedBefore(ctx, c.Reopened)
		must(err)
		rows, err := c.Rows(p.now)
		must(err)
		must(p.db.ChangeReports(ctx, rows))
		p.set = c.Saved(rows)
	}
	group := func(_, _, own string) string { return cmp.Or(own, "Other") }
	handed := &assets.Handed{Now: p.now, Wazuh: next, GroupOf: group, Waiting: func(host string) ([]triage.Pending, error) { return p.db.PendingOf(ctx, host) },
		Texts: func(id string) ([]byte, error) { return p.db.ReportTexts(ctx, id) },
		PackagesOf: func(id, name string) (*report.Packages, error) {
			data, err := p.db.ReportPackages(ctx, id, name)
			if err != nil {
				return nil, err
			}
			return assets.Packages(data)
		},
		Judge: func(c *triage.Change, h *triage.Host, seen int) {
			_, known := p.exploited[c.CVE]
			if c.Days = int(p.now.Unix()/86400) - seen; c.Days <= p.settings.SLA.Deadlines().Allowed(c.Severity, known, triage.FactsOf(p.settings.HostContext, h).Critical) {
				c.OnTime = 1
			}
		}}
	met := p.set.Meet(p.wazuh, next)
	if before != nil {
		_, err := before.RecordWazuh(ctx, p.db, p.wazuh, next, 0, allUpdated, nil, met.Index())
		must(err)
		must(KeepPackages(ctx, p.db, p.wazuh, next))
	}
	save(met)
	p.wazuh = next
	there := map[string]bool{}
	for _, h := range p.hosts {
		there[h.Name] = p.scanned[h]
	}
	c := p.set.Change()
	for _, a := range p.set.All() {
		if !there[a.Name] {
			c.Remove(a, handed)
		}
	}
	save(c)
	c = p.set.Change()
	for _, h := range p.hosts {
		if !p.scanned[h] {
			continue
		}
		r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: cmp.Or(h.Kind, "host"), Name: h.Name, OS: h.OS}, Packages: &report.Packages{Worth: report.Complete, Versions: map[string][]string{}}}
		for _, x := range p.lives {
			r.Packages.Put("deb", x.pkg, "1.2") // what is not found any more was updated
		}
		for _, x := range p.lives {
			if x.end == 0 && x.host == h && x.by {
				f := report.Finding{CVE: x.cve, Package: x.pkg, Severity: string(triage.Levels[x.level]), Installed: "1.1-" + x.cve, Fixed: "1.2"}
				r.Packages.Put("deb", x.pkg, f.Installed)
				if x.level > 0 { // or else the score decides
					f.Score = new(float64(x.score) / 10)
				}
				r.Findings = append(r.Findings, f)
			}
		}
		handed.Group = h.Group
		_, err := c.Take(&r, handed)
		must(err)
	}
	save(c)
	p.inv = p.set.Inventory(next, group)
}

// fateOn is what the decisions of a day make of a finding, by the model of the fleet, with the severity that it has now or had
// last.
func (p *past) fateOn(x *life, day int) fate {
	if of, known := x.fates[day]; known {
		return of
	}
	end := time.Unix(int64(day+1)*86400, 0).UTC()
	one := *x.plainFinding
	if x.end > 0 {
		one.lost = nil
	}
	f := &fleet{now: end.Add(-time.Second), settings: p.settings, exploited: p.exploited, found: []*plainFinding{&one}}
	for _, c := range p.conf {
		if c.At < store.Stamp(end) {
			f.settings.Approval = c.Settings.Approval
		}
	}
	for _, e := range p.events {
		if e.At < store.Stamp(end) {
			f.events = append(f.events, e)
		}
	}
	f.judge()
	of := fateOpen
	if state := triage.States[one.state]; state == accepted {
		of = fateAccepted
	} else if one.state > triage.LastOpen {
		of = fateClosed
	}
	if x.fates == nil {
		x.fates = map[int]fate{}
	}
	x.fates[day] = of
	return of
}

func inScope(scope string, h *triage.Host, team string) bool {
	kind, id, _ := strings.Cut(scope, ":")
	return kind == "all" || kind == "team" && cmp.Or(team, noTeam) == id || kind == "group" && h.Group == id
}

// The report must have the numbers that somebody would have counted who saw everything happen.
func TestTheReportCountsWhatHappened(t *testing.T) {
	for seed := range uint64(12) {
		p := newPast(t, seed, 75)
		w, today := p.world(), int(p.now.Unix()/86400)
		w.Configured = p.conf
		for _, scope := range slices.Sorted(maps.Keys(p.levels)) { // in one order, so that the dates are the same each time
			for _, q := range []string{"", "period=month", "period=quarter", p.dates(), p.dates(), p.dates()} {
				p.compare(t, w, scope, q, today)
			}
			// The days after a team or group has lost its last host, when nothing is recorded for it.
			for d := today - 60; d < today; d++ {
				if p.count[scope][d] > 0 && p.count[scope][d+1] == 0 {
					for _, long := range []int{0, 1, 3, 9} {
						p.compare(t, w, scope, "period=dates&from="+isoDay(d+1)+"&to="+isoDay(min(today, d+1+long)), today)
					}
				}
			}
		}
		p.agree(t, w)
		p.db.Close()
		if t.Failed() {
			t.Fatalf("seed %d", seed)
		}
	}
}

// A team without hosts since the first day has one figure, that of the day before. It is not compared with itself.
func TestOneFigureIsNoComparison(t *testing.T) {
	s := series[int]{{10, 5}, {11, 7}}
	for _, x := range []struct {
		first, last int
		then        bool
	}{{12, 14, false}, {11, 14, true}, {10, 10, false}} {
		got := s.compare(&ReportPeriod{first: x.first, last: x.last}, nil, 99)
		if got.now == nil || (got.then != nil) != x.then {
			t.Errorf("%d to %d: %+v", x.first, x.last, got)
		}
	}
}

func (p *past) dates() string {
	today := int(p.now.Unix() / 86400)
	last := today - p.r.IntN(60)
	first := last - p.r.IntN(40)
	return "period=dates&from=" + isoDay(first) + "&to=" + isoDay(last)
}

func (p *past) compare(t *testing.T, w *World, scope, query string, today int) {
	t.Helper()
	q, _ := url.ParseQuery(query)
	span, err := w.PeriodOf(q)
	if err != nil {
		t.Fatal(err)
	}
	kind, id, _ := strings.Cut(scope, ":")
	team, group := "", ""
	if kind == "team" {
		team = id
	} else if kind == "group" {
		group = id
	}
	m, err := w.Management(t.Context(), p.db, span, team, group, 730)
	if err != nil {
		if p.count[scope][today] == 0 {
			return
		}
		t.Fatal(err)
	}
	same := func(what string, got, want any) {
		t.Helper()
		if a, b := fmt.Sprint(got), fmt.Sprint(want); a != b {
			t.Errorf("%s, %s, %s to %s: %s, expected %s", what, scope, span.First, span.Last, a, b)
		}
	}
	// The ends: the day before the first one and the last one, or what comes closest in the history. A team or a group
	// has none while it has no hosts.
	is := func(d int) bool { return p.count[scope][d] > 0 }
	then, now := span.first-1, span.last
	for back := 0; back < 7 && !is(then); back++ {
		then--
	}
	if !is(then) {
		for then = span.first; then < now && !is(then); then++ {
		}
	}
	for back := 0; back < 7 && !is(now) && now < today; back++ {
		now--
	}
	known := is(now) || now == today
	both := known && is(then) && then < now
	end := func(c Compared, figure func(day int) int) {
		t.Helper()
		if !known {
			same("no figure", c.Now == nil && c.Then == nil, true)
			return
		}
		same("now", *c.Now, figure(now))
		same("then is known", c.Then != nil, both)
		if both && c.Then != nil {
			same("then", []any{*c.Then, *c.ThenDay}, []any{figure(then), isoDay(then)})
		}
	}
	end(m.Critical, func(d int) int { return p.levels[scope][d][4] })
	end(m.Open, func(d int) int { return p.open[scope][d][0] })
	end(m.Overdue, func(d int) int { return p.open[scope][d][1] })
	if len(p.exploited) > 0 {
		end(m.Exploited, func(d int) int { return p.open[scope][d][2] })
	}
	end(m.Hosts.Compared, func(d int) int { return p.count[scope][d] })

	// What happened in between.
	in := func(d int) bool { return d >= span.first && d <= span.last }
	type cause struct {
		hosts, cves map[string]bool
		n, critical int
	}
	fixed, fresh := map[string]*cause{}, map[string]*cause{}
	note := func(to map[string]*cause, x *life) {
		c := to[x.pkg]
		if c == nil {
			c = &cause{hosts: map[string]bool{}, cves: map[string]bool{}}
			to[x.pkg] = c
		}
		c.hosts[x.host.ID], c.cves[x.cve] = true, true
		c.n++
		if x.level == 4 {
			c.critical++
		}
	}
	var moves [5][3]int // new, came back, fixed
	took, inTime, again := []int{}, 0, 0
	returned := func(x *life) bool {
		return slices.ContainsFunc(p.lives, func(y *life) bool { return y.cve == x.cve && y.host == x.host && y.born > x.end && y.born <= span.last })
	}
	for _, x := range p.lives {
		_, last := p.on[x.host.ID][0], p.on[x.host.ID][1]
		if !inScope(scope, x.host, x.team) || kind == "team" && last > 0 {
			continue // a host that is gone has no team
		}
		if in(x.born) && x.back {
			moves[x.came][1]++
		}
		// What was there on the first day of the history is not new.
		if in(x.born) && !x.back && x.how != "left" && x.born > p.begin {
			moves[x.level][0]++
			note(fresh, x)
		}
		if in(x.end) && x.how == "fixed" && returned(x) {
			again++
		} else if in(x.end) && x.how == "fixed" {
			moves[x.level][2]++
			note(fixed, x)
			took = append(took, x.end-x.seen)
			if x.inTime {
				inTime++
			}
		}
	}
	for level, x := range m.Balance.Levels {
		same("moves of "+string(triage.Levels[level]), [3]int{x.New, x.Reopened, x.Fixed}, moves[level])
		if fits := both && (then < span.first || then == p.begin); fits != (x.Other != nil) {
			t.Errorf("%s, %s to %s: the rest is %v", scope, span.First, span.Last, x.Other)
		} else if fits {
			same("other", *x.Other, *x.Now-*x.Then-x.New-x.Reopened+x.Fixed)
		}
	}
	if m.Balance.All.Other != nil && kind != "team" {
		// Only what went with its host has no other explanation, and a fix that did not last.
		rest := -again
		for _, x := range p.lives {
			if x.how != "left" || !inScope(scope, x.host, x.team) {
				continue
			}
			there := func(d int) int {
				if x.born <= d && x.end > d {
					return 1
				}
				return 0
			}
			if rest += there(now) - there(then); in(x.born) && x.back {
				rest--
			}
		}
		same("the rest", *m.Balance.All.Other, rest)
	}
	// The parts of the change of the open findings add up, and those of decisions are what was decided.
	if m.Parts != nil {
		x := m.Parts
		same("sum of the parts", x.New+x.Reopened+x.Fixed+x.CameBack+x.Unproven+x.Gone+x.Unreported+x.Accepted+x.Decided+x.Joined+x.Left+x.Closed+x.Other, *m.Open.Now-*m.Open.Then)
		same("parts of fixes", []int{x.Fixed, x.CameBack, x.Unproven}, []int{-len(took), -again, 0})
		// Only a finding that is there at the end can have come under a decision or have lost one. What a host had that left
		// after the period is not known any more.
		risks, others := 0, 0
		for _, x := range p.lives {
			if !inScope(scope, x.host, x.team) || p.on[x.host.ID][1] > 0 || x.born > now || x.end > 0 && x.end <= now {
				continue
			}
			was, is := p.fateOn(x, then), p.fateOn(x, now)
			for kind, n := range map[fate]*int{fateAccepted: &risks, fateClosed: &others} {
				if is == kind && was != kind {
					*n--
				} else if was == kind && is != kind && x.seen <= then {
					*n++
				}
			}
		}
		a, b := p.closed[scope][then], p.closed[scope][now]
		same("parts of decisions", []int{x.Accepted, x.Decided, x.Closed}, []int{risks, others, a[0] + a[1] - b[0] - b[1] - risks - others})
	} else if m.Balance.All.Other != nil {
		t.Errorf("%s, %s to %s: no parts", scope, span.First, span.Last)
	}
	slices.Sort(took)
	all := m.Repairs.Levels[0]
	same("fixes", []int{m.Fixes.Fixed, m.Fixes.OnTime, m.Fixes.Reopened, m.Repairs.CameBack, m.Repairs.Unproven}, []int{len(took), inTime, m.Balance.All.Reopened, again, 0})
	same("time to fix", []any{all.Fixes, all.InTime, value(all.Median)}, []any{m.Fixes.Fixed, m.Fixes.OnTime, value(m.Fixes.MedianDays)})
	if len(took) > 0 {
		same("median", *m.Fixes.MedianDays, took[(len(took)-1)/2])
	}
	causes := func(what string, got Causes, want map[string]*cause) {
		n := got.MoreFindings
		for _, c := range got.Packages {
			x := want[c.Pkg]
			if x == nil {
				t.Errorf("%s: no change in %q", what, c.Pkg)
				continue
			}
			same(what+" in "+c.Pkg, []int{c.Findings, c.Critical, c.Hosts, c.CVEs}, []int{x.n, x.critical, len(x.hosts), len(x.cves)})
			n += c.Findings
		}
		all := 0
		for _, x := range want {
			all += x.n
		}
		same(what, []int{got.Findings, n, len(got.Packages) + got.More}, []int{all, all, len(want)})
	}
	causes("fixed", m.Fixed, fixed)
	causes("new", m.New, fresh)

	if both {
		joined, left := map[string]bool{}, map[string]bool{}
		for _, x := range p.lives {
			if x.cve != stays || !inScope(scope, x.host, x.team) {
				continue
			}
			on := p.on[x.host.ID]
			there := func(d int) bool { return on[0] <= d && (on[1] == 0 || on[1] >= d) }
			if there(now) && !there(then) {
				joined[x.host.Name] = true
			}
			if !there(now) && there(then) {
				left[x.host.Name] = true
			}
		}
		for n := range joined {
			if left[n] {
				delete(joined, n)
				delete(left, n)
			}
		}
		same("hosts that came and went", []int{m.Hosts.JoinedCount, m.Hosts.LeftCount}, []int{len(joined), len(left)})
	}
	if m.Sentence == "" || strings.Contains(m.Sentence, "%!") {
		t.Errorf("sentence %q", m.Sentence)
	}
}

// agree compares the report with the overview, the other reports, the teams and the weekly message.
func (p *past) agree(t *testing.T, w *World) {
	t.Helper()
	same := func(what string, got, want any) {
		t.Helper()
		if a, b := fmt.Sprint(got), fmt.Sprint(want); a != b {
			t.Errorf("%s: %s, elsewhere %s", what, a, b)
		}
	}
	report := func(q url.Values, team string) *Management {
		span, err := w.PeriodOf(q)
		if err != nil {
			t.Fatal(err)
		}
		m, err := w.Management(t.Context(), p.db, span, team, "", 730)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	for day := range p.levels["all"] {
		at := time.Unix(int64(day)*86400, 0).UTC().Format(time.DateOnly)
		var rows []store.TeamCount
		for _, id := range []string{"a", "b", noTeam} {
			x := p.open["team:"+id][day]
			rows = append(rows, store.TeamCount{Team: id, Open: x[0], Overdue: x[1]})
		}
		if err := p.db.RecordTeams(t.Context(), at, rows); err != nil {
			t.Fatal(err)
		}
	}
	teams, err := w.TeamFigures(t.Context(), p.db)
	if err != nil {
		t.Fatal(err)
	}
	month, err := w.Remediation(t.Context(), p.db, ReportDays, "")
	if err != nil {
		t.Fatal(err)
	}
	all, o := report(nil, ""), w.Figures(&User{})
	same("overview", []int{*all.Overdue.Now, *all.Balance.All.Now, all.Next.LateHosts, *all.Hosts.Now}, []int{o.Overdue, o.Total, o.LateHosts, o.Hosts})
	// The same for each host group, counted from the list of hosts and from the list of vulnerabilities.
	for _, group := range []string{"web", "db", "Other"} {
		if !slices.ContainsFunc(w.Inv.Hosts, func(h triage.Host) bool { return h.Group == group }) {
			continue
		}
		span, err := w.PeriodOf(nil)
		if err != nil {
			t.Fatal(err)
		}
		m, err := w.Management(t.Context(), p.db, span, "", group, 730)
		if err != nil {
			t.Fatal(err)
		}
		hosts, late, found := 0, 0, 0
		for _, h := range w.Sum.Hosts {
			if w.Inv.Hosts[h.N].Group == group {
				hosts, late = hosts+h.Open, late+h.Overdue
			}
		}
		f, err := w.newFilter(url.Values{"group": {group}, "state": {"open"}}, &User{}, "")
		if err != nil {
			t.Fatal(err)
		}
		for i := range w.Inv.CVEs {
			f.each(i, func(int, finding) { found++ })
		}
		same("group "+group, []int{*m.Open.Now, *m.Open.Now, *m.Overdue.Now}, []int{hosts, found, late})
	}
	same("by severity", []any{all.Next.Open, all.Next.Overdue}, []any{o.OpenBySeverity, o.OverdueBySeverity})
	for i, u := range all.Next.Updates {
		same("update", *u, *o.Updates[i])
	}
	same("updates", len(all.Next.Updates), min(3, len(o.Updates)))
	// What to install first has one answer: the report begins like the page of the plan, for all and for a team.
	for _, team := range []string{"", "a", noTeam} {
		next := report(nil, team).Next
		plan, err := w.Plan(url.Values{"team": {team}, "asset": {next.Kind}})
		if err != nil {
			t.Fatal(err)
		}
		same("steps of "+team, fmt.Sprint(next.Steps), fmt.Sprint(plan.Steps[:min(3, len(plan.Steps))]))
	}
	same("reports", []any{all.Fixes.Fixed, all.Fixes.Reopened, value(all.Fixes.MedianDays), all.Repairs.NotFixed}, []any{month.Fixed, month.Reopened, value(month.MedianDays), month.NotFixed})
	for i, x := range month.BySeverity {
		same("fixed by severity", []int{all.Balance.Levels[i].Fixed, all.Balance.Levels[i].Reopened}, []int{x.Fixed, x.Reopened})
	}
	week := url.Values{"period": {"dates"}, "from": {isoDay(w.today() - 6)}, "to": {isoDay(w.today())}}
	for _, id := range []string{allTeams, "a", "b", noTeam} {
		trend, err := p.db.TeamTrend(t.Context(), id, isoDay(w.today()-7))
		if err != nil {
			t.Fatal(err)
		}
		last, err := w.LastDays(t.Context(), p.db, 7, id, 730)
		if err != nil {
			t.Fatal(err)
		}
		mail := w.Weekly(id, teams, month, trend, last)
		if mail == nil {
			continue
		}
		team := id
		if id == allTeams {
			team = ""
		}
		m := report(nil, team)
		same("mail of "+id, []int{*m.Open.Now, *m.Overdue.Now, m.Fixes.Fixed, m.Fixes.OnTime, m.Fixes.Reopened, value(m.Fixes.MedianDays), value(m.Exploited.Now)},
			[]int{mail.Open, mail.Overdue, mail.Fixed, mail.OnTime, mail.Reopened, value(mail.MedianDays), value(mail.Exploited)})
		same("what does not count, "+id, m.Repairs.NotFixed.text(), mail.NotFixed)
		sent := w.Monthly(id, m)
		same("monthly mail of "+id, []string{sent.Figures[0].Now, sent.Figures[3].Now, sent.Sentence}, []string{thousands(*m.Open.Now), thousands(*m.Overdue.Now), m.Sentence})
		m = report(week, team)
		same("a week ago, "+id, []int{*m.Open.Then, *m.Overdue.Then}, []int{mail.Before.Open, mail.Before.Overdue})
	}
}

// An installation from before the days were recorded with everything has less to compare. The report must not fill the
// gaps with guesses.
func TestAShortHistory(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	db, w := history(t, now), small("off", now)
	w.Settings.Owners = map[string]string{"g": "Web team"}
	w.Settings.HostOwners = []triage.TeamRule{{Match: "Web", Team: "g"}}
	w = NewWorld(w.Inv, nil, w.Settings, nil, nil, 7, 7, w.Now)
	for ago := 1; ago < 50; ago++ {
		day := now.AddDate(0, 0, -ago).Format(time.DateOnly)
		if err := db.RecordTrend(t.Context(), store.TrendPoint{Date: day, Values: []int{0, 0, 3, 2, 10}}); err != nil {
			t.Fatal(err)
		}
		if err := db.RecordTeams(t.Context(), day, []store.TeamCount{{Team: "g", Open: 9, Overdue: 5}, {Team: noTeam, Open: 1}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.RecordDay(t.Context(), db, "2027-02-28"); err != nil {
		t.Fatal(err)
	}
	p, _ := w.PeriodOf(nil)
	for _, x := range []struct {
		team, group, sentence string
		critical, open, hosts any
		rest                  bool
	}{
		// The findings by severity are known for all hosts, and what is open for every team.
		{"", "", "Critical findings fell by 8 (80%) in the last 30 days, but none of them is counted as fixed.", 10, 10, 3, true},
		{"g", "", "Web team: open findings fell by 6 (67%) in the last 30 days, but only 2 of them are counted as fixed.", 1, 9, 2, false},
		{"", "Web", "Web: critical findings stayed at 1 since 28 February 2027.", 1, 3, 2, false},
	} {
		m, err := w.Management(t.Context(), db, p, x.team, x.group, 730)
		if err != nil {
			t.Fatal(err)
		}
		got := []any{m.Sentence, *m.Critical.Then, *m.Open.Then, *m.Hosts.Then, m.Balance.All.Other != nil, m.Exploited.Then}
		want := []any{x.sentence, x.critical, x.open, x.hosts, x.rest, (*int)(nil)}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%v\nexpected %v", got, want)
		}
	}
	// Before the history there is nothing, and nothing is made up.
	q, _ := url.ParseQuery("period=dates&from=2026-06-01&to=2026-06-30")
	p, _ = w.PeriodOf(q)
	m, err := w.Management(t.Context(), db, p, "", "", 730)
	if err != nil {
		t.Fatal(err)
	}
	if m.Sentence != "Nothing was recorded in June 2026. The history begins on 11 January 2027." || m.Balance.All.Now != nil || m.Balance.All.New != 0 {
		t.Errorf("%q %+v", m.Sentence, m.Balance.All)
	}
}

func TestPeriods(t *testing.T) {
	w := small("off", time.Date(2027, 2, 9, 23, 0, 0, 0, time.UTC))
	for query, want := range map[string]string{
		"":               "2027-01-11 2027-02-09 in the last 30 days",
		"period=month":   "2027-01-01 2027-01-31 in January 2027",
		"period=quarter": "2026-10-01 2026-12-31 in the fourth quarter of 2026",
		"period=dates&from=2026-07-01&to=2026-09-30": "2026-07-01 2026-09-30 in the third quarter of 2026",
		"period=dates&from=2026-02-01&to=2026-02-28": "2026-02-01 2026-02-28 in February 2026",
		"period=dates&from=2026-02-03&to=2026-02-28": "2026-02-03 2026-02-28 from 3 February 2026 to 28 February 2026",
		"period=dates&from=2027-02-03&to=2027-02-09": "2027-02-03 2027-02-09 since 3 February 2027",
		"period=dates&from=2027-02-03&to=2027-02-03": "2027-02-03 2027-02-03 on 3 February 2027",
	} {
		q, _ := url.ParseQuery(query)
		p, err := w.PeriodOf(q)
		if err != nil {
			t.Fatal(query, err)
		}
		if got := p.First + " " + p.Last + " " + p.Name; got != want {
			t.Errorf("%s: %s, expected %s", query, got, want)
		}
	}
}

func TestTheSentenceNamesTheReason(t *testing.T) {
	begin, _ := dayNumber("2026-01-01")
	day := func(s string) *string { return &s }
	made := func(then, now, fresh, fixed int, change func(*Management)) string {
		other := now - then - fresh + fixed
		m := &Management{Period: &ReportPeriod{ID: "month", First: "2026-12-01", Last: "2026-12-31", Name: "in December 2026"}, Scope: &scope{Kind: allTeams}}
		m.Period.first, _ = dayNumber(m.Period.First)
		m.Critical = Compared{Then: &then, Now: &now, ThenDay: day("2026-11-30"), NowDay: day("2026-12-31")}
		m.Balance.Levels = make([]Moves, 5)
		m.Balance.Levels[4] = Moves{Then: &then, Now: &now, New: fresh, Fixed: fixed, Other: &other}
		m.Balance.All = m.Balance.Levels[4]
		m.Fixed.Packages = []Cause{{Pkg: "Browser", Critical: fixed * 2 / 3, Hosts: 51}, {Pkg: "Kernel", Critical: fixed / 3, Hosts: 9}}
		m.New.Packages = []Cause{{Pkg: "Library", Critical: fresh * 2 / 3, Hosts: 1}}
		if change != nil {
			change(m)
		}
		return m.say(begin)
	}
	for _, x := range []struct{ got, want string }{
		{made(10000, 8796, 300, 1504, nil), "Critical findings fell by 1,204 (12%) in December 2026, mostly because Browser was updated or removed on 51 hosts."},
		{made(10000, 9990, 1490, 1500, func(m *Management) { m.Fixed.Packages[0].Critical = 700 }), "Critical findings fell by 10 (<1%) in December 2026; the largest part of the fixes came from Browser, updated or removed on 51 hosts."},
		{made(1000, 400, 0, 100, nil), "Critical findings fell by 600 (60%) in December 2026, but only 100 of them are counted as fixed."},
		{made(1000, 400, 0, 100, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 4, 500 }), "Critical findings fell by 600 (60%) in December 2026, mostly because 4 hosts left; 100 were fixed."},
		{made(1000, 500, 0, 0, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 4, 500 }), "Critical findings fell by 500 (50%) in December 2026, mostly because 4 hosts left, not because of fixes."},
		// Half is not most of them.
		{made(1000, 801, 0, 100, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 2, 99 }), "Critical findings fell by 199 (20%) in December 2026; the largest part of the fixes came from Browser, updated or removed on 51 hosts."},
		{made(1000, 800, 0, 100, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 2, 100 }), "Critical findings fell by 200 (20%) in December 2026; the largest part of the fixes came from Browser, updated or removed on 51 hosts."},
		{made(1000, 799, 0, 100, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 2, 101 }), "Critical findings fell by 201 (20%) in December 2026, mostly because 2 hosts left; 100 were fixed."},
		{made(1000, 997, 0, 1, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 1, 2 }), "Critical findings fell by 3 (<1%) in December 2026, mostly because 1 host left; 1 was fixed."},
		{made(1000, 1200, 200, 0, func(m *Management) { m.New.Packages[0].Critical = 100 }), "Critical findings rose by 200 (20%) in December 2026; the largest part of the new ones is in Library, on 1 host."},
		// What came without being new does not hide the fixes.
		{made(1000, 950, 50, 100, func(m *Management) { m.Hosts.LeftCount, m.Hosts.LeftCritical = 2, 50 }), "Critical findings fell by 50 (5%) in December 2026; the largest part of the fixes came from Browser, updated or removed on 51 hosts."},
		// Of the 50 findings of the host that left, a decision had closed 30.
		{made(100, 40, 0, 40, func(m *Management) {
			m.Open, m.Critical = m.Critical, Compared{}
			m.Fixed.Packages[0].Findings, m.Hosts.LeftCount, m.Hosts.LeftFindings, m.Parts = 30, 1, 50, &Parts{Fixed: -40, Left: -20}
		}), "Open findings fell by 60 (60%) in December 2026; the largest part of the fixes came from Browser, updated or removed on 51 hosts."},
		{made(1000, 1600, 700, 100, nil), "Critical findings rose by 600 (60%) in December 2026, mostly because of new findings in Library on 1 host."},
		{made(1000, 1600, 700, 100, func(m *Management) { m.Hosts.JoinedCount, m.Hosts.JoinedCritical = 14, 500 }), "Critical findings rose by 600 (60%) in December 2026, mostly because 14 hosts joined; more hosts is not worse security."},
		// Newcomers that are at least as many as the change hide what happened to the others.
		{made(75313, 76847, 41285, 840, func(m *Management) {
			m.Hosts.JoinedCount, m.Hosts.JoinedCritical, m.Hosts.JoinedKinds = 400, 12247, map[string]int{"image": 400}
		}), "Critical findings rose by 1,534 (2%) in December 2026, because 400 images joined; without these, critical findings fell by 10,713."},
		{made(100, 140, 60, 20, func(m *Management) { m.Hosts.JoinedCount, m.Hosts.JoinedCritical = 1, 40 }), "Critical findings rose by 40 (40%) in December 2026, because 1 host joined; without these, their number stayed the same."},
		{made(100, 90, 60, 70, func(m *Management) { m.Hosts.JoinedCount, m.Hosts.JoinedCritical = 3, 30 }), "Critical findings fell by 10 (10%) in December 2026, mostly because Browser was updated or removed on 51 hosts. In this time 3 hosts joined; without these, critical findings fell by 40."},
		{made(100, 90, 60, 70, func(m *Management) { m.Hosts.JoinedCount, m.Hosts.JoinedCritical = 3, 9 }), "Critical findings fell by 10 (10%) in December 2026, mostly because Browser was updated or removed on 51 hosts."},
		{made(50, 50, 7, 7, func(m *Management) { m.Hosts.JoinedCount, m.Hosts.JoinedCritical = 2, 5 }), "Critical findings stayed at 50 in December 2026: 7 were fixed, and as many are new or came back. In this time 2 hosts joined; without these, critical findings fell by 5."},
		{made(0, 3, 3, 0, func(m *Management) { m.New.Packages = nil }), "Critical findings rose by 3 in December 2026."},
		{made(50, 50, 7, 7, nil), "Critical findings stayed at 50 in December 2026: 7 were fixed, and as many are new or came back."},
		{made(50, 50, 0, 0, nil), "Critical findings stayed at 50 in December 2026."},
		{made(50, 40, 0, 10, func(m *Management) { m.Scope = &scope{Kind: "team", Name: "OT"}; m.Balance.Levels[4].Other = nil }), "OT: critical findings fell by 10 (20%) in December 2026."},
	} {
		if x.got != x.want {
			t.Errorf("%s\nexpected: %s", x.got, x.want)
		}
	}
}
