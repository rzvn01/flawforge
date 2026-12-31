package app

import (
	"cmp"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// plainFinding is a CVE on a host as this test works it out, one by one and without any index.
type plainFinding struct {
	cve, pkg            string
	host                *triage.Host
	level, score, seen  int // score is ten times the CVSS score, -1 for none
	state, due          int
	late, kev, fix      bool
	unconfirmed, raised bool
	team                string
	by                  *triage.Event
	all                 []string // the packages of the CVE that can be on the host
	lost                *triage.Loss
}

// in tells whether the finding is in a package.
func (f *plainFinding) in(pkg string) bool { return f.pkg == pkg || slices.Contains(f.all, pkg) }

func (f *plainFinding) code() int { return f.level*128 + f.score + 1 }

type fleet struct {
	held      map[string]string   // who has taken a finding, by CVE and host
	named     map[string][]string // the packages that Wazuh names, by CVE and host; nil when an earlier version read them
	r         *rand.Rand
	now       time.Time
	inv       *triage.Inventory
	settings  config.Settings
	exploited map[string]Exploit
	found     []*plainFinding
	events    []triage.Event
	reported  map[string][]string    // packages that reports name, by host and by CVE and host
	repairs   map[[3]string][]string // the versions with which reports say that a package is repaired, by CVE, host and package
	fixes     map[[3]string]bool     // by CVE, family and package, whether a version is known that fixes it
}

// call says what a finding is called on its own host: the package under which the CVE is listed, if this host can have
// it, or else the first by name.
func (f *fleet) call(x *plainFinding, main string) {
	// A finding with packages of its own has these, and others on the same system do not matter.
	named, known := f.named[x.cve+" "+x.host.ID], map[string]bool{}
	for key, fix := range f.fixes {
		if key[0] == x.cve && key[1] == triage.OSFamily(x.host.OS) && (named == nil || slices.Contains(named, key[2])) {
			known[key[2]] = fix
		}
	}
	x.pkg, x.all = main, slices.Sorted(maps.Keys(known))
	if _, ok := known[main]; !ok && len(x.all) > 0 {
		x.pkg = x.all[0]
	}
}

func newFleet(seed uint64) *fleet {
	f := &fleet{fixes: map[[3]string]bool{}, r: rand.New(rand.NewPCG(seed, 7)), now: time.Date(2028, 2, 27, 23, 30, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	f.settings.Owners = map[string]string{"a": "Team A", "b": "Team B", "c": "Team C"}
	f.settings.HostOwners = []triage.TeamRule{{Match: "web", Team: "a"}, {Match: "h*3", Team: "b"}}
	f.settings.HostContext = []triage.FactRule{{Match: "h-1*", Critical: true}}
	f.settings.SLA.CriticalShare = 1 + f.r.IntN(100)
	// Some hosts have other days: by name, by owner team and by group. Its own numbers, so that the fleet stays as it was.
	if other := rand.New(rand.NewPCG(seed, 11)); seed%2 == 0 {
		for _, r := range []triage.DeadlineRule{{Match: "h-2*"}, {Team: "b"}, {Match: "db"}} {
			r.Days, r.KEV = map[triage.Level]int{}, 1+other.IntN(60)
			for _, level := range triage.Levels {
				r.Days[level] = 1 + other.IntN(90)
			}
			f.settings.DeadlineRules = append(f.settings.DeadlineRules, r)
		}
	}
	if seed%3 > 0 {
		f.named = map[string][]string{}
	}
	b, hosts := triage.NewBuilder(), []*triage.Host{}
	for i := range f.r.IntN(25) {
		h := &triage.Host{ID: fmt.Sprintf("%03d@h-%d", i, i), Name: fmt.Sprintf("h-%d", i), Group: pick(f.r, "web", "db", "Other"), OS: pick(f.r, "Ubuntu 22.04", "Windows 11", "Unknown", "")}
		hosts = append(hosts, h)
		b.AddHost(h)
	}
	first := map[string]string{} // package of each CVE
	known := map[string]*plainFinding{}
	for range f.r.IntN(400) * min(1, len(hosts)) {
		h, cve, pkg := hosts[f.r.IntN(len(hosts))], fmt.Sprintf("CVE-2027-%04d", f.r.IntN(20)), fmt.Sprintf("pkg-%d", f.r.IntN(6))
		level, score := f.r.IntN(5), f.r.IntN(102)-1
		seen := f.now.AddDate(0, 0, -f.r.IntN(60))
		rec := &triage.Record{CVE: cve, Severity: triage.Levels[level], Package: pkg, Seen: seen}
		if score >= 0 {
			s := float64(score) / 10
			rec.Score = &s
		}
		if first[cve] == "" {
			first[cve] = pkg
			if f.r.IntN(5) == 0 {
				f.exploited[cve] = Exploit{Added: "2027-01-01"}
			}
		}
		if f.r.IntN(3) == 0 {
			rec.Condition = "Package less than 1.2"
		}
		if err := b.Add(h, rec); err != nil {
			panic(err)
		}
		if f.named != nil {
			f.named[cve+" "+h.ID] = append(f.named[cve+" "+h.ID], pkg)
		}
		key := [3]string{cve, triage.OSFamily(h.OS), pkg}
		f.fixes[key] = f.fixes[key] || rec.Condition != ""
		x := known[cve+h.ID]
		if x == nil {
			x = &plainFinding{cve: cve, host: h, score: -1, seen: 1 << 20, team: triage.TeamOf(f.settings.HostOwners, h)}
			known[cve+h.ID] = x
			f.found = append(f.found, x)
		}
		if level*128+score+1 > x.code() {
			x.level, x.score = level, score
		}
		x.seen = min(x.seen, int(seen.Unix()/86400))
	}
	if f.inv = b.Finish(f.now); f.named == nil {
		f.inv.Own, f.inv.Sets = nil, nil
	}
	plan := &plainPlan{f: f}
	plan.join()
	for _, x := range f.found {
		f.call(x, first[x.cve])
		x.fix = plan.needs(x) != nil
		_, x.kev = f.exploited[x.cve]
	}
	return f
}

func pick[T any](r *rand.Rand, from ...T) T { return from[r.IntN(len(from))] }

func texts[T ~string](all []T) (out []string) {
	for _, text := range all {
		out = append(out, string(text))
	}
	return
}

func (f *fleet) world() *World {
	return NewWorld(f.inv, slices.Clone(f.events), &f.settings, f.exploited, nil, 7, 7, func() time.Time { return f.now })
}

// act has somebody do something. A refusal is fine: it changes nothing.
func (f *fleet) act() {
	r, w := f.r, f.world()
	u := &User{Name: "N", Actor: pick(r, "ann", "bob", "root"), Edit: true, Admin: true}
	state := pick(r, triage.States[1:]...)
	t := Terms{State: &state, Owner: text(pick(r, "a", "b", "c"))}
	if state == "Risk accepted" || r.IntN(4) == 0 {
		t.Expires = text(f.now.AddDate(0, 0, 1+r.IntN(20)).Format(time.DateOnly))
	}
	var made []triage.Event
	any := func(list []*triage.Event) string {
		if len(list) == 0 {
			return ""
		}
		return pick(r, list...).ID
	}
	switch r.IntN(15) {
	case 12, 13:
		f.lose()
	case 14:
		made, _, _ = w.CheckLost(&Check{List: url.Values{"group": {pick(r, "", "web")}}, Owner: "a", Revision: len(f.events)}, u)
	case 0:
		made, _ = w.Edit(any(w.Sum.Active), len(f.events), t, u)
	case 1:
		made, _ = w.Revoke(any(w.Sum.Active), "", len(f.events), u)
	case 2:
		made, _ = w.Revoke(any(w.Sum.Waiting), "", len(f.events), u)
	case 3, 4:
		made, _ = w.Approve([]string{any(w.Sum.Waiting)}, u)
	case 5:
		made, _ = w.Undo([]string{any(slices.Concat(w.Sum.Active, w.Sum.Waiting))}, u)
	case 6:
		f.settings.Approval = pick(r, "off", "off", "analyst", "admin")
		f.now = f.now.Add(time.Duration(r.IntN(120)) * time.Hour)
	default:
		if len(f.found) == 0 {
			return
		}
		x := pick(r, f.found...)
		q := &Request{Terms: t, CVE: x.cve, Scope: pick(r, "all", "os", "group", "selection", "host"), Severity: triage.Level(pick(r, "all", "Critical", "High", "Medium")), Future: r.IntN(2) == 0}
		switch q.Scope {
		case "all":
			q.Value = "*"
		case "os":
			q.Value = x.host.OS
		case "group":
			q.Value = x.host.Group
		case "host":
			q.Value = x.host.ID
		case "selection":
			q.Value = "Selected hosts"
			for _, y := range f.found {
				if y.cve == x.cve && (y == x || r.IntN(2) == 0) {
					q.Hosts = append(q.Hosts, y.host.ID)
				}
			}
		}
		if p, err := w.Propose(q, u); err == nil {
			q.Fingerprint = p.Fingerprint
			made, _ = w.Decide(q, u)
		}
	}
	f.events = append(f.events, made...)
}

// lose has a scanner stop reporting some findings, or report them again.
func (f *fleet) lose() {
	for _, x := range f.found {
		if f.r.IntN(4) == 0 {
			if x.lost == nil {
				x.lost = &triage.Loss{Since: f.now, Why: pick(f.r, triage.WhyShrunk, triage.WhyUnproven, triage.WhySignedIn)}
				if f.r.IntN(3) == 0 { // Wazuh lost it, and its program is still there
					x.lost.Waiting = &triage.Pending{Change: triage.Change{Day: isoDay(int(f.now.Unix() / 86400)), Why: x.lost.Why}, Flawed: "Tool A 7.0", FlawedAt: f.now}
				}
			} else if p := x.lost.Waiting; p != nil && f.r.IntN(2) == 0 { // the list of programs shows it again
				again := *p
				again.FlawedAt = f.now
				next := *x.lost
				next.Waiting = &again
				x.lost = &next
			} else {
				x.lost = nil
			}
		}
	}
	f.markLost()
}

// markLost notes in the inventory what is lost, which the server does for each new one.
func (f *fleet) markLost() {
	at := map[int]*triage.Loss{}
	for _, x := range f.found {
		if x.lost != nil {
			at[f.inv.Finding(f.inv.CVE(x.cve), f.inv.Host(x.host.ID))] = x.lost
		}
	}
	f.inv.SetLost(at)
}

// judge works out what applies to each finding from the words in the documentation.
func (f *fleet) judge() {
	at := func(id string, is func(*triage.Event) bool) int {
		return slices.IndexFunc(f.events, func(e triage.Event) bool { return is(&e) && id != "" })
	}
	approval := func(id string) int { return at(id, func(e *triage.Event) bool { return e.Approves == id }) }
	inForce := func(e *triage.Event) bool { return !e.Waiting || approval(e.ID) >= 0 }
	var place func(e *triage.Event) int
	place = func(e *triage.Event) int {
		if e.Replaces != "" {
			return place(&f.events[at(e.Replaces, func(o *triage.Event) bool { return o.ID == e.Replaces })])
		}
		return max(approval(e.ID), at(e.ID, func(o *triage.Event) bool { return o.ID == e.ID }))
	}
	rank := map[string]int{"all": 1, "os": 2, "group": 3, "selection": 4, "host": 4}
	for _, x := range f.found {
		x.state, x.by, x.unconfirmed, x.raised, x.due, x.late = 0, nil, false, false, triage.Never, false
		var best, sure *triage.Event
		better := func(a, b *triage.Event) bool {
			if b == nil || rank[a.Scope] != rank[b.Scope] {
				return b == nil || rank[a.Scope] > rank[b.Scope]
			}
			if a.Future != b.Future {
				return !a.Future
			}
			return place(a) > place(b)
		}
		var over func(old *triage.Event) bool
		doubt := func(e *triage.Event) bool {
			since, _ := time.Parse(time.RFC3339, e.FixedAt)
			if e.State != "Fixed" || f.now.Sub(since) <= 7*24*time.Hour {
				return false
			}
			// Nobody reports it any more, so nobody could confirm it.
			return x.lost == nil || x.lost.Waiting != nil && x.lost.Waiting.FlawedAt.After(since) || f.settings.Approval != "off" && (!e.Waiting && !since.Before(x.lost.Since) || over(e))
		}
		applies := func(e *triage.Event) bool {
			value := map[string]string{"all": "*", "selection": "Selected hosts", "os": x.host.OS, "group": x.host.Group, "host": x.host.ID}[e.Scope]
			return value == e.Value && (e.Future || slices.Contains(e.Hosts, x.host.ID))
		}
		upTo := func(e *triage.Event) bool {
			most := slices.Index(triage.Levels, e.MaxSeverity)
			return x.level <= most && (x.level > 0 || most == 0 || most == 4 || e.Unrated)
		}
		// While decisions need approval, a decision that closes this does not come back after a newer one that counted instead.
		over = func(old *triage.Event) bool {
			if f.settings.Approval == "off" || !slices.Contains([]triage.State{"Risk accepted", "Not affected", "False positive", "Fixed", "Duplicate", triage.Checked}, old.State) {
				return false
			}
			agreed := func(e *triage.Event) int {
				return max(approval(e.ID), at(e.ID, func(o *triage.Event) bool { return o.ID == e.ID }))
			}
			for i := range f.events {
				e := &f.events[i]
				if e.CVE != x.cve || e.Revokes != "" || e.Approves != "" || e.State == triage.Checked || !inForce(e) || agreed(e) < agreed(old) || !applies(e) || !upTo(e) ||
					at(e.ID, func(o *triage.Event) bool { return o.Replaces == e.ID && inForce(o) }) >= 0 ||
					rank[e.Scope] < rank[old.Scope] || rank[e.Scope] == rank[old.Scope] && e.Future && !old.Future {
					continue
				}
				end := at(e.ID, func(o *triage.Event) bool { return o.Revokes == e.ID })
				if end < 0 {
					if e.Expires != "" && f.now.Format(time.DateOnly) >= e.Expires {
						return true
					}
					continue
				}
				began, _ := time.Parse(time.RFC3339, e.At)
				ended, _ := time.Parse(time.RFC3339, f.events[end].At)
				alone := !slices.ContainsFunc(f.events[i+1:end], func(o triage.Event) bool { return o.CVE == x.cve })
				if e.Replaces != "" || e.Waiting || !alone || f.events[end].Actor != e.Actor || ended.Sub(began) >= 10*time.Minute {
					return true
				}
			}
			return false
		}
		matching, again := false, false
		for i := range f.events {
			e := &f.events[i]
			if e.CVE != x.cve || e.Revokes != "" || e.Approves != "" || !inForce(e) || e.Expires != "" && f.now.Format(time.DateOnly) >= e.Expires ||
				at(e.ID, func(o *triage.Event) bool { return o.Revokes == e.ID || o.Replaces == e.ID && inForce(o) }) >= 0 {
				continue
			}
			if !applies(e) {
				continue
			}
			if checked, _ := time.Parse(time.RFC3339, e.FixedAt); e.State == triage.Checked && (x.lost == nil || !x.lost.Since.Before(checked) || x.lost.Waiting != nil && x.lost.Waiting.FlawedAt.After(checked)) {
				continue
			}
			matching = true
			if !upTo(e) {
				continue
			}
			if e.State != "Fixed" && over(e) {
				again = true
				continue
			}
			if better(e, best) {
				best = e
			}
			if !doubt(e) && better(e, sure) {
				sure = e
			}
		}
		x.raised = matching && best == nil && !again
		x.unconfirmed = best != nil && doubt(best)
		if x.unconfirmed {
			best = sure
		}
		if best != nil {
			x.by, x.state = best, slices.Index(triage.States, best.State)
		}
		if x.state < 3 {
			days, kev := f.settings.SLA.Days[triage.Levels[x.level]], f.settings.SLA.KEV
			if rules := f.settings.DeadlineRules; len(rules) > 0 {
				for i, fits := range []bool{strings.HasPrefix(x.host.Name, "h-2"), x.team == "b", x.host.Group == "db"} {
					if fits {
						days, kev = rules[i].Days[triage.Levels[x.level]], rules[i].KEV
						break
					}
				}
			}
			if x.kev {
				days = min(days, kev)
			}
			if strings.HasPrefix(x.host.Name, "h-1") {
				days = max(1, (days*f.settings.SLA.CriticalShare+99)/100)
			}
			x.due = x.seen + days
			x.late = x.due < int(f.now.Unix()/86400)
		}
	}
}

func packagesNamed(all []string) (out []triage.HostPackage) {
	for _, name := range all {
		out = append(out, triage.HostPackage{Name: name})
	}
	return
}

func isLost(x *plainFinding) bool { return x.lost != nil }

type sums struct{ n, pending, critical, late, open int }

func add(list []*plainFinding, is func(*plainFinding) bool) (s sums) {
	for _, x := range list {
		if !is(x) {
			continue
		}
		s.n++
		if x.state == 0 {
			s.pending++
			if x.level == 4 {
				s.critical++
			}
		}
		if x.late {
			s.late++
		}
		if x.state < 3 {
			s.open++
		}
	}
	return
}

// The same number must be the same everywhere: in the overview, the lists with any filter, the panels, the exports, the
// teams and the messages.
func TestEveryCountIsTheSameEverywhere(t *testing.T) {
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for seed := range uint64(60) {
		f := newFleet(seed)
		for range 3 {
			for range 40 {
				f.act()
			}
			f.judge()
			f.compare(t, db)
			if t.Failed() {
				t.Fatalf("seed %d, %d findings, %d entries", seed, len(f.found), len(f.events))
			}
		}
	}
}

func (f *fleet) compare(t *testing.T, db *store.Store) {
	w := f.world()
	same := func(what string, got, want any) {
		t.Helper()
		if a, b := fmt.Sprint(got), fmt.Sprint(want); a != b {
			t.Errorf("%s: %s, expected %s", what, a, b)
		}
	}
	u := &User{Actor: "x", Groups: []string{"a", "c"}}
	holders := &Holders{Mark: fmt.Sprint(f.r.Uint64())}
	f.held = map[string]string{}
	for _, x := range f.found {
		if who := pick(f.r, "", "", "x", "y"); who != "" {
			f.held[x.cve+" "+x.host.ID] = who
			holders.Rows = append(holders.Rows, store.Holder{CVE: x.cve, Host: x.host.ID, Actor: who, At: "2027-01-01"})
		}
	}
	w.SetHolders(holders)
	all := add(f.found, func(*plainFinding) bool { return true })
	cves, byStatus := map[string]bool{}, [9][5]int{}
	unconfirmed := 0
	for _, x := range f.found {
		cves[x.cve] = true
		byStatus[x.state][x.level]++
		if x.unconfirmed {
			unconfirmed++
		}
	}
	o := w.Figures(u)
	same("overview", []int{o.Total, o.CVEs, o.Critical, o.Overdue, o.Unconfirmed, o.Totals[0], o.Unreported}, []int{all.n, len(cves), all.critical, all.late, unconfirmed, all.pending, add(f.found, isLost).open})
	same("missing in a list of Windows", o.Unlisted, add(f.found, func(x *plainFinding) bool { return isLost(x) && x.lost.Why == triage.WhySignedIn }).open)
	if o.Unlisted > 0 {
		link, _ := w.List(url.Values{"state": {"open"}, "why": {triage.WhySignedIn}}, u, false)
		same("behind the choice", *link.Findings, o.Unlisted)
	}
	if o.Unreported > 0 {
		link, _ := w.List(url.Values{"state": {"open"}, "unreported": {"yes"}}, u, false)
		same("behind the link", *link.Findings, o.Unreported)
	}
	same("by status", o.ByStatus, byStatus)

	u.Admin, u.Edit = true, true
	o = w.Figures(u)
	for query, n := range map[string]int{"kind=mine&open=late": o.Mine, "kind=expiring": o.Expiring, "kind=waiting": o.Waiting, "kind=waiting&approve=yes": o.ToApprove, "kind=assets&mine=yes": o.MyHosts,
		"kind=cves&kev=yes": o.KEVCVEs, "kind=cves&kev=yes&state=Needs+review": o.KEVPending, "kind=cves&state=Needs+review": o.PendingCVEs} {
		q, _ := url.ParseQuery(query)
		list, _ := w.List(q, u, false)
		sheet, _ := w.Table(q, u)
		same(query, []int{list.Total, len(sheet) - 1}, []int{n, n})
	}
	same("exploited and past due", o.KEVOverdue, add(f.found, func(x *plainFinding) bool { return x.kev }).late)
	alerts := map[string]int{}
	for _, c := range w.OpenExploited() {
		alerts[c.ID] = len(c.Teams)
	}
	expected := map[string]map[string]bool{}
	for _, x := range f.found {
		if x.kev && x.state < 3 {
			if expected[x.cve] == nil {
				expected[x.cve] = map[string]bool{}
			}
			expected[x.cve][cmp.Or(x.team, noTeam)] = true
		}
	}
	same("alerts", len(alerts), len(expected))
	for id, teams := range expected {
		same("teams of "+id, alerts[id], len(teams))
	}

	// Hosts, and the teams they belong to.
	hosts, _ := w.List(url.Values{"kind": {"assets"}, "limit": {"500"}}, u, false)
	sheet, _ := w.Table(url.Values{"kind": {"assets"}}, u)
	same("host rows", []int{hosts.Total, len(sheet) - 1}, []int{len(f.inv.Hosts), len(f.inv.Hosts)})
	late, critical, lostHosts := 0, 0, 0
	for i, item := range hosts.Items {
		h := item.(HostRow)
		want := add(f.found, func(x *plainFinding) bool { return x.host.ID == h.ID })
		same("host", sums{h.Total, h.Pending, h.Critical, h.Overdue, h.Open}, want)
		same("not reported", h.Lost, add(f.found, func(x *plainFinding) bool { return isLost(x) && x.host.ID == h.ID }).open)
		lostHosts += min(1, h.Lost)
		cells := []string{number(want.n), number(want.critical), number(want.pending), number(want.late)}
		if want.n == 0 && !h.HadFindings { // these fleets are in Wazuh only
			cells = []string{"no data", "", "", ""}
		}
		same("host exported", sheet[i+1][10:14], cells)
		page, _ := w.HostPage(h.ID)
		same("host page", len(page.CVEs), want.n)
		for _, c := range page.CVEs {
			x := f.found[slices.IndexFunc(f.found, func(x *plainFinding) bool { return x.cve == c.ID && x.host.ID == h.ID })]
			same("packages of "+c.ID+" on "+h.ID, c.Pkg, joinNames(x.all, f.named != nil || len(x.all) == 1))
		}
		late, critical = late+min(1, want.late), critical+min(1, want.critical)
	}
	only, _ := w.List(url.Values{"kind": {"assets"}, "unreported": {"yes"}}, u, false)
	same("hosts with something not reported", only.Total, lostHosts)
	same("hosts in the overview", []int{o.LateHosts, o.CriticalHosts}, []int{late, critical})
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	attention := w.Attention(5, f.now, nil)
	for _, team := range teams {
		mine := func(x *plainFinding) bool { return cmp.Or(x.team, noTeam) == team.ID }
		same("team "+team.ID, sums{team.Total, team.Pending, team.Critical, team.Overdue, team.Open}, add(f.found, mine))
		same("exploited", team.KEV, add(f.found, func(x *plainFinding) bool { return mine(x) && x.kev }).open)
	}
	for _, team := range []string{allTeams, noTeam, "a", "b"} {
		var got, want [5]int
		if a := attention[team]; a != nil {
			got[2], got[4] = a.Unconfirmed, a.Unreported
			for _, n := range a.Missed {
				got[3] += n
			}
			for _, n := range a.Late {
				got[0] += n
			}
			for _, n := range a.Soon {
				got[1] += n
			}
		}
		for _, x := range f.found {
			if team != allTeams && cmp.Or(x.team, noTeam) != team {
				continue
			}
			today := int(f.now.Unix() / 86400)
			if x.due == today-1 {
				want[0]++
			} else if x.late {
				want[3]++
			}
			if x.due >= today && x.due <= today+5 {
				want[1]++
			}
			if x.lost != nil && x.state < 3 {
				want[4]++
			}
			if x.unconfirmed {
				want[2]++
			}
		}
		same("digest of "+team, got, want)
	}

	// Packages. A finding counts for the first package that its CVE was seen with, or for the one that its own host has.
	packages, _ := w.List(url.Values{"kind": {"packages"}, "limit": {"500"}}, u, false)
	for _, item := range packages.Items {
		p := item.(*Package)
		in := func(x *plainFinding) bool { return x.in(p.Pkg) }
		s, on, of := add(f.found, in), map[string]bool{}, map[string]bool{}
		for _, x := range f.found {
			if in(x) {
				on[x.host.ID], of[x.cve] = true, true
			}
		}
		fixes := add(f.found, func(x *plainFinding) bool { return in(x) && x.fix })
		same("what the update of a package fixes", []int{p.Fixes.Pending, p.Fixes.Critical, p.Fixes.Overdue, p.Fixed + p.NoFix}, []int{fixes.pending, fixes.critical, fixes.late, p.CVEs})
		same("package", []int{p.CVEs, p.Hosts, p.Findings, p.Pending, p.Critical, p.Overdue}, []int{len(of), len(on), s.n, s.pending, s.critical, s.late})
	}

	// Decisions and the hosts they decide.
	events, _ := w.List(url.Values{"kind": {"events"}, "audit": {"yes"}, "limit": {"500"}}, u, false)
	covered := map[string]int{}
	for _, r := range w.InForce() {
		covered[r.CVE+r.State] += len(r.Hosts)
	}
	for _, item := range events.Items {
		d := item.(Decision)
		if !d.Active {
			continue
		}
		s := add(f.found, func(x *plainFinding) bool { return x.by != nil && x.by.ID == d.ID })
		same("decision", []int{*d.Covered, *d.Overdue}, []int{s.n, s.late})
		covered[d.CVE+string(d.State)] -= s.n
	}
	for what, n := range covered {
		same("statement about "+what, n, 0)
	}
	for id := range cves {
		page, _ := w.Detail(id)
		for _, h := range page.Hosts {
			x := f.found[slices.IndexFunc(f.found, func(x *plainFinding) bool { return x.cve == id && x.host.ID == h.ID })]
			same(id+" on "+h.ID, []any{h.State, h.Code, h.Overdue, h.Unconfirmed != nil, h.Raised}, []any{triage.States[x.state], x.code(), x.late, x.unconfirmed, x.raised})
		}
	}
	for range 40 {
		f.compareList(same, w, u)
	}
}

func (f *fleet) compareList(same func(string, any, any), w *World, u *User) {
	r, q := f.r, url.Values{"limit": {"500"}}
	q.Set("sort", pick(r, "", "hosts", "due", "score", "id"))
	set := func(key string, values ...string) string {
		v := ""
		if r.IntN(3) == 0 {
			v = pick(r, values...)
		}
		q.Set(key, v)
		return v
	}
	// One or two of them, in either form.
	states, levels := append([]triage.State{triage.Open, triage.InProgress, "Needs review"}, triage.States...), triage.Levels
	some := func(all []string) string {
		if r.IntN(3) == 0 {
			return pick(r, all...) + "," + pick(r, all...)
		}
		return pick(r, all...)
	}
	form := func(text string) string {
		if r.IntN(2) == 0 {
			return triage.Word(text)
		}
		return text
	}
	state, severity := set("state", form(some(texts(states)))), set("severity", form(some(texts(levels))))
	group, team, pkg, search := set("group", "web", "db"), set("team", "a", "b", noTeam), set("pkg", "pkg-1", "pkg-2"), set("q", "000", "PKG-3")
	mine, late, kev, fix, open := set("mine", "yes"), set("overdue", "yes"), set("kev", "yes"), set("fix", "yes", "no", "unexplained", "will-not-fix"), set("unconfirmed", "yes")
	// Those on risk: all of them have to fit, or one of them. Beside each stands what it lists alone, unless all have to fit.
	match, risks := set("match", "any", "all"), 0
	for _, on := range []string{mine, late, kev} {
		if on != "" {
			risks++
		}
	}
	one := match == "any" && risks > 1
	alone := match == "any" && risks > 0
	taken := set("taken", HeldWords...)
	held := func(x *plainFinding) bool {
		who := f.held[x.cve+" "+x.host.ID]
		return taken == "" || taken == "me" && who == "x" || taken == "somebody" && who != "" || taken == "nobody" && who == ""
	}
	lost := cmp.Or(set("why", triage.WhyShrunk, triage.WhyUnproven, triage.WhySignedIn), set("unreported", "yes"))
	host := ""
	if len(f.inv.Hosts) > 0 {
		host = set("host", f.inv.Hosts[r.IntN(len(f.inv.Hosts))].ID)
	}
	own := func(x *plainFinding) bool { return x.team == "a" || x.team == "c" }
	ofTeam := func(x *plainFinding) bool { return team == "" || cmp.Or(x.team, noTeam) == team }
	inTeam := func(x *plainFinding) bool { return ofTeam(x) && (mine == "" || one || own(x)) }
	base := func(x *plainFinding) bool {
		text := x.cve + " " + x.pkg + " " + strings.Join(x.all, " ")
		if host != "" { // it can be any of them
			text += " " + packageText(packagesNamed(x.all), len(x.all) == 1)
		}
		return (group == "" || x.host.Group == group) && (pkg == "" || x.in(pkg)) && (search == "" || strings.Contains(text, strings.ToLower(search))) &&
			(host == "" || x.host.ID == host) && (open == "" || x.unconfirmed)
	}
	reported := func(x *plainFinding) bool {
		return lost == "" || x.lost != nil && (lost == "yes" || lost == x.lost.Why)
	}
	fits := func(x *plainFinding) bool {
		return fix == "" || fix == "yes" && x.fix || (fix == "no" || fix == "unexplained") && !x.fix
	}
	picked := func(x *plainFinding) bool {
		has := func(list, text string) bool {
			return slices.Contains(strings.Split(triage.Word(list), ","), triage.Word(text))
		}
		return (severity == "" || has(severity, string(triage.Levels[x.level]))) &&
			(state == "" || has(state, string(triage.States[x.state])) || has(state, "open") && x.state < 3 || has(state, "in-progress") && (x.state == 1 || x.state == 2))
	}
	exploited, overdue := func(x *plainFinding) bool { return kev == "" || x.kev }, func(x *plainFinding) bool { return late == "" || x.late }
	risky := func(x *plainFinding) bool {
		if one {
			return kev != "" && x.kev || late != "" && x.late || mine != "" && own(x)
		}
		return exploited(x) && overdue(x)
	}

	list, err := w.List(q, u, false)
	if err != nil {
		panic(err)
	}
	sheet, _ := w.Table(q, u)
	what, rows := q.Encode(), map[string][]*plainFinding{}
	var scope [9][5]int
	risk, exploitedCVEs := Risk{NoFix: map[string]int{}}, map[string]bool{}
	for _, x := range f.found {
		if !base(x) {
			continue
		}
		shown := held(x) && inTeam(x) && picked(x) && risky(x) && fits(x)
		if shown && isLost(x) && x.lost.Why == triage.WhySignedIn {
			risk.Unlisted++
		}
		if !reported(x) {
			continue
		}
		if shown && isLost(x) {
			risk.Unreported++
		}
		if shown && x.unconfirmed {
			risk.Unconfirmed++
		}
		if held(x) && inTeam(x) && picked(x) && risky(x) {
			if x.fix {
				risk.Fixable++
			} else {
				risk.NoFix["unexplained"]++
			}
		}
		if !fits(x) {
			continue
		}
		if inTeam(x) && picked(x) && risky(x) && f.held[x.cve+" "+x.host.ID] == "x" {
			risk.Taken++
		}
		if !held(x) {
			continue
		}
		if own(x) && picked(x) && (alone || risky(x)) {
			risk.Mine++
		}
		if !ofTeam(x) || !alone && !inTeam(x) {
			continue
		}
		if inTeam(x) && risky(x) {
			scope[x.state][x.level]++
			if picked(x) {
				rows[x.cve] = append(rows[x.cve], x)
			}
		}
		if picked(x) && (alone || exploited(x)) && x.late {
			risk.Overdue++
		}
		if picked(x) && (alone || overdue(x)) && x.kev {
			exploitedCVEs[x.cve] = true
		}
	}
	risk.KEV = len(exploitedCVEs)
	total, everywhere := 0, map[string]int{}
	for _, r := range rows {
		total += len(r)
	}
	for _, x := range f.found {
		everywhere[x.cve]++
	}
	same("rows with "+what, []int{list.Total, *list.Findings, len(sheet) - 1}, []int{len(rows), total, len(rows)})
	same("switches with "+what, *list.Risk, risk)
	if list.Scope != nil {
		same("filters with "+what, *list.Scope, scope)
	} else {
		same("filters with "+what, w.Sum.ByStatus, scope)
	}
	for i, item := range list.Items {
		v := item.(Vulnerability)
		mine := rows[v.ID]
		s, counts, top, due := add(mine, func(*plainFinding) bool { return true }), [5]int{}, 0, triage.Never
		for _, x := range mine {
			counts[x.level]++
			top, due = max(top, x.code()), min(due, x.due)
		}
		same("all hosts of "+v.ID+" with "+what, v.AllHosts, everywhere[v.ID])
		same(v.ID+" with "+what, []any{v.Total, v.Pending, v.Critical, v.Overdue, *v.Counts, v.Top, value(v.Due)}, []any{s.n, s.pending, s.critical, s.late, counts, top, value(dueDay(due))})
		named := map[string]bool{}
		for _, x := range mine {
			for _, name := range x.all {
				named[name] = true
			}
		}
		if host == "" && (!named[v.Pkg] || pkg != "" && v.Pkg != pkg || v.Multiple != (len(named) > 1)) || host != "" && v.Pkg != joinNames(sortedKeys(named), f.named != nil || len(named) == 1) || sheet[i+1][1] != v.Pkg {
			same("package of "+v.ID+" with "+what, fmt.Sprint(v.Pkg, " ", v.Multiple), sortedKeys(named))
		}
		if row := sheet[i+1]; row[0] != v.ID || row[7] != strconv.Itoa(s.n) || row[8] != strconv.Itoa(s.late) || row[9] != value(v.Due) || row[2] != string(triage.Levels[top>>7]) {
			same("export with "+what, row, v)
		}
	}
}
