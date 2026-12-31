package app

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// newPatchFleet makes hosts with packages that share CVEs, and operating systems that are packages themselves.
func newPatchFleet(seed uint64) (*fleet, map[string]Probability) {
	f := &fleet{r: rand.New(rand.NewPCG(seed, 11)), now: time.Date(2028, 2, 27, 23, 30, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	if seed%3 > 0 {
		f.named = map[string][]string{}
	}
	r := f.r
	f.settings.Owners = map[string]string{"a": "Team A", "b": "Team B", "c": "Team C"}
	f.settings.HostOwners = []triage.TeamRule{{Match: "web", Team: "a"}, {Match: "h*3", Team: "b"}}
	f.settings.HostContext = []triage.FactRule{{Match: "h-1*", Critical: true}, {Match: "web", Window: "2nd Sunday"}, {Match: "h-2*", Window: "Friday"}, {Match: "h-3", Window: "2020-01-01"}}
	systems := []string{"Microsoft Windows 10 Pro 10.0.19045.5608", "Microsoft Windows 10 Pro 10.0.19045.5131", "Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.6293", "Ubuntu 22.04.4 LTS", "Ubuntu 20.04.6 LTS"}
	b := triage.NewBuilder()
	hosts, installed := []*triage.Host{}, [][]string{}
	for i := range 1 + r.IntN(20) {
		h := &triage.Host{ID: fmt.Sprintf("%03d@h-%d", i, i), Name: fmt.Sprintf("h-%d", i), Group: pick(r, "web", "db"), OS: pick(r, systems...)}
		packages := []string{}
		for _, p := range []string{"browser-a", "browser-b", "library", "library-tools", "editor 1.0 (x64)", "editor 2.0 (x86)", "lonely"} {
			if r.IntN(2) == 0 {
				packages = append(packages, p)
			}
		}
		if strings.HasPrefix(h.OS, "Micro") {
			packages = append(packages, h.OS)
		}
		hosts, installed = append(hosts, h), append(installed, packages)
		b.AddHost(h)
	}
	chance := map[string]Probability{}
	for c := range r.IntN(40) {
		cve := fmt.Sprintf("CVE-2027-%04d", c)
		if r.IntN(6) == 0 {
			f.exploited[cve] = Exploit{Added: "2027-01-01"}
		}
		if r.IntN(2) == 0 {
			chance[cve] = Probability(r.IntN(10000)) * 100000
		}
		// The fixing version of each package that has the CVE, or none.
		has := map[string]string{}
		one := func(names ...string) {
			version := fmt.Sprintf("Package less than %d.%d", 1+r.IntN(3), r.IntN(3))
			if r.IntN(6) == 0 {
				version = pick(r, "Package default status", "Package less than or equal to 3.1")
			}
			for _, name := range names {
				has[name] = version
			}
		}
		switch r.IntN(6) {
		case 0:
			one("browser-a")
			one("browser-b")
		case 1:
			one("library", "library-tools")
		case 2:
			one("editor 1.0 (x64)", "editor 2.0 (x86)")
		case 3:
			one(systems[0], systems[1])
			one(systems[2])
		case 4:
			one(pick(r, "browser-a", "browser-b", "library"))
		default:
			one("lonely")
			one("library")
		}
		for i, h := range hosts {
			var x *plainFinding
			for _, p := range installed[i] {
				condition := has[p]
				if condition == "" || r.IntN(4) == 0 {
					continue
				}
				level, seen := r.IntN(5), f.now.AddDate(0, 0, -r.IntN(200))
				if err := b.Add(h, &triage.Record{CVE: cve, Severity: triage.Levels[level], Package: p, Condition: condition, Seen: seen}); err != nil {
					panic(err)
				}
				if f.named != nil {
					f.named[cve+" "+h.ID] = append(f.named[cve+" "+h.ID], p)
				}
				if x == nil {
					_, kev := f.exploited[cve]
					x = &plainFinding{cve: cve, host: h, score: -1, seen: 1 << 20, kev: kev}
					f.found = append(f.found, x)
				}
				x.level, x.seen = max(x.level, level), min(x.seen, int(seen.Unix()/86400))
			}
		}
	}
	if f.inv = b.Finish(f.now); f.named == nil {
		f.inv.Own, f.inv.Sets = nil, nil
	}
	return f, chance
}

// plainPlan works out a plan by looking at all findings again for every question.
type plainPlan struct {
	f      *fleet
	in     func(*triage.Host) bool
	chance map[string]Probability
	update map[string]string         // package to the packages updated with it, as one text
	alone  map[*triage.Host][]string // updates that are the only ones behind a finding
}

func (p *plainPlan) conditions(cve string, h *triage.Host) []triage.Condition {
	list, _ := p.saidBy(cve, h)
	return list
}

// saidBy returns the conditions that the scanners of this finding name themselves, or else all, and who counts.
func (p *plainPlan) saidBy(cve string, h *triage.Host) ([]triage.Condition, uint8) {
	inv := p.f.inv
	i := inv.CVE(cve)
	all := slices.DeleteFunc(slices.Clone(inv.CVEs[i].Conditions), func(c triage.Condition) bool { return c.Family != triage.OSFamily(h.OS) })
	at := inv.Finding(i, inv.Host(h.ID))
	own := slices.DeleteFunc(slices.Clone(all), func(c triage.Condition) bool { return at < 0 || c.SaidBy()&inv.Of(at) == 0 })
	if names := p.exactly(cve, h); names != nil {
		own = slices.DeleteFunc(own, func(c triage.Condition) bool { return !slices.Contains(names, c.Pkg) })
	}
	if len(own) > 0 {
		return own, inv.Of(at)
	}
	return all, 255
}

// addReports has two more scanners look at some of the hosts and at images. They know the packages under some other
// names, and not always a version that fixes them.
func (f *fleet) addReports() {
	r := f.r
	in := &triage.Reports{Scanners: []string{triage.Wazuh, "A", "B"}}
	hosts := make([]*triage.Host, 0, len(f.inv.Hosts))
	for n := range f.inv.Hosts {
		hosts = append(hosts, &f.inv.Hosts[n])
	}
	known := map[string]*triage.Host{}
	for _, x := range f.found {
		known[x.host.ID] = x.host
	}
	for i := range 6 {
		hosts = append(hosts, &triage.Host{ID: fmt.Sprint("image:", i), Name: fmt.Sprint("image-", i), Kind: "image", Group: "Images", OS: pick(r, "Ubuntu 22.04.4 LTS", "Alpine 3.20")})
	}
	for _, h := range hosts {
		if h.Kind == "" && r.IntN(2) == 0 {
			continue
		}
		if known[h.ID] != nil {
			h = known[h.ID]
		}
		shown := *h
		shown.By = 0
		if h.Kind == "" {
			shown.By = triage.ByWazuh
		}
		p := triage.Place{Host: shown}
		for bit := uint8(2); bit <= 4; bit *= 2 {
			if h.Kind == "" && bit == 4 && r.IntN(2) == 0 {
				continue
			}
			p.Host.By |= bit
			s := triage.Sheet{Bit: bit, Family: triage.OSFamily(h.OS)}
			for range r.IntN(9) {
				cve := fmt.Sprintf("CVE-2027-%04d", r.IntN(50))
				flaw := triage.Flaw{CVE: cve, Pkg: pick(r, "library", "library-dev", "browser-a", "other"), Installed: "1.0", Fixed: pick(r, "", "2.1", fmt.Sprintf("%d.%d", 1+r.IntN(3), 1+r.IntN(3)))}
				if flaw.Fixed == "" {
					flaw.NoFix = triage.NoFix(r.IntN(len(triage.NoFixes)))
				}
				level, seen := r.IntN(5), int(f.now.Unix()/86400)-r.IntN(200)
				s.Hits = append(s.Hits, triage.Hit{Flaw: uint32(len(in.Flaws)), Code: uint16(level*128 + 30), Seen: uint16(seen)})
				in.Flaws = append(in.Flaws, flaw)
				if f.reported == nil {
					f.reported, f.repairs = map[string][]string{}, map[[3]string][]string{}
				}
				f.reported[h.ID] = append(f.reported[h.ID], flaw.Pkg)
				if at := [3]string{cve, h.ID, flaw.Pkg}; flaw.Fixed != "" {
					f.repairs[at] = append(f.repairs[at], flaw.Fixed)
				}
				f.reported[cve+" "+h.ID] = append(f.reported[cve+" "+h.ID], flaw.Pkg)
				at := slices.IndexFunc(f.found, func(x *plainFinding) bool { return x.cve == cve && x.host.ID == h.ID })
				if at < 0 {
					_, kev := f.exploited[cve]
					at = len(f.found)
					f.found = append(f.found, &plainFinding{cve: cve, host: h, score: -1, seen: 1 << 20, kev: kev})
				}
				f.found[at].level, f.found[at].seen = max(f.found[at].level, level), min(f.found[at].seen, seen)
			}
			p.Sheets = append(p.Sheets, s)
		}
		in.Places = append(in.Places, p)
	}
	f.inv = triage.Join(f.inv, in)
}

func exact(c triage.Condition) string {
	if f := triage.FixedIn(c.Text); f != nil && f.Exact {
		return f.Version
	}
	return ""
}

func (p *plainPlan) join() {
	p.update = map[string]string{}
	together := map[string][]string{}
	for i := range p.f.inv.CVEs {
		for _, c := range p.f.inv.CVEs[i].Conditions {
			if together[c.Pkg] == nil {
				together[c.Pkg] = []string{c.Pkg}
			}
		}
	}
	for more := true; more; {
		more = false
		for i := range p.f.inv.CVEs {
			for _, a := range p.f.inv.CVEs[i].Conditions {
				for _, b := range p.f.inv.CVEs[i].Conditions {
					if strings.Contains(a.Family, "Windows") && strings.Fields(a.Pkg)[0] != strings.Fields(b.Pkg)[0] {
						continue // of two makers
					}
					if a.Family != b.Family || exact(a) == "" || exact(a) != exact(b) || slices.Contains(together[a.Pkg], b.Pkg) {
						continue
					}
					all := slices.Concat(together[a.Pkg], together[b.Pkg])
					slices.Sort(all)
					for _, name := range all {
						together[name] = all
					}
					more = true
				}
			}
		}
	}
	for name, all := range together {
		p.update[name] = strings.Join(all, "|")
	}
}

// exactly names the packages of a finding on its host, or nothing when an earlier version read what Wazuh says about it.
func (p *plainPlan) exactly(cve string, h *triage.Host) []string {
	inv := p.f.inv
	if at := inv.Finding(inv.CVE(cve), inv.Host(h.ID)); inv.Of(at)&triage.ByWazuh != 0 {
		if p.f.named == nil {
			return nil
		}
		return slices.Concat(p.f.named[cve+" "+h.ID], p.f.reported[cve+" "+h.ID])
	}
	return p.f.reported[cve+" "+h.ID]
}

// needs lists the updates for a finding. It is nil when one of them has no known version.
func (p *plainPlan) needs(x *plainFinding) []string {
	all := p.behind(x)
	for _, c := range p.conditions(x.cve, x.host) {
		if exact(c) == "" && slices.Contains(all, p.update[c.Pkg]) {
			return nil
		}
	}
	return all
}

// behind lists the updates that a finding can come from, with and without a known version.
func (p *plainPlan) behind(x *plainFinding) []string {
	behind := func(cve string, h *triage.Host) (out []string) {
		for _, name := range p.exactly(cve, h) {
			if !slices.Contains(out, p.update[name]) {
				out = append(out, p.update[name])
			}
		}
		if out != nil {
			return
		}
		for _, c := range p.conditions(cve, h) {
			if !slices.Contains(out, p.update[c.Pkg]) {
				out = append(out, p.update[c.Pkg])
			}
		}
		return
	}
	if p.alone == nil {
		p.alone = map[*triage.Host][]string{}
		for _, y := range p.f.found {
			if other := behind(y.cve, y.host); len(other) == 1 {
				p.alone[y.host] = append(p.alone[y.host], other[0])
			}
			for _, name := range p.f.reported[y.host.ID] {
				p.alone[y.host] = append(p.alone[y.host], p.update[name])
			}
		}
	}
	all, sure := behind(x.cve, x.host), []string{}
	for _, u := range all {
		if u == p.update[x.host.OS] || slices.Contains(p.alone[x.host], u) {
			sure = append(sure, u)
		}
	}
	if len(sure) > 0 && p.exactly(x.cve, x.host) == nil {
		all = sure
	}
	return all
}

func (p *plainPlan) tally(x *plainFinding) Tally {
	yes := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	return Tally{Findings: 1, Critical: yes(x.level == 4), Exploited: yes(x.kev), Late: yes(x.late), Pending: yes(x.state == 0), chance: int(p.chance[x.cve] / 100000)}
}

func (p *plainPlan) compare(t *testing.T, plan *Plan, count, share int, severe bool) {
	compareRisk := func(a, b *Tally) int {
		if severe {
			return cmp.Or(b.Critical-a.Critical, compareRisk(a, b))
		}
		return compareRisk(a, b)
	}
	same := func(what string, got, want any) {
		t.Helper()
		if a, b := fmt.Sprint(got), fmt.Sprint(want); a != b {
			t.Errorf("%s: %s, expected %s", what, a, b)
		}
	}
	type open struct {
		*plainFinding
		needs []string
	}
	var left []*open
	var all, possible, noFix, gone Tally
	stuck := map[*triage.Host]bool{}
	for _, x := range p.f.found {
		if x.state > triage.LastOpen || !p.in(x.host) {
			continue
		}
		all.add(p.tally(x))
		if needs := p.needs(x); needs == nil {
			noFix.add(p.tally(x))
			stuck[x.host] = true
		} else {
			possible.add(p.tally(x))
			left = append(left, &open{x, needs})
		}
	}
	same("all", plan.All, all)
	same("possible", plan.Possible, possible)
	same("no fix", []any{plan.NoFix.Tally, plan.NoFix.Hosts}, []any{noFix, len(stuck)})
	for k := 0; ; k++ {
		end := k == count
		if share > 0 {
			end = gone.Critical*100 >= share*all.Critical
		}
		value := map[string]*Tally{}
		for _, x := range left {
			if count > 0 && k == count-1 && len(x.needs) > 1 {
				continue
			}
			for _, u := range x.needs {
				if value[u] == nil {
					value[u] = &Tally{}
				}
				one := p.tally(x.plainFinding)
				value[u].addTimes(&one, 60/len(x.needs))
			}
		}
		best := ""
		for u := range value {
			if best == "" || compareRisk(value[u], value[best]) < 0 {
				best = u
			}
		}
		if end || best == "" {
			same("steps", len(plan.Steps), k)
			return
		}
		if k >= len(plan.Steps) {
			t.Errorf("step %d is missing", k+1)
			return
		}
		s := &plan.Steps[k]
		if got := p.update[s.Key]; got != best {
			// Two updates can be equally good.
			if value[got] == nil || compareRisk(value[got], value[best]) != 0 {
				t.Errorf("step %d is %s, expected %s", k+1, got, best)
				return
			}
			best = got
		}
		var removed Tally
		cves, needed, shared, versions, who := map[string]bool{}, map[*triage.Host]Tally{}, 0, map[string]string{}, map[[2]string]uint8{}
		packages := map[string]bool{}
		rest := left[:0:0]
		for _, x := range left {
			if !slices.Contains(x.needs, best) {
				rest = append(rest, x)
				continue
			}
			on := needed[x.host]
			said, by := p.saidBy(x.cve, x.host)
			for _, c := range said {
				if p.update[c.Pkg] == best {
					who[[2]string{c.Family, c.Pkg}] |= by
					packages[c.Pkg] = true
				}
			}
			if x.needs = slices.DeleteFunc(slices.Clone(x.needs), func(u string) bool { return u == best }); len(x.needs) == 0 {
				removed.add(p.tally(x.plainFinding))
				on.add(p.tally(x.plainFinding))
				cves[x.cve] = true
			} else {
				shared++
				rest = append(rest, x)
			}
			needed[x.host] = on
		}
		for i := range p.f.inv.CVEs {
			for _, c := range p.f.inv.CVEs[i].Conditions {
				if v := exact(c); v != "" && who[[2]string{c.Family, c.Pkg}]&c.SaidBy() != 0 && triage.CompareVersions(v, cmp.Or(versions[c.Family], "0")) > 0 {
					versions[c.Family] = v
				}
			}
		}
		left = rest
		if !packages[s.Key] || len(packages) > 1 && !slices.Equal(s.Packages, sortedKeys(packages)) || len(packages) == 1 && s.Packages != nil {
			same("packages of step "+s.Key, s.Packages, sortedKeys(packages))
		}
		gone.add(removed)
		same(fmt.Sprintf("step %d, %s", k+1, best), []any{s.Tally, s.After, s.CVEs, s.Shared, s.FixVersions}, []any{removed, gone, len(cves), shared, versions})
		hosts := 0
		for n := range p.f.inv.Hosts {
			h := &p.f.inv.Hosts[n]
			for other, on := range needed {
				if other.ID == h.ID {
					hosts++
					var removed Tally
					at := plan.at(n, k)
					if at != nil {
						removed = *at
					}
					same("on "+h.Name, []any{at != nil, removed}, []any{true, on})
				}
			}
		}
		same("hosts of a step", s.Hosts, hosts)
	}
}

func TestPlanAgainstPlainCounting(t *testing.T) {
	steps, shared, stuck := 0, 0, 0
	images := 0
	for seed := range uint64(40) {
		f, chance := newPatchFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		for range 12 {
			f.act()
		}
		f.judge()
		w := NewWorld(f.inv, f.events, &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		for query, in := range map[string]func(*triage.Host) bool{
			"": func(*triage.Host) bool { return true }, "group=web&take=1": func(h *triage.Host) bool { return h.Group == "web" }, "take=3&first=critical": func(*triage.Host) bool { return true },
			"team=none&take=60%25":        func(h *triage.Host) bool { return h.Group != "web" && !strings.HasSuffix(h.Name, "3") },
			"critical=yes&take=100%25":    func(h *triage.Host) bool { return strings.HasPrefix(h.Name, "h-1") },
			"window=2nd+Sunday&take=50":   func(h *triage.Host) bool { return h.Group == "web" },
			"group=nothing&critical=yes&": func(*triage.Host) bool { return false },
			"asset=image&take=4":          nil,
		} {
			kind := "host"
			if in == nil {
				kind, in = "image", func(*triage.Host) bool { return true }
			}
			all := in
			in := func(h *triage.Host) bool { return kindOf(h) == kind && all(h) }
			q, _ := url.ParseQuery(query)
			plan, err := w.Plan(q)
			if err != nil {
				t.Fatal(err)
			}
			p := &plainPlan{f: f, in: in, chance: chance}
			p.join()
			s, _ := scopeOf(q)
			p.compare(t, plan, s.count, s.share, strings.Contains(query, "first=critical"))
			if kind == "image" {
				images += len(plan.Steps)
			}
			steps += len(plan.Steps)
			stuck += plan.NoFix.Findings
			for _, s := range plan.Steps {
				shared += s.Shared
			}
			if t.Failed() {
				t.Fatalf("seed %d, %q, %d findings", seed, query, len(f.found))
			}
			f.compareWindows(t, w, plan)
			f.compareMarks(t, w, plan, query)
		}
		var both Tally
		both.add(w.mustPlan("asset=host").All)
		both.add(w.mustPlan("asset=image").All)
		if o := w.Figures(&User{}); fmt.Sprint(o.OpenBySeverity[4], o.Overdue) != fmt.Sprint(both.Critical, both.Late) {
			t.Fatal("the plans and the overview do not agree")
		}
	}
	if steps < 500 || shared < 100 || stuck < 500 || images < 40 {
		t.Errorf("%d steps, %d for images, %d shared and %d findings without a fix are too few to tell", steps, images, shared, stuck)
	}
}

func (w *World) mustPlan(query string) *Plan {
	q, _ := url.ParseQuery(query)
	plan, err := w.Plan(q)
	if err != nil {
		panic(err)
	}
	return plan
}

func (f *fleet) compareWindows(t *testing.T, w *World, plan *Plan) {
	t.Helper()
	var after Tally
	hosts := 0
	for _, d := range plan.Windows {
		after.add(d.Tally)
		hosts += d.Hosts
		for _, s := range d.Steps {
			n := 0
			for h := range f.inv.Hosts {
				if plan.at(h, s.N-1) != nil && triage.NextWindow(w.facts[h].Window, f.now) == d.Day {
					n++
				}
			}
			if n != s.Hosts {
				t.Fatalf("step %d has %d hosts on %q, expected %d", s.N, s.Hosts, d.Day, n)
			}
		}
	}
	if len(plan.Windows) > 0 && after != plan.Steps[len(plan.Steps)-1].After {
		t.Fatalf("the windows remove %+v, the plan %+v", after, plan.Steps[len(plan.Steps)-1].After)
	}
}

// compareMarks decides on the first step: as many findings as the plan says get the decision, and the plan stays.
func (f *fleet) compareMarks(t *testing.T, w *World, plan *Plan, query string) {
	t.Helper()
	if len(plan.Steps) == 0 || plan.Steps[0].Pending == 0 {
		return
	}
	asked, _ := url.ParseQuery(query)
	made, out, err := w.MarkStep(&Mark{Plan: asked, Update: plan.Steps[0].Key, Owner: "a", Revision: len(f.events)}, &User{Actor: "ann", Edit: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.Findings != plan.Steps[0].Pending || out.LeftCVEs != 0 || out.CVEs != len(made) {
		t.Fatalf("%+v, expected %d findings", out, plan.Steps[0].Pending)
	}
	next := NewWorld(f.inv, slices.Concat(f.events, made), &f.settings, f.exploited, w.Chance, 7, 7, w.Now)
	if got := w.Sum.Totals[0] - next.Sum.Totals[0]; got != out.Findings || next.Sum.Totals[2]-w.Sum.Totals[2] != got {
		t.Fatalf("%d findings left the review, expected %d", got, out.Findings)
	}
	after := next.mustPlan(query)
	if after.Steps[0].Findings != plan.Steps[0].Findings || after.Steps[0].Pending != 0 {
		t.Fatalf("after the decision the step is %+v, before %+v", after.Steps[0].Tally, plan.Steps[0].Tally)
	}
	if plan.Kind != "host" {
		return
	}
	// The update is installed: all that it removes counts as marked, also what is in work already.
	marked, out, err := next.MarkStep(&Mark{Plan: asked, Update: plan.Steps[0].Key, Fixed: true, Owner: "a", Revision: next.Events.Len()}, &User{Actor: "ann", Edit: true})
	if err != nil {
		t.Fatal(err)
	}
	if out.LeftCVEs != 0 || out.Findings != plan.Steps[0].Findings || marked[0].State != "Fixed" {
		t.Fatalf("marked as fixed: %+v, expected %d findings", out, plan.Steps[0].Findings)
	}
}

// In the demo no two packages share a CVE, so every update must say what the list of packages says.
func TestPlanAgreesWithPackagesAndOverview(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	inv := scan.DemoFleet(now)
	made := scan.DemoFeeds(inv, now)
	exploited, chance := map[string]Exploit{}, map[string]Probability{}
	for id, e := range made.KEV {
		exploited[id] = Exploit{Added: e.Added, Due: e.Due, Ransomware: e.Ransomware, Name: e.Name}
	}
	for id, p := range made.EPSS {
		chance[id] = Probability(p)
	}
	settings := config.Standard()
	settings.HostContext = scan.DemoHostContext
	w := NewWorld(inv, scan.DemoEvents(inv, now, true), &settings, exploited, chance, 7, 7, func() time.Time { return now })
	plan, o := w.mustPlan("take=50"), w.Figures(&User{})
	if plan.All.Critical != o.OpenBySeverity[4] || plan.All.Late != o.Overdue || plan.All.Pending != o.Totals[0] || plan.All.Findings != o.Totals[0]+o.Totals[1]+o.Totals[2] || plan.Hosts != o.Hosts {
		t.Errorf("the plan counts %+v on %d hosts, the overview %v, %d past due", plan.All, plan.Hosts, o.Totals, o.Overdue)
	}
	packages := map[string]*Package{}
	for _, p := range w.packs() {
		packages[p.Pkg] = p
	}
	if len(plan.Steps) < 20 {
		t.Fatalf("%d steps", len(plan.Steps))
	}
	stuck := map[string]int{}
	for _, p := range plan.NoFix.Packages {
		stuck[p.Name] = p.Late
	}
	for _, s := range plan.Steps {
		p := packages[s.Key]
		if s.Late != p.Fixes.Overdue || s.Pending != p.Fixes.Pending || fmt.Sprint(s.FixVersions) != fmt.Sprint(p.FixVersions) || s.Hosts > p.Hosts {
			t.Errorf("%s: %+v, the list of packages has %+v", s.Name, s, p)
		}
		if late, listed := stuck[s.Key]; listed && late != p.Overdue-p.Fixes.Overdue {
			t.Errorf("%s: %d past due without a fix, expected %d", s.Name, late, p.Overdue-p.Fixes.Overdue)
		}
	}
	if u := plan.Unsupported; len(u) != 1 || u[0].Name != "Windows 10" || u[0].Ended != "2025-10-14" || u[0].Hosts != 36 {
		t.Errorf("out of support: %+v", u)
	}
	if again, _ := w.Plan(url.Values{"take": {"50"}}); again != plan {
		t.Error("the same plan was worked out twice")
	}
	rows, err := w.PlanTable(url.Values{"take": {"50"}, "update": {plan.Steps[1].Key}})
	if err != nil || len(rows) != plan.Steps[1].Hosts+1 || rows[1][0] != "2" {
		t.Errorf("%d rows, %v", len(rows), err)
	}
	for _, take := range []string{"0", "51", "101%", "x", "-1", "0%"} {
		if _, err := w.Plan(url.Values{"take": {take}}); err == nil {
			t.Errorf("take=%s was accepted", take)
		}
	}
}

func TestNamesOfUpdates(t *testing.T) {
	b := triage.NewBuilder()
	h, linux := &triage.Host{ID: "1", Name: "a", OS: "Microsoft Windows 11 Pro 10.0.22631.1"}, &triage.Host{ID: "2", Name: "b", OS: "Ubuntu 22.04"}
	for i, together := range [][]string{{"Microsoft Edge", "Microsoft Office"}, {"Browser 1.0 (x64)", "Browser 2.0 (x86)"}, {"Visual Runtime 2015 (x64)", "Visual Runtime 2015 (x86)"}, {"libssl3", "openssl"}, {h.OS}, {"curl"}, {"Google Chrome", "Microsoft Teams"}, {"7-Zip 16.04 (x64)"}, {"PuTTY release 0.70 (64-bit)"}} {
		for _, p := range together {
			on := h
			if i == 3 {
				on = linux
			}
			b.Add(on, &triage.Record{CVE: fmt.Sprint("CVE-", i), Package: p, Condition: fmt.Sprintf("Package less than %d.0", i+1)})
		}
	}
	// The same program under another name, for another CVE: with the same version to install it is the same update, with another one it is not.
	b.Add(&triage.Host{ID: "3", Name: "c", OS: "Microsoft Windows 10 Pro 10.0.19045.1"}, &triage.Record{CVE: "CVE-20", Package: "7-Zip 23.01 (x64 edition)", Condition: "Package less than 8.0"})
	b.Add(h, &triage.Record{CVE: "CVE-21", Package: "PuTTY version 0.63", Condition: "Package less than 5.0"})
	u := newUpdates(b.Finish(time.Now()))
	got := []string{}
	for g := range u.members {
		got = append(got, u.name(g, u.members[g]))
	}
	slices.Sort(got)
	if want := "7-Zip|Browser|Google Chrome|Microsoft Edge|Microsoft Teams|Microsoft Windows 11 23H2|PuTTY|PuTTY|Visual Runtime 2015|curl|libssl3"; strings.Join(got, "|") != want {
		t.Errorf("%s, expected %s", strings.Join(got, "|"), want)
	}
}

// largeFleet has 1,160 hosts, 40,000 CVEs and 2.5 million findings, with a third of the CVEs in several packages.
func largeFleet(now time.Time) *triage.Inventory {
	r, b := rand.New(rand.NewPCG(1, 2)), triage.NewBuilder()
	hosts := make([]*triage.Host, 1160)
	for n := range hosts {
		os := fmt.Sprintf("Microsoft Windows %d Pro 10.0.%d.%d", 10+n%2, 19045+n%2*3586, 1000+n%60)
		if n%5 == 0 {
			os = "Ubuntu 22.04"
		}
		hosts[n] = &triage.Host{ID: fmt.Sprint(n), Name: fmt.Sprint("host-", n), Group: fmt.Sprint("group-", n%9), OS: os}
	}
	for c := range 40000 {
		id := fmt.Sprintf("CVE-2026-%d", c)
		start, condition := r.IntN(1160), fmt.Sprintf("Package less than %d.%d", c%300, c%7)
		for k := range 63 {
			h := hosts[(start+k*7)%1160]
			rec := triage.Record{CVE: id, Severity: triage.Levels[1+(c+k)%4], Package: fmt.Sprint("package-", c%3000), Condition: condition, Seen: now.AddDate(0, 0, -c%200)}
			if c%3 == 0 && h.OS[0] == 'M' {
				rec.Package = h.OS
			}
			b.Add(h, &rec)
			if c%7 == 0 {
				rec.Package, rec.Condition = fmt.Sprint("other-", c%500), fmt.Sprintf("Package less than %d.9", c%200)
				b.Add(h, &rec)
			}
		}
	}
	return b.Finish(now)
}

func BenchmarkPlan(b *testing.B) {
	now := time.Now()
	inv, settings := largeFleet(now), config.Standard()
	settings.HostContext = []triage.FactRule{{Match: "group-1", Window: "Sunday"}, {Match: "group-2", Window: "last Friday", Critical: true}}
	exploited := map[string]Exploit{}
	for i := 0; i < len(inv.CVEs); i += 43 {
		exploited[inv.CVEs[i].ID] = Exploit{}
	}
	w := NewWorld(inv, nil, &settings, exploited, nil, 7, 7, time.Now)
	for _, query := range []string{"", "take=20", "group=group-1", "take=90%25"} {
		b.Run(fmt.Sprintf("%d findings, %s", inv.Count(), query), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				w.planner = planner{}
				w.mustPlan(query)
			}
			b.ReportMetric(float64(len(w.mustPlan(query).Steps)), "steps")
		})
	}
	var before, after runtime.MemStats
	w.planner = planner{}
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&before)
	w.mustPlan("take=20")
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(w)
	runtime.KeepAlive(exploited)
	b.Logf("a plan with 20 updates keeps %.1f MB", (float64(after.HeapAlloc)-float64(before.HeapAlloc))/1e6)
}

func TestWindowsVersion(t *testing.T) {
	for os, want := range map[string]string{
		"Microsoft Windows 10 Enterprise LTSC 2019 10.0.17763.2452": " 1809",
		"Microsoft Windows 10 Pro 10.0.19045.5608":                  " 22H2",
		"Microsoft Windows 11 Pro 10.0.26100.10248":                 " 24H2",
		"Microsoft Windows 11 Pro 10.0.29999.1":                     " build 29999",
		"Microsoft Windows Server 2019 Standard 10.0.17763.9487":    "",
		"Microsoft Windows 7 Professional 6.1.7601":                 "",
		"Ubuntu 22.04.5 LTS":                                        "",
	} {
		if got := windowsVersion(os); got != want {
			t.Errorf("%s: %q", os, got)
		}
	}
}

// A report can name packages that nobody else has. Each of them took a bit for every host, and the plan needed hundreds
// of megabytes.
func TestPlanOfManyPackages(t *testing.T) {
	const hosts, each = 4000, 60
	b := triage.NewBuilder()
	for i := range hosts {
		h := &triage.Host{ID: fmt.Sprint(i), Name: fmt.Sprint("h", i), OS: fmt.Sprint("System", i)}
		b.AddHost(h)
		for k := range each {
			if err := b.Add(h, &triage.Record{CVE: fmt.Sprintf("CVE-2026-%05d", k), Package: fmt.Sprintf("p%d-%d", i, k), Condition: "Package less than 2", Severity: "High"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	inv := b.Finish(time.Now())
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	began := time.Now()
	u := newUpdates(inv)
	took := time.Since(began)
	runtime.GC()
	runtime.ReadMemStats(&after)
	size := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 20
	t.Logf("%d packages on %d hosts: %d MB, %v", len(u.names), hosts, size, took)
	if size > 80 || took > testrace.Time(10*time.Second) {
		t.Error("too much")
	}
}

// The same for the list of packages: one mark for each host and package was more than the memory of the server.
func TestListOfManyPackages(t *testing.T) {
	const hosts, each = 5000, 20
	b := triage.NewBuilder()
	for i := range hosts {
		h := &triage.Host{ID: fmt.Sprint(i), Name: fmt.Sprint("h", i), OS: "System"}
		for k := range each {
			if err := b.Add(h, &triage.Record{CVE: fmt.Sprintf("CVE-2026-%d", i*each+k), Package: fmt.Sprintf("p%d-%d", i, k), Severity: "High"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	settings := config.Standard()
	w := NewWorld(b.Finish(time.Now()), nil, &settings, nil, nil, 7, 7, time.Now)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	n := len(w.packages(nil, nil))
	runtime.ReadMemStats(&after)
	size := (after.TotalAlloc - before.TotalAlloc) >> 20
	t.Logf("%d packages: %d MB", n, size)
	if n != hosts*each || size > 150 {
		t.Error("too much")
	}
}

// Every row repeats the packages of its update. With long names one file took gigabytes.
func TestPlanTableHasALimit(t *testing.T) {
	const hosts, cves, each = 1500, 50, 100
	b := triage.NewBuilder()
	for i := range hosts {
		h := &triage.Host{ID: fmt.Sprint(i), Name: fmt.Sprint("h", i), OS: "Debian 12"}
		b.AddHost(h)
		for k := range cves {
			if err := b.Add(h, &triage.Record{CVE: fmt.Sprintf("CVE-2026-%05d", k), Package: fmt.Sprintf("p%d-%d", k, i%each) + strings.Repeat("x", 190), Condition: fmt.Sprintf("Package less than %d", k+2), Severity: "High"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	w := NewWorld(b.Finish(time.Now()), nil, &config.Settings{}, nil, nil, 7, 7, time.Now)
	size := func(q url.Values) (n int, err error) {
		rows, err := w.PlanTable(q)
		return len(CSV(rows)), err
	}
	n, err := size(url.Values{"take": {"50"}})
	t.Logf("%d MB, %v", n>>20, err)
	if n > mostTable+mostTable/4 {
		t.Error("too large")
	}
	if text := few([]string{strings.Repeat("a", 600), strings.Repeat("b", 600), "c"}); len(text) > 1100 || !strings.HasSuffix(text, "; and 2 more") {
		t.Error(text)
	}
}

// The mark of a preview changes when another host or a higher severity comes in.
func TestShownNamesHostsAndSeverities(t *testing.T) {
	one := []triage.Event{{CVE: "CVE-1", MaxSeverity: "High", Hosts: []string{"a"}}}
	for what, other := range map[string]triage.Event{"severity": {CVE: "CVE-1", MaxSeverity: "Critical", Hosts: []string{"a"}}, "hosts": {CVE: "CVE-1", MaxSeverity: "High", Hosts: []string{"a", "b"}}} {
		if Shown(one) == Shown([]triage.Event{other}) {
			t.Error(what)
		}
	}
}

// An update can be due on more hosts than anybody can select by hand.
func TestStepOnManyHosts(t *testing.T) {
	b := triage.NewBuilder()
	for i := range 6000 {
		h := &triage.Host{ID: fmt.Sprint(i), Name: fmt.Sprint("h", i), OS: "Ubuntu 22.04"}
		if err := b.Add(h, &triage.Record{CVE: "CVE-2026-1", Package: "openssl", Condition: "Package less than 2", Severity: "High"}); err != nil {
			t.Fatal(err)
		}
	}
	settings := config.Standard()
	w := NewWorld(b.Finish(time.Now()), nil, &settings, nil, nil, 7, 7, time.Now)
	made, out, err := w.MarkStep(&Mark{Update: w.mustPlan("").Steps[0].Key, Owner: "a"}, &User{Actor: "ann", Edit: true})
	if err != nil || len(made) != 1 || len(made[0].Hosts) != 6000 || out.LeftCVEs != 0 {
		t.Errorf("%d decisions, %+v, %v", len(made), out, err)
	}
}

func TestProductNames(t *testing.T) {
	for name, want := range map[string]string{
		"7-Zip 16.04 (x64)": "7-Zip", "7-Zip 23.01 (x64 edition)": "7-Zip", "7-Zip": "7-Zip", "Microsoft .NET Host - 8.0.21 (x64)": "Microsoft .NET Host", "Microsoft .NET Host FX Resolver - 6.0.14 (x64)": "Microsoft .NET Host FX Resolver",
		"Microsoft ASP.NET Core 2.1.28 Shared Framework (x64)": "Microsoft ASP.NET Core Shared Framework", "Microsoft SQL Server 2017 Setup (English)": "Microsoft SQL Server 2017 Setup", "PuTTY version 0.63": "PuTTY", "PuTTY release 0.70 (64-bit)": "PuTTY",
		"WinRAR 5.50 (64-?)": "WinRAR", "Mozilla Firefox 72.0.1 (x86 en-US)": "Mozilla Firefox", "Mozilla Firefox (x64 de)": "Mozilla Firefox", "Adobe Flash Player 9 ActiveX": "Adobe Flash Player 9 ActiveX", "Notepad++ (64-bit x64)": "Notepad++",
		"Firebird 2.5.0.26074 (x64)": "Firebird", "ImageMagick 7.0.5-4 Q16 (64-bit) (2017-03-25)": "ImageMagick Q16", "PostgreSQL 9.1": "PostgreSQL", "Python 3.6.0 (64-bit)": "Python", "Java 8 Update 201 (64-bit)": "Java 8 Update 201", "Google Chrome": "Google Chrome",
		"Git version 2.31.1": "Git", "LibreOffice 7.0.3.1": "LibreOffice", "1.2.3": "1.2.3", "": "",
	} {
		if got := productOf(name); got != want {
			t.Errorf("%q: %q, expected %q", name, got, want)
		}
	}
}

// The plan of one host has exactly what this host needs, also when it is an image and nobody says so.
func TestPlanOfOneHost(t *testing.T) {
	f := &fleet{now: time.Date(2028, 3, 1, 12, 0, 0, 0, time.UTC), exploited: map[string]Exploit{}, settings: config.Standard()}
	b := triage.NewBuilder()
	for _, x := range []struct{ id, kind, pkg string }{{"001", "", "openssl"}, {"002", "", "curl"}, {"image:a", "image", "zlib"}} {
		h := &triage.Host{ID: x.id, Name: "name of " + x.id, Kind: x.kind, OS: "Ubuntu 22.04.4 LTS"}
		b.AddHost(h)
		if err := b.Add(h, &triage.Record{CVE: "CVE-2028-" + x.pkg, Severity: "critical", Package: x.pkg, Condition: "Package less than 2.0-1ubuntu1", Seen: f.now}); err != nil {
			t.Fatal(err)
		}
	}
	f.inv = b.Finish(f.now)
	w := f.world()
	for id, want := range map[string]string{"001": "openssl", "002": "curl", "image:a": "zlib", "gone": ""} {
		plan, err := w.Plan(url.Values{"host": {id}, "take": {"all"}})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, s := range plan.Steps {
			got += s.Name
		}
		if got != want || want != "" && plan.Hosts != 1 {
			t.Errorf("%s: %q on %d hosts, want %q", id, got, plan.Hosts, want)
		}
	}
}
