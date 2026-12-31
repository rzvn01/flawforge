package app

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/rzvn01/flawforge/internal/support"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The patch plan answers which updates to install first on some hosts. It counts open findings: those nobody has
// decided on and those that are investigated or to be remediated.
//
// The updates come one after the other. The next one is always the one that removes the most known exploited findings,
// then the most critical ones, then those past due, then the highest sum of EPSS. A person can also put the critical
// ones first. After each choice the rest is counted again, so nothing counts twice.

const (
	usualUpdates = 5
	mostUpdates  = 50
	keptPlans    = 12
	listedNoFix  = 50
	namedHosts   = 8
	everyUpdate  = "all"
)

// A plan can be about one sort of updates.
const (
	ofPrograms = "programs"
	ofSystems  = "systems" // Windows itself, and kernels
	ofEnds     = "ends"    // no updates, but what has no support for long
	ofNoFix    = "nofix"   // no updates, but what no update removes
)

// Tally counts open findings.
type Tally struct {
	Findings  int `json:"findings"`
	Critical  int `json:"critical"`
	Exploited int `json:"exploited"`
	Late      int `json:"late"`
	Pending   int `json:"pending"` // nobody has decided on them yet
	chance    int // EPSS added up, in 1/10,000
}

func (t *Tally) add(o Tally) { t.addTimes(&o, 1) }

func (t *Tally) addTimes(o *Tally, n int) {
	t.Findings += n * o.Findings
	t.Critical += n * o.Critical
	t.Exploited += n * o.Exploited
	t.Late += n * o.Late
	t.Pending += n * o.Pending
	t.chance += n * o.chance
}

// compareRisk puts the larger risk first.
func compareRisk(a, b *Tally) int {
	return cmp.Or(b.Exploited-a.Exploited, b.Critical-a.Critical, b.Late-a.Late, b.chance-a.chance, b.Findings-a.Findings)
}

// Step is one update of the plan. Its figures leave out what the steps before it remove.
type Step struct {
	Key  string `json:"key"` // one of the packages; it finds the step again
	Name string `json:"name"`
	// All packages of the update, when there are several.
	Packages    []string          `json:"packages,omitempty"`
	FixVersions map[string]string `json:"fixVersions"`
	Updates     map[string]string `json:"windowsUpdates,omitempty" about:"Only with the list of Windows updates, for a step that is a Windows: per operating system as in fixVersions, the number of the update that brings this build, in digits. Empty when the list does not have the build: the update is not known. A later cumulative update repairs it too."`
	Hosts       int               `json:"hosts"`
	CVEs        int               `json:"cves"`
	First       []string          `json:"first" about:"The names of the first hosts, those with the most to remove."`
	Tally
	// Findings on these hosts that only go when an update further down, or not in the plan, is installed too.
	Shared int `json:"shared"`
	// Everything that is gone after this step.
	After Tally  `json:"after"`
	Ended string `json:"ended,omitempty" about:"The day on which the maker has stopped to repair this program. Then it is better removed than updated. Known for some programs of Windows."`

	Versions    []SoftwareVersion `json:"versions,omitempty" about:"The installed versions with findings, the most used first. Not for an operating system."`
	Unversioned int               `json:"unversioned,omitempty" about:"Hosts for which no scanner has said which version is installed."`
	Unsynced    int               `json:"unsynced,omitempty" about:"Those of unversioned for which Wazuh was not asked yet."`

	group int32
}

// PlanWindow is a day on which hosts can be patched, with the steps to do then.
type PlanWindow struct {
	Day    string   `json:"day"` // empty for the hosts without a window
	Names  []string `json:"names,omitempty"`
	Groups []string `json:"groups" about:"The host groups of these hosts, by name."`
	Hosts  int      `json:"hosts"`
	Tally
	Steps []WindowStep `json:"steps"`
}

// WindowStep says on how many hosts a step is due in a window.
type WindowStep struct {
	N     int `json:"n"` // counted from 1
	Hosts int `json:"hosts"`
}

// NoFix is what no update removes, because the scanner names no version that fixes it, or no package.
type NoFix struct {
	Tally
	Hosts    int            `json:"hosts"`
	Scanners []string       `json:"scanners"` // that found these
	Why      map[string]int `json:"why"`      // findings by the reason that a scanner gives
	Packages []NoFixPackage `json:"packages"`
	More     int            `json:"more"` // packages that are not listed
}

type NoFixPackage struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Tally
}

// Plan is the answer for one scope and one number of updates.
type Plan struct {
	// A plan is about hosts, about images or about apps: those are not updated but built again. Kinds says how many
	// there are of each, to choose from.
	Kind     string         `json:"kind"`
	Kinds    map[string]int `json:"kinds"`
	Scanners []string       `json:"scanners"` // that found something open here

	Hosts int    `json:"hosts"` // in the scope
	All   Tally  `json:"all"`
	Steps []Step `json:"steps"`
	// What all known updates together would remove, and how many they are.
	Possible    Tally          `json:"possible"`
	Updates     int            `json:"updates"`
	NoFix       NoFix          `json:"noFix"`
	Unsupported []OldSystem    `json:"unsupported"`
	Support     []SupportCount `json:"support" about:"Systems and programs whose support has ended, ends soon, is paid for, or that stay without it on purpose. Of programs only those with a finding on Windows are known."`
	Windows     []PlanWindow   `json:"windows"`
	// The maintenance windows in the fleet, to choose one from.
	WindowNames      []string     `json:"windowNames"`
	ProgramsUnsynced bool         `json:"programsUnsynced,omitempty" about:"With of=ends: Wazuh was not asked yet for the installed programs of some hosts. Of these only programs with a finding are known."`
	Unfixed          []UnfixedRow `json:"unfixed,omitempty" about:"With of=nofix: the first 50 packages and systems with findings that no update removes. Updates says how many there are. There are no steps then."`
	Ends             []EndRow     `json:"ends,omitempty" about:"With of=ends: the systems and programs whose support has ended, ends soon, is paid for, depends on something, or that stay without it. There are no steps then."`
	// Only with of=systems.
	Systems []SystemRow `json:"systems,omitempty" about:"With of=systems: every operating system of these hosts, also those without an update, with all of its findings and updates. So the steps are always all updates of systems, whatever take says."`

	on   [][]removal         // per host the steps that it needs, in their order: most hosts need few of them
	gone []int               // per need of the planner, the step that removes it, or -1
	sets map[string][]uint64 // see planned
}

// removal is what a step removes on a host that needs it.
type removal struct {
	step int
	Tally
}

// at returns what a step removes on a host, or nil when the host does not need it.
func (p *Plan) at(host, step int) *Tally {
	if i, ok := slices.BinarySearchFunc(p.on[host], step, func(r removal, step int) int { return r.step - step }); ok {
		return &p.on[host][i].Tally
	}
	return nil
}

// needs notes that a host needs a step.
func (p *Plan) needs(host, step int) *Tally {
	i, ok := slices.BinarySearchFunc(p.on[host], step, func(r removal, step int) int { return r.step - step })
	if !ok {
		p.on[host] = slices.Insert(p.on[host], i, removal{step: step})
	}
	return &p.on[host][i].Tally
}

// planScope is the hosts a plan is for, and how far it goes.
type planScope struct {
	asset               string // host, image or app; empty for the usual one
	group, team, window string
	host                string // the ID of a single one
	system              string // its full name, see systemID
	critical            bool
	newest              bool   // see triage.Host.Again
	severe              bool   // critical findings before known exploited ones
	of                  string // only updates of programs or of systems, or all
	count               int    // updates, or 0
	share               int    // percent of the critical findings, or 0
	// Which of the updates or systems are listed. Their figures and their order stay those of the whole plan.
	find string // a part of the name, in small letters
	risk string // one of planRisks, or empty
	ends string // with of=ends, one of supportStates, or empty
	only string // a package: only the update that it belongs to, or empty
}

// planRisks are what the listed updates have to remove.
var planRisks = []string{"exploited", "critical", "late"}

// narrow tells whether some updates are left out. The systems are narrowed themselves.
func (s *planScope) narrow() bool { return s.only != "" || s.of != ofSystems && s.find+s.risk != "" }

// lists tells whether an update or a system with these figures and names is listed.
func (s *planScope) lists(t *Tally, names ...string) bool {
	switch s.risk {
	case "exploited":
		if t.Exploited == 0 {
			return false
		}
	case "critical":
		if t.Critical == 0 {
			return false
		}
	case "late":
		if t.Late == 0 {
			return false
		}
	}
	return s.find == "" || contains(s.find, names...)
}

func scopeOf(q url.Values) (planScope, error) {
	s := planScope{asset: q.Get("asset"), group: q.Get("group"), team: q.Get("team"), window: q.Get("window"), host: q.Get("host"), system: q.Get("system"), critical: q.Get("critical") == "yes", newest: q.Get("versions") == "newest", severe: q.Get("first") == "critical", of: q.Get("of"), find: strings.ToLower(strings.TrimSpace(q.Get("find"))), risk: q.Get("risk"), ends: q.Get("support"), count: usualUpdates}
	if s.risk != "" && !slices.Contains(planRisks, s.risk) {
		return s, fail(http.StatusBadRequest, "Choose exploited, critical or late")
	}
	if s.of != "" && s.of != ofPrograms && s.of != ofSystems && s.of != ofEnds && s.of != ofNoFix {
		return s, fail(http.StatusBadRequest, "Choose programs, systems, ends or nofix")
	}
	if s.asset != "" && !slices.Contains(assetKinds, s.asset) {
		return s, fail(http.StatusBadRequest, "Choose host, image or app")
	}
	take := q.Get("take")
	text, percent := strings.CutSuffix(take, "%")
	n, err := strconv.Atoi(text)
	switch {
	case take == "":
	case take == everyUpdate:
		s.count = math.MaxInt32
	case err != nil || n < 1 || percent && n > 100 || !percent && n > mostUpdates:
		return s, fail(http.StatusBadRequest, "Choose 1 to 50 updates, a share of 1% to 100%, or all")
	case percent:
		s.count, s.share = 0, n
	default:
		s.count = n
	}
	if s.of == ofSystems { // every system is listed, and its figures need all of its updates
		s.count, s.share = math.MaxInt32, 0
	}
	return s, nil
}

// compare puts the better update first.
func (s *planScope) compare(a, b *Tally) int {
	if s.severe && a.Critical != b.Critical {
		return b.Critical - a.Critical
	}
	return compareRisk(a, b)
}

// assetKinds are the kinds in the order in which they are offered.
var assetKinds = []string{"host", "image", "app"}

// kinds counts the assets of each kind.
func (w *World) kinds() map[string]int {
	out := map[string]int{}
	for n := range w.Inv.Hosts {
		out[kindOf(&w.Inv.Hosts[n])]++
	}
	return out
}

// kind is what the plan is about: what was asked for, or else hosts when there are any.
func (s *planScope) kind(kinds map[string]int) string {
	for _, kind := range assetKinds {
		if s.asset == "" && kinds[kind] > 0 {
			return kind
		}
	}
	return cmp.Or(s.asset, assetKinds[0])
}

// hostsIn marks the hosts of a scope.
func (w *World) hostsIn(s planScope) (in []bool, n int) {
	in = make([]bool, len(w.Inv.Hosts))
	kind := s.kind(w.kinds())
	if one := w.Inv.Host(s.host); s.host != "" && s.asset == "" && one >= 0 {
		kind = kindOf(&w.Inv.Hosts[one])
	}
	for h := range in {
		own, f := w.teams[h], w.facts[h]
		in[h] = kindOf(&w.Inv.Hosts[h]) == kind && (s.group == "" || w.Inv.Hosts[h].Group == s.group) && (s.team == "" || s.team == noTeam && own == "" || own == s.team) &&
			(s.window == "" || f.Window == s.window) && (s.host == "" || w.Inv.Hosts[h].ID == s.host) && (s.system == "" || w.onSystem()[h] == s.system) && (!s.critical || f.Critical) && (!s.newest || !w.Inv.Hosts[h].Again())
		if in[h] {
			n++
		}
	}
	return
}

// planner works out plans and keeps the latest ones. One plan at a time keeps the memory low, and whoever asks for the
// same one meanwhile gets it without counting again.
type planner struct {
	mu    sync.Mutex
	known *updates
	plans map[string]*Plan
}

// Plan returns the patch plan for the scope in a query, or of the whole plan only the update that the query names.
func (w *World) Plan(q url.Values) (*Plan, error) {
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	return w.planOnly(q, q.Get("update"))
}

func (w *World) plan(q url.Values) (*Plan, error) { return w.planOnly(q, "") }

// planWith returns the plan for a query and the number of an update in it. When the plan ends before that update, it is a
// plan with this one alone. The number is -1 when no open finding needs it. The planner has to be locked.
func (w *World) planWith(q url.Values, update string) (*Plan, int, error) {
	plan, err := w.plan(q)
	if err != nil {
		return nil, -1, err
	}
	k := plan.step(update)
	if _, known := w.knownUpdates().number[update]; k >= 0 || !known {
		return plan, k, nil
	}
	if plan, err = w.planOnly(q, update); err != nil {
		return nil, -1, err
	}
	return plan, plan.step(update), nil
}

func (w *World) planOnly(q url.Values, update string) (*Plan, error) {
	s, err := scopeOf(q)
	if err != nil {
		return nil, err
	}
	s.only = update
	p := &w.planner
	key := strings.Join([]string{isoDay(w.today()), s.asset, s.group, s.team, s.window, s.host, s.system, strconv.FormatBool(s.critical), strconv.FormatBool(s.newest), strconv.FormatBool(s.severe), strconv.Itoa(s.count), strconv.Itoa(s.share), s.of, s.find, s.risk, s.ends, s.only}, "\x00")
	if made := p.plans[key]; made != nil {
		return made, nil
	}
	w.knownUpdates()
	most := keptPlans
	if w.FewPlans {
		most = 1
	}
	if len(p.plans) >= most || p.plans == nil {
		p.plans = map[string]*Plan{}
	}
	made := w.makePlan(s)
	p.plans[key] = made
	return made, nil
}

// knownUpdates returns what is known about the updates, whatever the scope is. The planner has to be locked.
func (w *World) knownUpdates() *updates {
	if w.planner.known == nil {
		w.planner.known = newUpdates(w.Inv)
	}
	return w.planner.known
}

func (w *World) makePlan(s planScope) *Plan {
	u := w.planner.known
	in, hosts := w.hostsIn(s)
	kinds := w.kinds()
	plan := &Plan{Kind: s.kind(kinds), Kinds: kinds, Hosts: hosts, Steps: []Step{}, NoFix: NoFix{Packages: []NoFixPackage{}, Why: map[string]int{}}, Support: w.supportIn(func(n int) bool { return in[n] }), Windows: []PlanWindow{}, WindowNames: []string{}}
	plan.Unsupported = unsupported(plan.Support)
	for _, f := range w.facts {
		if f.Window != "" && !slices.Contains(plan.WindowNames, f.Window) {
			plan.WindowNames = append(plan.WindowNames, f.Window)
		}
	}
	slices.Sort(plan.WindowNames)

	// Findings that need the same updates are one number from here on.
	var needs []Tally
	found, unfixed := uint8(0), uint8(0)    // the scanners
	unfixedSystem := make([]Tally, len(in)) // by host
	stuck, stuckOn := map[int32]*Tally{}, make([]bool, len(in))
	names := map[int32]map[int32]bool{} // the packages that are there, by update
	u.walk(w, in, nil, func(x *openFinding) {
		plan.All.add(x.Tally)
		found |= x.found
		if x.need < 0 {
			unfixed |= x.found
			g := x.main
			if u.system[g] {
				unfixedSystem[x.host].add(x.Tally)
			}
			if stuck[g] == nil {
				stuck[g], names[g] = &Tally{}, map[int32]bool{}
			}
			names[g][x.listed] = true
			stuck[g].add(x.Tally)
			plan.NoFix.add(x.Tally)
			plan.NoFix.Why[x.noFix.String()]++
			if !stuckOn[x.host] {
				stuckOn[x.host] = true
				plan.NoFix.Hosts++
			}
			return
		}
		for x.need >= len(needs) {
			needs = append(needs, Tally{})
		}
		needs[x.need].add(x.Tally)
	})
	plan.Scanners, plan.NoFix.Scanners = w.Inv.Names(found), []string{}
	if unfixed != 0 {
		plan.NoFix.Scanners = w.Inv.Names(unfixed)
	}
	for _, g := range slices.Sorted(maps.Keys(stuck)) {
		key, all := u.stands(names[g])
		plan.NoFix.Packages = append(plan.NoFix.Packages, NoFixPackage{u.names[key], u.name(key, all), *stuck[g]})
	}
	// Two builds of a system can have the same name.
	slices.SortStableFunc(plan.NoFix.Packages, func(a, b NoFixPackage) int {
		return cmp.Or(compareRisk(&a.Tally, &b.Tally), strings.Compare(a.Name, b.Name), strings.Compare(a.Key, b.Key))
	})
	if n := len(plan.NoFix.Packages); n > listedNoFix {
		plan.NoFix.Packages, plan.NoFix.More = slices.Clone(plan.NoFix.Packages[:listedNoFix]), n-listedNoFix
	}
	switch s.of {
	case ofEnds:
		plan.Ends = w.endsOf(in, s)
		for n := range in {
			if h := &w.Inv.Hosts[n]; in[n] && h.Windows() && w.Inv.AwaitsPrograms(n) {
				plan.ProgramsUnsynced = true
				break
			}
		}
		return plan
	case ofNoFix:
		w.unfixed(plan, in, s)
		return plan
	}
	w.choose(plan, needs, s)
	w.place(plan, in)
	w.countVersions(plan)
	if s.of == ofSystems && s.only == "" {
		plan.Systems = w.systems(plan, in, unfixedSystem, s)
	}
	return plan
}

// credit is how the value of a finding is divided among the updates that it still needs. It can be divided by most
// small numbers.
const credit = 60

// choose picks the updates. Of a narrow plan all are put in order first, so that an update has the same figures with and
// without a search.
func (w *World) choose(plan *Plan, needs []Tally, s planScope) {
	if !s.narrow() {
		w.order(plan, needs, s)
		return
	}
	all := s
	all.count, all.share = len(w.planner.known.names)+1, 0
	w.order(plan, needs, all)
	u, steps, now := w.planner.known, plan.Steps, make([]int, len(plan.Steps))
	plan.Steps, plan.Updates = []Step{}, 0
	only, known := u.number[s.only]
	for k := range steps {
		names := []string{u.name(steps[k].group, u.members[steps[k].group])}
		for _, p := range u.members[steps[k].group] {
			names = append(names, u.names[p])
		}
		if now[k] = -1; s.only != "" && (!known || steps[k].group != u.group[only]) || !s.lists(&steps[k].Tally, names...) {
			continue
		}
		if plan.Updates++; len(plan.Steps) < cmp.Or(s.count, mostUpdates) {
			now[k] = len(plan.Steps)
			plan.Steps = append(plan.Steps, steps[k])
		}
	}
	for i, k := range plan.gone {
		if k >= 0 {
			plan.gone[i] = now[k]
		}
	}
}

// order puts the updates in their order, up to the number or the share of a scope.
func (w *World) order(plan *Plan, needs []Tally, s planScope) {
	u := w.planner.known
	left := make([]int, len(needs))
	plan.gone = make([]int, len(needs))
	helps := map[int32]bool{}
	// Of a plan for one sort of updates, whether these are enough for a need.
	fits := func(i int) bool {
		return s.of == "" || !slices.ContainsFunc(u.needs[i], func(g int32) bool { return u.system[g] != (s.of == ofSystems) })
	}
	for i := range needs {
		plan.gone[i] = -1
		left[i] = len(u.needs[i])
		plan.Possible.add(needs[i])
		if needs[i].Findings > 0 && fits(i) {
			for _, g := range u.needs[i] {
				helps[g] = true
			}
		}
	}
	plan.Updates = len(helps)
	value := make([]Tally, len(u.names))
	enough := func(gone *Tally) bool {
		if s.share > 0 {
			return len(plan.Steps) == mostUpdates || gone.Critical*100 >= s.share*plan.All.Critical
		}
		return len(plan.Steps) == s.count
	}
	for gone := (Tally{}); !enough(&gone); {
		clear(value)
		// The last update must help by itself: nothing comes after it that could complete it.
		last := s.count > 0 && len(plan.Steps) == s.count-1
		for i, t := range needs {
			if plan.gone[i] >= 0 || last && left[i] > 1 || !fits(i) {
				continue
			}
			for _, g := range u.needs[i] {
				if helps[g] {
					value[g].addTimes(&t, credit/min(left[i], credit))
				}
			}
		}
		best := int32(-1)
		for g := range value {
			g := int32(g)
			if value[g].Findings == 0 {
				continue
			}
			if best < 0 || cmp.Or(s.compare(&value[g], &value[best]), strings.Compare(u.names[g], u.names[best])) < 0 {
				best = g
			}
		}
		if best < 0 {
			return
		}
		step := Step{FixVersions: map[string]string{}, group: best}
		helps[best] = false
		for i, t := range needs {
			if !slices.Contains(u.needs[i], best) {
				continue
			}
			if left[i]--; left[i] > 0 {
				step.Shared += t.Findings
				continue
			}
			plan.gone[i] = len(plan.Steps)
			step.add(t)
		}
		gone.add(step.Tally)
		step.After = gone
		plan.Steps = append(plan.Steps, step)
	}
}

// ended returns the day on which the makers have stopped to repair all these programs, or nothing.
func (w *World) ended(u *updates, packages []int32) (day string) {
	for _, p := range packages {
		x := support.Program(u.names[p], nil)
		if x == nil || x.Ends == "" || x.Ends >= isoDay(w.today()) {
			return ""
		}
		day = max(day, x.Ends)
	}
	return day
}

// place finds out on which hosts the steps are, which versions they need and when these hosts can be patched.
func (w *World) place(plan *Plan, in []bool) {
	u, steps := w.planner.known, map[int32]int{}
	plan.on = make([][]removal, len(in))
	for k := range plan.Steps {
		steps[plan.Steps[k].group] = k
	}
	if len(steps) == 0 {
		return
	}
	last := make([]int, len(plan.Steps)) // CVE + 1 that was counted for a step
	// By step, the packages that are there, and with the family the scanners that name them. The versions that others name
	// are for other hosts.
	type place struct{ pkg, family int32 }
	there, needed := make([]map[int32]bool, len(plan.Steps)), make([]map[place]uint8, len(plan.Steps))
	for k := range there {
		there[k], needed[k] = map[int32]bool{}, map[place]uint8{}
	}
	u.walk(w, in, steps, func(x *openFinding) {
		if x.need < 0 {
			return
		}
		for _, g := range u.needs[x.need] {
			if k, ok := steps[g]; ok {
				plan.needs(x.host, k)
				for _, p := range u.here(x, g).packages {
					if at := (place{p, u.family[x.host]}); needed[k][at]&x.by != x.by {
						there[k][p] = true
						needed[k][at] |= x.by
					}
				}
			}
		}
		if k := plan.gone[x.need]; k >= 0 {
			plan.needs(x.host, k).add(x.Tally)
			if last[k] != x.cve+1 {
				last[k] = x.cve + 1
				plan.Steps[k].CVEs++
			}
		}
	})
	for _, steps := range plan.on {
		for _, r := range steps {
			plan.Steps[r.step].Hosts++
		}
	}
	for k := range plan.Steps {
		s := &plan.Steps[k]
		key, all := u.stands(there[k])
		s.Key, s.Name, s.Ended = u.names[key], u.name(key, all), w.ended(u, all)
		if len(all) > 1 {
			for _, p := range all {
				s.Packages = append(s.Packages, u.names[p])
			}
		}
	}
	u.versions(steps, func(k int, pkg, family int32, by uint8, version string) {
		if v := plan.Steps[k].FixVersions; needed[k][place{pkg, family}]&by != 0 {
			if name := u.families[family]; v[name] == "" || triage.OrderOf(name).Rank(version, v[name]) > 0 {
				v[name] = version
			}
		}
	})
	for k := range plan.Steps {
		plan.Steps[k].Updates = w.windowsUpdates(u, there[k], plan.Steps[k].FixVersions)
		for _, h := range w.stepHosts(plan, k)[:min(namedHosts, plan.Steps[k].Hosts)] {
			plan.Steps[k].First = append(plan.Steps[k].First, h.Name)
		}
	}
	w.windows(plan)
}

// windows sorts the hosts of the plan by the next day on which they can be patched.
func (w *World) windows(plan *Plan) {
	next, days, known := map[string]string{}, map[string]*PlanWindow{}, false
	for n := range w.Inv.Hosts {
		if len(plan.on[n]) == 0 {
			continue
		}
		window := w.facts[n].Window
		day, ok := next[window]
		if !ok {
			day = triage.NextWindow(window, w.Now())
			next[window] = day
		}
		if day == "" {
			window = ""
		}
		known = known || day != ""
		d := days[day]
		if d == nil {
			d = &PlanWindow{Day: day, Groups: []string{}, Steps: make([]WindowStep, len(plan.Steps))}
			days[day] = d
		}
		if window != "" && !slices.Contains(d.Names, window) {
			d.Names = append(d.Names, window)
		}
		if group := w.Inv.Hosts[n].Group; group != "" && !slices.Contains(d.Groups, group) {
			d.Groups = append(d.Groups, group)
		}
		d.Hosts++
		for _, r := range plan.on[n] {
			d.Steps[r.step].N = r.step + 1
			d.Steps[r.step].Hosts++
			d.add(r.Tally)
		}
	}
	if !known {
		return
	}
	for _, d := range days {
		d.Steps = slices.DeleteFunc(d.Steps, func(s WindowStep) bool { return s.Hosts == 0 })
		slices.Sort(d.Names)
		slices.Sort(d.Groups)
		plan.Windows = append(plan.Windows, *d)
	}
	// The hosts without a window come last.
	slices.SortFunc(plan.Windows, func(a, b PlanWindow) int { return strings.Compare(cmp.Or(a.Day, "9999"), cmp.Or(b.Day, "9999")) })
}

// planned returns a bit for each finding that a step of the plan removes, or with unfixed for each that no update
// removes and that is listed under this package. The query has the scope of the plan. It is nil when nothing is asked for.
func (w *World) planned(q url.Values) ([]uint64, error) {
	key, unfixed := q.Get("update"), q.Get("unfixed")
	if key == "" && unfixed == "" {
		return nil, nil
	}
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	plan, k, err := w.planWith(q, key)
	if err != nil {
		return nil, err
	}
	name := key + "\x00" + unfixed
	if set := plan.sets[name]; set != nil {
		return set, nil
	}
	set, u := make([]uint64, w.Inv.Count()/64+1), w.planner.known
	s, _ := scopeOf(q)
	in, _ := w.hostsIn(s)
	switch {
	case key == "" && unfixed == SystemItself:
		u.walk(w, in, nil, func(x *openFinding) {
			if x.need < 0 && u.system[x.main] {
				set[x.at/64] |= 1 << (x.at % 64)
			}
		})
	case key == "":
		of, known := u.number[unfixed]
		if !known {
			break
		}
		u.walk(w, in, nil, func(x *openFinding) {
			if x.need < 0 && x.main == u.group[of] {
				set[x.at/64] |= 1 << (x.at % 64)
			}
		})
	case k >= 0: // with another scope, the step may not be there
		u.walk(w, in, map[int32]int{plan.Steps[k].group: k}, func(x *openFinding) {
			if x.need >= 0 && plan.gone[x.need] == k {
				set[x.at/64] |= 1 << (x.at % 64)
			}
		})
	}
	if plan.sets == nil || len(plan.sets) > 20 {
		plan.sets = map[string][]uint64{}
	}
	plan.sets[name] = set
	return set, nil
}

// StepHost is a host of one step with what the update removes there.
type StepHost struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Group    string     `json:"group"`
	Stale    *string    `json:"stale"`
	Context  *factsView `json:"context"`
	Used     []string   `json:"used,omitempty"` // where an image runs
	Versions []string   `json:"versions,omitempty" about:"The installed versions with findings of the programs of this update. Empty when no scanner has said which."`
	Unsynced bool       `json:"unsynced,omitempty" about:"There are no versions because Wazuh was not asked for them yet."`
	Tally

	n int
}

func (w *World) stepHosts(plan *Plan, k int) []StepHost {
	out := []StepHost{}
	for n := range plan.on {
		if removed := plan.at(n, k); removed != nil {
			h := &w.Inv.Hosts[n]
			out = append(out, StepHost{h.ID, h.Name, h.Group, w.outOfDate(h), w.factsView(n), usedIn(h), nil, false, *removed, n})
		}
	}
	slices.SortStableFunc(out, func(a, b StepHost) int {
		return cmp.Or(compareRisk(&a.Tally, &b.Tally), triage.CompareText(a.Name, b.Name))
	})
	return out
}

var planChanged = fail(conflict, "The updates changed meanwhile. Look at it again.")

func (p *Plan) step(key string) int {
	return slices.IndexFunc(p.Steps, func(s Step) bool { return s.Key == key })
}

// PlanHosts lists the hosts of one step.
func (w *World) PlanHosts(q url.Values) ([]StepHost, error) {
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	plan, k, err := w.planWith(q, q.Get("update"))
	if err != nil {
		return nil, err
	}
	if k < 0 {
		return nil, planChanged
	}
	out := w.stepHosts(plan, k)
	w.nameVersions(plan.Steps[k].group, out)
	return out, nil
}

// nameVersions adds the installed versions to the hosts of an update of programs. The planner has to be locked.
func (w *World) nameVersions(group int32, hosts []StepHost) {
	if w.planner.known.system[group] {
		return
	}
	for i := range hosts {
		h := &hosts[i]
		h.Versions = w.installed(group, h.n)
		h.Unsynced = len(h.Versions) == 0 && w.Inv.AwaitsVersions(h.n)
	}
}

// mostTable is how many bytes the table of a plan can have.
const mostTable = 64 << 20

// few writes a list into a cell. The table repeats it for every host.
func few(list []string) string {
	size := 0
	for i, text := range list {
		if size += len(text) + 2; i > 0 && (i == 100 || size > 1000) {
			return strings.Join(list[:i], "; ") + fmt.Sprintf("; and %d more", len(list)-i)
		}
	}
	return strings.Join(list, "; ")
}

type stepOn struct{ step, host int }

// hostNeeds is what an update is about on one host.
type hostNeeds struct {
	packages []string
	version  string // the highest that a finding there needs
}

// onHosts returns it for some steps of a plan, by update, and every host in its scope.
func (w *World) onHosts(q url.Values, steps map[int32]int) map[stepOn]hostNeeds {
	s, _ := scopeOf(q)
	in, _ := w.hostsIn(s)
	w.planner.mu.Lock()
	defer w.planner.mu.Unlock()
	type gathering struct {
		packages map[int32]bool
		version  int32
	}
	u, all := w.planner.known, map[stepOn]*gathering{}
	u.walk(w, in, steps, func(x *openFinding) {
		if x.need < 0 {
			return
		}
		for _, g := range u.needs[x.need] {
			k, ok := steps[g]
			if !ok {
				continue
			}
			h := all[stepOn{k, x.host}]
			if h == nil {
				h = &gathering{map[int32]bool{}, -1}
				all[stepOn{k, x.host}] = h
			}
			here := u.here(x, g)
			for _, p := range here.packages {
				h.packages[p] = true
			}
			h.version = u.higher(x.host, h.version, here.version)
		}
	})
	out := make(map[stepOn]hostNeeds, len(all))
	for at, h := range all {
		var x hostNeeds
		for p := range h.packages {
			x.packages = append(x.packages, u.names[p])
		}
		if slices.Sort(x.packages); h.version >= 0 {
			x.version = u.fixed[h.version]
		}
		out[at] = x
	}
	return out
}

// PlanTable is the plan for a deployment tool: one row for each host of each step, or of one step.
func (w *World) PlanTable(q url.Values) ([][]string, error) {
	key := q.Get("update")
	w.planner.mu.Lock()
	plan, only, err := w.planWith(q, key)
	w.planner.mu.Unlock()
	if err != nil {
		return nil, err
	}
	switch q.Get("of") {
	case ofEnds:
		return endsTable(plan.Ends), nil
	case ofNoFix:
		return unfixedTable(plan.Unfixed), nil
	}
	if key != "" && only < 0 {
		return nil, planChanged
	}
	out := [][]string{{"No.", "Update", "Install at least", "Host", "Group", "Operating system", "Owner team", "Business-critical", "Maintenance window", "Next window", "Findings removed", "Critical removed", "Known exploited removed", "Past due removed", "Out of date", "Packages", "Kind", "Runs in", "Installed versions"}}
	size, steps := 0, map[int32]int{}
	for k, s := range plan.Steps {
		if only < 0 || k == only {
			steps[s.group] = k
		}
	}
	own := w.onHosts(q, steps)
	for k, s := range plan.Steps {
		if only >= 0 && k != only {
			continue
		}
		hosts := w.stepHosts(plan, k)
		w.planner.mu.Lock()
		w.nameVersions(s.group, hosts)
		w.planner.mu.Unlock()
		for _, h := range hosts {
			host, facts := &w.Inv.Hosts[h.n], value(h.Context)
			here := own[stepOn{k, h.n}]
			names, version := few(here.packages), cmp.Or(here.version, s.FixVersions[w.planner.known.families[w.planner.known.family[h.n]]])
			row := []string{number(k + 1), s.Name, version, h.Name, h.Group, host.OS, w.Settings.Owners[w.teams[h.n]], yes(facts.Critical), facts.Window, value(facts.Next),
				number(h.Findings), number(h.Critical), number(h.Exploited), number(h.Late), value(h.Stale), names, kindOf(host), few(h.Used), few(h.Versions)}
			for _, cell := range row {
				size += len(cell) + 1
			}
			if out = append(out, row); size > mostTable {
				return nil, fail(bad, "This list is too large for one file. Choose fewer updates, or export one update at a time.")
			}
		}
	}
	return out, nil
}
