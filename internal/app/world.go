// Package app answers the questions of the web pages from the findings in memory.
package app

import (
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Error is a problem the person can do something about, with the HTTP status that fits it.
type Error struct {
	Status int
	Text   string
	After  time.Duration // of a limit: when it goes on
}

func (e *Error) Error() string { return e.Text }

func fail(status int, text string) *Error { return &Error{Status: status, Text: text} }

const notFound = http.StatusNotFound

// User is who asks.
type User struct {
	Name   string   `json:"name"`
	Actor  string   `json:"actor"`
	Edit   bool     `json:"edit"`
	Admin  bool     `json:"admin"`
	Groups []string `json:"groups"`
	Maker  string   `json:"-"` // of an API token that decides: the account that made it
}

// Exploit is an entry of the list of known exploited vulnerabilities.
type Exploit struct {
	Added      string `json:"added"`
	Due        string `json:"due"`
	Ransomware bool   `json:"ransomware"`
	Name       string `json:"name"`
	// Which lists have it, when more than the one of CISA count. Added is the earliest day then.
	Lists []Listing `json:"lists,omitempty"`
}

// usually is the day of the list of CISA, which was the only one before there was a choice. Decisions from that time do not
// say what was known, and nobody knew about the other list then.
func (x *Exploit) usually() string {
	if x.Lists == nil {
		return x.Added
	}
	for _, l := range x.Lists {
		if l.List == "cisa" {
			return l.Since
		}
	}
	return ""
}

// guarded are the CVEs that never leave without a proof or a person.
func (w *World) guarded() map[string]Exploit {
	if w.Guard == nil {
		return w.Exploited
	}
	return w.Guard
}

// Listing says since when a list has a CVE.
type Listing struct {
	List  string `json:"list" about:"cisa or eu."`
	Since string `json:"since"`
}

// Probability is the chance of exploitation in the next 30 days together with the share of CVEs that have a lower one.
// Both are packed in eight bytes, because there are hundreds of thousands of them.
type Probability int64

type EPSS struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
}

func (p Probability) unpack() *EPSS {
	return &EPSS{float64(p/100000) / 10000, float64(p%100000) / 10000}
}

// World is everything the answers are computed from. It never changes: a new read, decision or setting makes a new one.
type World struct {
	Inv       *triage.Inventory
	Sum       *triage.Summary
	Events    triage.History
	Settings  *config.Settings
	Exploited map[string]Exploit
	// Guard has every CVE that is exploited as far as any list says, also one that does not count for deadlines. Empty when
	// a list is missing, nil when only Exploited is known.
	Guard     map[string]Exploit
	Chance    map[string]Probability
	Now       func() time.Time
	StaleDays int
	// After how many days a report counts as old.
	ReportDays int
	// What was configured outside of the app, the oldest first; empty when nobody asks what a setting was.
	Configured []Configured

	// Servers says how the Wazuh servers are now, by their keys, when there are several. It may be nil.
	Servers func() map[string]Server
	// Username is the name with which an account signs in, or empty. It may be nil.
	Username func(actor string) string

	// WindowsUpdates has the builds of Windows with the number of the update that brings each, see package winkb. Nil when
	// the list is not switched on.
	WindowsUpdates map[string]string

	// ListNew tells to note each new finding of Wazuh, see store.AddNew. Only a SIEM asks for that.
	ListNew bool

	// Stored reports that cannot be read. Their findings are missing in all figures.
	Unreadable int
	// Wazuh is read, but nothing of it is there now: its hosts are missing.
	WithoutWazuh bool

	rules      triage.Options
	among      *Among   // while a read of one of several Wazuh servers is judged
	teams      []string // default owner of each host
	facts      []triage.Facts
	own        []*triage.Deadlines // by host, nil with the normal ones
	ruleOf     []int               // by host, the deadline rule from 1, or 0
	byHost     []int               // position of each host in Sum.Hosts
	packs      func() []*Package
	supports   func() *supports
	approvedBy func() map[string]*triage.Event // by the ID of the decision
	onSystem   func() []string                 // the full name of the system of each host
	apart      func() map[int]*calling         // see namedApart
	left       func() []remedy                 // whether an update removes each finding, by position
	all        func() Work
	repairs    *sync.Map                         // Package.FixVersions of all packages by part, once somebody has asked for them
	parts      sync.Map                          // see packed
	stands     func() map[string]*store.Standing // by scope
	holes      func() []string                   // the system of each host when nobody seems to check it
	faint      func() []string                   // the same where there are too few hosts to say so
	counted    sync.Map
	asked      atomic.Int32 // entries of counted
	planner    planner
	stood      stood
	again      map[int]*triage.Past // hosts without findings that had another ID in Wazuh before
	lostOn     []int                // see countLost
	unlisted   int
	restart    func() []int // see countRestart
	// FewPlans keeps one patch plan only, where many worlds are in memory.
	FewPlans bool
	ends     func() [][]Support // by host, see support

	holding atomic.Pointer[holding] // see SetHolders
	rated   *rated                  // see ratings.go

	inForce, imageNames func() map[string]bool // the IDs of the active decisions; images without their tags

	// Decisions for many findings, see many.go. KEV and Likely say when the lists of exploited CVEs were read.
	KEV, Likely ListAge
	// Behind says that newer reports are saved than this inventory has, or that nobody could tell, see NewBacks.
	Behind  bool
	setLog  int // see SetsSeen
	lastSet string
	sets    []*triage.Set
	live    []*liveSet
	alone   map[int]map[string][]*triage.Event
	// In a part of the inventory: the IDs under which the history has fixes of images whose newest version is not in it.
	others map[string]bool
	// In a part: decisions that name a host of these teams, or of nobody knows whom, that is not there any more.
	gap map[string]bool
}

// After takes over from an earlier world what does not change with decisions and settings, when both have the same inventory.
func (w *World) After(old *World) {
	if old != nil && old.Inv == w.Inv {
		w.apart, w.repairs, w.left = old.apart, old.repairs, old.left
	}
}

// Warm works out what the first page needs, so that nobody has to wait for it.
func (w *World) Warm() {
	w.packs()
	if _, err := w.Plan(url.Values{"take": {"5"}}); err != nil {
		slog.Warn("The updates for the first page could not be worked out", "error", err.Error())
	}
}

// NewWorld applies the settings and decisions to an inventory.
func NewWorld(inv *triage.Inventory, events []triage.Event, s *config.Settings, exploited map[string]Exploit, chance map[string]Probability, verifyDays, staleDays int, now func() time.Time) *World {
	return NewWorldWith(inv, events, nil, nil, s, exploited, chance, verifyDays, staleDays, now, nil)
}

// NewWorldWith also applies the decisions for many findings. Unsaved are entries about them that are not in the database yet, see
// NewBacks. Old is an earlier world or nil, see After.
func NewWorldWith(inv *triage.Inventory, events []triage.Event, sets, unsaved []triage.SetEntry, s *config.Settings, exploited map[string]Exploit, chance map[string]Probability, verifyDays, staleDays int, now func() time.Time, old *World) *World {
	return NewWorldRated(nil, inv, events, sets, unsaved, s, exploited, chance, verifyDays, staleDays, now, old)
}

// NewWorldRated also applies the ratings that people gave, see ratings.go.
func NewWorldRated(ratings []store.Rating, inv *triage.Inventory, events []triage.Event, sets, unsaved []triage.SetEntry, s *config.Settings, exploited map[string]Exploit, chance map[string]Probability, verifyDays, staleDays int, now func() time.Time, old *World) *World {
	history := inv.Translate(events)
	w := &World{Inv: inv, Events: history, Settings: s, Exploited: exploited, Chance: chance, Now: now, StaleDays: staleDays}
	w.teams, w.facts = make([]string, len(inv.Hosts)), make([]triage.Facts, len(inv.Hosts))
	w.own, w.ruleOf = make([]*triage.Deadlines, len(inv.Hosts)), make([]int, len(inv.Hosts))
	ruled, own := s.RuleDeadlines(), map[string]*triage.Deadlines{}
	important, known := map[string]bool{}, make(map[string]bool, len(exploited))
	for n := range inv.Hosts {
		h := &inv.Hosts[n]
		// A rule can name a team that was removed since. Its hosts have none then, everywhere.
		if team := triage.TeamOf(s.HostOwners, h); has(s.Owners, team) {
			w.teams[n] = team
		}
		// Once for each host, not for each finding.
		if i := triage.DeadlineRuleOf(s.DeadlineRules, h, w.teams[n]); i > 0 {
			w.ruleOf[n], w.own[n], own[h.ID] = i, &ruled[i-1], &ruled[i-1]
		}
		w.facts[n] = triage.FactsOf(s.HostContext, h)
		if w.facts[n].Critical {
			important[h.ID] = true
		}
	}
	listed := make(map[string]string, len(exploited))
	for id, x := range exploited {
		known[id], listed[id] = true, x.usually()
	}
	w.rules = triage.Options{Now: now(), Deadlines: s.SLA.Deadlines(), Own: own, Exploited: known, Listed: listed, Important: important, VerifyAfter: time.Duration(verifyDays) * 24 * time.Hour, Approval: needsAgreement(s.Approval)}
	w.repairs = &sync.Map{}
	w.apart = sync.OnceValue(func() map[int]*calling { return namedApart(inv) }) // this and w.left may know the inventory only, see After
	w.left = sync.OnceValue(func() []remedy { return remediesOf(inv) })
	w.After(old)
	w.takeRatings(ratings)
	w.rules.Fixable = func(p int) bool { return !w.unfixable(p) }
	w.rules.Held = w.takeSets(sets, unsaved)
	w.Sum = triage.Summarize(inv, history, w.rules)
	w.countSets()
	w.again = enrolledAgain(inv)
	w.prepare()
	return w
}

// needsAgreement tells whether a setting asks for the approval of decisions that close findings.
func needsAgreement(approval string) bool { return approval != "off" && approval != "" }

// prepare gets ready what follows from the inventory, the settings and the decisions.
func (w *World) prepare() {
	inv := w.Inv
	w.byHost = make([]int, len(inv.Hosts))
	for i, h := range w.Sum.Hosts {
		w.byHost[h.N] = i
	}
	w.lostOn, w.unlisted = w.countLost()
	w.restart = sync.OnceValue(w.countRestart)
	w.approvedBy = sync.OnceValue(w.firstApprovals)
	w.onSystem = sync.OnceValue(w.systemNames)
	w.packs = sync.OnceValue(func() []*Package { return w.packages(nil, &part{}) })
	w.stands = sync.OnceValue(w.standings)
	both := sync.OnceValue(func() (out [2][]string) {
		out = [2][]string{make([]string, len(inv.Hosts)), make([]string, len(inv.Hosts))}
		for _, s := range inv.Unchecked() {
			for _, n := range s.Hosts {
				if s.Few {
					out[1][n] = s.Name
				} else {
					out[0][n] = s.Name
				}
			}
		}
		return
	})
	w.holes, w.faint = func() []string { return both()[0] }, func() []string { return both()[1] }
	w.supports = sync.OnceValue(w.support)
	w.ends = func() [][]Support { return w.supports().by }
	w.all = sync.OnceValue(func() Work { return w.work(func(int) bool { return true }) })
	w.inForce = sync.OnceValue(func() map[string]bool {
		out := make(map[string]bool, len(w.Sum.Active))
		for _, e := range w.Sum.Active {
			out[e.ID] = true
		}
		return out
	})
	w.imageNames = sync.OnceValue(func() map[string]bool {
		out := map[string]bool{}
		for n := range inv.Hosts {
			if i := inv.Hosts[n].Image; i != nil {
				out[i.Name] = true
			}
		}
		return out
	})
}

// today is the day this world was made for, also when midnight comes while it is in use: what is late was counted then, and
// what is counted later has to fit to it. For another day there is another world.
func (w *World) today() int { return int(w.rules.Now.Unix() / 86400) }

// Made is when it was made.
func (w *World) Made() time.Time { return w.rules.Now }

// Day is today as it is stored, in UTC.
func (w *World) Day() string { return isoDay(w.today()) }

// allowed is the number of days for a finding on a host.
func (w *World) allowed(n, level int, exploited bool) int {
	d := w.own[n]
	if d == nil {
		d = &w.rules.Deadlines
	}
	return d.Allowed(level, exploited, w.facts[n].Critical)
}

// allowedFor is allowed with the rating that somebody gave the CVE on the host: never more days than without it.
func (w *World) allowedFor(cve, n, level int, exploited bool) int {
	days := w.allowed(n, level, exploited)
	if up := w.ratedAt(cve, n); up > level {
		days = min(days, w.allowed(n, up, exploited))
	}
	return days
}

func isoDay(d int) string { return time.Unix(int64(d)*86400, 0).UTC().Format(time.DateOnly) }

func dueDay(d int) *string {
	if d == triage.Never {
		return nil
	}
	text := isoDay(d)
	return &text
}

// finding is one position of the inventory with everything that decides how it is shown.
type finding struct {
	host, level, state int
	due                int // Never when no deadline runs
	late               bool
	applied            *triage.Event
}

func (w *World) finding(cve, p, today int, exploited bool) (f finding) {
	f.host, f.level, f.due = int(w.Inv.On[p]), int(w.Inv.Code[p]>>7), triage.Never
	if applied := w.Sum.Applied[cve]; applied != nil {
		if e := applied[p-int(w.Inv.First[cve])]; e != nil {
			f.applied, f.state = e, slices.Index(triage.States, e.State)
		}
	}
	if f.state <= triage.LastOpen {
		f.due = int(w.Inv.Seen[p]) + w.allowedFor(cve, f.host, f.level, exploited)
		f.late = f.due < today
	}
	return
}

// factsView is what is known about a host, with the next day of its maintenance window.
type factsView struct {
	Critical bool    `json:"critical,omitempty"`
	Exposed  bool    `json:"exposed,omitempty" about:"Reachable from the internet."`
	Control  string  `json:"control,omitempty"`
	Window   string  `json:"window,omitempty"`
	Next     *string `json:"next"`
}

func (w *World) factsView(n int) *factsView {
	f := w.facts[n]
	if f.Empty() {
		return nil
	}
	v := &factsView{Critical: f.Critical, Exposed: f.Exposed, Control: f.Control, Window: f.Window}
	if next := triage.NextWindow(f.Window, w.Now()); next != "" {
		v.Next = &next
	}
	return v
}

// Server is one of several Wazuh servers.
type Server struct {
	Name    string // empty for somebody who sees only some hosts
	Trouble string // why its data may be old: "cannot be read"
	Paused  bool   // it is too old to decide on
}

// serversOf names the Wazuh servers that know a host, and says what is wrong with one of them. It is empty when there is only one.
func (w *World) serversOf(h *triage.Host) (names []string, trouble string) {
	if !w.Inv.Several() || w.Servers == nil {
		return nil, ""
	}
	servers := w.Servers()
	for _, key := range w.Inv.Servers(h) {
		x, who := servers[key], "A scanner"
		if x.Name != "" {
			names, who = append(names, x.Name), "The Wazuh server "+x.Name
		}
		if x.Trouble != "" {
			trouble = who + " " + x.Trouble
		}
	}
	return names, trouble
}

// outOfDate says why the findings of a host may be old.
func (w *World) outOfDate(h *triage.Host) *string {
	if text := w.wazuhOutOfDate(h); text != nil {
		return text
	}
	return w.oldReports(h)
}

func (w *World) wazuhOutOfDate(h *triage.Host) *string {
	say := func(text string) *string { return &text }
	if _, trouble := w.serversOf(h); trouble != "" {
		return say(trouble + "; its findings are what it last reported")
	}
	if t, err := time.Parse(time.RFC3339, h.HeldSince); err == nil && value(h.Agent).Status != "removed" {
		at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }
		text := "Since " + at(t) + ", Wazuh lists no findings for this host, or far fewer. They were fixed, or Wazuh lost them for a while. The earlier ones are shown until this is certain: "
		if h.Agent == nil || h.Agent.Status == "active" {
			return say(text + "that can take until " + at(t.Add(triage.HoldFor)) + ", and longer while the programs with these findings are installed unchanged")
		}
		return say(text + "the host must connect to Wazuh first")
	}
	if p := w.again[h.N]; p != nil && w.Inv.Hosts[h.N].ID == h.ID {
		return say("Enrolled in Wazuh again: as " + triage.OwnID(triage.AgentID(p.Host)) + " it had " + several(p.Count, "finding") + " until " + p.Day() + ". Wazuh has found nothing under the new ID yet, so it is not known how many of them are still there")
	}
	if h.Agent == nil {
		return nil
	}
	read, unread := w.statusRead(h)
	switch {
	case unread:
		return say("The status of the agent has not been read from Wazuh since " + read.UTC().Format(time.DateOnly) + "; findings may be out of date")
	case h.Agent.Status == "never_connected":
		return say("Never connected to Wazuh")
	case h.Agent.Status == "removed":
		return say("Removed from Wazuh; these findings are what it last reported")
	}
	if t, err := time.Parse(time.RFC3339, h.Agent.LastSeen); err == nil {
		if days := daysBetween(t, read); days >= w.StaleDays {
			return say("Not seen for " + strconv.Itoa(days) + " days; findings may be out of date")
		}
	}
	return nil
}

// statusRead returns until when it is known whether the agent of a host was connected: when its status was read, or now
// when nobody noted that. Unread tells that this is too long ago to say anything about today. A removed agent does not come
// back.
func (w *World) statusRead(h *triage.Host) (at time.Time, unread bool) {
	now := w.Now()
	if at = w.Inv.StatusAt(h); at.IsZero() || at.After(now) {
		return now, false
	}
	return at, now.Sub(at) >= triage.StatusLasts && value(h.Agent).Status != "removed"
}

// enrolledAgain finds the hosts that Wazuh has no findings of yet, although it had some under an earlier ID.
func enrolledAgain(inv *triage.Inventory) map[int]*triage.Past {
	out := map[int]*triage.Past{}
	for n, list := range inv.Before() {
		out[n] = slices.MaxFunc(list, func(a, b *triage.Past) int { return a.Left - b.Left })
	}
	if len(out) > 0 {
		for p, n := range inv.On {
			if inv.Of(p)&triage.ByWazuh != 0 {
				delete(out, int(n))
			}
		}
	}
	return out
}

func (w *World) mayApprove(u *User, e *triage.Event) bool {
	allowed := u.Admin
	if w.Settings.Approval == "analyst" {
		allowed = u.Edit
	}
	return allowed && e.Actor != u.Actor && e.Maker != u.Actor
}

// value is what p points to, or nothing.
func value[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return
}
