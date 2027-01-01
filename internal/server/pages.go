package server

import (
	"cmp"
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/internal/vex"
	"github.com/rzvn01/flawforge/internal/xlsx"
)

// syncing says when the scanner was read and when it can be read again.
type syncing struct {
	Wazuh   bool `json:"wazuh"`             // whether there is a scanner to read
	Fetches bool `json:"fetches,omitempty"` // whether other scanners are asked too
	// All connections that are in use, Wazuh too: how many, when the last one was read, and those that cannot be read.
	Connections int       `json:"connections"`
	Synced      string    `json:"synced,omitempty"`
	Failing     []failing `json:"failing"`

	Stale        bool    `json:"stale"`
	Reading      bool    `json:"reading"`
	Unfinished   string  `json:"unfinished,omitempty" about:"When a read of Wazuh began that has not finished in the time that one takes. It does not count as reading any more."`
	Updated      string  `json:"updated"` // when the inventory last changed
	Checked      string  `json:"checked"` // when the scanner was last looked at
	EveryMinutes float64 `json:"everyMinutes"`
	Next         string  `json:"next"`
	Again        string  `json:"again"`
	Missing      bool    `json:"missing,omitempty" about:"No finding of Wazuh can be shown. What is there comes from other scanners."`

	Problem *wazuhProblem `json:"problem,omitempty" about:"Why the last read of Wazuh failed."`

	Started *bool `json:"started,omitempty" about:"Only after asking for a read: whether it starts now."`

	again time.Time
}

// readingNow tells whether a replica reads Wazuh, or since when one has not finished: it lost the database, or takes
// longer than any read. Other is the user of the database that keeps the lock, when nobody here can take it away.
func (s *Server) readingNow(ctx context.Context) (reading bool, unfinished time.Time, other string) {
	r, err := s.db.Reading(ctx)
	switch {
	case err != nil || r == nil: // when nobody knows, the page says no
		return s.reading.Load() || s.asked.Load(), unfinished, ""
	case r.Foreign():
		return s.asked.Load(), r.Since, r.Other
	case r.Silent || !r.Since.IsZero() && time.Since(r.Since) > readLate:
		return s.asked.Load(), r.Since, ""
	}
	return true, unfinished, ""
}

func (s *Server) syncing(c *call) *syncing {
	out := s.syncingAll(c)
	if c.user.TeamReader {
		out.leaveOut()
	}
	return out
}

func (s *Server) syncingAll(c *call) *syncing {
	reading, unfinished, _ := s.readingNow(c.ctx())
	checked := s.checked(c.Inv)
	again := checked
	if s.cfg.Live {
		again = again.Add(s.syncPause)
	}
	if s.cfg.Live && s.scanner == nil {
		out := &syncing{Updated: store.Stamp(c.Inv.Updated), Checked: store.Stamp(checked)}
		s.syncingLinks(c, out)
		return out
	}
	out := &syncing{Wazuh: true, Stale: s.stale.Load(), Reading: reading, Unfinished: moment(unfinished), Updated: store.Stamp(c.Inv.Updated), Checked: store.Stamp(checked), EveryMinutes: s.pause().Minutes(), Next: store.Stamp(checked.Add(s.pause())), Again: store.Stamp(again), again: again}
	if out.Problem = s.problemFor(c.ctx(), c.user); s.missing() {
		out.Missing, out.Checked, out.Next, out.Again, out.again = true, "", "", "", time.Time{}
		if out.Problem != nil {
			out.Next = out.Problem.Next
		}
	}
	s.syncingLinks(c, out)
	return out
}

// startSync has the scanner read now. The answer comes at once; the page asks again until the read is over.
func (s *Server) startSync(c *call) (any, error) {
	if c.user.Admin && s.troubleWith(c.ctx(), looksBlob) != nil {
		// Somebody who has corrected something does not want to wait for the pause after the failure.
		if err := s.db.EndPause(c.ctx()); err != nil {
			return nil, err
		}
	}
	state := s.syncing(c)
	asked := s.pressLinks()
	if !state.Wazuh && asked {
		s.note(c, "Sync asked for")
		state.Started, state.Reading = &asked, true
		return accepted{state}, nil
	}
	if !state.Wazuh {
		return nil, errorf(conflict, "There is no scanner to read. The findings come from reports that are uploaded.")
	}
	state.Started = new(bool)
	if state.Reading || s.guest != nil {
		return accepted{state}, nil
	}
	if asked && time.Now().Before(state.again) {
		state.Started, state.Reading = &asked, true // only the others are due
		return accepted{state}, nil
	}
	if time.Now().Before(state.again) {
		pause := "a minute"
		if s.syncPause > time.Minute {
			pause = fmt.Sprintf("%.0f minutes", s.syncPause.Minutes())
		}
		return nil, errorf(conflict, "Wazuh was read less than %s ago. Wait a little before the next sync.", pause)
	}
	state.Reading = true
	if s.asked.CompareAndSwap(false, true) {
		s.note(c, "Sync asked for")
		s.sync <- struct{}{}
		*state.Started = true
	}
	return accepted{state}, nil
}

func optional(text string) *string {
	if text == "" {
		return nil
	}
	return &text
}

type checksState struct {
	Enabled  bool       `json:"enabled"`
	Error    *string    `json:"error"`
	Updated  *string    `json:"updated"`
	Checks   int        `json:"checks"`
	Policies []app.Team `json:"policies"`
	Unread   int        `json:"unread,omitempty"`  // hosts that could not be read last time
	Unknown  int        `json:"unknown,omitempty"` // those of them without an earlier result
	Read     int        `json:"read,omitempty"`    // hosts, while the first reading is on its way
	Of       int        `json:"of,omitempty"`      // all of them then
	Reading  bool       `json:"reading,omitempty"` // the first reading is on its way, so hosts are missing
}

// checksState describes the configuration assessment. It is nil when there is none.
func (s *Server) checksState(c *call) *checksState {
	s.status.mu.Lock()
	problem, off := s.status.checks, s.status.checksOff
	s.status.mu.Unlock()
	updated := c.checks.Updated()
	further, why := s.furtherChecks(c.user.Admin)
	enabled := updated != nil || s.assessor != nil && !off || further
	if !enabled && problem == "" && why == "" {
		return nil
	}
	if !c.user.Admin {
		problem = forReader(problem)
	}
	if problem = cmp.Or(problem, why); c.user.TeamReader {
		problem = withoutAgent(problem)
	}
	unread, unknown := c.checks.Unread()
	read, of := c.checks.Progress()
	reading := of > 0
	if c.user.TeamReader { // these are numbers of all hosts
		read, of = 0, 0
	}
	return &checksState{enabled, optional(problem), updated, c.checks.Count(), c.checks.Policies(), unread, unknown, read, of, reading}
}

// feedError is why the lists of exploited CVEs could not be loaded. It can name hosts and folders of the server.
func (s *Server) feedError(c *call) string {
	s.status.mu.Lock()
	defer s.status.mu.Unlock()
	if s.status.feeds != "" && !c.user.Admin {
		return "The last download did not work. An administrator sees why"
	}
	return s.status.feeds
}

type signInWays struct {
	Local bool `json:"local"`
	SSO   bool `json:"sso"`
	// Only with single sign-on.
	TokenMakerDays int  `json:"tokenMakerDays,omitempty" about:"An API token that somebody from single sign-on made is suspended when this person has not signed in for so many days."`
	AllHosts       bool `json:"allHosts,omitempty" about:"Everybody from single sign-on sees all hosts, because no role for own teams only is set. The groups of the owner teams limit nobody then."`
}

func (s *Server) signInWays() (w signInWays) {
	if c := s.cfg.SignIn; c != nil {
		w = signInWays{Local: c.Local, SSO: c.SSO}
		if c.SSO {
			w.TokenMakerDays, w.AllHosts = c.TokenMakerDays, !c.TeamReaders()
		}
	}
	return
}

// trend is the number of findings per severity for the last 30 days.
func (s *Server) trend(c *call, severities []int) ([]store.TrendPoint, error) {
	if s.cfg.Live {
		if err := s.db.SyncTrend(c.ctx()); err != nil {
			return nil, err
		}
		days := s.db.Trend()
		return append([]store.TrendPoint{}, days[max(0, len(days)-30):]...), nil
	}
	var days []store.TrendPoint
	for _, d := range scan.DemoHistory(severities, c.Made()) {
		days = append(days, store.TrendPoint{Date: d.Date, Values: d.Values})
	}
	return append(days, store.TrendPoint{Date: c.Day(), Values: severities}), nil
}

// checksEvery is the time between two assessments. The demo has none, so it shows the usual one.
func (s *Server) checksEvery() time.Duration { return cmp.Or(s.cfg.WazuhAPI.Every, 12*time.Hour) }

// oneVEX lets one VEX document be made at a time: with a million decided findings it takes half a gigabyte.
func (s *Server) oneVEX() (done func()) {
	s.vex.Lock()
	return s.vex.Unlock
}

// table is a list that comes from the database.
func (s *Server) table(c *call, kind string) ([][]string, error) {
	switch kind {
	case "changes":
		return c.ChangesTable(c.ctx(), s.db, app.Period(c.q.Get("days")), c.q.Get("change"), c.q.Get("team"), changeFilters(c), c.q.Get("sort"), c.q.Get("direction") == "asc")
	case "report":
		m, err := s.managementOf(c)
		if err != nil {
			return nil, err
		}
		return m.Table(), nil
	case "tickets", "audit":
		all, err := s.ticketRows(c, kind == "audit")
		if err != nil {
			return nil, err
		}
		if kind == "tickets" {
			return app.TicketTable(c.q, all), nil
		}
		gone, err := s.db.Records(c.ctx())
		if err != nil {
			return nil, err
		}
		reports, taken, err := s.db.LatestTaken(c.ctx(), app.MostTaken)
		if err != nil {
			return nil, err
		}
		entries := app.RecordEntries(gone, c.user.Admin)
		var rules []app.RuleChange
		without, hidden := 0, 0
		if c.user.Admin {
			rules, err = app.RuleWords(c.ctx(), c.Configured, s.db)
		} else {
			hidden = len(gone) - len(entries)
			without, _, err = s.rules.upTo(c.ctx(), c.Configured, s.db)
		}
		if err != nil {
			return nil, err
		}
		rows := c.Audit(slices.Concat(app.OtherEntries(rules, all), entries, app.TakenEntries(reports), c.SetEntries()), c.who)
		return append(rows, app.AuditEnd(time.Now(), s.version, c.who, without, hidden, taken-len(reports))...), nil
	}
	return nil, errorf(bad, "Unknown export")
}

// proveEmpty asks the history why decisions cover nothing. It asks only about hosts that the world of the call names as
// there, so somebody who sees only some hosts learns nothing about others.
func (s *Server) proveEmpty(c *call, empty []*app.Empty) error { return c.Prove(c.ctx(), s.db, empty) }

// summaryFacts are the parts of the summary that do not come from package app.
type summaryFacts struct {
	Live              bool                    `json:"live" about:"false in a demo."`
	Wazuh             bool                    `json:"wazuh" about:"FlawForge reads Wazuh by itself."`
	Scanners          []string                `json:"scanners" about:"Everybody who reports something."`
	ReportDays        int                     `json:"reportDays"`
	User              *auth.User              `json:"user"`
	NoTeams           string                  `json:"noTeams,omitempty" about:"With the role team-reader: why the person sees no hosts, in one sentence."`
	TeamReaders       bool                    `json:"teamReaders,omitempty" about:"For people who decide: there are people who see only the hosts of their teams. They can read the notes of decisions about these hosts."`
	NoLists           bool                    `json:"noLists,omitempty" about:"Wazuh shows no installed programs, so nothing can prove that something was fixed."`
	ListsWhy          string                  `json:"listsWhy,omitempty" about:"For administrators: why the installed programs cannot be read any more."`
	Stale             bool                    `json:"stale" about:"The data of Wazuh is too old: decisions about it are paused."`
	SystemsUnknown    bool                    `json:"systemsUnknown,omitempty" about:"FlawForge could not find out whether Wazuh checks the operating systems of these hosts."`
	Problem           string                  `json:"problem,omitempty" about:"Why Wazuh is not read at all, in one sentence."`
	Updated           string                  `json:"updated"`
	Sync              *syncing                `json:"sync"`
	Levels            []triage.Level          `json:"levels" about:"The order of every list of five numbers."`
	States            []triage.State          `json:"states" about:"The order of every list of nine numbers. The first one means that nobody has decided."`
	DashboardURL      *string                 `json:"dashboardUrl"`
	StaleDays         int                     `json:"staleDays"`
	FixVerifyDays     int                     `json:"fixVerifyDays"`
	FixConfirmHours   float64                 `json:"fixConfirmHours"`
	Taken             string                  `json:"taken" about:"Another text after somebody has taken a vulnerability or given it back."`
	Fixed30           *int                    `json:"fixed30" about:"Findings fixed in the last 30 days."`
	Justifications    map[string]string       `json:"justifications"`
	ExpiryRules       map[triage.State]string `json:"expiryRules" about:"Whether a decision ends on a date: none, optional or required."`
	RuleStates        []triage.State          `json:"ruleStates" about:"The decisions that a rule can carry."`
	History           []store.TrendPoint      `json:"history" about:"Findings by severity on the last 30 days."`
	Version           string                  `json:"version"`
	SettingsSaves     int                     `json:"settingsSaves" about:"How often somebody changed the settings. The audit trail names these changes for administrators only."`
	SLA               config.SLA              `json:"sla"`
	DefaultExpiryDays int                     `json:"defaultExpiryDays"`
	MaxExpiryDays     int                     `json:"maxExpiryDays"`
	Notice            string                  `json:"notice"`
	Approval          string                  `json:"approval" about:"Who has to agree to a decision that closes a finding without a fix: off, analyst or admin."`
	AskExceptions     bool                    `json:"askExceptions,omitempty" about:"People who can only read can ask for an exception."`
	ReasonRequired    string                  `json:"reasonRequired" about:"Which decisions that close a finding without a fix need a reason: off, critical (critical findings and known exploited vulnerabilities) or always."`
	Tickets           string                  `json:"tickets" about:"The ticket system: off, demo, a kind such as osticket or jira, or several."`
	TicketSystems     []deskChoice            `json:"ticketSystems" about:"The ticket systems that take tickets now."`
	Demo              *demoState              `json:"demo" about:"Only in the public demo."`
	SignIn            signInWays              `json:"signIn"`
	Feeds             feedState               `json:"feeds"`
}

type feedState struct {
	Loaded  bool     `json:"loaded" about:"The list of known exploited vulnerabilities is there."`
	Updated *string  `json:"updated"`
	Error   *string  `json:"error"`
	Lists   string   `json:"lists" about:"Which lists of exploited vulnerabilities count: cisa, eu or both."`
	Missing []string `json:"missing" about:"Those of them that are not loaded, cisa or eu."`
}

func (s *Server) summaryFacts(c *call, severities []int) (*summaryFacts, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	trend, fixed := []store.TrendPoint{}, (*int)(nil)
	if !c.user.TeamReader { // both are only known for all hosts
		var err error
		if trend, err = s.trend(c, severities); err != nil {
			return nil, err
		}
		if month, err := s.remediation(c.ctx(), c.state, app.ReportDays, ""); err == nil {
			fixed = &month.Fixed
		}
	}
	// A list loaded in the last week is good enough: a failing download is then only shown on the About page.
	problem := s.feedError(c)
	missing := c.feeds.Missing(c.Settings.SLA.Lists)
	if at, err := time.Parse(time.RFC3339, c.feeds.Oldest(c.Settings.SLA.Lists)); err == nil && time.Since(at) < 7*24*time.Hour {
		problem = ""
	}
	refused := ""
	if why := s.refused.Load(); why != nil && !s.missing() {
		refused = why.Short
	}
	none, why := s.noLists(c)
	changes, tickets, systems, taken := 0, "off", []deskChoice{}, ""
	if !c.user.TeamReader {
		var err error
		if changes, _, err = s.rules.upTo(c.ctx(), c.Configured, s.db); err != nil {
			return nil, err
		}
		systems, taken = s.choices(c.ctx()), s.holders.Load().Mark
		tickets = s.ticketSystem(systems)
	}
	return &summaryFacts{NoTeams: teamsKnown(c.user), TeamReaders: c.user.Edit && c.Settings.TeamReaderNotes == "shown" && s.someTeamReaders(c.ctx()), SystemsUnknown: s.cfg.Live && s.reads() && !c.Inv.KnowsSystems(time.Now()), Problem: refused, Live: s.cfg.Live, Wazuh: s.reads(), Scanners: c.Scanners(), ReportDays: s.cfg.ReportDays, User: c.user, NoLists: none, ListsWhy: why, Stale: s.stale.Load(), Updated: store.Stamp(c.Inv.Updated), Sync: s.syncing(c), Levels: triage.Levels, States: triage.States,
		DashboardURL: optional(s.cfg.DashboardURL), StaleDays: s.cfg.StaleDays, FixVerifyDays: s.cfg.FixVerifyDays, FixConfirmHours: s.cfg.FixConfirm.Hours(), Taken: taken, Fixed30: fixed,
		Justifications: app.Justifications, ExpiryRules: app.ExpiryRules, RuleStates: app.RuleStates, History: trend, Version: s.version, SettingsSaves: changes, SLA: c.Settings.SLA,
		DefaultExpiryDays: c.Settings.DefaultExpiryDays, MaxExpiryDays: c.Settings.MaxExpiryDays, Notice: c.Settings.Notice, Approval: c.Settings.Approval, AskExceptions: c.Settings.AskExceptions == "readers", ReasonRequired: cmp.Or(c.Settings.Reason, "off"), Tickets: tickets, TicketSystems: systems, Demo: s.demoState(), SignIn: s.signInWays(),
		Feeds: feedState{Loaded: len(c.Exploited) > 0, Updated: optional(c.feeds.Updated), Error: optional(problem), Lists: listsOf(c), Missing: append([]string{}, missing...)}}, nil
}

// checksHours is the time between two assessments, nil when there are none.
func (s *Server) checksHours(checks *checksState) *float64 {
	if checks == nil || !checks.Enabled {
		return nil
	}
	hours := s.checksEvery().Hours()
	return &hours
}

type summary struct {
	Requests int `json:"requests,omitempty" about:"Requests for an exception that have no answer, for people who decide."`
	*app.Figures
	*summaryFacts
	Priority    []vulnerability   `json:"priority" about:"What to look at first."`
	Updates     []pack            `json:"updates" about:"The updates that help most."`
	TopHosts    []topHost         `json:"topHosts"`
	Unreadable  int               `json:"unreadable,omitempty" about:"For administrators: stored reports that cannot be read."`
	People      map[string]string `json:"people,omitempty" about:"The usernames of people with a single sign-on, by the ID that their entries have as actor. Only administrators get a username that is a mail address with its domain. Not for people who see only the hosts of their teams."`
	Checks      *checksState      `json:"checks" about:"Configuration assessment, or null when there is none."`
	ChecksHours *float64          `json:"checksHours"`
	Others      int               `json:"otherResults" about:"How many results of scanners are no vulnerabilities, see /other-results."`
}

func (s *Server) summary(c *call) (any, error) {
	figures := c.Figures(c.who)
	facts, err := s.summaryFacts(c, figures.Severities[:])
	if err != nil {
		return nil, err
	}
	checks := s.checksState(c)
	out := summary{Figures: figures, summaryFacts: facts, Priority: []vulnerability{}, Updates: packsOf(figures.Updates), TopHosts: topHostsOf(figures.TopHosts), Checks: checks, ChecksHours: s.checksHours(checks), Others: len(c.others), Unreadable: len(s.unreadableReports(c))}
	if !c.user.TeamReader {
		out.People = s.usernames(c.ctx())
		if !c.user.Admin {
			// Who a colleague is, without the mail address: see app.ShortUsername.
			short := make(map[string]string, len(out.People))
			for actor, name := range out.People {
				short[actor] = app.ShortUsername(name)
			}
			out.People = short
		}
	}
	if c.user.Edit && c.Settings.AskExceptions != "" {
		if out.Requests, err = s.db.OpenAsks(c.ctx()); err != nil {
			return nil, err
		}
	}
	for _, v := range figures.Priority {
		out.Priority = append(out.Priority, vulnerabilityOf(v))
	}
	return out, nil
}

func (s *Server) me(c *call) (any, error) { return c.user, nil }

func (s *Server) syncNow(c *call) (any, error) { return s.syncing(c), nil }

// about is what the page About shows.
type about struct {
	Version        string      `json:"version"`
	Live           bool        `json:"live"`
	Source         string      `json:"source"`
	Node           string      `json:"node" about:"The version of Go."`
	Started        string      `json:"started"`
	RefreshMinutes float64     `json:"refreshMinutes" about:"Between two complete reads of Wazuh."`
	ListenMinutes  float64     `json:"listenMinutes" about:"Between two looks at what changed there."`
	Updated        string      `json:"updated" about:"When the findings last changed."`
	Checked        string      `json:"checked" about:"When Wazuh was last looked at."`
	RefreshSeconds float64     `json:"refreshSeconds"`
	Stale          bool        `json:"stale"`
	Failed         bool        `json:"failed" about:"The last read failed."`
	Hosts          int         `json:"hosts"`
	CVEs           int         `json:"cves"`
	Pairs          int         `json:"pairs" about:"Findings: one vulnerability on one host."`
	Records        *int        `json:"records"`
	Events         int         `json:"events" about:"Entries in the history of decisions."`
	Active         int         `json:"active" about:"Decisions in force."`
	User           *auth.User  `json:"user"`
	SLA            config.SLA  `json:"sla"`
	Owners         []app.Team  `json:"owners"`
	Feeds          exploitData `json:"feeds"`
}

// exploitData says where the lists of exploited vulnerabilities come from.
type exploitData struct {
	Source     string    `json:"source"`
	Updated    *string   `json:"updated"`
	KEV        int       `json:"kev" about:"Entries in the KEV catalog."`
	EU         int       `json:"eu" about:"Entries in the list of the EU."`
	EUFrom     *feedFrom `json:"euFrom"`
	Lists      string    `json:"lists" about:"Which lists count: cisa, eu or both."`
	EPSS       int       `json:"epss"`
	KEVFrom    *feedFrom `json:"kevFrom"`
	EPSSFrom   *feedFrom `json:"epssFrom"`
	KEVVersion string    `json:"kevVersion,omitempty"`
	EPSSDate   *string   `json:"epssDate,omitempty"`
	Hours      float64   `json:"hours" about:"Between two downloads."`
	Error      *string   `json:"error"`
	Off        bool      `json:"off"`
	Links      feedLinks `json:"links"`
}

type feedFrom struct {
	Version  string `json:"version"`
	From     string `json:"from" about:"The host it was downloaded from, or who uploaded it."`
	At       string `json:"at"`
	Day      string `json:"day" about:"Of its newest entry."`
	OldAfter int    `json:"oldAfter" about:"From so many days on it counts as old."`
	Old      bool   `json:"old"`
}

type feedLinks struct {
	KEV    string `json:"kev"`
	EPSS   string `json:"epss"`
	EU     string `json:"eu"`
	EUPage string `json:"euPage" about:"The list of the EU for people."`
}

// fromFeed says where one of the lists comes from. The demo's own have no origin.
func fromFeed(p *feeds.Part) *feedFrom {
	if p == nil {
		return nil
	}
	return &feedFrom{p.Version, p.From, p.At, p.Day(), feeds.OldAfter[p.Kind], p.Old(time.Now())}
}

// forReader leaves out the name of a mirror.
func (d *exploitData) forReader(list *feeds.Feeds) {
	for _, x := range []struct {
		part  *feeds.Part
		shown *feedFrom
	}{{list.KEV, d.KEVFrom}, {list.EPSS, d.EPSSFrom}, {list.EU, d.EUFrom}} {
		if x.part != nil && x.part.Origin() != x.part.From {
			d.Source, x.shown.From = strings.ReplaceAll(d.Source, x.part.From, x.part.Origin()), x.part.Origin()
		}
	}
}

func listsOf(c *call) string { return cmp.Or(c.Settings.SLA.Lists, feeds.CISA) }

func (s *Server) about(c *call) (any, error) {
	source, list := "Demo data", c.feeds
	if s.cfg.Live {
		source = s.sourceNames(c)
	}
	data := exploitData{Source: list.Source, Updated: optional(list.Updated), KEV: len(list.Exploited), EU: list.EU.Len(), EUFrom: fromFeed(list.EU), Lists: listsOf(c), EPSS: len(c.Chance), KEVFrom: fromFeed(list.KEV), EPSSFrom: fromFeed(list.EPSS),
		Hours: s.cfg.Feeds.Every.Hours(), Error: optional(s.feedError(c)), Off: s.cfg.Live && s.cfg.Feeds.Off, Links: feedLinks{feeds.KEVCSVURL, feeds.EPSSURL, feeds.EUURL, feeds.EUPage}}
	if !c.user.Admin && s.cfg.Live {
		data.forReader(list)
	}
	switch {
	case list.KEV != nil:
		data.KEVVersion = list.KEV.Version
	case !s.cfg.Live:
		data.KEVVersion = "demo"
	}
	if list.EPSS != nil {
		data.EPSSDate = &list.EPSS.Version
	}
	s.status.mu.Lock()
	seconds := s.status.readSeconds
	s.status.mu.Unlock()
	records := &c.Inv.Records
	if *records == 0 {
		records = nil
	}
	if c.user.TeamReader {
		seconds = 0 // it grows with the number of all findings
	}
	return about{Version: s.version, Live: s.cfg.Live, Source: source, Node: runtime.Version(), Started: store.Stamp(s.started), RefreshMinutes: s.cfg.Refresh.Minutes(), ListenMinutes: s.cfg.Listen.Minutes(), Updated: store.Stamp(c.Inv.Updated), Checked: store.Stamp(s.checked(c.Inv)),
		RefreshSeconds: seconds, Stale: s.stale.Load(), Failed: s.failed.Load(), Hosts: len(c.Inv.Hosts), CVEs: len(c.Inv.CVEs), Pairs: c.Inv.Count(), Records: records, Events: c.Events.Len(), Active: len(c.Sum.Active),
		User: c.user, SLA: c.Settings.SLA, Owners: c.Teams(), Feeds: data}, nil
}

// cve is the vulnerability in the path. One that no host has is not there.
func (c *call) cve() (string, error) {
	id := c.at("cve")
	if c.Inv.CVE(id) < 0 {
		return "", errorf(missing, "Nothing in the inventory has this CVE")
	}
	return id, nil
}

// host is the ID of the host in the path. The answer for one that is not there comes from package app.
func (c *call) host() string {
	return c.Place(idIn(c.at("id"), func(id string) bool { return c.Inv.Host(c.Place(id)) >= 0 }))
}

func (s *Server) vulnerabilities(c *call) (any, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	list, err := c.List(c.q, c.who, false)
	if err != nil {
		return nil, err
	}
	out := vulnerabilityPage{page: partOf(c, list, func(x any) vulnerability { return vulnerabilityOf(x.(app.Vulnerability)) }), Scope: list.Scope, Risk: list.Risk}
	if list.Findings != nil {
		out.Findings = *list.Findings
	}
	if i := c.Inv.Host(c.q.Get("host")); i >= 0 {
		out.Host = c.Inv.Hosts[i].Name
	}
	return out, nil
}

func (s *Server) vulnerability(c *call) (any, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	d, err := c.Detail(c.at("cve"))
	if err != nil {
		return nil, err
	}
	listed, err := c.Listed(d.ID, c.q, c.who)
	if err != nil {
		return nil, err
	}
	out := vulnerabilityDetail{Detail: d, Hosts: make([]hostWith, len(d.Hosts)), History: make([]record, len(d.History))}
	for i, h := range d.Hosts {
		out.Hosts[i] = hostWithOf(h)
		if in, ok := listed[h.ID]; ok {
			out.Hosts[i].Listed = &in
		}
	}
	for i, r := range d.History {
		out.History[i] = record{Record: r, State: r.State}
	}
	return out, nil
}

// hostsWith is the list of the hosts alone, for scripts that do not want all of them at once.
func (s *Server) hostsWith(c *call) (any, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	d, err := c.Detail(c.at("cve"))
	if err != nil {
		return nil, err
	}
	states, levels := triage.StateBits(c.q.Get("state")), triage.LevelBits(c.q.Get("severity"))
	search, group, team, scanner, kind := strings.ToLower(c.q.Get("q")), c.q.Get("group"), c.q.Get("team"), c.q.Get("source"), c.q.Get("asset")
	fix := c.q.Get("fix")
	rows := []hostWith{}
	for _, h := range d.Hosts {
		if fix != "" && (fix == "yes") != (h.NoFix == "") || slices.Contains(triage.NoFixes, fix) && fix != h.NoFix {
			continue
		}
		if states != 0 && states&(1<<slices.Index(triage.States, h.State)) == 0 || levels != 0 && levels&(1<<(h.Code>>7)) == 0 || group != "" && h.Group != group || c.q.Get("overdue") != "" && !h.Overdue ||
			team == "none" && h.Team != nil || team != "" && team != "none" && (h.Team == nil || *h.Team != team) || scanner != "" && !slices.Contains(h.Scanners, scanner) || kind != "" && kindOr(h.Kind) != kind ||
			!strings.Contains(strings.ToLower(h.Name+"\n"+h.Group+"\n"+h.OS), search) {
			continue
		}
		rows = append(rows, hostWithOf(h))
	}
	return longList(c, rows), nil
}

// cveInfo answers what the scanners know about a CVE. That can take seconds, so the panel opens without it.
func (s *Server) cveInfo(c *call) (any, error) {
	id, err := c.cve()
	if err != nil {
		return nil, err
	}
	info, found, err := s.scannersSay(c, id)
	if err != nil || info == nil {
		return scannerDetails{Installed: found}, err
	}
	return scannerDetails{Info: &scannerInfo{Detail: info}, Installed: found}, nil
}

// scannersSay returns the details of a CVE, nil when there are none, and the packages of each host.
func (s *Server) scannersSay(c *call, id string) (*scan.Detail, map[string][]installed, error) {
	info, err := s.detail(c, id)
	found := map[string][]installed{}
	if err != nil || info == nil {
		return nil, found, err
	}
	for host, packages := range info.Hosts {
		for _, p := range packages {
			found[host] = append(found[host], installed{Pkg: p.Pkg, Version: p.Version, Fix: triage.FixedIn(p.Condition), Scanner: triage.Wazuh})
		}
	}
	for host, packages := range info.Reports {
		for _, p := range packages {
			found[host] = append(found[host], installedOf(&p))
		}
	}
	for host, list := range found {
		nameWindowsUpdates(c.state, host, list)
	}
	return info, found, nil
}

func (s *Server) hostInstalled(c *call) (any, error) {
	found, partial, err := s.packagesOf(c.ctx(), c.state, c.host())
	return hostPackages{found, partial, kernelMarks(c.World, c.host(), found)}, err
}

// notKnown stands in a file where the answer is not there.
const notKnown = "not known"

// exportCVEHosts writes the hosts of the CVE panel into a file.
func (s *Server) exportCVEHosts(c *call) (any, error) {
	if err := s.syncHolders(c); err != nil {
		return nil, err
	}
	cve := c.q.Get("cve")
	page, err := c.Detail(cve)
	if err != nil {
		return nil, err
	}
	info, found, err := s.scannersSay(c, page.ID)
	if err != nil {
		return nil, err
	}
	// Wazuh sends a part of a long list only. The hosts that are left out have packages too, and an empty cell would say that
	// nothing is installed or nothing repairs it.
	cut := info != nil && info.Truncated
	versions := func(id string) (has, fixed string) {
		var a, b []string
		for _, p := range found[id] {
			if text := strings.TrimSpace(p.Pkg + " " + p.Version); !slices.Contains(a, text) {
				a = append(a, text)
			}
			if p.Fix != nil && p.Fix.Exact && !slices.Contains(b, p.Fix.Version) {
				b = append(b, p.Fix.Version)
			}
		}
		has, fixed = strings.Join(a, "; "), strings.Join(b, "; ")
		if cut {
			if has != "" {
				has += "; there can be more"
			}
			has, fixed = cmp.Or(has, notKnown), cmp.Or(fixed, notKnown)
		}
		return has, fixed
	}
	return tableFile(c, page.ID+"-hosts", "hosts", c.HostTable(page, c.who, versions))
}

func (s *Server) hosts(c *call) (any, error) {
	c.q.Set("kind", "assets")
	list, err := c.List(c.q, c.who, false)
	if err != nil {
		return nil, err
	}
	return partOf(c, list, func(x any) host { h := x.(app.HostRow); return host{HostRow: h, Kind: kindOr(h.Kind)} }), nil
}

func (s *Server) host(c *call) (any, error) {
	p, err := c.HostPage(c.host())
	if err != nil {
		return nil, err
	}
	out := hostDetail{HostPage: p, Kind: kindOr(p.Kind), CVEs: make([]hostCVE, len(p.CVEs)), Checks: c.checks.OfHost(p.ID)}
	if len(p.Scanners) == 0 || slices.Contains(p.Scanners, triage.Wazuh) {
		out.InWazuh = s.inWazuh(c, p.ID)
	}
	for i, x := range p.CVEs {
		out.CVEs[i] = hostCVE{HostCVE: x, rating: ratingOf(x.Code)}
	}
	for _, x := range s.doublesIn(c) {
		if x.Host == p.ID || x.Other == p.ID {
			out.Perhaps = append(out.Perhaps, x)
		}
	}
	return out, nil
}

func (s *Server) packages(c *call) (any, error) {
	c.q.Set("kind", "packages")
	list, err := c.List(c.q, c.who, false)
	if err != nil {
		return nil, err
	}
	return partOf(c, list, func(x any) pack { return packOf(x.(*app.Package)) }), nil
}

func (s *Server) showCheck(c *call) (any, error) {
	return c.checks.Page(c.at("key"), func(id string) string {
		if n := c.Inv.Host(id); n >= 0 {
			return c.Settings.Owners[c.TeamOf(n)]
		}
		return ""
	})
}

func (s *Server) plan(c *call) (any, error) { return c.Plan(c.q) }

func (s *Server) planCommands(c *call) (any, error) { return c.PlanCommands(c.q) }

func (s *Server) otherList(c *call) (any, error) {
	return partOf(c, app.OtherList(c.q, c.others), as[app.OtherResult]), nil
}

func (s *Server) checkList(c *call) (any, error) {
	return partOf(c, c.checks.List(c.q), as[*app.CheckRow]), nil
}

func (s *Server) decisions(c *call) (any, error) {
	listOfDecisions(c)
	list, err := c.List(c.q, c.who, false)
	if err != nil {
		return nil, err
	}
	empty := make([]*app.Empty, len(list.Items))
	for i, x := range list.Items {
		empty[i] = x.(app.Decision).Empty
	}
	if err := s.proveEmpty(c, empty); err != nil {
		return nil, err
	}
	return partOf(c, list, func(x any) decision { return decisionOf(x.(app.Decision)) }), nil
}

// listOfDecisions gives the list the name that package app has for it.
func listOfDecisions(c *call) {
	c.q.Set("kind", map[string]string{"": "events", "active": "events", "approvals": "waiting", "my-teams": "mine", "rules": "rules", "expiring": "expiring"}[c.q.Get("kind")])
	if work := c.q.Get("open"); work != "" {
		c.q.Set("open", map[string]string{"open": "yes", "overdue": "late"}[work])
	}
}

func decisionOf(d app.Decision) decision { return decision{Decision: d, State: d.State} }

func (s *Server) showDecision(c *call) (any, error) { return s.decisionWith(c, c.at("id")) }

func (s *Server) decisionWith(c *call, id string) (any, error) {
	d := c.Decision(id, c.who)
	if d == nil {
		return nil, errorf(missing, "There is no decision with this ID")
	}
	if err := s.proveEmpty(c, []*app.Empty{d.Empty}); err != nil {
		return nil, err
	}
	return decisionOf(*d), nil
}

// ticketRows are all tickets, or only those that are known to be there. The row of one whose system was taken out does not
// say that any more, so the ticket is asked.
func (s *Server) ticketRows(c *call, made bool) (rows []app.TicketRow, err error) {
	err = s.db.Tickets(c.ctx(), func(t store.Ticket) {
		if !made || t.Made() {
			rows = append(rows, s.ticketRow(c, t))
		}
	})
	return
}

func (s *Server) tickets(c *call) (any, error) {
	all, err := s.ticketRows(c, false)
	if err != nil {
		return nil, err
	}
	return partOf(c, app.TicketList(c.q, all), func(x any) ticket { return ticket{TicketRow: x.(app.TicketRow)} }), nil
}

func (s *Server) showTicket(c *call) (any, error) {
	t, err := s.db.Ticket(c.ctx(), c.at("id"))
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errorf(missing, "There is no ticket with this ID")
	}
	return ticket{TicketRow: s.ticketRow(c, *t)}, nil
}

func (s *Server) planHosts(c *call) (any, error) {
	hosts, err := c.PlanHosts(c.q)
	if err != nil {
		return nil, err
	}
	out := make([]stepHost, len(hosts))
	for i, h := range hosts {
		out[i].StepHost = h
	}
	return listed(c, out), nil
}

func (s *Server) teams(c *call) (any, error) {
	teams, err := s.teamFigures(c.ctx(), c.state)
	return teamPage{listed(c, teams), app.ReportDays}, err
}

func (s *Server) team(c *call) (any, error) {
	teams, err := s.teamFigures(c.ctx(), c.state)
	if err != nil {
		return nil, err
	}
	p, err := c.TeamPage(c.ctx(), s.db, teams, c.at("id"))
	if err != nil {
		return nil, err
	}
	return teamDetail{p, topHostsOf(p.TopHosts)}, nil
}

// mostChanges is how far the history of one CVE or host goes back.
const mostChanges = 200

func (s *Server) changesOfCVE(c *call) (any, error) {
	rows, err := s.db.HistoryOfCVE(c.ctx(), c.at("cve"), mostChanges)
	return listed(c, changesOf(rows)), err
}

func (s *Server) changesOfHost(c *call) (any, error) {
	rows, err := s.db.HistoryOfHost(c.ctx(), c.host(), mostChanges, c.HistoryID(c.host())...)
	return listed(c, changesOf(rows)), err
}

// reportsOfHost says which reports opened or closed something on a host, and who brought them.
func (s *Server) reportsOfHost(c *call) (any, error) {
	rows, err := s.db.TakenOf(c.ctx(), c.host(), mostChanges, c.HistoryID(c.host())...)
	if err != nil {
		return nil, err
	}
	out := make([]reportTaken, len(rows))
	for i, r := range rows {
		out[i] = reportTaken{r.At, r.Name, r.Actor, r.Scanner, r.Asset, r.New, r.Gone, r.Left, r.Why}
	}
	return listed(c, out), nil
}

func (s *Server) remediated(c *call) (any, error) {
	r, err := s.remediation(c.ctx(), c.state, app.Period(c.q.Get("days")), c.q.Get("team"))
	if err != nil {
		return nil, err
	}
	return remediation{r, changesOf(r.Recent)}, nil
}

// everyChange lists what the figures of the remediation count.
func (s *Server) everyChange(c *call) (any, error) {
	limit, offset := c.number("limit", usualLimit), c.number("offset", 0)
	rows, total, err := s.db.ChangesPage(c.ctx(), c.Since(app.Period(c.q.Get("days"))), c.q.Get("change"), c.HistoryOf(c.q.Get("team")), changeFilters(c), c.q.Get("sort"), c.q.Get("direction") == "asc", limit, offset)
	return page[change]{changesOf(rows), total, &limit, offset}, err
}

// management answers the report that compares two dates.
func (s *Server) management(c *call) (any, error) {
	m, err := s.managementOf(c)
	if err != nil {
		return nil, err
	}
	return comparison{m, comparisonNext{m.Next, packsOf(m.Next.Updates), topHostsOf(m.Next.TopHosts)}}, nil
}

// fileNames are the names of the exports that are not called like their address.
var fileNames = map[string]string{"cves": "vulnerabilities", "assets": "hosts", "sca": "checks", "others": "other-results", "changes": "remediation", "report": "comparison", "audit": "audit-trail"}

func export(kind string) route {
	return func(s *Server, c *call) (any, error) {
		c.q.Set("kind", kind)
		return s.fileOf(c, kind, cmp.Or(fileNames[kind], kind))
	}
}

// exportView makes the file of a list that comes from the state alone, as inView says.
func exportView(kind string) route {
	return func(s *Server, c *call) (any, error) {
		c.q.Set("kind", kind)
		return s.fileOfView(c, kind, cmp.Or(fileNames[kind], kind))
	}
}

func exportDecisions(s *Server, c *call) (any, error) {
	name := "decisions"
	if list := c.q.Get("kind"); list != "" && list != "active" {
		name += "-" + list
	}
	listOfDecisions(c)
	return s.fileOfView(c, c.q.Get("kind"), name)
}

// fileOf makes the file of a list.
func (s *Server) fileOf(c *call, kind, name string) (any, error) {
	switch kind {
	case "changes", "report", "tickets", "audit":
		if kind == "report" && strings.HasSuffix(c.r.URL.Path, ".pdf") {
			return s.comparisonPDF(c, name)
		}
		if kind == "report" && asExcel(c) {
			return s.comparisonExcel(c, name)
		}
		rows, err := s.table(c, kind)
		if err != nil {
			return nil, err
		}
		return listFile(c, name, rows)
	}
	return s.fileOfView(c, kind, name)
}

func listFile(c *call, name string, rows [][]string) (any, error) {
	return tableFile(c, "flawforge-"+name+"-"+today(), name, rows)
}

// asExcel tells whether the address asks for the file of Excel.
func asExcel(c *call) bool { return strings.HasSuffix(c.r.URL.Path, ".xlsx") }

// tableFile makes of the rows of a list the file that the address asks for.
func tableFile(c *call, name, sheet string, rows [][]string) (any, error) {
	if !asExcel(c) {
		return file{kind: csv, name: name + ".csv", data: app.CSV(rows)}, nil
	}
	data, err := app.Excel(sheet, rows)
	return file{kind: xlsx.Type, name: name + ".xlsx", data: data}, err
}

func (s *Server) comparisonExcel(c *call, name string) (any, error) {
	m, err := s.managementOf(c)
	if err != nil {
		return nil, err
	}
	data, err := m.Excel()
	return file{kind: xlsx.Type, name: "flawforge-" + name + "-" + today() + ".xlsx", data: data}, err
}

const pdfType = "application/pdf"

func (s *Server) comparisonPDF(c *call, name string) (any, error) {
	m, err := s.managementOf(c)
	if err != nil {
		return nil, err
	}
	return file{kind: pdfType, name: "flawforge-" + name + "-" + today() + ".pdf", data: m.PDF()}, nil
}

// fileOfView does it for the lists that come from the state alone.
func (s *Server) fileOfView(c *call, kind, name string) (any, error) {
	var rows [][]string
	var err error
	switch kind {
	case "sca":
		rows = c.checks.Table(c.q)
	case "others":
		rows = app.OtherTable(c.q, c.others)
	case "plan":
		rows, err = c.PlanTable(c.q)
	case "openvex":
		defer s.oneVEX()()
		data, err := vex.OpenVEX(c.InForce(), time.Now())
		return file{kind: "application/json; charset=utf-8", name: "flawforge-openvex-" + today() + ".json", data: data}, err
	case "csaf":
		defer s.oneVEX()()
		data, name, err := vex.CSAF(c.InForce(), s.cfg.Origin, time.Now())
		return file{kind: "application/json; charset=utf-8", name: name, data: data}, err
	case "cyclonedx":
		defer s.oneVEX()()
		data, err := vex.CycloneDX(c.InForce(), time.Now())
		return file{kind: "application/json; charset=utf-8", name: "flawforge-cyclonedx-vex-" + today() + ".json", data: data}, err
	default:
		if kind == "cves" || kind == "findings" {
			if err := s.syncHolders(c); err != nil {
				return nil, err
			}
		}
		rows, err = c.TableWith(c.q, c.who, func(empty []*app.Empty) error { return s.proveEmpty(c, empty) })
	}
	if err != nil {
		return nil, err
	}
	return listFile(c, name, rows)
}
