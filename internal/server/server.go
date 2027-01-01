// Package server joins the parts of FlawForge: it reads the scanner on a schedule, keeps the current state, and answers
// the web pages.
package server

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/notify"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/web"
)

// Version is what the About page shows unless APP_VERSION is set. The build can replace it.
var Version = "1.0.0-beta.3"

// mostDetails is how many questions about single CVEs the scanner gets at once.
const mostDetails = 4

// filesUnused is how long a tab of an earlier version can still load the rest of its pages.
const filesUnused = 30 * 24 * time.Hour

// uploads is the name under which the history of the settings records uploaded feeds.
const uploads = "exploitData"

// state is everything an answer is made from. It never changes: a new read, decision or setting makes a new one, and a
// request that is running keeps the one it started with.
type state struct {
	*app.World
	source    *store.Snapshot // of Wazuh, joined with the reports
	reports   string          // their mark, and that of the findings that wait
	checks    *app.Checks
	others    []app.OtherResult
	version   string // of the stored inventory
	noted     int    // as in Server: how much of what left the sets it knows
	saved     string // the last save of the settings, so that a new one is noticed
	feeds     *feeds.Feeds
	assessed  *scan.Assessment
	teams     *cache[string, []*app.TeamFigures]
	summaries *cache[string, *app.Management]
}

// Server answers requests and does the regular work. Use New.
type Server struct {
	persons atomic.Pointer[persons] // see usernames
	vex     sync.Mutex
	cfg     *config.Config
	base    config.Settings // what applies when nothing was changed in the app
	// The same with other things that move a number, as they were at each start that found another one.
	configured []app.Configured
	origin     string
	version    string
	started    time.Time
	someWait   time.Time // the last check of fixes that had to leave out some, for readLoop only
	client     *http.Client
	roots      *x509.CertPool
	files      map[string]web.File
	logos      logos
	mux        *http.ServeMux
	policy     string // of the content, see pagePolicy
	db         *store.Store
	auth       *auth.Auth
	scanner    scan.Scanner  // nil in the demo and without Wazuh
	assessor   scan.Assessor // optional
	links      links         // the other scanners that are asked
	groups     *scan.Groups
	channels   *notify.Channels
	desks      desks // the ticket systems

	now atomic.Pointer[state] // nil until the first inventory is there

	holders     atomic.Pointer[app.Holders]
	reports     atomic.Pointer[assets.Set]
	doubles     atomic.Pointer[doubles]
	waiting     atomic.Pointer[waiting]
	damaged     atomic.Pointer[map[string]time.Time] // see noteDamaged
	damagedLock sync.Mutex
	changing    chan struct{} // holds a value while somebody changes the reports or what Wazuh said, see lockReports
	unlock      func()        // set while the read loop does
	reader      *store.Claim  // of the last read of Wazuh, for the read loop only
	lease       time.Duration // see connections.go
	patience    time.Duration // how long a request waits for the lock of the reports
	longest     time.Duration // how long it can have that lock before it saves
	beat        time.Duration
	looked      bool          // Wazuh was read, and that is still to be noted, for readLoop only
	looping     bool          // set during a turn of the read loop, for readLoop only
	lean        func()        // ends what beLean began, for readLoop only
	rules       ruleLog       // see rules.go
	parsing     chan struct{} // holds a value while a report is read
	fileReaders queue         // of files of another version
	senders     queue         // of files that still arrive
	readers     queue         // of exports, until they have arrived
	making      chan struct{} // holds a value while the file of an export is made
	sending     chan struct{} // holds a value while a large one is read
	packing     chan struct{} // holds a value while evidence is written
	comparing   queue         // of people who compare two dates
	// What the reports say about a CVE, by their mark and the CVE, and a value while that is looked up.
	reported  *cache[string, *scan.Detail]
	unpacking chan struct{}
	figured   string // the state whose figures are saved; for the read loop

	public *public // the public demo, on the server that takes the requests
	guest  *guest  // on the servers behind it

	// What the next state is made from.
	taking     sync.Mutex // before mu: one new inventory after the other
	mu         sync.Mutex
	inventory  *store.Snapshot
	feeds      *feeds.Feeds
	feedsKept  time.Time         // the download whose stored lists were taken, see takeFeeds
	windows    map[string]string // the builds of Windows and their updates, see refreshWindowsUpdates; nil when off
	assessed   *scan.Assessment
	assessedOf map[string]*scan.Assessment // by the key of the server; assessed is all of them together
	assessing  map[string]bool             // further servers that this replica is reading
	uploaded   string                      // time of the latest upload that was taken

	handover chan *handed // what was read of a further Wazuh server, see wazuhs.go
	turns    turns        // for reading everything of a server
	judging  string       // the further server whose read is being taken over, empty for the first one; for readLoop only

	programs map[string]time.Time // when each agent was last asked for its programs, for readLoop only
	pressed  bool                 // somebody asked for a read, and none has ended since, for readLoop only
	verdicts triage.Verdicts      // about findings that Wazuh lost, for readLoop only
	// The same for each further server, and how many findings of each server wait.
	verdictsOn map[string]*triage.Verdicts
	waitsOn    map[string]int

	poll      time.Duration // between two looks at the database for a new inventory
	syncPause time.Duration // between two reads that somebody asks for
	meanwhile func()        // for tests: after a change of the reports was worked out, before it is saved

	draining atomic.Bool
	stale    atomic.Bool             // the inventory is too old to decide on
	refused  atomic.Pointer[refusal] // why nothing of what Wazuh says is taken, although it answers
	knew     atomic.Bool             // Wazuh was read into this database before
	unread   atomic.Bool             // what is stored of the servers that are connections could not be loaded
	failed   atomic.Bool             // the last read of this replica failed
	reading  atomic.Bool
	// How many decisions one person can save in a day, zero for app.DecisionsADay.
	mostDecisions int
	shownSets     *cache[string, *triage.Pairs] // the lists of the latest previews, by their fingerprint
	// What left the sets in a state that was in use and is not in the database yet, and how many times that grew. The next
	// state knows it, so that nothing goes back under its set when the reason passes before it is saved.
	unsaved []triage.SetEntry
	noted   int
	blocked blocked     // the reports
	full    refusals    // of reports, see history_room.go
	asked   atomic.Bool // somebody pressed Sync
	sync    chan struct{}
	jobs    sync.WaitGroup
	quit    context.Context // ends when the server stops
	stop    context.CancelFunc

	status  status
	metrics *metrics
	limits  limiter
	changes *cache[string, *app.Remediation]
	details *cache[string, *scan.Detail]
	// The packages behind the findings of a host, as Wazuh knows them.
	versions *cache[string, map[string][]scan.Installed]
	asking   chan struct{} // holds one value for each question about a CVE

	parts       parts                // see stateFor
	teamReaders *cache[string, bool] // whether some account has this role
}

// status is what went wrong lately, for the pages.
type status struct {
	mu          sync.Mutex
	feeds       string
	checks      string
	checksOff   bool              // the scanner's user may do too much, so it is not used
	further     map[string]string // the same as checks for the other servers, by key
	readSeconds float64
}

// stepError is a problem with one step of the start.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.step + ": " + e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

// New connects to everything and, for the demo, makes up the data. In live mode it waits for a database and a sign-in
// provider that are not there yet.
func New(ctx context.Context, c *config.Config) (*Server, error) {
	s, err := prepare(c)
	if err != nil {
		return nil, err
	}
	if c.Demo.Public {
		s.public, err = newPublic(ctx, s)
		return s, err
	}
	if !c.Live {
		return s, s.openDemo(ctx)
	}
	if s.db, err = retry(ctx, "PostgreSQL", func() (*store.Store, error) { return store.OpenPostgres(ctx, c.DatabaseURL, s.roots) }); err != nil {
		return nil, &stepError{"PostgreSQL", err}
	}
	if err = collided(ctx, "Settings", func() error { return s.settleReason(ctx) }); err != nil {
		s.db.Close()
		return nil, &stepError{"Settings", err}
	}
	if err = collided(ctx, "Settings", func() error { return s.settleConfiguration(ctx) }); err != nil {
		s.db.Close()
		return nil, &stepError{"Settings", err}
	}
	if err = collided(ctx, "Reports", func() error { return s.startReports(ctx) }); err != nil {
		s.db.Close()
		return nil, &stepError{"Reports", err}
	}
	if err = collided(ctx, "Connections", func() error { return s.loadConnections(ctx) }); err != nil {
		s.db.Close()
		return nil, &stepError{"Connections", err}
	}
	if err = s.loadDesks(ctx); err != nil {
		s.db.Close()
		return nil, &stepError{"Ticket systems", err}
	}
	saves := s.db.Settings()
	s.uploaded = saves.At(uploads)
	if s.auth, err = retry(ctx, "Sign-in", func() (*auth.Auth, error) { return auth.New(ctx, c.SignIn, c.Origin, accounts{s.db}, s.client) }); err != nil {
		s.db.Close()
		return nil, &stepError{"Sign-in", err}
	}
	s.dressSignIn()
	s.auth.SignedIn, s.auth.Counts = s.signedIn, &s.metrics.signIns
	// Before this replica answers: the others are asked for its files, too.
	report("The files of the pages cannot be kept for other versions", s.db.KeepFiles(ctx, s.ownFiles(), filesUnused))
	if !s.loadUploads(ctx) {
		s.keepLoadingUploads()
	}
	if err := collided(ctx, "What was read from Wazuh", func() error { return s.prepareFirst(ctx) }); err != nil {
		s.db.Close()
		return nil, &stepError{"What was read from Wazuh", err}
	}
	return s, nil
}

// settleReason says which decisions need a reason when nobody has set it: those about critical findings. An installation can
// have something else stored as its own default.
func (s *Server) settleReason(ctx context.Context) error {
	if s.base.Reason != "" {
		return nil
	}
	reason := "critical"
	if _, err := s.db.LoadBlob(ctx, "reason:default", &reason); err != nil {
		return err
	}
	s.base.Reason = reason
	return nil
}

// prepareFirst gets ready for a Wazuh that was never read. Everything but its findings can be used at once, so whoever
// makes a mistake in the settings can sign in and read what is wrong. After the correction, a new start does not wait for
// the pause after the last failure.
func (s *Server) prepareFirst(ctx context.Context) error {
	if s.scanner == nil {
		report("What was read from Wazuh cannot be loaded yet", s.follow(ctx))
		return ctx.Err()
	}
	if err := s.db.EndVacant(ctx); err != nil {
		return err
	}
	knew, err := s.db.KnewWazuh(ctx)
	s.knew.Store(knew)
	if err != nil || knew {
		return err // the stored inventory comes in a moment
	}
	if err := errors.Join(s.db.EndPause(ctx), s.db.DropBlob(ctx, looksBlob)); err != nil {
		return err
	}
	s.goWithout()
	return nil
}

// prepare makes a server that has no database yet.
func prepare(c *config.Config) (s *Server, err error) {
	s = &Server{cfg: c, base: c.Settings, origin: c.Origin, version: cmp.Or(c.Version, Version), started: time.Now(), metrics: &metrics{}, programs: map[string]time.Time{}, files: web.Files(), feeds: feeds.Join(nil, nil),
		sync: make(chan struct{}, 1), handover: make(chan *handed), turns: turns{busy: make(chan struct{}, 1)}, poll: 10 * time.Second, lease: lease, beat: leaseBeat, patience: reportWait, longest: reportMost, syncPause: 10 * time.Minute,
		changes: newCache[string, *app.Remediation](5*time.Minute, 10), details: newCache[string, *scan.Detail](10*time.Minute, 50), versions: newCache[string, map[string][]scan.Installed](10*time.Minute, 20), asking: make(chan struct{}, mostDetails), shownSets: newCache[string, *triage.Pairs](time.Hour, 20), teamReaders: newCache[string, bool](time.Minute, 1),
		changing: make(chan struct{}, 1), parsing: make(chan struct{}, 1), senders: queue{most: 3}, fileReaders: queue{most: 8}, readers: queue{most: 4}, making: make(chan struct{}, 1), sending: make(chan struct{}, 1), packing: make(chan struct{}, 1), comparing: queue{most: 2}, reported: newCache[string, *scan.Detail](10*time.Minute, 20), unpacking: make(chan struct{}, 1), links: links{busy: map[string]bool{}, wake: make(chan struct{}, 1)}}
	if !c.Live {
		s.base.Reason = cmp.Or(s.base.Reason, "critical")
	}
	s.reports.Store(assets.Empty())
	s.waiting.Store(&waiting{})
	var rules []scan.GroupRule
	for _, g := range c.HostGroups {
		rules = append(rules, scan.GroupRule(g))
	}
	s.groups = scan.NewGroups(c.AssetGroups, rules)
	if c.Listen > 0 {
		s.syncPause = time.Minute // only what changed is read then
	}
	s.quit, s.stop = context.WithCancel(context.Background())
	if c.Demo.Public {
		s.files = publicFiles(s.files)
	}
	s.policy = pagePolicy(s.files["/"].Data)
	s.mux = s.newMux()
	if s.roots, err = config.Roots(c.ExtraCA); err != nil {
		return nil, &stepError{"Certificates", err}
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: s.roots}
	s.client = &http.Client{Transport: t}
	if c.Demo.Public {
		s.client.Transport = nowhere{}
	}
	s.channels = notify.New(c.Mail, c.Webhook, s.client, s.roots)
	s.desks.entries = append(s.desks.entries, c.Desks...)
	if c.Live && c.Indexer.URL != "" {
		if s.scanner, s.assessor, err = scanners(c, s.groups, s.client); err != nil {
			return nil, &stepError{"Scanner", err}
		}
		if w, ok := s.scanner.(*scan.Wazuh); ok {
			w.Memory, w.Turn = &programMemory{s: s}, s.turns.first
		}
	}
	return s, nil
}

// programMemory keeps for all replicas when Wazuh had lists of installed programs last.
type programMemory struct {
	s   *Server
	key string // of a further server
}

func (m *programMemory) blob(name string) string { return blobOf(name, m.key) }

const programBlob = "programs:listed"

// noListsFor is how long the lists of programs have to be away before the page says so. They are counted every hour.
const noListsFor = 48 * time.Hour

// noLists tells whether Wazuh shows no installed programs, and administrators why, when they were there before. When
// nobody knows, nothing is said.
func (s *Server) noLists(c *call) (none bool, why string) {
	if !s.cfg.Live || s.scanner == nil {
		return false, ""
	}
	if t := s.troubleWith(c.ctx(), programsBlob); t.shown() {
		if c.user.Admin {
			why = t.Why
		}
		return true, why
	}
	if s.cfg.Listen <= 0 || time.Since(s.started) <= noListsFor/24 {
		return false, ""
	}
	var listed time.Time
	_, err := s.db.LoadBlob(c.ctx(), programBlob, &listed)
	return err == nil && time.Since(listed) > noListsFor, ""
}

// SetUnread implements scan.Memory.
func (m *programMemory) SetUnread(ctx context.Context, err error) error {
	return m.s.noteTrouble(ctx, m.blob(programsBlob), err)
}

func (m *programMemory) Listed(ctx context.Context) (at time.Time, err error) {
	_, err = m.s.db.LoadBlob(ctx, m.blob(programBlob), &at)
	return at, err
}

// sizesBlob is how many programs each agent had.
const sizesBlob = "programs:sizes"

func (m *programMemory) Sizes(ctx context.Context) (sizes map[string]scan.ListSize, err error) {
	_, err = m.s.db.LoadBlob(ctx, m.blob(sizesBlob), &sizes)
	return sizes, err
}

func (m *programMemory) SetSizes(ctx context.Context, sizes map[string]scan.ListSize) error {
	return m.s.db.SaveBlob(ctx, m.blob(sizesBlob), sizes)
}

func (m *programMemory) SetListed(ctx context.Context, at time.Time) error {
	return m.s.db.SaveBlob(ctx, m.blob(programBlob), at)
}

func scanners(c *config.Config, groups *scan.Groups, client *http.Client) (scan.Scanner, scan.Assessor, error) {
	x := c.Indexer
	scanner, err := scan.NewWazuh(scan.WazuhConfig{URL: x.URL, User: x.Username, Password: x.Password, Index: x.Index, AgentIndex: x.MonitoringIndex, NoAgents: !x.AgentStatus, AgentWindow: x.AgentStatusWithin, Groups: groups,
		Pace: scan.Pace{Full: c.Refresh, Confirm: c.FixConfirm}}, scan.Tools{Client: client})
	a := c.WazuhAPI
	if err != nil || a.URL == "" {
		return scanner, nil, err
	}
	tools := scan.Tools{Client: client}
	if a.Fingerprint != "" {
		tools.Client = nil // the scanner makes one that accepts this certificate only
	}
	assessor, err := scan.NewWazuhAPI(scan.WazuhAPIConfig{URL: a.URL, User: a.Username, Password: a.Password, Fingerprint: a.Fingerprint, Rate: max(1, int(a.RequestsPerMinute)), AllowWriteUser: a.AllowWriteUser}, tools)
	return scanner, assessor, err
}

// settings returns the settings in force and how often they were saved.
func (s *Server) settings() (*config.Settings, store.Saves) {
	saves := s.db.Settings()
	values := saves.Last.Values
	now, err := s.base.With(values)
	if err != nil {
		// The environment can change so that it conflicts with a saved value, such as a default length above the new
		// maximum. Failing would stop every new pod. A maximum that an administrator set stays, and the default gives way.
		slog.Warn("Saved settings conflict with Helm values", "error", err.Error())
		values = maps.Clone(values)
		delete(values, "defaultExpiryDays")
		if longest := values["maxExpiryDays"]; longest != nil {
			values["defaultExpiryDays"] = longest
		}
		if now, err = s.base.With(values); err != nil {
			// One value that this version does not take, for example of a newer one, must not switch off the others, such
			// as the approval of decisions.
			good := config.Overrides{}
			for _, key := range slices.Sorted(maps.Keys(values)) {
				good[key] = values[key]
				if _, err := s.base.With(good); err != nil {
					slog.Warn("A saved setting is not used", "setting", key, "error", err.Error())
					delete(good, key)
				}
			}
			if now, err = s.base.With(good); err != nil {
				now = s.base
			}
		}
	}
	return &now, saves
}

func today() string { return time.Now().UTC().Format(time.DateOnly) }

// lastSave tells the saves of the settings apart. Their number is not enough after the database lost some.
func lastSave(saves store.Saves) string {
	if saves.N == 0 {
		return ""
	}
	return strconv.Itoa(saves.N) + saves.Last.At
}

// build makes a state from the inventory of Wazuh, which may be joined with earlier reports. The caller holds the lock.
func (s *Server) build(inv *store.Snapshot) *state { return s.buildAfter(inv, s.now.Load()) }

// buildAfter takes over from an earlier state, or nil, what is the same.
func (s *Server) buildAfter(inv *store.Snapshot, old *state) *state {
	settings, saves := s.settings()
	inv, reports := s.join(inv, old)
	next := &state{source: inv, reports: reports, version: inv.Version, saved: lastSave(saves), feeds: s.feeds, assessed: s.assessed, teams: newCache[string, []*app.TeamFigures](5*time.Minute, 1), summaries: newCache[string, *app.Management](5*time.Minute, 20)}
	var before *app.World
	if old != nil {
		before = old.World
	}
	next.World = app.NewWorldRated(s.db.Ratings(), inv.Inventory, s.db.Events(), s.db.Sets(), s.unsaved, settings, s.feeds.Known(settings.SLA.Lists), s.feeds.Chance, s.cfg.FixVerifyDays, s.cfg.StaleDays, time.Now, before)
	next.Guard = s.feeds.Guard(settings.SLA.Lists)
	next.WindowsUpdates, next.ListNew = s.windows, s.cfg.Events.URL != ""
	next.noted = s.noted
	if next.Lives() {
		next.Behind = s.behind(reports)
	}
	next.KEV, next.Likely = s.exploitedAge(settings.SLA.Lists), s.listAge(s.feeds.EPSS, len(s.feeds.Chance))
	next.ReportDays, next.FewPlans, next.Configured, next.Unreadable = s.cfg.ReportDays, s.guest != nil, s.configured, len(s.reports.Load().Unreadable())
	next.WithoutWazuh = s.scanner != nil && s.cfg.Live && inv.Version == ""
	next.Servers = s.serversLately(next.Inv)
	next.Username = s.username
	if next.Configured == nil {
		next.Configured = []app.Configured{{Settings: s.base}}
	}
	next.SetHolders(s.holders.Load())
	same := old != nil && old.Inv == next.Inv
	if same {
		next.After(old.World)
	}
	if same && old.reports == reports {
		next.others = old.others
	} else {
		next.others = next.Others(s.reports.Load().All())
	}
	if same && old.assessed == s.assessed {
		next.checks = old.checks
	} else {
		next.checks = app.NewChecks(inv.Inventory, s.assessed)
	}
	// Another replica took an uploaded file: load it here too, without keeping the request waiting.
	if at := saves.At(uploads); at != s.uploaded {
		s.uploaded = at
		s.keepLoadingUploads()
	}
	return next
}

func (s *Server) outdated(now *state) bool {
	events := s.db.Events()
	n := len(events)
	sets := s.db.Sets()
	if rated, last := now.RatingsSeen(); rated != len(s.db.Ratings()) || rated > 0 && s.db.Ratings()[rated-1].ID != last {
		return true
	}
	if many, last := now.SetsSeen(); many != len(sets) || many > 0 && sets[many-1].ID != last {
		return true
	}
	// The last one can be another after the database lost some.
	return now.Day() != today() || now.Events.Len() != n || n > 0 && now.Events.At(n-1).ID != events[n-1].ID || now.saved != lastSave(s.db.Settings()) || now.reports != s.reports.Load().Mark+" "+s.waiting.Load().mark ||
		!now.Sum.Until.IsZero() && time.Now().After(now.Sum.Until)
}

// fresh returns the state with everything that was saved until now, or nil when there is no inventory yet.
func (s *Server) fresh() *state {
	if now := s.now.Load(); now == nil || !s.outdated(now) {
		return now
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now.Load()
	if s.outdated(now) {
		now = s.build(s.inventory)
		s.use(now)
	}
	return now
}

// use puts a state in force. The caller holds the lock.
func (s *Server) use(next *state) {
	if left := next.NewBacks(); len(left) > 0 {
		s.unsaved, s.noted = append(slices.Clip(s.unsaved), left...), s.noted+1
		next.noted = s.noted
	}
	s.inventory = next.source
	s.noteMoved(s.now.Load(), next)
	s.now.Store(next)
}

// useFeeds takes the lists that are not older than those in use. The demo keeps its own for a list nobody uploaded.
func (s *Server) useFeeds(parts []*feeds.Part, notes ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.feeds.Take(parts, notes...)
	if !s.cfg.Live {
		if next.KEV == nil {
			next.Exploited = s.feeds.Exploited
		}
		if next.EPSS == nil {
			next.Chance = s.feeds.Chance
		}
	}
	s.feeds = next
	if s.inventory != nil {
		s.use(s.build(s.inventory))
	}
}

// keepLoadingUploads tries until it works: nothing else would load a file that could not be read once.
func (s *Server) keepLoadingUploads() {
	s.background(func() {
		for !s.loadUploads(s.quit) {
			select {
			case <-s.quit.Done():
				return
			case <-time.After(6 * s.poll):
			}
		}
	})
}

// Where the lists of exploited CVEs are in the database, with the kind of the list behind it.
const (
	uploadedFeed   = "feed:"
	downloadedFeed = "feed-downloaded:"
)

// loadUploads takes the files an administrator uploaded, and the lists that were downloaded last: without them, a start
// while nothing can be downloaded would forget which CVEs are exploited, and with that their shorter deadlines. They are
// in the database for every replica and every start.
func (s *Server) loadUploads(ctx context.Context) bool {
	var parts []*feeds.Part
	var last feedRound
	places := []string{downloadedFeed, uploadedFeed}
	if s.cfg.Feeds.Off {
		places = places[1:]
	} else if _, err := s.db.LoadBlob(ctx, feedRoundBlob, &last); err != nil { // before the lists: newer ones are only read again
		slog.Error("The stored exploit data could not be read", failure(err)...)
		return false
	}
	for _, place := range places {
		for _, kind := range []string{"kev", "epss", "eukev"} {
			p := &feeds.Part{}
			saved, err := s.db.LoadBlob(ctx, place+kind, p)
			if err != nil {
				slog.Error("The stored exploit data could not be read", failure(err)...)
				return false
			}
			if !saved.IsZero() {
				parts = append(parts, p)
			}
		}
	}
	if len(parts) > 0 {
		// In the order in which they came: of two that cannot be told apart by their date, every replica uses the later one.
		slices.SortStableFunc(parts, func(a, b *feeds.Part) int { return cmp.Compare(a.At, b.At) })
		s.useFeeds(parts, s.currentFeeds().Notes...)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.feedsKept = last.Kept
	return true
}

func (s *Server) currentFeeds() *feeds.Feeds {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.feeds
}

// useChecks takes a new result of the configuration assessment of the first server.
func (s *Server) useChecks(found *scan.Assessment) { s.useChecksOf("", found) }

// useChecksOf takes that of any server, or forgets it with nil. The pages show those of all servers together.
func (s *Server) useChecksOf(key string, found *scan.Assessment) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.assessedOf[key] == found {
		return
	}
	next := maps.Clone(s.assessedOf)
	if next == nil {
		next = map[string]*scan.Assessment{}
	}
	if next[key] = found; found == nil {
		delete(next, key)
	}
	s.assessedOf = next
	found = scan.Together(next)
	s.assessed = found
	if old := s.now.Load(); old != nil {
		// The rest stays as it is, so nothing is counted again.
		next := *old
		next.checks, next.assessed = app.NewChecks(old.Inv, found), found
		s.now.Store(&next)
	}
}

// useInventory switches to a new inventory and records its figures.
func (s *Server) useInventory(ctx context.Context, inv *store.Snapshot) (*state, error) {
	s.taking.Lock()
	defer s.taking.Unlock()
	return s.switchTo(ctx, s.prepare(inv))
}

// prepare makes the state for a new inventory and works out what the first pages need. That takes seconds on a large site,
// so nobody waits for it: until then they see the state before, also with what they save meanwhile, and a server that has
// just started is not ready yet. A guest server has little memory, so there it is not done.
func (s *Server) prepare(inv *store.Snapshot) *state {
	s.mu.Lock()
	next := s.build(inv)
	s.mu.Unlock()
	if s.guest == nil {
		next.Warm()
	}
	return next
}

// switchTo puts a prepared state in force, with everything that was saved since.
func (s *Server) switchTo(ctx context.Context, next *state) (*state, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.outdated(next) || next.noted != s.noted || next.feeds != s.feeds || next.assessed != s.assessed {
		next = s.buildAfter(next.source, next)
	}
	if err := s.db.RecordTrend(ctx, store.TrendPoint{Date: next.Day(), Values: next.Sum.BySeverity[:], Unreadable: next.Unreadable}); err != nil {
		return nil, err
	}
	s.use(next)
	return next, nil
}

// teamFigures compares the owner teams. The database is asked at most every five minutes.
func (s *Server) teamFigures(ctx context.Context, now *state) ([]*app.TeamFigures, error) {
	return now.teams.get("", func() ([]*app.TeamFigures, error) { return now.TeamFigures(ctx, s.db) })
}

func (s *Server) remediation(ctx context.Context, now *state, days int, team string) (*app.Remediation, error) {
	if team != "" { // whose hosts these are changes with the rules, so it is not kept
		return now.Remediation(ctx, s.db, days, team)
	}
	return s.changes.get(now.Day()+" "+strconv.Itoa(days), func() (*app.Remediation, error) { return now.Remediation(ctx, s.db, days, "") })
}

var errNoDetails = errors.New("no details")

// detail returns what the scanners know about a CVE and the hosts that the person sees, or nil when none can say.
func (s *Server) detail(c *call, id string) (*scan.Detail, error) {
	ctx := c.ctx()
	var asked *scan.Detail
	if c.SeenBy(id)&triage.ByWazuh != 0 {
		of := c.state // the demo makes the answer up from the hosts that the person sees
		if s.cfg.Live {
			of = c.everybody() // the answer is kept for others, who see more hosts
		}
		var err error
		if asked, err = s.ask(ctx, of, id); err != nil {
			return nil, err
		}
	}
	reports := s.reports.Load()
	reported, err := s.reported.get(reports.Mark+"\n"+id, func() (*scan.Detail, error) {
		// The texts of a large report take a lot of memory until the one about this CVE is found.
		select {
		case s.unpacking <- struct{}{}:
			defer func() { <-s.unpacking }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return reports.Detail(id, func(asset string) ([]byte, error) { return s.db.ReportTexts(ctx, asset) })
	})
	if err != nil {
		return nil, err
	}
	if c.whole != nil {
		asked, reported = onlyOn(c.Inv, id, asked), onlyOn(c.Inv, id, reported)
	}
	d := assets.Merge(asked, reported)
	if notLink := func(link string) bool { return !config.IsLink(link) }; d != nil && slices.ContainsFunc(d.Links, notLink) {
		clean := *d // the answer of Wazuh is kept for others
		clean.Links = slices.DeleteFunc(slices.Clone(d.Links), notLink)
		d = &clean
	}
	return d, nil
}

// onlyOn returns the part of the details of a CVE that is about the hosts of a part of the inventory.
func onlyOn(part *triage.Inventory, id string, d *scan.Detail) *scan.Detail {
	if d == nil {
		return nil
	}
	own := *d // the whole is kept for others
	own.Hosts, own.Reports, own.Evaluating = maps.Clone(d.Hosts), maps.Clone(d.Reports), 0
	maps.DeleteFunc(own.Hosts, func(host string, _ []scan.Installed) bool { return part.Host(host) < 0 })
	maps.DeleteFunc(own.Reports, func(host string, _ []scan.Reported) bool { return part.Host(host) < 0 })
	if i := part.CVE(id); i >= 0 {
		own.Evaluating = min(d.Evaluating, part.CVEs[i].Evaluating)
	}
	if on := serversWith(part, id); len(d.Silent) > 0 { // that the server of others is away is not told
		own.Truncated = slices.ContainsFunc(d.Silent, func(key string) bool { return on[key] })
	}
	return &own
}

// ask returns what Wazuh knows about a CVE, or nil when it cannot say.
func (s *Server) ask(ctx context.Context, now *state, id string) (*scan.Detail, error) {
	page, err := now.Detail(id)
	if err != nil {
		return nil, err
	}
	if !s.cfg.Live {
		// Made up from the hosts that the person sees, which takes no time. It is not kept: which hosts a team has is a
		// setting of each copy of the public demo.
		var hosts []triage.Host
		for _, h := range page.Hosts {
			if slices.Contains(h.Scanners, triage.Wazuh) {
				hosts = append(hosts, h.Host)
			}
		}
		return scan.DemoDetail(id, hosts), nil
	}
	d, err := s.details.get(id, func() (*scan.Detail, error) {
		select {
		case s.asking <- struct{}{}:
			defer func() { <-s.asking }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		d, err := s.askServers(ctx, now, id)
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				return nil, ctx.Err()
			}
			slog.Warn("CVE details unavailable", "cve", id, "detail", err.Error())
			return nil, errNoDetails // so that the next request asks again
		}
		return d, nil
	})
	if err == errNoDetails {
		return nil, nil
	}
	return d, err
}

// packagesOf returns the packages with a flaw on one host, by CVE. Partial tells that Wazuh could not say everything now.
func (s *Server) packagesOf(ctx context.Context, now *state, host string) (out map[string][]installed, partial bool, err error) {
	out = map[string][]installed{}
	n := now.Inv.Host(host)
	if n < 0 {
		return out, false, nil
	}
	known := map[string][]scan.Installed{}
	if !s.cfg.Live {
		known = demoPackages(now.Inv, n)
	} else if now.Inv.Hosts[n].SeenBy()&triage.ByWazuh != 0 {
		known, err = s.versions.get(host, func() (map[string][]scan.Installed, error) { return s.askPackages(ctx, now, host) })
		if partial = err == errNoDetails; err != nil && !partial {
			return nil, false, err
		}
	}
	for cve, list := range known {
		for _, p := range list {
			out[cve] = append(out[cve], installed{Pkg: p.Pkg, Version: p.Version, Fix: triage.FixedIn(p.Condition), Scanner: triage.Wazuh})
		}
	}
	for cve, list := range s.reports.Load().PackagesOf(host) {
		for _, p := range list {
			out[cve] = append(out[cve], installedOf(&p))
		}
	}
	for _, list := range out {
		nameWindowsUpdates(now, host, list)
	}
	return out, partial, nil
}

// demoPackages makes up what Wazuh would say about one host. It is not kept either.
func demoPackages(inv *triage.Inventory, n int) map[string][]scan.Installed {
	out := map[string][]scan.Installed{}
	for i := range inv.CVEs {
		if p := inv.Finding(i, n); p >= 0 && inv.Of(p)&triage.ByWazuh != 0 {
			id := inv.CVEs[i].ID
			out[id] = scan.DemoDetail(id, inv.Hosts[n:n+1]).Hosts[inv.Hosts[n].ID]
		}
	}
	return out
}

// askPackages asks Wazuh about one host. With errNoDetails, what it returns is not everything, and it is not remembered.
func (s *Server) askPackages(ctx context.Context, now *state, host string) (map[string][]scan.Installed, error) {
	lister, ok := s.scanner.(scan.PackageLister)
	if !ok && s.scanner != nil {
		return nil, errNoDetails
	}
	select {
	case s.asking <- struct{}{}:
		defer func() { <-s.asking }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	out, err := s.packagesOn(ctx, now, lister, host)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			return nil, ctx.Err()
		}
		slog.Warn("Packages of a host unavailable", "host", host, "detail", err.Error())
		return out, errNoDetails // so that the next request asks again
	}
	return out, nil
}

func errorf(status int, format string, args ...any) error {
	return &app.Error{Status: status, Text: fmt.Sprintf(format, args...)}
}
