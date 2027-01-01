package server

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/columns"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	mostReport = 256 << 20   // bytes of a report, unpacked
	reportWait = time.Minute // for the reports before it
	// reportMost is how long one change of the reports can take while all others wait, before it is given up. 400 images
	// with 400,000 findings take less than 30 seconds on one slow core.
	reportMost = 3 * time.Minute
)

// startReports loads what was handed in before. Without Wazuh, that is all there is, so the app is ready with it.
func (s *Server) startReports(ctx context.Context) error {
	if err := s.syncReports(ctx); err != nil {
		return err
	}
	if s.scanner != nil {
		return nil
	}
	s.mu.Lock()
	s.use(s.build(&store.Snapshot{}))
	s.mu.Unlock()
	if len(s.reports.Load().All()) == 0 {
		slog.Info("There are no findings yet. Connect a scanner on the page Scanners, or upload a report with POST " + s.origin + v1 + "/reports")
	}
	return nil
}

// waiting are the findings that Wazuh lost although their programs are still there. All replicas show them as open.
type waiting struct {
	mark string
	list []triage.Pending
}

const waitingBlob = "waiting"

func (s *Server) syncWaiting(ctx context.Context) error {
	mark, err := s.db.BlobMark(ctx, waitingBlob)
	if have := s.waiting.Load(); err != nil || have.mark == mark {
		return err
	}
	list, err := s.db.LoadPending(ctx, waitingBlob)
	if err != nil {
		return err
	}
	s.waiting.Store(&waiting{mark, list})
	return nil
}

// saveWaiting takes them from the fixes that wait. The caller holds the lock of the reports, and syncWaiting has to come
// before and after it.
func (s *Server) saveWaiting(ctx context.Context, db *store.Store) error {
	all, err := db.Pending(ctx)
	if err != nil {
		return err
	}
	triage.Slim(all)
	slices.SortFunc(all, func(a, b triage.Pending) int {
		return cmp.Or(strings.Compare(a.CVE, b.CVE), strings.Compare(a.Host, b.Host))
	})
	if same, err := sameWaiting(all, s.waiting.Load().list, db.Awake(ctx)); err != nil || same {
		return err
	}
	return db.SavePending(ctx, waitingBlob, all)
}

// sameWaiting tells whether two lists are stored in the same form. It looks at one finding after the other.
func sameWaiting(a, b []triage.Pending, awake func()) (bool, error) {
	if len(a) != len(b) {
		return false, nil
	}
	for i := range a {
		awake()
		x, err := json.Marshal(&a[i])
		if err != nil {
			return false, err
		}
		y, err := json.Marshal(&b[i])
		if err != nil {
			return false, err
		}
		if !bytes.Equal(x, y) {
			return false, nil
		}
	}
	return true, nil
}

// syncReports takes over what other replicas changed.
func (s *Server) syncReports(ctx context.Context) error {
	if err := s.syncWaiting(ctx); err != nil {
		return err
	}
	for {
		have := s.reports.Load()
		got, err := s.db.Reports(ctx, have.Mark, have.Marks())
		if err != nil || got == nil {
			return err
		}
		next := have.Load(got)
		if s.reports.CompareAndSwap(have, next) {
			var ids []string
			for _, u := range next.Unreadable() {
				ids = append(ids, u.ID)
			}
			s.noteDamaged(ctx, damagedReport, ids)
			return nil
		}
		// Somebody was faster, maybe with something older.
	}
}

// lockReports keeps everybody else, on all replicas, from changing the reports and what Wazuh said.
func (s *Server) lockReports(ctx context.Context) (unlock func(), err error) {
	select {
	case s.changing <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	free, err := s.db.LockReports(ctx)
	if err != nil {
		<-s.changing
		return nil, err
	}
	return func() {
		free()
		<-s.changing
	}, nil
}

// letGo ends the lock of the read loop.
func (s *Server) letGo() {
	if s.unlock != nil {
		s.unlock()
		s.unlock = nil
	}
}

// saveReports saves a change. It is in force with the function that it returns, once everything around it is saved too.
// The caller holds the lock.
func (s *Server) saveReports(ctx context.Context, db *store.Store, c *assets.Change, by handedBy) (use func(), err error) {
	if err := c.Settle(); err != nil {
		return nil, err
	}
	if !c.Any() {
		return func() {}, nil
	}
	fixed, err := db.WithFixes(ctx, c.Arrived())
	if err != nil {
		return nil, err
	}
	c.Back(fixed)
	if c.Reopened, err = db.FixedBefore(ctx, c.Reopened); err != nil {
		return nil, err
	}
	rows, err := c.Rows(time.Now())
	if err != nil {
		return nil, err
	}
	if err := s.roomInHistory(ctx, db, rows, by); err != nil {
		return nil, err
	}
	if err := db.ChangeReports(ctx, rows); err != nil {
		return nil, err
	}
	return func() { s.reports.Store(c.Saved(rows)) }, nil
}

// join adds the reports to the inventory of Wazuh. That of an earlier state has them already, unless they changed.
func (s *Server) join(inv *store.Snapshot, now *state) (*store.Snapshot, string) {
	reports, waits := s.reports.Load(), s.waiting.Load()
	mark := reports.Mark + " " + waits.mark
	if now != nil && now.source == inv && now.reports == mark {
		return inv, mark
	}
	var base *triage.Inventory
	if inv.Inventory != nil {
		if base = inv.Inventory.Base(); base != nil {
			base = base.Keep(waits.list)
		}
	}
	all := reports.Inventory(base, s.groups.Of)
	if all.Updated.IsZero() {
		all.Updated = s.started
	}
	reports.FindLost(all)
	return &store.Snapshot{Inventory: all, Version: inv.Version}, mark
}

// saveFigures records the figures of the day after the reports changed, and once a day.
func (s *Server) saveFigures(ctx context.Context) error {
	now := s.fresh()
	if now == nil || s.figured == now.reports+now.Day() || s.lacking() {
		return nil
	}
	if err := s.db.RecordTrend(ctx, store.TrendPoint{Date: now.Day(), Values: now.Sum.BySeverity[:], Unreadable: now.Unreadable}); err != nil {
		return err
	}
	if err := s.recordDay(ctx, now); err != nil {
		return err
	}
	s.changes.clear()
	return nil
}

// recordDay saves what the day ends with, as far as anybody knows now. After an error, the next round tries again.
func (s *Server) recordDay(ctx context.Context, now *state) error {
	s.figured = ""
	err := errors.Join(s.db.RecordTeams(ctx, now.Day(), now.TeamCounts()), now.RecordDay(ctx, s.db, now.Day()))
	if err == nil {
		s.figured = now.reports + now.Day()
	}
	return err
}

// handedBy is what comes with a report.
type handedBy struct {
	who, name, group string
	complete         bool
	script           bool                 // with a token for reports
	analyst          bool                 // no administrator, and no token
	at               time.Time            // zero for now
	claim            *store.Claim         // that has to be there still when it is saved
	from             []string             // the made-up connections of the demo
	settled          func(*assets.Change) // called when all is worked out and nothing is saved yet
	actor            string               // the account or the token, for the audit trail
	most             int                  // lines of history for one asset on a day, see roomInHistory; 0: any number
}

// handed says who hands something in, with what is needed to work out what that changes. The caller holds the lock.
func (s *Server) handed(ctx context.Context, by handedBy) (*assets.Handed, error) {
	if err := s.syncReports(ctx); err != nil {
		return nil, err
	}
	if s.scanner != nil || s.cfg.Live && s.reads() {
		// Another replica may have read Wazuh since.
		s.mu.Lock()
		version := s.inventory.Version
		s.mu.Unlock()
		src := s.source()
		done := func() {}
		defer func() { done() }()
		src.Decode = func(data []byte) (*triage.Inventory, error) {
			done = beLean()
			return s.decode(data)
		}
		next, err := s.db.Latest(ctx, version, src)
		if err == nil && next != nil {
			_, err = s.useInventory(ctx, next)
		}
		if err != nil {
			return nil, err
		}
	}
	// What another replica found out about the findings that Wazuh lost has to be in the inventory, too.
	// The settings can have changed on another replica, and nobody has asked this one for a page since.
	if err := s.db.Sync(ctx); err != nil {
		return nil, err
	}
	world := s.fresh()
	settings, _ := s.settings()
	exploited, now := s.currentFeeds().Known(settings.SLA.Lists), by.at
	guard := s.currentFeeds().Guard(settings.SLA.Lists)
	if now.IsZero() {
		now = time.Now()
	}
	s.mu.Lock()
	inv := s.inventory
	s.mu.Unlock()
	approval := settings.Approval != "off" && settings.Approval != ""
	return &assets.Handed{Now: now, By: by.who, Name: by.name, Group: by.group, Complete: by.complete, Ended: func() error { _, err := orOutage(0, ctx.Err()); return err }, Script: by.script, Approval: approval, Bound: by.script || by.analyst && approval, Wazuh: inv.Inventory, Calm: &triage.Quiet{Days: settings.QuietDays, Exploited: triage.KnownExploited(guard)}, GroupOf: s.groups.Of,
		Texts: func(id string) ([]byte, error) { return orOutage(s.db.ReportTexts(ctx, id)) },
		PackagesOf: func(id, name string) (*parser.Packages, error) {
			data, err := orOutage(s.db.ReportPackages(ctx, id, name))
			if err != nil {
				return nil, err
			}
			return assets.Packages(data)
		},
		LeftOf:  func(host string) (map[string]int, error) { return orOutage(s.db.LeftOf(ctx, host)) },
		Waiting: func(host string) ([]triage.Pending, error) { return orOutage(s.waitingOn(ctx, inv.Inventory, host)) },
		Judge: func(c *triage.Change, h *triage.Host, seen int) {
			_, known := exploited[c.CVE]
			c.Days = max(0, int(now.Unix()/86400)-seen)
			limits, _ := settings.DeadlinesOf(h, triage.TeamOf(settings.HostOwners, h))
			important := triage.FactsOf(settings.HostContext, h).Critical
			allowed := limits.Allowed(c.Severity, known, important)
			// A rating of one's own that is higher brings the deadline sooner, as on the pages.
			if world != nil {
				if up := world.RatedOn(c.CVE, h.ID); up > c.Severity {
					allowed = min(allowed, limits.Allowed(up, known, important))
				}
			}
			if c.Days <= allowed {
				c.OnTime = 1
			}
		}}, nil
}

// aboutTaken is what the log says about a report that was taken over. Gone is what this scanner reported before and does
// not have any more, and goneWithoutRepair is how much of it nothing shows a repair of. Other scanners can still have it.
func aboutTaken(r *assets.Result) []any {
	return []any{"scanner", r.Scanner, "kind", r.Kind, "asset", r.Name, "findings", r.Findings, "new", r.New, "gone", r.Gone, "goneWithoutRepair", r.Left, "skipped", r.Skipped}
}

// outage is an error of the database while a report is taken over. All others say what is wrong with the report.
type outage struct{ error }

func (o outage) Unwrap() error { return o.error }

func orOutage[T any](v T, err error) (T, error) {
	if err != nil {
		err = outage{err}
	}
	return v, err
}

func isOutage(err error) bool {
	_, is := errors.AsType[outage](err)
	return is
}

// changeReports runs work under the lock and saves what it does.
func (s *Server) changeReports(ctx context.Context, by handedBy, work func(*assets.Change, *assets.Handed) error) error {
	waiting, cancel := context.WithTimeout(ctx, s.patience)
	defer cancel()
	unlock, err := s.lockReports(waiting)
	if err != nil {
		if waiting.Err() != nil {
			if ctx.Err() == nil && s.nobodyLetsGo(ctx) {
				return errReportsBlocked
			}
			return errTooManyReports
		}
		return err
	}
	defer unlock()
	if s.lacking() {
		return errorf(http.StatusServiceUnavailable, "The hosts of Wazuh are not known right now, so it is not known which of them a report is about. Try again when Wazuh can be read.")
	}
	c, err := func() (*assets.Change, error) {
		most, cancel := context.WithTimeout(ctx, s.longest)
		defer cancel()
		h, err := s.handed(most, by)
		if err == nil {
			err = s.beforeChange(most)
		}
		c := s.reports.Load().Change()
		if err == nil {
			err = work(c, h)
		}
		if err == nil {
			err = c.Settle() // it asks the database, so not while the change is saved
		}
		if most.Err() != nil && ctx.Err() == nil && (err == nil || errors.Is(err, context.DeadlineExceeded)) {
			return nil, errTooLong
		}
		return c, err
	}()
	if err != nil {
		return err
	}
	if by.settled != nil {
		by.settled(c)
	}
	if s.meanwhile != nil {
		s.meanwhile()
	}
	use := func() {}
	if err := s.db.Holding(ctx, by.claim, func(db *store.Store) (err error) {
		use, err = s.saveReports(ctx, db, c, by)
		return err
	}); errors.Is(err, store.ErrChanged) {
		return errTooManyReports // the lock was lost with its connection, and somebody else was faster
	} else if err != nil {
		return err
	}
	use()
	s.changes.clear()
	// What left the decisions for many findings is saved already. This replica learns it now, the others with their next look.
	report("What left the decisions for many findings could not be read", s.db.SyncSets(ctx))
	return nil
}

var errTooManyReports = errorf(http.StatusServiceUnavailable, "Other reports are being imported. Try again in a minute.")

// errTooLong is no 503: a script would send the same again at once.
var errTooLong = errorf(http.StatusRequestEntityTooLarge, "This took so long that it was given up, because all other reports have to wait meanwhile. Nothing of it was stored. Upload fewer assets at once. When it is about an image with many versions, remove those that no one uses any more on the page Scanners.")

var errReportsBlocked = errorf(http.StatusServiceUnavailable, "No report can be imported: something else keeps the lock for it in the database, and waiting does not help. An administrator has to look: the page Scanners says who it is.")

const otherUserHelp = "If it is another FlawForge, give it a database of its own. If it is a replica of this one with an earlier user, stop it, or end its sessions in PostgreSQL as that user or as its administrator."

// blocked is another user of the database that keeps the lock of the reports. Each change of the reports has it for a
// moment, so a session counts only when it was seen twice, or when somebody has waited for it in vain.
type blocked struct {
	mu   sync.Mutex
	pid  int
	user string // empty while nobody is in the way
}

func (b *blocked) by() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.user
}

func (s *Server) lookAtReports(ctx context.Context) { s.seeHolder(ctx, false) }

// nobodyLetsGo is asked after a long wait.
func (s *Server) nobodyLetsGo(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	s.seeHolder(ctx, true)
	return s.blocked.by() != ""
}

func (s *Server) seeHolder(ctx context.Context, waited bool) {
	r, err := s.db.Changing(ctx)
	if err != nil {
		return // without the database there are other complaints
	}
	b := &s.blocked
	b.mu.Lock()
	defer b.mu.Unlock()
	if !r.Foreign() {
		b.pid, b.user = 0, ""
		return
	}
	if again := b.pid == r.PID; (again || waited) && b.user != r.Other {
		b.user = r.Other
		slog.Error("No report can be taken over: another user of the database keeps the lock for it, and this FlawForge cannot end its session. "+otherUserHelp, "databaseUser", r.Other, "session", r.PID)
	}
	b.pid = r.PID
}

// obstacle is what keeps reports from being taken over.
type obstacle struct {
	Problem string `json:"problem"`
	Do      string `json:"do"`
}

func (s *Server) blockedFor(c *call) *obstacle {
	user := s.blocked.by()
	switch {
	case user == "":
		return nil
	case !c.user.Admin:
		return &obstacle{"No report can be imported now.", "An administrator can see why."}
	}
	return &obstacle{"No report can be imported: the database user " + user + " has the lock for it, and this FlawForge cannot end its session.", otherUserHelp}
}

// takeReports takes reports over. A refused one says why in its result.
func (s *Server) takeReports(ctx context.Context, list []parser.Report, by handedBy) (out []assets.Result, err error) {
	pooled := assets.Pool(list)
	if by.name != "" && len(pooled) > 1 {
		return nil, errorf(bad, "This file is about %d assets, so name cannot be used", len(pooled))
	}
	by.most = s.cfg.HistoryLines
	err = s.changeReports(ctx, by, func(c *assets.Change, h *assets.Handed) error {
		h.From = by.from
		for _, r := range pooled {
			done, err := c.Take(r, h)
			if isOutage(err) {
				return err
			}
			if err != nil {
				done.Refused = err.Error()
			} else if by.actor != "" {
				noteTaken(c, h, done, by.actor, by.who, "")
			}
			out = append(out, done)
		}
		if h.Bound || len(h.From) > 0 {
			return nil
		}
		if err := c.Settle(); err != nil {
			return err
		}
		for i := range out {
			out[i].Critical = c.CanLeave(out[i].ID)
		}
		return nil
	})
	return out, err
}

// noteTaken puts a report into the audit trail and the history of its host when it opened or closed something.
func noteTaken(c *assets.Change, h *assets.Handed, r assets.Result, actor, name, why string) {
	add := func(r assets.Result, why string) {
		if r.New+r.Gone > 0 {
			c.Taken = append(c.Taken, store.Taken{At: store.Stamp(h.Now), Actor: actor, Name: name, Scanner: r.Scanner, Host: r.Host, Asset: r.Name, New: r.New, Gone: r.Gone, Left: r.Left, Why: why})
		}
	}
	add(r, why)
	for _, a := range c.Dropped {
		add(assets.Result{Scanner: a.Scanner, Host: a.Host, Name: a.Name, Gone: a.Findings}, store.Renamed)
	}
	c.Dropped = nil
}

// taken says what a file changed, for each asset in it.
type taken struct {
	Assets []assets.Result `json:"assets"`
}

// queue lets some people send something at once, and each of them one thing.
type queue struct {
	most int
	mu   sync.Mutex
	in   map[string]bool
	left chan struct{} // closed when the next one leaves
}

// enter waits for a place. It returns false when there is none in time.
func (q *queue) enter(ctx context.Context, who string, wait time.Duration) bool {
	over := time.After(wait)
	for {
		q.mu.Lock()
		if !q.in[who] && len(q.in) < q.most {
			if q.in == nil {
				q.in = map[string]bool{}
			}
			q.in[who] = true
			q.mu.Unlock()
			return true
		}
		if q.left == nil {
			q.left = make(chan struct{})
		}
		left := q.left
		q.mu.Unlock()
		select {
		case <-left:
		case <-over:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (q *queue) leave(who string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	delete(q.in, who)
	if q.left != nil {
		close(q.left)
		q.left = nil
	}
}

func (s *Server) handIn(c *call) (any, error) {
	results, err := s.takeFile(c)
	return taken{results}, err
}

// takeFile takes the file of a scanner, from an analyst or from a script.
func (s *Server) takeFile(c *call) ([]assets.Result, error) {
	name, group := strings.TrimSpace(c.q.Get("name")), strings.TrimSpace(c.q.Get("group"))
	if strings.ContainsFunc(name, unicode.IsControl) || length(name) > 300 || group != "" && !isName(group) {
		return nil, errorf(bad, "A name can have up to 300 characters and a group up to 60")
	}
	release := func() {}
	defer func() { release() }()
	list, err := func() ([]parser.Report, error) {
		// Few files are in memory, and one of each sender: a slow one must not keep the others away.
		if !s.senders.enter(c.ctx(), c.user.Actor, reportWait) {
			return nil, errTooManyReports
		}
		defer s.senders.leave(c.user.Actor)
		data, err := s.upload(c)
		if err != nil {
			return nil, err
		}
		// They are read one at a time, and the next one waits until this one is taken over: what was read takes a lot of
		// memory until then.
		select {
		case s.parsing <- struct{}{}:
			release = func() { <-s.parsing }
		case <-time.After(reportWait):
			return nil, errTooManyReports
		}
		list, err := parser.Parse(bytes.NewReader(data), mostReport)
		if err == nil && len(list) == 0 {
			return nil, errorf(bad, "There is no report in this file")
		}
		if err != nil {
			return nil, errorf(bad, "%s", err.Error())
		}
		return list, nil
	}()
	if err != nil {
		return nil, err
	}
	if err := s.auth.Still(c.ctx(), c.user); err != nil { // sending and reading a file can take minutes
		return nil, err
	}
	by := handedBy{who: cmp.Or(c.user.Name, c.user.Actor), actor: c.user.Actor, name: name, group: group, complete: c.q.Get("complete") == "yes", script: c.user.Reports, analyst: !c.user.Reports && !c.user.Admin}
	by.settled = func(change *assets.Change) {
		settings, _ := s.settings()
		change.Deleted = append(change.Deleted, letGo(c, change, list, len(s.currentFeeds().Guard(settings.SLA.Lists)) > 0)...)
	}
	results, err := s.takeReports(c.ctx(), list, by)
	if err != nil {
		return nil, err
	}
	taken := 0
	for _, r := range results {
		if r.Refused == "" {
			taken++
			s.note(c, "Report imported", aboutTaken(&r)...)
			if r.Stays != "" {
				s.note(c, "A report could not change everything", "asset", r.Name, "why", r.Stays)
			}
		}
	}
	if taken == 0 {
		return nil, errorf(conflict, "%s", results[0].Refused)
	}
	return results, nil
}

// letGo is for the audit trail: a person said that a report is complete, and critical or exploited findings left with it.
func letGo(c *call, change *assets.Change, list []parser.Report, listed bool) (out []store.Record) {
	var scanners []string
	for _, r := range list {
		scanners = append(scanners, assets.ScannerName(r.Scanner))
	}
	slices.Sort(scanners)
	for _, w := range change.ByWord() {
		r, noun := c.record(store.SentAsComplete, w.Name), "findings"
		if w.Findings == 1 {
			noun = "finding"
		}
		r.Note = strings.Join(slices.Compact(scanners), ", ") + ": " + strconv.Itoa(w.Findings) + " critical, known exploited or unrated " + noun + " left without proof of a fix"
		if !listed {
			r.Note += ". The list of exploited ones was not loaded, so every finding counts as one"
		}
		out = append(out, *r)
	}
	return out
}

// reads tells whether findings of Wazuh are read: from the server in the configuration, or from one that is a connection.
func (s *Server) reads() bool {
	return !s.cfg.Live || s.scanner != nil || s.knownServers().Several()
}

func (s *Server) sourceNames(c *call) string {
	var names []string
	if s.reads() {
		names = append(names, "Wazuh indexer")
	}
	for _, name := range c.Scanners() {
		if name != triage.Wazuh {
			names = append(names, name)
		}
	}
	return cmp.Or(strings.Join(names, ", "), "None yet")
}

type source struct {
	Scanner  string `json:"scanner"`
	Read     bool   `json:"read"` // asked by FlawForge; otherwise its reports are handed in
	Assets   int    `json:"assets"`
	Findings int    `json:"findings"`
	Last     string `json:"last"`              // the time of the latest report; for Wazuh, of the last change
	Checked  string `json:"checked,omitempty"` // the last look at Wazuh
	Old      int    `json:"old"`               // assets without a report for a long time; for Wazuh, agents that are out of date
	Stale    bool   `json:"stale"`
	// What people and scripts handed in, without what connections fetched.
	Handed handedIn `json:"handed"`
}

type handedIn struct {
	Assets   int    `json:"assets"`
	Findings int    `json:"findings"`
	Last     string `json:"last,omitempty" about:"The time of the latest report."`
	Old      int    `json:"old"`
}

func (s *Server) sources(c *call) []source {
	list, handed, last := []source{}, map[string]*handedIn{}, map[string]time.Time{}
	for _, a := range s.reports.Load().All() {
		if a.From != nil {
			continue
		}
		h := handed[a.Scanner]
		if h == nil {
			h = &handedIn{}
			handed[a.Scanner] = h
		}
		h.Assets++
		h.Findings += a.Findings
		if c.IsOld(a.Scanned) {
			h.Old++
		}
		if a.Scanned.After(last[a.Scanner]) {
			last[a.Scanner] = a.Scanned
			h.Last = store.Stamp(a.Scanned)
		}
	}
	for _, f := range c.SourceFigures() {
		x := source{Scanner: f.Scanner, Assets: f.Assets, Findings: f.Findings, Old: f.Old, Last: store.Stamp(f.Last)}
		if f.Scanner == triage.Wazuh {
			if !s.reads() {
				continue
			}
			x.Read, x.Last, x.Checked, x.Stale = true, store.Stamp(c.Inv.WazuhRead()), store.Stamp(s.checked(c.Inv)), s.stale.Load() || s.scanner == nil && s.cfg.Live && s.allStale()
		}
		if h := handed[f.Scanner]; h != nil {
			x.Handed = *h
		}
		list = append(list, x)
	}
	return list
}

var reportLimits = limits{assets.MostAssets, triage.MostScanners - 1, mostUpload}

// exampleFor has curl try again when others are first (503) or there were too many (429). It waits as long as Retry-After
// says, and hands the same file in again, which changes nothing the second time.
func exampleFor(address string) string {
	return `curl --fail-with-body --retry 5 -H "Authorization: Bearer $TOKEN" --data-binary @report.json "` + address + `"`
}

func (s *Server) scanners(c *call) (any, error) {
	address := s.origin + v1 + "/reports"
	perhaps := 0
	for _, x := range s.doublesIn(c) {
		perhaps += len(x.Assets)
	}
	return scannerPage{listed(c, s.sources(c)), s.reads(), s.cfg.ReportDays, address, exampleFor(address), perhaps, reportLimits, s.blockedFor(c), s.unreadableReports(c), s.refusedReports(c)}, nil
}

// reported is one row of the list of reports.
type reported struct {
	*assets.Asset
	View       *none    `json:"view,omitempty"`
	Before     *none    `json:"before,omitempty"`
	FirstTaken *none    `json:"firstTaken,omitempty"`
	Taken      *none    `json:"taken,omitempty"`
	Stays      *none    `json:"stays,omitempty"`
	Old        bool     `json:"old"`
	Joined     bool     `json:"joined"` // other scanners see it too
	Scanners   []string `json:"scanners"`
	Shown      string   `json:"shown"` // its name in the inventory

	Perhaps *assets.Double `json:"perhaps,omitempty"` // it may be the same machine as another one
}

// doubles is what Set.Doubles says, for one inventory and its reports.
type doubles struct {
	inv     *triage.Inventory
	reports *assets.Set
	list    []assets.Double
}

// doublesIn lists the hosts that may be the same machine. It is worked out once, when somebody asks.
func (s *Server) doublesIn(c *call) []assets.Double {
	if c.user.TeamReader {
		return nil // the other one of a pair can be a host of another team
	}
	reports := s.reports.Load()
	if d := s.doubles.Load(); d != nil && d.inv == c.Inv && d.reports == reports {
		return d.list
	}
	d := &doubles{c.Inv, reports, reports.Doubles(c.Inv.Base())}
	s.doubles.Store(d)
	return d.list
}

func (s *Server) assets(c *call) (any, error) { return longList(c, s.assetsFor(c)), nil }

func (s *Server) showAsset(c *call) (any, error) {
	id := s.assetIn(c)
	c.q = url.Values{}
	all := s.assetsFor(c)
	i := slices.IndexFunc(all, func(r reported) bool { return r.ID == id })
	if i < 0 {
		return nil, errNoAsset
	}
	return all[i], nil
}

// assetIn is the ID of the asset in the path.
func (s *Server) assetIn(c *call) string {
	return idIn(c.at("id"), func(id string) bool {
		now := s.reports.Load()
		return slices.ContainsFunc(now.All(), func(a *assets.Asset) bool { return a.ID == id }) || now.Lost(id)
	})
}

// assetsFor lists the reports that the parameters let through.
func (s *Server) assetsFor(c *call) []reported {
	search, scanner, old, kind := strings.ToLower(strings.TrimSpace(c.q.Get("q"))), c.q.Get("source"), c.q.Get("old") == "yes", c.q.Get("asset")
	connection, handed := c.q.Get("connection"), c.q.Get("handed") == "yes"
	perhaps := map[string]*assets.Double{}
	for _, x := range s.doublesIn(c) {
		for _, id := range x.Assets {
			perhaps[id] = &x
		}
	}
	rows := []reported{}
	for _, a := range s.reports.Load().All() {
		if connection != "" && !slices.Contains(a.From, connection) || handed && a.From != nil || c.q.Get("perhaps") == "yes" && perhaps[a.ID] == nil {
			continue
		}
		row := reported{Asset: a, Old: c.IsOld(a.Scanned), Scanners: []string{a.Scanner}, Shown: a.Name, Perhaps: perhaps[a.ID]}
		if n := c.Inv.Host(a.Host); n >= 0 {
			h := &c.Inv.Hosts[n]
			row.Scanners, row.Shown = c.Inv.Names(h.SeenBy()), h.Name
			row.Joined = h.Also != nil && len(h.Also.Reports) > 1 || h.SeenBy()&triage.ByWazuh != 0
		}
		if scanner != "" && a.Scanner != scanner || old && !row.Old || kind != "" && a.Kind != kind || !strings.Contains(strings.ToLower(a.Name+"\n"+a.Address+"\n"+row.Shown+"\n"+strings.Join(a.Used, "\n")), search) {
			continue
		}
		rows = append(rows, row)
	}
	if by, err := columns.Read(c.q.Get("columns"), slices.Collect(maps.Keys(reportedSays))); err == nil { // it was checked before
		rows = columns.Narrow(rows, by, reportedSays)
	}
	slices.SortStableFunc(rows, func(a, b reported) int { return b.Scanned.Compare(a.Scanned) })
	if by := reportedColumns[c.q.Get("sort")]; by != nil {
		dir := map[bool]int{true: 1, false: -1}[c.q.Get("direction") == "asc"]
		slices.SortStableFunc(rows, func(a, b reported) int { return dir * by(&a, &b) })
	}
	return rows
}

// reportedSays is what the rows say in their columns, in the words of the page.
var reportedSays = columns.Says[reported]{
	"name":    func(r *reported) string { return r.Name },
	"address": func(r *reported) string { return cmp.Or(strings.Join(r.Used, ", "), r.Address) },
	"scanner": func(r *reported) string { return r.Scanner },
	"joined": func(r *reported) string {
		if !r.Joined {
			return ""
		}
		others := slices.DeleteFunc(slices.Clone(r.Scanners), func(name string) bool { return name == r.Scanner })
		return cmp.Or(strings.Join(others, ", "), "another report")
	},
	"findings": func(r *reported) string { return strconv.Itoa(r.Findings) },
	"scanned":  func(r *reported) string { return r.Scanned.UTC().Format("2 Jan 2006") },
	"report": func(r *reported) string {
		switch {
		case !r.Stopped.IsZero():
			return "Not listed"
		case r.Old:
			return "Old"
		case r.Partial != "":
			return "Not complete"
		}
		return "Complete"
	},
}

func textOf(get func(*reported) string) func(a, b *reported) int {
	return func(a, b *reported) int {
		return triage.CompareNumeric(strings.ToLower(get(a)), strings.ToLower(get(b)))
	}
}

var reportedColumns = map[string]func(a, b *reported) int{
	"name":     textOf(func(r *reported) string { return r.Name }),
	"address":  textOf(func(r *reported) string { return cmp.Or(r.Address, strings.Join(r.Used, ", ")) }),
	"scanner":  textOf(func(r *reported) string { return r.Scanner }),
	"joined":   func(a, b *reported) int { return len(a.Scanners) - len(b.Scanners) },
	"findings": func(a, b *reported) int { return a.Findings - b.Findings },
	"scanned":  func(a, b *reported) int { return a.Scanned.Compare(b.Scanned) },
	"report": textOf(func(r *reported) string { // as the page says it
		switch {
		case !r.Stopped.IsZero():
			return "not listed"
		case r.Old:
			return "old"
		case r.Partial != "":
			return "not complete"
		}
		return "complete"
	}),
}

var errNoAsset = errorf(missing, "This asset is not there any more. Reload the page.")

func (s *Server) removeAssets(c *call) (any, error) {
	return nil, s.changeAssets(c, "remove", c.in.(*someIDs).IDs, func(change *assets.Change, a *assets.Asset, h *assets.Handed) error {
		change.Remove(a, h)
		change.Deleted = append(change.Deleted, *c.record(store.AssetRemoved, a.Scanner+": "+a.Name))
		return nil
	})
}

func (s *Server) removeAsset(c *call) (any, error) {
	c.in = &someIDs{[]string{s.assetIn(c)}}
	return s.removeAssets(c)
}

func (s *Server) joinAsset(c *call) (any, error) {
	return nil, s.changeAssets(c, "join", []string{s.assetIn(c)}, func(change *assets.Change, a *assets.Asset, h *assets.Handed) error {
		return change.Join(a, c.in.(*joined).Host, h)
	})
}

func (s *Server) separateAsset(c *call) (any, error) {
	return nil, s.changeAssets(c, "separate", []string{s.assetIn(c)}, (*assets.Change).Separate)
}

// changeAssets removes, joins or separates assets of reports.
func (s *Server) changeAssets(c *call, what string, ids []string, do func(*assets.Change, *assets.Asset, *assets.Handed) error) error {
	if len(ids) == 0 {
		return errorf(bad, "Choose an asset")
	}
	var names []string
	err := s.changeReports(c.ctx(), handedBy{}, func(change *assets.Change, h *assets.Handed) error {
		for _, id := range ids {
			a := change.Get(id)
			if a == nil && what == "remove" && change.RemoveUnreadable(id) {
				names = append(names, id)
				change.Deleted = append(change.Deleted, *c.record(store.AssetRemoved, id))
				continue
			}
			if a == nil {
				return errNoAsset
			}
			names = append(names, a.Scanner+": "+a.Name)
			if err := do(change, a, h); err != nil {
				return errorf(conflict, "%s", err.Error())
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.note(c, "Assets changed", "action", what, "assets", names)
	return nil
}
