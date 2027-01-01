package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const (
	// How late a planned read may be: the read of a large index takes a while.
	readLate = 45 * time.Minute
	// Without any news, the figures of the day still need an inventory now and then. This is also how old the data may
	// get while Wazuh is not available, because rounds that come much more often may fail for a while.
	publishEvery = 6 * time.Hour
	askAgain     = 6 * time.Hour
	checksBlob   = "sca"
	checksPart   = "sca-part" // while the first or the next one is read
	watchBlob    = "watch"
)

// background runs work that Close waits for. A bug there ends the program with a line in the log, because half of the
// regular work is worse than a restart.
func (s *Server) background(work func()) {
	s.jobs.Go(func() {
		defer func() {
			if p := recover(); p != nil {
				fatal("Unhandled error", "error", "panic", "detail", fmt.Sprint(p), "stack", string(debug.Stack()))
				os.Exit(1)
			}
		}()
		work()
	})
}

// every repeats a job until the server stops. The next round waits for the one before.
func (s *Server) every(first, pause time.Duration, job func(context.Context)) {
	s.background(func() {
		timer := time.NewTimer(first)
		defer timer.Stop()
		for {
			select {
			case <-s.quit.Done():
				return
			case <-timer.C:
				job(s.quit)
				timer.Reset(pause)
			}
		}
	})
}

// Start begins the regular work.
func (s *Server) Start() {
	if s.public != nil {
		s.every(time.Minute, time.Minute, s.public.sweep)
		return
	}
	s.background(s.readLoop)
	if !s.cfg.Live {
		return
	}
	s.background(s.fetchLoop)
	s.every(time.Minute, deskEvery, s.readTickets)
	if !s.cfg.Feeds.Off {
		s.every(0, 10*time.Minute, s.refreshFeeds)
		if s.cfg.Feeds.Windows {
			s.every(time.Minute, 10*time.Minute, s.refreshWindowsUpdates())
		}
	}
	s.every(5*time.Minute, 12*time.Hour, s.tidy)
	s.every(time.Hour, 12*time.Hour, func(ctx context.Context) { report("Database clean-up failed", s.db.DropWaitingCopy(ctx)) })
	s.every(30*time.Second, 30*time.Second, s.lookAtReports)
	s.every(time.Minute, time.Minute, func(context.Context) { s.checkAge() }) // also while the loop waits for something
	s.every(5*time.Minute, 5*time.Minute, func(ctx context.Context) { report("Session cleanup failed", s.db.CleanSessions(ctx)) })
	if s.assessor != nil {
		s.every(time.Minute, 10*time.Minute, s.assess)
	}
	s.every(20*time.Second, time.Minute, s.assessFurther)
	s.every(5*time.Minute, 5*time.Minute, s.sendMessages)
	s.sendEvents()
}

// report logs an error, unless it comes from stopping.
func report(msg string, err error) {
	if err != nil && !errors.Is(err, context.Canceled) {
		slog.Error(msg, failure(err)...)
	}
}

// readLoop is the only place that reads the scanner, so no two reads run at once. In live mode it also looks
// regularly whether a read is due or another replica has finished one.
func (s *Server) readLoop() {
	var tick <-chan time.Time
	if s.cfg.Live {
		s.read(s.quit, s.pause())
		if s.cfg.Listen > 0 && s.now.Load() != nil && !s.missing() {
			// What was stored is shown already. Whether this version, with these settings, can read Wazuh is known now and
			// not only when the next round is due.
			s.read(s.quit, min(s.pause(), time.Minute))
		}
		t := time.NewTicker(s.poll)
		defer t.Stop()
		tick = t.C
	}
	for {
		select {
		case <-s.quit.Done():
			return
		case <-tick:
			s.read(s.quit, s.pause())
		case <-s.sync:
			s.pressed = true // until a round has brought something: another replica may be reading now, or Wazuh be away
			s.read(s.quit, s.syncPause)
			s.asked.Store(false)
		case h := <-s.handover:
			h.done <- s.takeOver(s.quit, h)
		}
	}
}

// pause is the time from one round to the next. A look at a large index takes longer, and may not take more than one
// fiftieth of the time.
func (s *Server) pause() time.Duration {
	if s.cfg.Listen == 0 {
		return s.cfg.Refresh
	}
	var took time.Duration
	if now := s.now.Load(); now != nil && now.Inv.Watch != nil {
		took = now.Inv.Watch.Took
	}
	return max(s.cfg.Listen, 50*took)
}

// checked is when Wazuh was last looked at. The inventory in use is as current as that. Without Wazuh, it is as current
// as the latest report.
func (s *Server) checked(inv *triage.Inventory) time.Time {
	if s.guest != nil {
		return time.Now() // there is never anything new
	}
	read := inv.WazuhRead()
	if read.IsZero() {
		return inv.Updated
	}
	if s.scanner == nil && s.cfg.Live {
		for _, l := range s.allLinks() {
			if f := l.last.Load(); isServer(l) && f != nil && f.Good.After(read) {
				read = f.Good
			}
		}
		return read
	}
	if first := inv.Bare().FirstPart(); first != nil {
		read = first.Updated // each of the others says for itself when it was read
	}
	if at := s.db.Checked(); at.After(read) {
		return at
	}
	return read
}

func (s *Server) read(ctx context.Context, maxAge time.Duration) {
	defer s.reading.Store(false)
	s.looping = true
	defer s.endLean()
	err := s.refresh(ctx, maxAge)
	if err != nil && ctx.Err() == nil {
		s.wentWrong(ctx, err)
	}
	s.tend(ctx)
}

// wentWrong deals with a read that failed.
func (s *Server) wentWrong(ctx context.Context, err error) {
	if e, ok := errors.AsType[scan.Refusal](err); ok {
		why := &refusal{Short: e.Short(), Long: e.Error()}
		s.refused.Store(why)
		report("Saving why Wazuh is not read failed", s.db.SaveBlob(ctx, refusedBlob, why))
	}
	// The data does not get worse because a newer read failed, so decisions go on until it is too old.
	s.checkAge()
	if errors.Is(err, store.ErrPaused) {
		if s.now.Load() == nil {
			s.goWithout()
		}
		return // the failure before is logged already
	}
	if _, noted := errors.AsType[fromWazuh](err); !noted && s.trying() {
		// Something else went wrong while there is nothing to show: people wait for a reason.
		report("Saving how Wazuh was read failed", s.noteTrouble(ctx, looksBlob, notSaved{err}))
	}
	s.goWithout()
	s.failed.Store(true)
	s.metrics.readFailures.Add(1)
	slog.Error("Refresh failed. Serving last complete inventory.", failure(err)...)
}

// refusal is a scan.Refusal for the pages of all replicas.
type refusal struct {
	Short string `json:"short"`
	Long  string `json:"long"` // for administrators
}

// refusedBlob says that Wazuh has records that FlawForge does not know, or nothing at all any more. All replicas pause decisions then: what they are
// about may have changed in a way that nobody sees.
const refusedBlob = "wazuh:refused"

func (s *Server) syncRefused(ctx context.Context) error {
	why := &refusal{}
	at, err := s.db.LoadBlob(ctx, refusedBlob, why)
	if err != nil {
		return err
	}
	if at.IsZero() {
		why = nil
	}
	s.refused.Store(why)
	return nil
}

// understood notes that Wazuh was read again.
func (s *Server) understood(ctx context.Context) error {
	if s.refused.Load() == nil {
		return nil
	}
	if err := s.db.DropBlob(ctx, refusedBlob); err != nil {
		return err
	}
	s.refused.Store(nil)
	return nil
}

// checkAge pauses decisions about the findings of Wazuh when no replica managed to read it for too long.
func (s *Server) checkAge() {
	if now := s.now.Load(); s.scanner != nil && now != nil {
		most := s.cfg.Refresh
		if s.cfg.Listen > 0 {
			most = max(s.pause(), min(most, publishEvery))
		}
		s.stale.Store(!now.Inv.Bare().FirstPart().IsVacant() && (s.missing() || s.refused.Load() != nil || time.Since(s.checked(now.Inv)) > most+readLate))
	}
}

func (s *Server) refresh(ctx context.Context, maxAge time.Duration) error {
	began := time.Now()
	if s.cfg.Live {
		if err := s.syncReports(ctx); err != nil {
			return err
		}
		if s.scanner == nil {
			defer s.letGo()
			if err := s.follow(ctx); err != nil {
				return errors.Join(err, s.saveFigures(ctx))
			}
			s.failed.Store(false)
			return s.saveFigures(ctx)
		}
		if err := s.syncRefused(ctx); err != nil {
			return err
		}
	}
	defer s.letGo()
	next, err := s.newInventory(ctx, maxAge)
	if next == nil {
		if err == nil {
			// The one in use is current, unless no replica managed to read for too long.
			s.checkAge()
			return s.saveFigures(ctx)
		}
		if mark := s.reports.Load().Mark; mark != "" && !strings.HasPrefix(s.figured, mark) {
			err = errors.Join(err, s.saveFigures(ctx)) // Wazuh does not answer, but there are new reports
		}
		return err
	}
	// A read that broke off still brought something.
	return errors.Join(s.take(ctx, next, began), err)
}

// take switches to a new inventory. What changed is recorded already.
func (s *Server) take(ctx context.Context, next *store.Snapshot, began time.Time) error {
	defer s.letGo()
	if s.cfg.Live {
		if err := s.db.Sync(ctx); err != nil {
			return err
		}
	}
	now, err := s.useInventory(ctx, next)
	if err != nil {
		return err
	}
	s.knew.Store(s.knew.Load() || s.scanner != nil)
	s.tellReleases(now.Inv)
	s.changes.clear()
	s.checkAge()
	s.failed.Store(false)
	if s.looked {
		s.looked = false
		report("Saving how Wazuh was read failed", s.noteTrouble(ctx, looksBlob, nil))
	}
	s.metrics.reads.Add(1)
	seconds := time.Since(began).Round(time.Millisecond).Seconds()
	s.status.mu.Lock()
	s.status.readSeconds = seconds
	s.status.mu.Unlock()
	if s.cfg.Live {
		slog.Info("Inventory loaded", "hosts", len(now.Inv.Hosts), "pairs", now.Inv.Count(), "records", now.Inv.Records, "seconds", seconds)
	}
	return s.recordDay(ctx, now)
}

// newInventory returns an inventory that is newer than the one in use, or nil.
func (s *Server) newInventory(ctx context.Context, maxAge time.Duration) (*store.Snapshot, error) {
	if !s.cfg.Live {
		return s.demoInventory(ctx)
	}
	return s.newerThan(ctx, maxAge, s.source())
}

func (s *Server) newerThan(ctx context.Context, maxAge time.Duration, src store.Source) (*store.Snapshot, error) {
	s.mu.Lock()
	current := s.inventory
	s.mu.Unlock()
	if current != nil && current.Version == "" {
		current = nil // only reports, see goWithout: nothing of Wazuh to compare with or to put back
	}
	if current != nil && current.Inventory != nil && !current.Plain() {
		joined := current.Inventory
		current, src.Before = &store.Snapshot{Version: current.Version}, joined.Base
	}
	return s.db.Snapshot(ctx, current, maxAge, src)
}

func (s *Server) source() store.Source {
	return store.Source{
		Read: s.scan, Encode: triage.Encode, Join: s.joinParts, Apart: apart, Held: func(c *store.Claim) { s.reader = c },
		Decode: func(data []byte) (*triage.Inventory, error) {
			s.reading.Store(true)
			s.beLean()
			return s.decode(data)
		},
		Busy: func(err error) bool { return errors.Is(err, scan.ErrBusy) },
	}
}

// decode makes an inventory of what is stored about the first server. Without one, nothing that was stored before counts.
func (s *Server) decode(data []byte) (*triage.Inventory, error) {
	if s.scanner == nil {
		return triage.Vacant(), nil
	}
	return triage.DecodeAfter(data, s.inUse())
}

// scan reads the scanner and records what changed. It returns nil when there is nothing new, and with an error what
// was read before it. The very first read does not take breaks: nobody can use the app before it is over.
func (s *Server) scan(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
	s.reading.Store(true)
	s.beLean()
	// Of several servers, only the first one is read here. The others come with takeOver.
	whole := before
	if before = whole.FirstPart(); before.IsVacant() {
		before = nil
	}
	// Only they know the first day of a finding that is back with this read, and no later one asks them for it again.
	pending, err := s.db.Pending(ctx)
	if err != nil {
		return nil, err
	}
	keep := func(next *triage.Inventory) (*triage.Inventory, error) {
		if whole != nil && whole.Parts != nil {
			if err := app.CountUnnamed(ctx, s.db, before, next); err != nil {
				return nil, err
			}
			part := triage.Part{Inv: next}
			part.CarryWaiting(whole, pending)
			next = triage.Combine(whole.With(part))
		}
		if err := s.record(ctx, whole, next); err != nil {
			return nil, err
		}
		return next, nil
	}
	l, listens := s.scanner.(scan.Listener)
	if s.cfg.Listen == 0 || !listens {
		reading, done, _ := s.turns.first(ctx)
		next, err := s.scanner.Read(reading, before)
		done()
		report("Saving how Wazuh was read failed", s.noteLook(ctx, err))
		if err != nil {
			return nil, fromWazuh{err}
		}
		if err = s.understood(ctx); err != nil {
			return nil, err
		}
		triage.CarrySeen(before, next, pending)
		if held := triage.HoldRescans(before, next, scan.Asker(ctx, s.scanner), time.Now()); held > 0 {
			slog.Info("Hosts that suddenly have no or far fewer findings keep the previous ones", "hosts", held)
		}
		return keep(next)
	}
	if before != nil {
		before = s.withWatch(ctx, before)
	}
	next, broke := l.Round(ctx, before, pending, s.pressed)
	s.pressed = s.pressed && next == nil
	report("Saving how Wazuh was read failed", s.noteLook(ctx, broke))
	if broke == nil {
		broke = s.understood(ctx)
	} else {
		broke = fromWazuh{broke}
	}
	if next == nil {
		return nil, broke
	}
	all, err := keep(next)
	if err != nil {
		return nil, err
	}
	partly := before != nil && before.Watch != nil && before.Watch.Full == next.Watch.Full
	s.metrics.behind.Store(int64(logRound(next.Watch, partly)))
	if partly && next.Updated.Sub(before.Updated) < publishEvery && triage.Same(before, next) {
		// Everybody keeps the inventory in use, so what the round learned about it is kept beside it.
		return nil, errors.Join(broke, s.db.SaveHeld(ctx, s.reader, watchBlob, watched{s.inventory.Version, next.Watch, before.Updated}))
	}
	return all, broke
}

// watched is what the rounds since the last stored inventory learned.
type watched struct {
	Version string        `json:"version"` // of that inventory
	Watch   *triage.Watch `json:"watch"`
	// When what it belongs to was read. With several servers, the version changes with each of them.
	Of time.Time `json:"of,omitzero"`
}

func (s *Server) withWatch(ctx context.Context, inv *triage.Inventory) *triage.Inventory {
	var later watched
	// Without it, the next round reads again what the last ones read.
	if _, err := s.db.LoadBlob(ctx, watchBlob, &later); err != nil || later.Watch == nil || later.Version != s.inventory.Version && !(s.inventory.Bare().Several() && later.Of.Equal(inv.Updated)) {
		return inv
	}
	out := *inv
	out.Watch = later.Watch
	return &out
}

// logRound returns how many agents are behind.
func logRound(w *triage.Watch, partly bool) (behind int) {
	for _, a := range w.Agents {
		if a.Behind() {
			behind++
		}
	}
	if d := w.Drift; d != nil && !partly {
		slog.Info("Full read compared with the rounds before", "missing", d.Missing, "extra", d.Extra, "changed", d.Changed, "hosts", d.Hosts, "changingHosts", d.Skipped)
	}
	slog.Info("Wazuh looked at", "agents", len(w.Agents), "newRecords", w.NewRecords, "agentsRead", w.AgentsRead, "agentsBehind", behind, "lookSeconds", w.Took.Round(time.Millisecond).Seconds())
	return behind
}

// record compares the next inventory of Wazuh with the one before and with the reports, before anybody can use it. No
// report is taken from the lock on until the inventory is stored and in use, so Wazuh is asked before.
func (s *Server) record(ctx context.Context, before, next *triage.Inventory) error {
	if err := s.db.Sync(ctx); err != nil { // another replica can have other settings since, such as the quiet days
		return err
	}
	if err := app.CountUnnamed(ctx, s.db, before, next); err != nil {
		return err
	}
	// Each server is judged alone, with its own reads and lists. See triage.Pending.On. But it hears what the others say.
	key, whole := s.judging, before
	var was, is *triage.Inventory
	if p := whole.Server(key); p != nil {
		was = p.Inv
	}
	if was.IsVacant() {
		was = nil
	}
	if p := next.Server(key); p != nil {
		is = p.Inv
	}
	several := whole.Several() || next.Several()
	if several {
		was, is = was.Hearing(whole), is.Hearing(next)
	}
	before = before.Follow(next, triage.Renamed(before, next))
	now := s.now.Load()
	if s.missing() {
		now = nil // it has nothing of Wazuh
	}
	if now != nil {
		now = s.fresh()
	}
	// The world for the judge of this server, with what the others know now.
	judge := func(db *store.Store) (*app.World, error) {
		if !several {
			return now.World, nil
		}
		return now.World.AmongServers(ctx, db, key, next)
	}
	judged := was != nil && is != nil && now != nil
	var installed triage.Installed
	if judged {
		w, err := judge(s.db)
		if err != nil {
			return err
		}
		if installed, err = w.AskPrograms(ctx, s.db, was, is, s.cfg.FixConfirm, s.installed(ctx, key, several, is), s.verdictsOf(key)); err != nil {
			return err
		}
	}
	var wrong *app.Rechecked
	var err error
	if key == "" { // those fixes are from the days when only the first server was read
		wrong, err = s.unproven(ctx, is)
	}
	if err != nil {
		slog.Warn("The fixes without a proof could not be checked yet. This is tried again with the next read.", failure(err)...)
	}
	var world *app.World
	if now != nil {
		world = now.World
	}
	var restore func(context.Context, *store.Store) error
	if restore, err = s.cameBack(ctx, world, key, was, is, several); err != nil {
		slog.Warn("Whether removed programs are back could not be checked. This is tried again with the next read.", failure(err)...)
	}
	if s.unlock == nil {
		unlock, err := s.lockReports(ctx)
		if err != nil {
			return err
		}
		s.unlock = unlock
	}
	if err := s.syncReports(ctx); err != nil {
		return err
	}
	if err := s.beforeChange(ctx); err != nil {
		return err
	}
	met := s.reports.Load().Meet(before, next)
	var done app.Recorded
	use := func() {}
	// While this replica was cut off from the database, another one can have read Wazuh. Then nothing of this counts.
	err = s.db.Holding(ctx, s.reader, func(db *store.Store) (err error) {
		if err := forgetWaiting(ctx, db, whole, next, met.Index()); err != nil {
			return err
		}
		if before != nil && now != nil {
			if judged {
				w, err := judge(db)
				if err != nil {
					return err
				}
				if done, err = w.RecordWazuh(ctx, db, was, is, s.cfg.FixConfirm, installed, s.verdictsOf(key), met.Index()); err != nil {
					return err
				}
				if several {
					if err := app.FollowMachines(ctx, db, whole, next, key, time.Now()); err != nil {
						return err
					}
				}
			}
			if wrong != nil {
				if err := takeBack(ctx, db, wrong); err != nil {
					return err
				}
			}
			if err := restore(ctx, db); err != nil {
				return err
			}
			if err := cmp.Or(app.KeepPackages(ctx, db, before, next), s.saveWaiting(ctx, db)); err != nil {
				return err
			}
		}
		use, err = s.saveReports(ctx, db, met, handedBy{})
		return err
	})
	if err != nil {
		return err
	}
	use()
	if before == nil || now == nil {
		return nil
	}
	err = s.syncWaiting(ctx)
	if s.waits(key, next, done.Waiting) || done.Any() {
		slog.Info("Changes recorded", "candidates", done.Gone, "confirmedFixed", done.Fixed, "withoutProof", done.Waiting, "waitOnHeldHosts", done.Held, "cameBackBeforeConfirmation", done.Returned, "reopened", done.Reopened, "appeared", done.Appeared, "takenBackByWazuh", done.Withdrawn, "goneWithANewVersion", done.Updated)
	}
	return err
}

// waits notes how many findings of a server wait without a proof, and tells whether that has changed.
func (s *Server) waits(key string, next *triage.Inventory, n int) bool {
	if s.waitsOn == nil {
		s.waitsOn = map[string]int{}
	}
	maps.DeleteFunc(s.waitsOn, func(key string, _ int) bool { return next.Server(key) == nil })
	if next.Server(key) != nil {
		s.waitsOn[key] = n
	}
	all := 0
	for _, n := range s.waitsOn {
		all += n
	}
	return s.metrics.waiting.Swap(int64(all)) != int64(all)
}

// verdictsOf returns the verdicts that are remembered about the findings of a server.
func (s *Server) verdictsOf(key string) *triage.Verdicts {
	if key == "" {
		return &s.verdicts
	}
	if s.verdictsOn == nil {
		s.verdictsOn = map[string]*triage.Verdicts{}
	}
	if s.verdictsOn[key] == nil {
		s.verdictsOn[key] = &triage.Verdicts{}
	}
	return s.verdictsOn[key]
}

// revisedDays is how far back fixes without a proof are checked with the rule of today. That needs no whole list of
// programs: a part of it shows as well what still has the flaw.
const revisedDays = 30

// revisedFrom is the first day of the fixes that are checked now. While some wait for the list of their host, it stays where it
// was at their first check: with a long FIX_CONFIRM_HOURS, a list counts only when they would be too old.
func revisedFrom(ctx context.Context, db *store.Store) (string, error) {
	return db.CheckFrom(ctx, time.Now().UTC().AddDate(0, 0, -revisedDays).Format(time.DateOnly))
}

// unprovenLoseTheWord decides about earlier fixes that nobody can check any more. False: they stay "fixed". True: they are
// "no longer reported" with their day and leave the figures of fixes, and critical or exploited ones on a host that is
// still there are open again.
const unprovenLoseTheWord = false

// unproven checks the fixes that were recorded before a fix needed a proof. It waits for an inventory that notes the versions
// of nearly all packages, or what was rightly fixed could open again.
func (s *Server) unproven(ctx context.Context, next *triage.Inventory) (*app.Rechecked, error) {
	now := s.now.Load()
	ask := s.asker(ctx, "")
	if now == nil || next == nil || s.missing() || ask == nil || !next.NotesVersions() || next.Unnamed == nil {
		return nil, nil
	}
	if ago := time.Since(s.someWait); ago >= 0 && ago < time.Hour {
		return nil, nil // for the lists of a few hosts, not at every read
	}
	from, err := revisedFrom(ctx, s.db)
	if err != nil {
		return nil, err
	}
	if some, err := s.db.Unchecked(ctx, from); err != nil || !some {
		return nil, err
	}
	if err := s.db.KeepChecking(ctx, from); err != nil {
		return nil, err
	}
	since, err := time.Parse(time.DateOnly, from)
	if err != nil {
		return nil, err
	}
	r, err := now.Unproven(ctx, s.db, next, since, ask)
	if err == nil && r.Wait > 0 {
		if s.someWait = time.Now(); time.Since(since) > 2*revisedDays*24*time.Hour+s.cfg.FixConfirm {
			slog.Warn("Earlier fixes are open again, because the list of programs of their host was never complete for long enough to check them", "findings", r.Wait)
			r.GiveUp()
		}
	}
	return r, err
}

// takeBack removes the fixes that were none. The caller holds the lock of the reports.
func takeBack(ctx context.Context, db *store.Store, r *app.Rechecked) error {
	// Another replica can have been faster.
	from, err := revisedFrom(ctx, db)
	if err != nil {
		return err
	}
	if some, err := db.Unchecked(ctx, from); err != nil || !some {
		return err
	}
	back, lost := r.LoseTheWord(unprovenLoseTheWord)
	if err := db.TakeBack(ctx, r.At, r.Wait == 0, r.All, back, lost); err != nil {
		return err
	}
	slog.Info("Fixes of the last 30 days were checked again. What is still installed is open again with its first day, and does not count as fixed any more.", "takenBack", len(back), "nothingSpeaksAgainst", r.Proven, "waitForTheListOfTheirHost", r.Wait, "newVersion", len(r.Updated), "kernelNotSeen", len(r.Kernels), "cannotBeChecked", r.Unknown, "noLongerFixed", len(lost))
	return nil
}

// installed asks for the programs of each host at most every six hours, or when the host was read completely since: a fix
// waits as long as they do not change.
func (s *Server) installed(ctx context.Context, key string, several bool, is *triage.Inventory) triage.Installed {
	ask := s.asker(ctx, key)
	if ask == nil {
		return nil
	}
	return func(agents, names []string) map[string]map[string][]string {
		now := time.Now()
		due := slices.DeleteFunc(agents, func(id string) bool {
			return now.Sub(s.programs[id]) < askAgain && !is.Watch.ReadSince(id, s.programs[id])
		})
		if len(due) == 0 {
			return map[string]map[string][]string{}
		}
		lists := ask(due, names)
		if len(lists) > 0 {
			for _, id := range due {
				if _, answered := lists[id]; answered || !several { // one of several servers can be away
					s.programs[id] = now
				}
			}
		}
		return lists
	}
}

// feedRound is what the last download of the lists says to every replica and to the next start.
type feedRound struct {
	Began   time.Time `json:"began"`
	Lists   string    `json:"lists"`   // that counted then
	Problem string    `json:"problem"` // why a list could not be downloaded
	Kept    time.Time `json:"kept"`    // the download whose lists are stored
}

// Where the last download is in the database, and the claim of the replica that downloads.
const feedRoundBlob = "feed-download"

// feedRetry is the time until the next try after a failure, also of a replica that stopped in the middle.
const feedRetry = time.Hour

// takeFeeds takes the lists that another replica has downloaded, and tells whether the next download is due.
func (s *Server) takeFeeds(ctx context.Context) (last feedRound, due bool) {
	if _, err := s.db.LoadBlob(ctx, feedRoundBlob, &last); err != nil {
		report("The last download of the exploit feeds could not be looked up", err)
		return last, false
	}
	s.mu.Lock()
	behind := !last.Kept.Equal(s.feedsKept)
	s.mu.Unlock()
	if behind {
		if err := s.beforeChange(ctx); err != nil {
			report("What left the decisions for many findings could not be noted", err)
			return last, false
		}
		if s.loadUploads(ctx) {
			report("What left the decisions for many findings could not be noted", s.keepBack(ctx)) // the read loop tries again
		}
	}
	s.setFeedProblem(last.Problem)
	now, err := s.db.Clock(ctx)
	if err != nil {
		report("The last download of the exploit feeds could not be looked up", err)
		return last, false
	}
	wait := s.cfg.Feeds.Every
	if last.Problem != "" {
		wait = feedRetry
	}
	settings, _ := s.settings()
	// A list that was switched on just now is not waited for until tomorrow.
	return last, !now.Before(last.Began.Add(wait)) || feeds.NeedsEU(settings.SLA.Lists) && !feeds.NeedsEU(last.Lists)
}

func (s *Server) setFeedProblem(problem string) {
	s.status.mu.Lock()
	defer s.status.mu.Unlock()
	s.status.feeds = problem
}

// refreshFeeds downloads the lists once a day, and an hour after a failure. One replica does it, the others take its result.
func (s *Server) refreshFeeds(ctx context.Context) {
	if _, due := s.takeFeeds(ctx); !due {
		return
	}
	claim, err := s.db.ClaimBlob(ctx, feedRoundBlob, feedRetry, time.Time{})
	if err != nil || claim == nil {
		report("Claiming the download of the exploit feeds failed", err)
		return
	}
	free := true
	defer func() {
		if free || ctx.Err() != nil { // stopping is no failure: another replica may start at once
			giving, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			report("Giving the download of the exploit feeds back failed", s.db.ReleaseBlob(giving, claim))
		}
	}()
	// Another replica can have finished its download just before the claim.
	last, due := s.takeFeeds(ctx)
	if !due {
		return
	}
	settings, _ := s.settings()
	next := feedRound{Began: claim.Began, Lists: settings.SLA.Lists, Kept: last.Kept}
	got, err := feeds.Load(ctx, s.cfg.Feeds, next.Lists, s.client)
	if ctx.Err() != nil {
		return
	}
	switch {
	case err != nil:
		next.Problem = err.Error()
		slog.Error("Exploit feeds failed. Keeping the previous data.", failure(err)...)
	case got.Error != "":
		next.Problem = got.Error
		slog.Error("One exploit feed failed. Keeping its previous data.", "detail", next.Problem)
	}
	s.setFeedProblem(next.Problem)
	if next.Problem != "" {
		s.metrics.feedFailures.Add(1)
	}
	var keep []*feeds.Part
	if err == nil {
		s.useFeeds([]*feeds.Part{got.KEV, got.EPSS, got.EU}, got.Notes...)
		// Before the lists are stored: the next ones can lack what was on these.
		if err := s.keepBack(ctx); err != nil {
			report("What left the decisions for many findings could not be noted", err)
			return // the next round loads them again
		}
		now := s.currentFeeds()
		for _, p := range []*feeds.Part{got.KEV, got.EPSS, got.EU} {
			// One that is older than the list in use must not take the place of a newer one here either.
			if p != nil && (p == now.KEV || p == now.EPSS || p == now.EU) {
				keep, next.Kept = append(keep, p), next.Began
			}
		}
		slog.Info("Exploit feeds loaded", "kev", len(now.Exploited), "eu", now.EU.Len(), "epss", len(now.Chance), "source", now.Source, "notes", now.Notes)
	}
	if err := s.db.Holding(ctx, claim, func(db *store.Store) error {
		for _, p := range keep {
			if err := db.SaveBlob(ctx, downloadedFeed+p.Kind, p); err != nil {
				return err
			}
		}
		return db.SaveBlob(ctx, feedRoundBlob, next)
	}); err != nil {
		report("Keeping the exploit feeds for the other replicas and the next start failed", err)
		free = false // the claim holds back the next try, or every round would download
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.feedsKept.Equal(last.Kept) { // otherwise the lists before could not be read, and the next round reads all again
		s.feedsKept = next.Kept
	}
}

func (s *Server) tidy(ctx context.Context) {
	report("The files of the pages cannot be kept for other versions", s.db.KeepFiles(ctx, s.ownFiles(), filesUnused))
	report("History clean-up failed", s.db.PruneChanges(ctx, time.Now().UTC().AddDate(0, 0, -s.cfg.HistoryDays).Format(time.DateOnly)))
	report("History clean-up failed", s.db.PrunePeriods(ctx, time.Now().UTC().AddDate(0, 0, -s.cfg.HistoryDays).Format(time.DateOnly)))
	freed, err := s.db.Tidy(ctx)
	report("Freeing database space failed", err)
	if freed > 0 {
		slog.Info("Database space freed", "bytes", freed)
	}
}

// assess reads the configuration checks of the first server. One replica reads them, the others take its result.
func (s *Server) assess(ctx context.Context) {
	s.status.mu.Lock()
	off := s.status.checksOff
	s.status.mu.Unlock()
	now := s.now.Load()
	if off || now == nil {
		return
	}
	err := s.readChecks(ctx, "", s.assessor, ofFirst(now.Inv.Hosts))
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		err = s.loadChecks(ctx, "")
	}
	report("Configuration assessment failed", err)
	s.status.mu.Lock()
	defer s.status.mu.Unlock()
	s.status.checks = ""
	if err != nil {
		s.status.checks = checksProblem(err)
		s.status.checksOff = errors.Is(err, scan.ErrNotReadOnly)
	}
}

// checksProblem says for the pages why there is no assessment. Errors of the network and the database can name hosts, so
// they are only in the log.
func checksProblem(err error) string {
	_, network := errors.AsType[net.Error](err)
	answer := apiAnswer.FindString(err.Error())
	switch {
	case config.TimedOut(err):
		return checksLate
	case network:
		return checksUnreachable
	case errors.Is(err, scan.ErrNotReadOnly):
		return checksTooMuch
	case errors.Is(err, scan.ErrBusy):
		return checksBusy
	case errors.Is(err, scan.ErrNoChecks):
		return checksOf5
	case answer != "":
		return answer
	}
	return checksFailed
}

const (
	checksLate        = "The Wazuh API did not answer in time"
	checksUnreachable = "The Wazuh API cannot be reached"
	checksTooMuch     = "The user of the Wazuh API can change something there, so it is not used. The log of FlawForge says what"
	checksBusy        = "The Wazuh API is busy. FlawForge tries again later"
	checksOf5         = "Wazuh 5 does not give its configuration checks through the API, and FlawForge cannot read them from anywhere else yet"
	checksFailed      = "It failed. The log of FlawForge says more"
)

// forReader lets only sentences through that name nothing of the server, whoever wrote the problem down.
func forReader(problem string) string {
	if problem == "" || slices.Contains([]string{checksLate, checksUnreachable, checksTooMuch, checksBusy, checksOf5}, problem) || apiAnswer.FindString(problem) == problem {
		return problem
	}
	return checksFailed
}

var apiAnswer = regexp.MustCompile(`Wazuh API [\w/ .:-]{1,80}: HTTP \d+`)

// readChecks reads them when it is time. How often that is and how long a replica at work may be silent are two things: one
// that was killed gives nothing back, and the others must not wait for the next reading then.
func (s *Server) readChecks(ctx context.Context, key string, by scan.Assessor, hosts []triage.Host) (err error) {
	blob := blobOf(checksBlob, key)
	every := s.cfg.WazuhAPI.Every
	saved, err := s.db.Saved(ctx, blob)
	if err != nil {
		return err
	}
	if now, err := s.db.Clock(ctx); err != nil || now.Before(saved.Add(every)) {
		return err
	}
	claim, err := s.db.ClaimBlob(ctx, blob, s.lease, time.Time{})
	if err != nil || claim == nil {
		return err
	}
	defer func() {
		wait := time.Duration(0)
		if err != nil && ctx.Err() == nil { // stopping is no failure: another replica may start at once
			wait = 30 * time.Minute
		}
		giving, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		report("Giving the configuration assessment back failed", s.db.RetryBlob(giving, claim, s.lease, wait))
	}()
	var before *scan.Assessment
	saved, broken := s.db.LoadBlob(ctx, blob, &before)
	if broken != nil {
		slog.Warn("The previous configuration assessment could not be read", failure(broken)...)
	}
	if claim.Began.Before(saved.Add(every)) {
		return nil // another replica has finished just before the claim
	}
	began := time.Now()
	// A large fleet takes long at this pace: the claim stays fresh, so that no other replica starts the same work.
	working, done := context.WithCancelCause(ctx)
	defer done(nil)
	var beat sync.WaitGroup
	beat.Go(func() {
		t := time.NewTicker(s.beat)
		defer t.Stop()
		for {
			select {
			case <-working.Done():
				return
			case <-t.C:
				// Without an answer, another replica may have the claim soon. It must not find this one still at work.
				until := claim.Patience(time.Now(), s.lease, 0)
				waiting, end := context.WithTimeout(working, s.beat)
				asking, cancel := context.WithDeadline(waiting, until)
				err := s.db.RenewBlob(asking, claim)
				cancel()
				end()
				switch {
				case err == nil || working.Err() != nil:
				case errors.Is(err, store.ErrLost):
					done(err)
				case !time.Now().Before(until):
					done(fmt.Errorf("the configuration assessment could not be kept claimed: %v", err)) // not the Wazuh API was late
				default:
					report("Keeping the configuration assessment claimed failed, so it is tried again", err)
				}
			}
		}
	})
	if w, ok := by.(*scan.WazuhAPI); ok {
		w.Progress = s.checksProgress(working, key, claim, before == nil)
	}
	got, err := by.Assess(working, hosts, before)
	if cause := context.Cause(working); err != nil && cause != nil {
		err = cause
	}
	done(nil)
	beat.Wait()
	if err != nil {
		return err
	}
	got.KeepFailed(before)
	if err := s.db.Holding(ctx, claim, func(db *store.Store) error {
		return cmp.Or(db.SaveBlob(ctx, blob, got), db.DropBlob(ctx, blobOf(checksPart, key)))
	}); err != nil {
		return err
	}
	slog.Info("Configuration assessment loaded", "server", cmp.Or(key, "the first"), "agents", len(got.Agents), "failedAgents", len(got.Failed), "checks", len(got.Checks), "seconds", time.Since(began).Round(time.Millisecond).Seconds())
	return nil
}

// checksProgress keeps what is read in the database. When this replica stops, another one goes on from there. The pages show
// it when there is no whole result yet.
func (s *Server) checksProgress(ctx context.Context, key string, claim *store.Claim, first bool) scan.Progress {
	return scan.Progress{
		Load: func() (part *scan.Assessment) {
			_, err := s.db.LoadBlob(ctx, blobOf(checksPart, key), &part)
			report("What was read of the configuration assessment before could not be loaded, so it begins again", err)
			return part
		},
		Save: func(part *scan.Assessment) {
			if err := s.db.SaveHeld(ctx, claim, blobOf(checksPart, key), part); err != nil {
				report("What was read of the configuration assessment could not be saved", err)
				return
			}
			if first {
				s.useChecksOf(key, part)
			}
		},
	}
}

func (s *Server) loadChecks(ctx context.Context, key string) error {
	var got *scan.Assessment
	if _, err := s.db.LoadBlob(ctx, blobOf(checksBlob, key), &got); err != nil {
		return err
	}
	if got == nil { // the first reading takes long on a large site: the pages show what is there
		if _, err := s.db.LoadBlob(ctx, blobOf(checksPart, key), &got); err != nil {
			return err
		}
	}
	if got == nil {
		if key != "" {
			s.useChecksOf(key, nil) // somebody changed where they come from
		}
		return nil
	}
	s.mu.Lock()
	old := s.assessedOf[key]
	same := old != nil && old.Updated.Equal(got.Updated) && len(old.Agents) == len(got.Agents) && old.Of == got.Of
	s.mu.Unlock()
	if !same {
		s.useChecksOf(key, got)
	}
	return nil
}
