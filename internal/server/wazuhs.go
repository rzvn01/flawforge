package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Several Wazuh servers. The first one is in the configuration and is read by the read loop, as if it were alone. Without
// one there, its place is vacant and all servers are connections, see follow. Each
// further one is a connection: the loop of the connections decides when it is asked, and its round reads it here, beside
// everything else. What a round brings goes to the read loop. That puts it together with what the others know, and only
// then the rules decide about the whole. So one that is slow, away or half read only keeps its own hosts as they were.

// further is the reader of such a server. It remembers what it has seen, so one question after the other uses it.
type further struct {
	sync.Mutex
	*scan.Wazuh
}

// hasServers tells whether there is a connection to a Wazuh server.
func (s *Server) hasServers() bool { return slices.ContainsFunc(s.allLinks(), isServer) }

// follow takes over what was read of the servers that are connections, when there is no first one. Its place is vacant then.
// Only the read loop calls it, and the start.
func (s *Server) follow(ctx context.Context) (err error) {
	version := ""
	s.mu.Lock()
	if s.inventory != nil {
		version = s.inventory.Version
	}
	s.mu.Unlock()
	defer func() { s.unread.Store(err != nil && version == "") }()
	if version == "" && !s.hasServers() {
		if links, err := s.db.Links(ctx); err != nil || len(links) == 0 {
			return err
		}
	}
	data, err := triage.Encode(triage.Vacant())
	if err != nil {
		return err
	}
	if err := s.db.Open(ctx, data); err != nil {
		return err
	}
	began := time.Now()
	next, err := s.db.Latest(ctx, version, s.source())
	if err != nil || next == nil {
		return err
	}
	return s.take(ctx, next, began)
}

// blobOf is the name of something stored about a server. The first one has the names that there always were.
func blobOf(name, key string) string {
	if key == "" {
		return name
	}
	return name + ":" + key
}

// groupOf is what one replica at a time works on: all connections to a scanner, but each Wazuh server alone.
func groupOf(k *connect.Kind, link string) string {
	if k.Asked {
		return k.ID + ":" + link
	}
	return k.Scanner
}

func isServer(l *link) bool { return l.Kind != nil && l.Kind.Asked }

// turns has one server at a time read everything: that takes as much memory as all of its findings. The first server does
// not wait for the others: a complete read of one of them ends then, and begins again later.
type turns struct {
	busy   chan struct{}
	wanted atomic.Int32
	mu     sync.Mutex
	stop   context.CancelFunc // of one of the others
}

func (t *turns) first(ctx context.Context) (context.Context, func(), bool) {
	t.wanted.Add(1)
	defer t.wanted.Add(-1)
	t.mu.Lock()
	if t.stop != nil {
		t.stop()
	}
	t.mu.Unlock()
	select {
	case t.busy <- struct{}{}:
		return ctx, func() { <-t.busy }, true
	case <-ctx.Done():
		return ctx, func() {}, true // the read finds out itself
	}
}

func (t *turns) others(ctx context.Context) (context.Context, func(), bool) {
	if t.wanted.Load() > 0 {
		return ctx, func() {}, false
	}
	select {
	case t.busy <- struct{}{}:
	default:
		return ctx, func() {}, false
	}
	reading, stop := context.WithCancel(ctx)
	t.mu.Lock()
	t.stop = stop
	t.mu.Unlock()
	if t.wanted.Load() > 0 { // since the first look
		stop()
	}
	return reading, func() {
		t.mu.Lock()
		t.stop = nil
		t.mu.Unlock()
		stop()
		<-t.busy
	}, true
}

func (t *turns) taken() bool { return len(t.busy) > 0 }

// furtherOf makes the reader of a connection. It connects to nothing.
func (s *Server) furtherOf(l *link) (*further, *connect.Problem) {
	groups := s.groups
	if l.config.Group != "" {
		groups = scan.NewGroups(nil, []scan.GroupRule{{Match: "*", Group: l.config.Group}})
	}
	key := triage.KeyOf(l.ID)
	w, err := l.line.Connector.(*connect.WazuhLine).Reader(scan.WazuhConfig{AgentWindow: s.cfg.Indexer.AgentStatusWithin, Groups: groups, Pace: scan.Pace{Full: s.cfg.Refresh, Confirm: s.cfg.FixConfirm}, Server: key, Turn: s.turns.others})
	if err != nil {
		return nil, &connect.Problem{Text: "The connection cannot be made ready.", Err: err}
	}
	w.Memory = &programMemory{s, key}
	return &further{Wazuh: w}, nil
}

// knownServers is what the inventory in use says about the servers, without the findings of all together.
func (s *Server) knownServers() *triage.Inventory {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inventory == nil || s.inventory.Version == "" {
		return nil
	}
	return s.inventory.Inventory.Bare()
}

// handed is what a round brings to the read loop.
type handed struct {
	part triage.Part
	was  *triage.Inventory // what the round went on from, or nil
	same bool              // it found nothing new, but what waits for a proof is judged again
	gone bool              // the server was removed
	open bool              // nothing is stored yet, and there is no first server to begin with
	done chan error
}

// errAnother means that another replica is saving something. It is tried again soon.
var errAnother = errors.New("another replica is saving what it has read")

// hand gives something to the read loop and waits until it is stored.
func (s *Server) hand(ctx context.Context, h *handed) error {
	h.done = make(chan error, 1)
	for {
		select {
		case s.handover <- h:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		err := <-h.done
		if !errors.Is(err, errAnother) {
			return err
		}
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(s.poll):
		}
	}
}

// readServer is a round of a further server.
func (s *Server) readServer(ctx context.Context, l *link, claim *store.Claim) (result connect.Result, err error) {
	all := s.knownServers()
	if all == nil && s.scanner == nil {
		if err := s.hand(ctx, &handed{open: true}); err != nil {
			return result, err
		}
		all = s.knownServers()
	}
	if all == nil {
		return result, &connect.Problem{Text: "The first Wazuh server was never read. This one follows then.", Do: "See what the row of the first one says."}
	}
	part := triage.Part{Key: triage.KeyOf(l.ID), Link: l.ID, Name: l.Name}
	var was *triage.Inventory
	if old := all.Server(part.Key); old != nil {
		was, part.Twins = old.Inv, old.Twins
	}
	next, same, broke := s.readPart(ctx, l, claim, part, was, all)
	if next != nil {
		part.Inv = next
		part.CarryFrom(s.combined())
		if err := s.hand(ctx, &handed{part: part, was: was, same: same}); err != nil {
			return result, err
		}
	}
	if broke != nil {
		if errors.Is(broke, context.Canceled) && ctx.Err() == nil { // the first server needed the turn
			return result, scan.ErrTurn
		}
		if errors.Is(broke, scan.ErrTurn) || ctx.Err() != nil {
			return result, broke
		}
		if _, ok := errors.AsType[fromWazuh](broke); ok {
			return result, connect.ExplainWazuh(broke, l.config.Host())
		}
		return result, broke
	}
	if now := cmp.Or(next, was); now != nil {
		result.Units, result.Assets = len(now.Hosts), len(now.Hosts)
	}
	return result, nil
}

// combined is the inventory of all servers with the findings.
func (s *Server) combined() *triage.Inventory {
	s.mu.Lock()
	inv := s.inventory
	s.mu.Unlock()
	if inv == nil || inv.Inventory == nil || !inv.Bare().Several() {
		return nil
	}
	return inv.Base()
}

// readPart asks the server. It returns nil when there is nothing new, and with an error what was read before it. With same,
// there is nothing new to store, but some findings wait for a proof, and this look counts for them.
func (s *Server) readPart(ctx context.Context, l *link, claim *store.Claim, part triage.Part, was, all *triage.Inventory) (next *triage.Inventory, same bool, err error) {
	w := l.wazuh
	w.Lock()
	defer w.Unlock()
	defer beLean()()
	waiting, err := s.db.Pending(ctx)
	if err != nil {
		return nil, false, err
	}
	if s.cfg.Listen == 0 {
		reading, done, ok := s.turns.others(ctx)
		if !ok {
			return nil, false, scan.ErrTurn
		}
		defer done()
		next, err = w.Read(reading, was)
		if err != nil {
			return nil, false, fromWazuh{err}
		}
		if was != nil && triage.LostMany(was, next, len(was.AgentsReporting())) {
			return nil, false, fromWazuh{errors.New("large inventory drop")}
		}
		triage.CarrySeen(was, next, waiting)
		triage.HoldRescans(was, next, scan.Asker(reading, w.Wazuh), time.Now())
		part.Inv = next
		part.CarryWaiting(all, waiting)
		return next, false, app.CountUnnamed(ctx, s.db, was, next)
	}
	blob := blobOf(watchBlob, part.Key)
	if was != nil {
		var later watched
		// Without it, this round reads again what the last ones read.
		if _, err := s.db.LoadBlob(ctx, blob, &later); err == nil && later.Watch != nil && later.Of.Equal(was.Updated) {
			copied := *was
			copied.Watch = later.Watch
			was = &copied
		}
	}
	next, broke := w.Round(ctx, was, waiting, l.pressed.Load())
	if broke != nil {
		broke = fromWazuh{broke}
	}
	if next == nil {
		return nil, false, broke
	}
	part.Inv = next
	part.CarryWaiting(all, waiting)
	if err := app.CountUnnamed(ctx, s.db, was, next); err != nil {
		return nil, false, err
	}
	if was != nil && was.Watch != nil && was.Watch.Full == next.Watch.Full && next.Updated.Sub(was.Updated) < publishEvery && triage.Same(was, next) {
		broke = errors.Join(broke, s.db.SaveHeld(ctx, claim, blob, watched{Watch: next.Watch, Of: was.Updated}))
		if !slices.ContainsFunc(waiting, func(p triage.Pending) bool { return triage.ServerOf(p.Host) == part.Key }) {
			next = nil
		}
		return next, next != nil, broke
	}
	slog.Info("Further Wazuh server read", "connection", l.Name, "hosts", len(next.Hosts), "pairs", next.Count(), "newRecords", next.Watch.NewRecords, "agentsRead", next.Watch.AgentsRead)
	return next, false, broke
}

// takeOver puts what a round has read, or that a server is gone, together with what the other servers know. Only the read
// loop calls it. Everything is decided and stored as after a read of the first server.
func (s *Server) takeOver(ctx context.Context, h *handed) error {
	began, failed, done := time.Now(), s.failed.Load(), false
	defer s.reading.Store(false)
	s.looping = true
	defer s.endLean()
	defer s.letGo()
	if err := s.syncReports(ctx); err != nil {
		return err
	}
	if h.open {
		return s.follow(ctx)
	}
	src := s.source()
	src.Aside = true
	src.Read = func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
		s.reading.Store(true)
		s.beLean()
		next, err := s.putTogether(ctx, before, h)
		done = err == nil
		return next, err
	}
	next, err := s.newerThan(ctx, 0, src)
	if err != nil {
		return err
	}
	if next != nil {
		if err := s.take(ctx, next, began); err != nil {
			return err
		}
		s.failed.Store(failed) // that is about the first server
	}
	if !done {
		return errAnother
	}
	return nil
}

// putTogether makes the next inventory of all servers and records what changed.
func (s *Server) putTogether(ctx context.Context, before *triage.Inventory, h *handed) (*triage.Inventory, error) {
	s.judging = h.part.Key
	defer func() { s.judging = "" }()
	next, err := h.among(before)
	if err == nil {
		err = s.record(ctx, before, next)
	}
	if err != nil {
		return nil, err
	}
	if h.same {
		return nil, nil // everybody keeps the inventory in use
	}
	return next, nil
}

// among makes the next inventory of all servers. What was read counts only for what it was compared with.
func (h *handed) among(before *triage.Inventory) (*triage.Inventory, error) {
	if before == nil {
		return nil, errAnother
	}
	old := before.Server(h.part.Key)
	if h.gone {
		return triage.Combine(before.WithoutPart(h.part.Key)), nil
	}
	if (old == nil) != (h.was == nil) || old != nil && !old.Inv.Updated.Equal(h.was.Updated) {
		return nil, errOutdated
	}
	if old != nil {
		h.part.Twins = old.Twins // the first server can have changed something since
	}
	return triage.Combine(before.With(h.part)), nil
}

// forgetWaiting forgets what waits for the lists of a server that was removed. It is gone together with that server: it is
// not open any more, and it does not count as fixed.
func forgetWaiting(ctx context.Context, db *store.Store, before, next *triage.Inventory, reported func(cve, host string) bool) error {
	var gone []string
	for _, p := range before.AllParts() {
		if p.Key != "" && next.Server(p.Key) == nil {
			gone = append(gone, p.Key)
		}
	}
	if len(gone) == 0 {
		return nil
	}
	all, err := db.Pending(ctx)
	if err != nil {
		return err
	}
	kept, went := before.Keep(all), func(id string) bool { return slices.Contains(gone, triage.ServerOf(id)) }
	if err := db.LeaveWithServer(ctx, func(cve, host string) bool {
		if reported(cve, host) {
			return false
		}
		owners := kept.Owners(cve, host)
		return went(host) || len(owners) > 0 && !slices.ContainsFunc(owners, func(own string) bool { return !went(own) })
	}); err != nil {
		return err
	}
	return db.DropPending(ctx, slices.DeleteFunc(all, func(p triage.Pending) bool { return !slices.Contains(gone, triage.ServerOf(p.Host)) }))
}

// forgetServer ends the connection to a server that somebody removed. Its hosts leave with all they had, which is no fix.
func (s *Server) forgetServer(ctx context.Context, claim *store.Claim, gone *connect.Saved, mark string) error {
	key := triage.KeyOf(gone.ID)
	if all := s.knownServers(); all != nil && all.Server(key) != nil {
		if err := s.hand(ctx, &handed{part: triage.Part{Key: key}, gone: true}); err != nil {
			return err
		}
	}
	return s.db.Holding(ctx, claim, func(db *store.Store) error {
		for _, name := range []string{blobOf(watchBlob, key), blobOf(sizesBlob, key), blobOf(programBlob, key), blobOf(programsBlob, key), blobOf(cameBackBlob, key), blobOf(checksBlob, key), blobOf(checksPart, key), linkBlob(gone.ID)} {
			if err := db.DropBlob(ctx, name); err != nil {
				return err
			}
		}
		return db.ChangeConnection(ctx, gone.ID, mark, nil, nil)
	})
}

// aboutPart is what is stored beside the findings of a server.
type aboutPart struct {
	Name  string            `json:"name"`
	Twins map[string]string `json:"twins,omitempty"`
}

// joinParts implements store.Source.
func (s *Server) joinParts(first *triage.Inventory, rows []store.PartRow) (*triage.Inventory, error) {
	parts, inUse := []triage.Part{{Inv: first}}, s.inUse()
	for _, r := range rows {
		p := triage.Part{Key: r.Key, Link: r.Link}
		var about aboutPart
		var old *triage.Inventory
		known := inUse.Server(r.Key)
		if known != nil {
			old = known.Inv
		}
		err := json.Unmarshal([]byte(r.About), &about)
		if err == nil {
			p.Inv, err = triage.DecodeAfter(r.Data, old)
		}
		if err != nil && known != nil {
			// What is in memory goes on, and the next read of that server stores a good row.
			slog.Error("What is stored of a further Wazuh server cannot be read. What was read before stays in use.", "connection", known.Name, "detail", err.Error())
			parts = append(parts, *known)
			continue
		}
		if err != nil {
			// Without its hosts, everything of them would look gone.
			return nil, fmt.Errorf("what is stored of the Wazuh server %s cannot be read: %w", cmp.Or(about.Name, r.Link), err)
		}
		p.Name, p.Twins = about.Name, about.Twins
		parts = append(parts, p)
	}
	return triage.Combine(parts), nil
}

// apart implements store.Source.
func apart(before, next *triage.Inventory) (first *triage.Inventory, rows []store.PartRow, err error) {
	if !next.Several() && !before.Several() {
		return next, nil, nil
	}
	for _, p := range next.AllParts() {
		if p.Key == "" {
			first = p.Inv
			continue
		}
		if old := before.Server(p.Key); old != nil && old.Inv == p.Inv && old.Name == p.Name && maps.Equal(old.Twins, p.Twins) {
			continue
		}
		r := store.PartRow{Key: p.Key, Link: p.Link}
		about, err := json.Marshal(aboutPart{p.Name, p.Twins})
		if err != nil {
			return nil, nil, err
		}
		r.About = string(about)
		if r.Data, err = triage.Encode(p.Inv); err != nil {
			return nil, nil, err
		}
		rows = append(rows, r)
	}
	for _, p := range before.AllParts() {
		if p.Key != "" && next.Server(p.Key) == nil {
			rows = append(rows, store.PartRow{Key: p.Key})
		}
	}
	return first, rows, nil
}

// leftServers adds a row for each server that is no longer connected, because it left the configuration, while its
// hosts are still here. Somebody can remove it then.
func leftServers(links map[string]string, all []*link, left []*connect.Saved, add func(*link)) {
	for _, id := range slices.Sorted(maps.Keys(links)) {
		if slices.ContainsFunc(all, func(l *link) bool { return l.ID == id }) || slices.ContainsFunc(left, func(c *connect.Saved) bool { return c.ID == id }) {
			continue
		}
		var about aboutPart
		_ = json.Unmarshal([]byte(links[id]), &about) // then it is called by its ID
		add(&link{ID: id, state: "vanished", saved: &connect.Saved{ID: id, Kind: connect.WazuhID, Config: cmp.Or(about.Name, id)}})
	}
}

// asker returns the question for the installed programs of the hosts of one server, which only that server is asked. When it
// does not answer, nobody knows anything about them.
func (s *Server) asker(ctx context.Context, key string) triage.Installed {
	if key != "" {
		return s.furtherAsker(ctx, key)
	}
	return scan.Asker(ctx, s.scanner)
}

// askFurther is how long the questions about the programs of a further server may take in one go. The first server and all
// others wait meanwhile.
const askFurther = 3 * time.Minute

// furtherAsker asks one of the further servers. While that is being read, or cannot be read, nothing is known.
func (s *Server) furtherAsker(ctx context.Context, key string) triage.Installed {
	nobodyKnows := func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{} }
	l := s.serverLink(key)
	if l == nil || !l.runs() || l.wazuh == nil {
		return nobodyKnows
	}
	if f := l.last.Load(); f != nil && f.Failures > 0 {
		return nobodyKnows
	}
	return func(agents, names []string) map[string]map[string][]string {
		if !l.wazuh.TryLock() {
			return nobodyKnows(nil, nil)
		}
		defer l.wazuh.Unlock()
		limited, cancel := context.WithTimeout(ctx, askFurther)
		defer cancel()
		return scan.Asker(limited, l.wazuh.Wazuh)(agents, names)
	}
}

func (s *Server) serverLink(key string) *link {
	all := s.allLinks()
	if i := slices.IndexFunc(all, func(l *link) bool { return isServer(l) && triage.KeyOf(l.ID) == key }); i >= 0 {
		return all[i]
	}
	return nil
}

// awayFor is how old the data of a server may be. It is the same time as for the first one.
func (s *Server) awayFor(l *link) time.Duration {
	most := s.cfg.Refresh
	if s.cfg.Listen > 0 {
		most = min(most, publishEvery)
	}
	return max(l.config.Every, most) + readLate
}

// servers says how the servers of the inventory in use are.
func (s *Server) servers() map[string]app.Server { return s.serversIn(s.knownServers()) }

// serversIn says what is wrong with the servers of an inventory, for their hosts.
func (s *Server) serversIn(inv *triage.Inventory) map[string]app.Server {
	out := map[string]app.Server{}
	if !inv.Several() {
		return out
	}
	for _, p := range inv.Parts {
		x := app.Server{Name: p.Name}
		l := s.serverLink(p.Key)
		switch {
		case p.Key == "" && s.scanner == nil:
			continue
		case p.Key == "":
			x.Name, x.Paused = "Wazuh", s.stale.Load()
		case l == nil || l.state != "":
			x.Trouble = "is no longer connected"
		case l.paused():
			x.Trouble = "is paused"
		default:
			x.Name = l.Name
			good, refused := time.Time{}, false
			if f := l.last.Load(); f != nil {
				good, refused = f.Good, f.Refused
			}
			if l.line == nil || refused || time.Since(good) > s.awayFor(l) && time.Since(s.started) > time.Minute {
				x.Trouble, x.Paused = "cannot be read", true
			}
		}
		out[p.Key] = x
	}
	return out
}

// allStale tells whether no server can be read, so that there is nothing to report about.
func (s *Server) allStale() bool {
	if s.scanner != nil && !s.stale.Load() {
		return false
	}
	servers := s.servers()
	for key, x := range servers {
		if key != "" && !x.Paused {
			return false
		}
	}
	return s.scanner != nil || len(servers) > 0
}

// pausedOnSeveral refuses decisions about a CVE when every server that reports it has data that is too old.
func (s *Server) pausedOnSeveral(c *call, about []string) error {
	servers := s.servers()
	if !slices.ContainsFunc(slices.Collect(maps.Values(servers)), func(x app.Server) bool { return x.Paused }) {
		return nil
	}
	for _, name := range about {
		if e := c.Events.Find(func(e *triage.Event) bool { return e.ID == name }); e != nil {
			name = e.CVE
		}
		i, away, fine := c.Inv.CVE(name), "", c.SeenBy(name)&^triage.ByWazuh != 0
		if i < 0 { // any of them may have found it since
			if err := s.pausedForAllOnSeveral(c); err != nil {
				return err
			}
			continue
		}
		for p := c.Inv.First[i]; p < c.Inv.First[i+1] && !fine; p++ {
			for _, key := range c.Inv.Servers(&c.Inv.Hosts[c.Inv.On[p]]) {
				if x := servers[key]; x.Paused {
					away = x.Name
				} else {
					fine = true
				}
			}
		}
		if !fine && away != "" {
			return errorf(conflict, "%s cannot be read, and only its hosts have this CVE. Decisions about it are paused until it can be read again.", c.serverName(away))
		}
	}
	return nil
}

// pausedForAllOnSeveral refuses while any server that findings come from has data that is too old.
func (s *Server) pausedForAllOnSeveral(c *call) error {
	servers := s.servers()
	looked := make([]bool, len(c.Inv.Hosts))
	for p, n := range c.Inv.On {
		if looked[n] || c.Inv.Of(p)&triage.ByWazuh == 0 {
			continue
		}
		looked[n] = true
		for _, key := range c.Inv.Servers(&c.Inv.Hosts[n]) {
			if x := servers[key]; x.Paused {
				return errorf(conflict, "%s cannot be read. Decisions about many findings, and about a CVE that no host has, are paused until it can be read again.", c.serverName(x.Name))
			}
		}
	}
	return nil
}

// serverName is what the one who asks is told: which servers there are is not for those who see only the hosts of some teams.
func (c *call) serverName(name string) string {
	if c.user.TeamReader {
		return "A scanner"
	}
	return name
}

// serversWith are the keys of the servers that know a host with a CVE.
func serversWith(inv *triage.Inventory, id string) map[string]bool {
	on := map[string]bool{}
	if i := inv.CVE(id); i >= 0 {
		for _, n := range inv.On[inv.First[i]:inv.First[i+1]] {
			for _, key := range inv.Servers(&inv.Hosts[n]) {
				on[key] = true
			}
		}
	}
	return on
}

// askServers returns what the servers with hosts that have a CVE know about it.
func (s *Server) askServers(ctx context.Context, now *state, id string) (*scan.Detail, error) {
	if !now.Inv.Several() {
		if s.scanner == nil {
			return nil, errNoDetails
		}
		return s.scanner.Detail(ctx, id)
	}
	var out *scan.Detail
	var failed error
	var silent []string // there are more hosts than the answer has
	for _, key := range slices.Sorted(maps.Keys(serversWith(now.Inv, id))) {
		of := s.scanner
		if key != "" {
			l := s.serverLink(key)
			if l == nil || !l.runs() || l.wazuh == nil {
				silent = append(silent, key)
				continue
			}
			of = l.wazuh.Wazuh
		}
		d, err := of.Detail(ctx, id)
		if err != nil {
			failed, silent = err, append(silent, key)
			slog.Warn("A Wazuh server has no details", "cve", id, "server", cmp.Or(key, "the first"), "detail", err.Error())
			continue
		}
		if d.Truncated {
			silent = append(silent, key)
		}
		hosts := make(map[string][]scan.Installed, len(d.Hosts))
		for own, list := range d.Hosts {
			hosts[now.Inv.HostOf(own)] = append(hosts[now.Inv.HostOf(own)], list...)
		}
		if d.Hosts = hosts; out == nil {
			out = d
			continue
		}
		if out.Description == "" {
			out.Description, out.Published, out.Source, out.CVSS = d.Description, d.Published, d.Source, d.CVSS
		}
		for _, link := range d.Links {
			if len(out.Links) < 8 && !slices.Contains(out.Links, link) {
				out.Links = append(out.Links, link)
			}
		}
		out.Evaluating += d.Evaluating
		for host, list := range hosts {
			for _, x := range list {
				if !slices.Contains(out.Hosts[host], x) {
					out.Hosts[host] = append(out.Hosts[host], x)
				}
			}
		}
	}
	if out == nil {
		return nil, cmp.Or(failed, errNoDetails)
	}
	out.Silent, out.Truncated = silent, len(silent) > 0
	return out, nil
}

// packagesOn asks each server that knows a host for the packages behind its findings. With an error, what it returns is
// only what the others said.
func (s *Server) packagesOn(ctx context.Context, now *state, first scan.PackageLister, host string) (map[string][]scan.Installed, error) {
	if !now.Inv.Several() {
		if first == nil {
			return nil, errNoDetails
		}
		return first.PackagesOf(ctx, host)
	}
	out := map[string][]scan.Installed{}
	var failed error
	for _, own := range now.Inv.OwnHosts(host) {
		of := first
		if key := triage.ServerOf(own); key != "" {
			w := s.readerOf(key)
			if w == nil {
				failed = cmp.Or(failed, errNoDetails)
				continue
			}
			of = w
		}
		if of == nil {
			failed = cmp.Or(failed, errNoDetails)
			continue
		}
		got, err := of.PackagesOf(ctx, own)
		if err != nil {
			failed = err
			continue
		}
		for cve, list := range got {
			for _, x := range list {
				if !slices.Contains(out[cve], x) {
					out[cve] = append(out[cve], x)
				}
			}
		}
	}
	return out, failed
}

// readerOf returns the reader of a further server, or nil when that is not read.
func (s *Server) readerOf(key string) *scan.Wazuh {
	if l := s.serverLink(key); l != nil && l.runs() && l.wazuh != nil {
		return l.wazuh.Wazuh
	}
	return nil
}

// behindOn asks each server that knows a host what is behind a finding there. With an error, what it returns is only what
// the others said.
func (s *Server) behindOn(ctx context.Context, now *state, first scan.Witness, cve, host string) (out []scan.Evidence, failed error) {
	if !now.Inv.Several() {
		if first == nil {
			return nil, errNoDetails
		}
		return first.Behind(ctx, cve, host)
	}
	for _, own := range now.Inv.OwnHosts(host) {
		of := first
		if key := triage.ServerOf(own); key != "" {
			w := s.readerOf(key)
			if w == nil {
				failed = cmp.Or(failed, errNoDetails)
				continue
			}
			of = w
		}
		if of == nil {
			failed = cmp.Or(failed, errNoDetails)
			continue
		}
		got, err := of.Behind(ctx, cve, own)
		if err != nil {
			failed = err
			continue
		}
		for _, x := range got {
			if !slices.Contains(out, x) {
				out = append(out, x)
			}
		}
	}
	return out, failed
}

// ofFirst are the hosts whose configuration the API of the first server knows.
func ofFirst(hosts []triage.Host) []triage.Host {
	if !slices.ContainsFunc(hosts, func(h triage.Host) bool { return triage.ServerOf(h.ID) != "" }) {
		return hosts
	}
	return slices.DeleteFunc(slices.Clone(hosts), func(h triage.Host) bool { return triage.ServerOf(h.ID) != "" })
}

// assessFurther looks after the configuration checks of the servers that are connections. Each one is read alone, so that a
// slow one keeps nobody waiting.
func (s *Server) assessFurther(context.Context) {
	now, used := s.now.Load(), map[string]bool{"": true}
	if now == nil {
		return
	}
	for _, l := range s.allLinks() {
		if !isServer(l) || l.config == nil || l.config.Second == nil {
			continue
		}
		key := triage.KeyOf(l.ID)
		used[key] = true
		s.mu.Lock()
		busy := s.assessing[key]
		if s.assessing == nil {
			s.assessing = map[string]bool{}
		}
		s.assessing[key] = true
		s.mu.Unlock()
		if busy {
			continue
		}
		s.background(func() {
			defer func() {
				s.mu.Lock()
				defer s.mu.Unlock()
				delete(s.assessing, key)
			}()
			s.assessLink(l, key, now)
		})
	}
	s.mu.Lock()
	had := slices.Collect(maps.Keys(s.assessedOf))
	s.mu.Unlock()
	s.status.mu.Lock()
	maps.DeleteFunc(s.status.further, func(key, _ string) bool { return !used[key] })
	s.status.mu.Unlock()
	for _, key := range had {
		if !used[key] {
			s.useChecksOf(key, nil)
		}
	}
}

func (s *Server) assessLink(l *link, key string, now *state) {
	var err error
	if l.checks != nil && l.runs() {
		if p := now.Inv.Server(key); p != nil && p.Key != "" {
			hosts := slices.Clone(p.Inv.Hosts)
			for i := range hosts {
				hosts[i].ID = triage.OwnID(hosts[i].ID) // as its API calls them
			}
			err = s.readChecks(l.ctx, key, l.checks, hosts)
		}
	} else if l.config.Waits != nil {
		err = l.config.Waits
	}
	if l.ctx.Err() != nil {
		return
	}
	problem := ""
	if err != nil {
		if problem = checksProblem(err); err == error(l.config.Waits) {
			problem = strings.TrimSuffix(l.config.Waits.Text, ".")
		} else {
			report("Configuration assessment failed", fmt.Errorf("%s: %w", l.Name, err))
		}
	}
	if err := s.loadChecks(l.ctx, key); err != nil && l.ctx.Err() == nil {
		report("Configuration assessment failed", err)
		problem = cmp.Or(problem, checksProblem(err))
	}
	s.status.mu.Lock()
	defer s.status.mu.Unlock()
	if s.status.further == nil {
		s.status.further = map[string]string{}
	}
	s.status.further[key] = problem
}

// furtherChecks tells whether another server than the first one has configuration checks, and what is wrong with them. Only
// administrators are told which server it is.
func (s *Server) furtherChecks(admin bool) (some bool, problem string) {
	all := s.allLinks()
	s.status.mu.Lock()
	defer s.status.mu.Unlock()
	for _, l := range all {
		if !isServer(l) || l.config == nil || l.config.Second == nil {
			continue
		}
		some = true
		if why := s.status.further[triage.KeyOf(l.ID)]; why != "" && problem == "" {
			if problem = forReader(why); admin {
				problem = l.Name + ": " + why
			}
		}
	}
	return some, problem
}

// startChecksAgain has the configuration checks of a server read with the new settings at once. Those of another API are forgotten.
func (s *Server) startChecksAgain(ctx context.Context, l *link, next *connect.Saved) error {
	if !isServer(l) {
		return nil
	}
	key := triage.KeyOf(next.ID)
	if connect.SecondAddress(l.entry, l.saved) == connect.SecondAddress(l.entry, next) {
		return s.db.FreeBlob(ctx, blobOf(checksBlob, key))
	}
	return cmp.Or(s.db.DropBlob(ctx, blobOf(checksPart, key)), s.db.DropBlob(ctx, blobOf(checksBlob, key)))
}

// inWazuh is where a browser finds a host in the dashboard of a server that knows it, or nothing.
func (s *Server) inWazuh(c *call, id string) string {
	for _, own := range c.Inv.OwnHosts(id) {
		key, base := triage.ServerOf(own), ""
		if key == "" {
			base = strings.TrimRight(s.cfg.DashboardURL, "/")
		} else if l := s.serverLink(key); l != nil && l.config != nil {
			base = l.config.Dashboard()
		}
		if base != "" {
			return base + "/app/endpoints-summary#/agents?tab=welcome&agent=" + url.QueryEscape(triage.AgentID(triage.OwnID(own)))
		}
	}
	return ""
}

// shownServer adds to the row of a further server what its part of the inventory has.
func (s *Server) shownServer(c *call, l *link, x *connection) {
	if p := c.Inv.Server(triage.KeyOf(l.ID)); p != nil && p.Key != "" {
		x.Assets, x.Findings, x.Reports = len(p.Inv.Hosts), p.Inv.Count(), 0
		x.sayVersion(p.Inv)
		if c.user.Admin {
			x.sayStatus(p.Inv)
		}
	}
	s.status.mu.Lock()
	why := s.status.further[triage.KeyOf(l.ID)]
	s.status.mu.Unlock()
	if why != "" && c.user.Admin {
		x.Note = strings.TrimSpace(x.Note + " Its configuration checks cannot be read: " + why + ".")
	}
	if t := s.troubleWith(c.ctx(), blobOf(programsBlob, triage.KeyOf(l.ID))); t.shown() {
		if x.NoLists = true; c.user.Admin {
			x.ListsWhy = t.Why
		}
	}
}

// tellReleases tells the readers of this replica which release each server has, as whoever read it last has found.
func (s *Server) tellReleases(inv *triage.Inventory) {
	if w, ok := s.scanner.(*scan.Wazuh); ok {
		if first := inv.Bare().FirstPart(); first != nil {
			w.Knows(first)
		}
	}
	for _, l := range s.allLinks() {
		if p := inv.Server(triage.KeyOf(l.ID)); l.wazuh != nil && p != nil && p.Key != "" {
			l.wazuh.Knows(p.Inv)
		}
	}
}

// mayAdd refuses a further server that cannot be one.
func (s *Server) mayAdd(kind *connect.Kind, next *connect.Saved, entry *connect.Entry) error {
	if kind == nil || !kind.Asked {
		return nil
	}
	values := connect.Shown(entry, next)
	text := func(id string) (out string) { _ = json.Unmarshal(values[id], &out); return strings.TrimSpace(out) }
	most := connect.MostServers
	if s.scanner == nil {
		most++
	} else if strings.EqualFold(text("name"), connect.WazuhID) {
		return errorf(bad, "Name: the first server is called like that. Choose another one")
	}
	address := hostAndPort(text("address"))
	if s.scanner != nil && address == hostAndPort(s.cfg.Indexer.URL) {
		return errorf(bad, "Address of the indexer: this is the first server, which is read already")
	}
	count := 0
	for _, l := range s.allLinks() {
		if !isServer(l) || l.ID == next.ID {
			continue
		}
		if count++; l.config != nil && hostAndPort(l.config.Address) == address {
			return errorf(bad, "Address of the indexer: %s has the same one already", l.Name)
		}
	}
	if count >= most {
		return errorf(conflict, "There are %d Wazuh servers already, which is the limit.", connect.MostServers+1)
	}
	return nil
}

func hostAndPort(address string) string {
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return address
	}
	return strings.ToLower(u.Hostname()) + ":" + cmp.Or(u.Port(), "443")
}

// serversLately says how the servers of an inventory are. The answer is kept for a moment: a list asks for each of its hosts.
// It belongs to this inventory, as another one can have other servers.
func (s *Server) serversLately(inv *triage.Inventory) func() map[string]app.Server {
	type answer struct {
		at time.Time
		by map[string]app.Server
	}
	var last atomic.Pointer[answer]
	return func() map[string]app.Server {
		if a := last.Load(); a != nil && time.Since(a.at) < time.Second {
			return a.by
		}
		a := &answer{time.Now(), s.serversIn(inv)}
		last.Store(a)
		return a.by
	}
}

// waitingOn returns what waits on a host, for each of its servers.
func (s *Server) waitingOn(ctx context.Context, inv *triage.Inventory, host string) ([]triage.Pending, error) {
	if !inv.Several() {
		return s.db.PendingOf(ctx, host)
	}
	all, err := s.db.Pending(ctx)
	return slices.DeleteFunc(all, func(p triage.Pending) bool { return cmp.Or(inv.Shown(&p), p.Host) != host }), err
}
