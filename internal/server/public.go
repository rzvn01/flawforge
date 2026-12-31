package server

import (
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
	"github.com/rzvn01/flawforge/web"
)

// The limits of the public demo. Together they keep the program below 400 MB, whatever visitors do.
const (
	copyIdle  = time.Hour     // without use, then a copy goes away
	copyAge   = 4 * time.Hour // and at the latest then
	copyInUse = 5 * time.Minute
	copyRoom  = 192 << 10 // bytes a copy can add to its database

	mostCopies     = 200
	fairShare      = 3   // copies of one address, and of the network around it, when the demo is full
	mostOfAddress  = 10  // copies
	mostMade       = 10  // copies of one address in a minute
	mostAsked      = 600 // requests of one address in a minute
	mostOpen       = 30  // requests of one address at once
	mostAtOnce     = 8   // answers worked out at once
	mostExports    = 2   // exports worked out at once
	mostTyped      = 64 << 10
	mostMoving     = 64 << 20 // bytes of requests and answers on their way
	mostMovingHere = 8 << 20  // of answers to one address
	mostSent       = 40 << 20 // bytes to one address in a minute: a whole visit takes two or three million
	mostConnection = 2000

	slotWait   = 10 * time.Second
	fleetAge   = 6 * time.Hour // the made-up dates count from the start of the fleet
	copyHeader = "Demo-Copy"
	copyCookie = "__Host-flawforge-demo"
)

const robots = "User-agent: *\nAllow: /$\nAllow: /assets/\nAllow: /fonts/\nDisallow: /\n"

// guest marks a server that visitors of the public demo use: the shared one, or the copy of one visitor.
type guest struct {
	name string // of the copy, for the page; empty for the shared one. It opens nothing.
	over func()
}

// public gives every visitor a server of their own as soon as they change something. All share the fleet, which never
// changes; a copy is only its small database and what follows from it.
type public struct {
	front *Server
	key   [32]byte // new with every start, so older cookies count as none
	fleet atomic.Pointer[fleet]
	// Older fleets that a copy or a request may still use.
	retired []*fleet

	slots, exports chan struct{}

	mu        sync.Mutex
	copies    map[string]*visitor // by the ID in the cookie
	addresses map[string]*address
	moving    int64

	made, pushedOut, refused atomic.Int64
}

// fleet is the made-up data that everybody starts from. Its database cannot be changed.
type fleet struct {
	*Server
	blank  *store.Image // what the database of a copy starts with
	since  time.Time
	copies int // that still read the history of this fleet
}

type visitor struct {
	*Server
	fleet      *fleet
	address    string
	born, used time.Time
	busy       int  // requests that use it now
	gone       bool // closed when the last of them is done
}

// address counts what one client address does.
type address struct {
	minute      time.Time
	asked, made int
	open        int
	moving      int64
	sent        int64 // in this minute
}

func newPublic(ctx context.Context, front *Server) (*public, error) {
	p := &public{front: front, slots: make(chan struct{}, mostAtOnce), exports: make(chan struct{}, mostExports), copies: map[string]*visitor{}, addresses: map[string]*address{}}
	rand.Read(p.key[:])
	if front.cfg.TrustProxy == 0 {
		slog.Warn("TRUST_PROXY is 0: behind a proxy, all visitors count as one address and share its limits")
	}
	return p, p.renew(ctx)
}

// nowhere is the way out of the public demo.
type nowhere struct{}

var errNowhere = errors.New("the public demo makes no connections")

func (nowhere) RoundTrip(*http.Request) (*http.Response, error) { return nil, errNowhere }

// renew makes a new fleet, because its dates count from the day it was made. Copies keep the one they started with.
func (p *public) renew(ctx context.Context) error {
	s, err := prepare(p.front.cfg)
	if err != nil {
		return err
	}
	if err := s.openDemo(ctx); err != nil {
		return err
	}
	defer s.db.Close()
	blank, err := store.Blank(ctx)
	if err == nil {
		s.db, err = s.db.Frozen(ctx)
	}
	if err != nil {
		return &stepError{"Demo data", err}
	}
	s.auth, s.metrics, s.started, s.guest = auth.Visitor(), p.front.metrics, p.front.started, &guest{}
	p.mu.Lock()
	defer p.mu.Unlock()
	if old := p.fleet.Swap(&fleet{Server: s, blank: blank, since: time.Now()}); old != nil {
		old.since = time.Now()
		p.retired = append(p.retired, old)
	}
	return nil
}

// copy makes a server for one visitor. Until the first decision it even shares the figures.
func (f *fleet) copy(over func()) *Server {
	b := f.Server
	s := &Server{cfg: b.cfg, files: b.files, base: b.base, origin: b.origin, version: b.version, started: b.started, client: b.client, roots: b.roots, channels: b.channels, auth: b.auth, metrics: b.metrics,
		db: f.blank.Over(b.db, copyRoom), feeds: b.feeds, groups: b.groups, inventory: b.inventory, assessed: b.assessed, uploaded: b.uploaded, changes: newCache[string, *app.Remediation](5*time.Minute, 10), shownSets: newCache[string, *triage.Pairs](time.Hour, 3), configured: b.configured, reported: b.reported, unpacking: b.unpacking,
		guest: &guest{uuid.New().String(), over}}
	s.quit, s.stop = context.WithCancel(context.Background())
	s.now.Store(b.now.Load())
	s.reports.Store(b.reports.Load())
	s.waiting.Store(b.waiting.Load())
	s.status.readSeconds = b.status.readSeconds
	return s
}

// pass is a request on its way through the public demo.
type pass struct {
	*Server
	r *http.Request
	// computed gives the place of a request that is ready to be sent to the next one: a slow reader keeps nobody waiting.
	computed func()
	leave    func()
}

// clientOf is the address that limits count by.
func clientOf(r *http.Request, proxies int) string {
	return auth.Sender(auth.ClientAddress(r, proxies))
}

// admit counts a request of any kind, also one for a file or for nothing, before anything is done for it. The caller calls
// done in the end. A request that is refused leaves no line in the log, or one address could fill it.
func (p *public) admit(a *answer, r *http.Request) (done func(), err error) {
	from := clientOf(r, p.front.cfg.TrustProxy)
	if err := p.count(from); err != nil {
		p.front.metrics.limited.Add(1)
		a.quiet = true
		a.Header().Set("Connection", "close")
		return nil, err
	}
	a.reserve = func(size int) func() { return p.reserve(from, int64(size)) }
	return func() { p.done(from) }, nil
}

// enter checks the other limits and finds the server that answers: the copy of the visitor, or the shared one. The caller
// calls leave in the end, also after an error.
func (p *public) enter(w http.ResponseWriter, r *http.Request, e *entry) (v *pass, err error) {
	v = &pass{r: r}
	var undo []func()
	v.leave = func() {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		undo = nil
	}
	later := func(f func()) { undo = append(undo, sync.OnceFunc(f)) }
	w.Header().Set("Vary", "Cookie")

	from := clientOf(r, p.front.cfg.TrustProxy)
	change := isChange(r)
	if e.off != "" { // before a copy is made
		return v, errorf(denied, "%s", e.off)
	}
	if change {
		body, read, err := p.body(r, from, e)
		if err != nil {
			return v, err
		}
		later(read)
		v.r = r.WithContext(r.Context())
		v.r.Body = io.NopCloser(bytes.NewReader(body))
	}

	if e.export {
		if err := p.wait(r.Context(), p.exports); err != nil {
			return v, err
		}
		later(func() { <-p.exports })
	}
	if err := p.wait(r.Context(), p.slots); err != nil {
		return v, err
	}
	later(func() { <-p.slots })
	places := undo[len(undo)-1:]
	if e.export {
		places = undo[len(undo)-2:]
	}
	v.computed = func() {
		for _, free := range places {
			free()
		}
	}

	id := p.known(r)
	if id == "" && (change || e.page && e.who != anybody) {
		// Everybody gets an ID with the page, which costs nothing here, so two tabs have the same one before either
		// changes something.
		id = p.newID(w)
	}
	own := change && !e.shared && !e.nothing
	mine, err := p.find(r, id, from, own)
	if err != nil {
		return v, err
	}
	if mine == nil {
		v.Server = p.fleet.Load().Server
		return v, nil
	}
	v.Server = mine.Server
	if own {
		w.Header().Set(copyHeader, mine.guest.name) // the page may not have known that there is one
	}
	// The page asks these by itself while it is open.
	later(func() { p.release(mine, change || !e.bySelf) })
	return v, nil
}

// around is the larger network of an address, or nothing. One person with IPv6 often has 256 networks and can have a
// whole /48, which is 65,536 of them. So that one has limits too, a few times those of a single one.
func around(from string) string {
	net, err := netip.ParsePrefix(from)
	if err != nil {
		return ""
	}
	net, _ = net.Addr().Prefix(48)
	return net.String()
}

const timesAround = 3

// counted returns what limits apply to an address, each with how often its numbers are allowed. The caller holds the
// lock.
func (p *public) counted(from string) map[*address]int64 {
	now, out := time.Now(), map[*address]int64{}
	for name, times := range map[string]int64{from: 1, around(from): timesAround} {
		if name == "" {
			continue
		}
		a := p.addresses[name]
		if a == nil {
			a = &address{minute: now}
			p.addresses[name] = a
		}
		if now.Sub(a.minute) > time.Minute {
			a.minute, a.asked, a.made, a.sent = now, 0, 0, 0
		}
		out[a] = times
	}
	return out
}

// count adds a request to its address.
func (p *public) count(from string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	limits, over := p.counted(from), false
	for a, times := range limits {
		a.asked++
		over = over || int64(a.asked) > mostAsked*times || int64(a.open) >= mostOpen*times
	}
	if over {
		return errorf(http.StatusTooManyRequests, "Too many requests from your address. Wait a minute and try again.")
	}
	for a := range limits {
		a.open++
	}
	return nil
}

func (p *public) done(from string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for a := range p.counted(from) {
		a.open--
	}
}

// reserve counts bytes on their way to or from an address, until done is called. It returns nil when there are too many.
func (p *public) reserve(from string, size int64) (done func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	limits := p.counted(from)
	for a, times := range limits {
		if p.moving+size > mostMoving || a.moving+size > mostMovingHere*times || a.sent+size > mostSent*times {
			return nil
		}
	}
	p.moving += size
	for a := range limits {
		a.moving += size
		a.sent += size
	}
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.moving -= size
		for a := range limits {
			a.moving -= size
		}
	}
}

// body reads what a page sends, before the request takes the place of another one.
func (p *public) body(r *http.Request, from string, e *entry) (body []byte, done func(), err error) {
	if err := p.front.ours(r, e); err != nil {
		return nil, nil, err
	}
	size := r.ContentLength
	if size < 0 {
		size = mostTyped
	}
	large := errorf(tooLarge, "This is more than the demo takes at once.")
	if size > mostTyped {
		return nil, nil, large
	}
	if done = p.reserve(from, size); done == nil {
		return nil, nil, errBusy
	}
	body, err = io.ReadAll(io.LimitReader(r.Body, mostTyped+1))
	switch {
	case err != nil:
		err = errorf(bad, "The request was not complete")
	case len(body) > mostTyped:
		err = large
	}
	if err != nil {
		done()
	}
	return body, done, err
}

const busy = "The demo is busy. Try again in a moment."

var errBusy = errorf(http.StatusServiceUnavailable, busy)

func (p *public) wait(ctx context.Context, places chan struct{}) error {
	select {
	case places <- struct{}{}:
		return nil
	default:
	}
	timer := time.NewTimer(slotWait)
	defer timer.Stop()
	select {
	case places <- struct{}{}:
		return nil
	case <-timer.C:
		p.refused.Add(1)
		return errBusy
	case <-ctx.Done():
		return errBusy
	}
}

var text64 = base64.RawURLEncoding

func (p *public) sign(id string) string {
	h := hmac.New(sha256.New, p.key[:])
	h.Write([]byte(id))
	return text64.EncodeToString(h.Sum(nil))
}

// known returns the ID in the cookie when this server made it, or nothing.
func (p *public) known(r *http.Request) string {
	c, err := r.Cookie(copyCookie)
	if err != nil {
		return ""
	}
	id, signature, _ := strings.Cut(c.Value, ".")
	if id == "" || !hmac.Equal([]byte(signature), []byte(p.sign(id))) {
		return ""
	}
	return id
}

func (p *public) newID(w http.ResponseWriter) string {
	var b [32]byte
	rand.Read(b[:])
	id := text64.EncodeToString(b[:])
	http.SetCookie(w, &http.Cookie{Name: copyCookie, Value: id + "." + p.sign(id), Path: "/", MaxAge: 24 * 60 * 60, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	return id
}

// find returns the copy of a visitor, or nil. When one is needed and there is none, it makes one.
func (p *public) find(r *http.Request, id, from string, needed bool) (*visitor, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.copies[id]
	if v != nil && v.ended(time.Now()) {
		p.drop(id, v)
		v = nil
	}
	// The page says which copy it shows. When that one is gone, what somebody entered belongs to data that is not there
	// any more.
	if shown := r.Header.Get(copyHeader); shown != "" && isChange(r) && (v == nil || v.guest.name != shown) {
		return nil, errorf(http.StatusGone, "Your copy of the demo is gone, so everything is as at the start. A copy ends after an hour without use, with Reset demo, and when the demo is restarted.")
	}
	if v == nil && needed {
		var err error
		if v, err = p.create(id, from); err != nil {
			p.refused.Add(1)
			return nil, err
		}
	}
	if v != nil {
		v.busy++
	}
	return v, nil
}

func (v *visitor) ended(now time.Time) bool {
	return now.Sub(v.used) > copyIdle || now.Sub(v.born) > copyAge
}

// create makes a copy, if need be in place of one that nobody uses. The caller holds the lock.
func (p *public) create(id, from string) (*visitor, error) {
	now, over := time.Now(), false
	for a, times := range p.counted(from) {
		a.made++
		over = over || int64(a.made) > mostMade*times
	}
	if over {
		return nil, errorf(http.StatusTooManyRequests, "Too many new copies of the demo from your address. Wait a minute and try again.")
	}
	if !p.makeRoom(now, from) {
		return nil, errorf(http.StatusServiceUnavailable, "The demo is full at the moment: many people are trying it. You can go on looking around. Try your change again in a few minutes.")
	}
	v := &visitor{fleet: p.fleet.Load(), address: from, born: now, used: now}
	v.fleet.copies++
	v.Server = v.fleet.copy(func() { p.startOver(id, v) })
	p.copies[id] = v
	p.made.Add(1)
	return v, nil
}

// makeRoom sees to it that there is a place for one more copy.
func (p *public) makeRoom(now time.Time, from string) bool {
	group := func(address string) string { return cmp.Or(around(address), address) }
	own, sizes, largest := 0, map[string]int{}, ""
	for _, v := range p.copies {
		if v.address == from {
			own++
		}
		sizes[group(v.address)]++
	}
	mine := group(from)
	for name, n := range sizes {
		if n > sizes[largest] {
			largest = name
		}
	}
	of := func(name string) func(*visitor) bool {
		return func(v *visitor) bool { return group(v.address) == name }
	}
	switch full := len(p.copies) >= mostCopies; {
	// One address pushes out its own copies first, but not those that somebody uses: that can be another person behind it.
	case own >= mostOfAddress:
		return p.pushOut(now, copyInUse, func(v *visitor) bool { return v.address == from })
	case sizes[mine] >= mostOfAddress*timesAround || full && sizes[mine] >= fairShare:
		return p.pushOut(now, copyInUse, of(mine))
	case !full:
		return true
	case p.pushOut(now, copyInUse, func(*visitor) bool { return true }):
		return true
	}
	// Nobody can keep the others out with many copies.
	return sizes[largest] > fairShare && p.pushOut(now, 0, of(largest))
}

// pushOut drops the copy that nobody used for the longest time, at least for a while.
func (p *public) pushOut(now time.Time, idle time.Duration, which func(*visitor) bool) bool {
	oldest := ""
	for id, v := range p.copies {
		if which(v) && v.busy == 0 && now.Sub(v.used) >= idle && (oldest == "" || v.used.Before(p.copies[oldest].used)) {
			oldest = id
		}
	}
	if oldest == "" {
		return false
	}
	p.drop(oldest, p.copies[oldest])
	p.pushedOut.Add(1)
	return true
}

// drop forgets a copy. It is closed when nobody uses it any more. The caller holds the lock.
func (p *public) drop(id string, v *visitor) {
	delete(p.copies, id)
	if v.gone = true; v.busy == 0 {
		v.close()
	}
}

func (p *public) startOver(id string, v *visitor) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.copies[id] == v {
		p.drop(id, v)
	}
}

func (p *public) release(v *visitor, used bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v.busy--; used {
		v.used = time.Now()
	}
	if v.gone && v.busy == 0 {
		v.close()
	}
}

func (v *visitor) close() {
	v.Server.Close()
	v.fleet.copies--
}

// sweep drops what is over, and makes a new fleet when the old one has aged.
func (p *public) sweep(ctx context.Context) {
	now := time.Now()
	p.mu.Lock()
	for id, v := range p.copies {
		if v.ended(now) && v.busy == 0 {
			p.drop(id, v)
		}
	}
	for from, a := range p.addresses {
		if a.open == 0 && now.Sub(a.minute) > time.Minute {
			delete(p.addresses, from)
		}
	}
	p.retired = slices.DeleteFunc(p.retired, func(f *fleet) bool {
		// Since is when it was replaced: requests without a copy that began before are done after some minutes.
		if f.copies > 0 || now.Sub(f.since) < 5*time.Minute {
			return false
		}
		f.Server.Close()
		return true
	})
	p.mu.Unlock()
	if f := p.fleet.Load(); now.Sub(f.since) > fleetAge || f.since.UTC().Format(time.DateOnly) != today() {
		report("Making new demo data failed", p.renew(ctx))
	}
}

func (p *public) size() (copies int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.copies)
}

func (p *public) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, v := range p.copies {
		p.drop(id, v)
	}
	for _, f := range append(p.retired, p.fleet.Load()) {
		f.Server.Close()
	}
}

// startOver throws the copy of a visitor away.
func (s *Server) startOver(c *call) (any, error) {
	if s.guest == nil {
		return missingRoute.does(s, c)
	}
	if s.guest.over != nil {
		s.guest.over()
	}
	return nil, nil
}

// demoState is what the page of the public demo needs to know, nil anywhere else.
type demoState struct {
	Copy *string `json:"copy" about:"The name of the own copy, or null until something is changed."`
}

func (s *Server) demoState() *demoState {
	if s.guest == nil {
		return nil
	}
	return &demoState{optional(s.guest.name)}
}

// publicFiles adds what only search engines look for.
func publicFiles(files map[string]web.File) map[string]web.File {
	files["/robots.txt"] = web.File{Type: "text/plain; charset=utf-8", Data: []byte(robots)}
	return files
}

// crowd limits the open connections of the public demo.
type crowd struct {
	net.Listener
	places chan struct{}
}

func (c *crowd) Accept() (net.Conn, error) {
	c.places <- struct{}{}
	conn, err := c.Listener.Accept()
	if err != nil {
		<-c.places
		return nil, err
	}
	// What the system takes over from an answer counts for the memory of the container, but for no limit here. So it takes
	// little, and an answer that nobody reads stays with the request, which has limits.
	if tcp, ok := conn.(*net.TCPConn); ok {
		_ = tcp.SetWriteBuffer(64 << 10)
	}
	return &counted{conn, sync.OnceFunc(func() { <-c.places })}, nil
}

type counted struct {
	net.Conn
	done func()
}

func (c *counted) Close() error {
	defer c.done()
	return c.Conn.Close()
}
