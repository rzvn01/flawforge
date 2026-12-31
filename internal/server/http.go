package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"path"
	"reflect"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
)

const (
	bad        = http.StatusBadRequest
	denied     = http.StatusForbidden
	missing    = http.StatusNotFound
	conflict   = http.StatusConflict
	tooLarge   = http.StatusRequestEntityTooLarge
	badGateway = http.StatusBadGateway

	mostInput  = 512_000     // bytes of a JSON body
	mostUpload = 32_000_000  // bytes of a file
	mostRead   = 128_000_000 // bytes read of a file that is too large, so that the sender still gets the answer

	changesAMinute = 30
	reportsAMinute = 300 // of one token: every build of a pipeline can hand one in
)

// object is a JSON object that only one answer needs.
type object = map[string]any

// call is one request of a signed-in person.
type call struct {
	*state
	r    *http.Request
	q    url.Values
	user *auth.User
	who  *app.User // the same person for package app
	in   any       // the body, in the type that the route takes
	id   string    // of the request, for the log

	whole *state // of somebody who sees a part: what it was made from, see onOwnHosts
}

func (c *call) ctx() context.Context { return c.r.Context() }

// everybody is the state of all hosts, also when the person sees a part of them. Nothing of it may be shown as it is.
func (c *call) everybody() *state {
	if c.whole != nil {
		return c.whole
	}
	return c.state
}

// at is a part of the path that stands for something, such as the ID of a host.
func (c *call) at(name string) string { return c.r.PathValue(name) }

// route answers a call with a value for JSON or with a file.
type route func(*Server, *call) (any, error)

// file is an answer that is not JSON. With a name the browser saves it.
type file struct {
	kind, name, cache string
	data              []byte
}

// answer is a response that remembers its status.
type answer struct {
	http.ResponseWriter
	status int
	ready  func() // called when everything is worked out, before it is sent
	// reserve limits the answers on their way. It returns nil when there are too many bytes.
	reserve func(size int) (sent func())
	quiet   bool   // not for the log
	page    bool   // a person sees it as it is, without our script
	group   string // of the request, for the metrics
	actor   string // the API token that asks, for the log; which person opens what is not noted
}

func (a *answer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
	a.ResponseWriter.WriteHeader(status)
}

func (a *answer) Write(data []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	return a.ResponseWriter.Write(data)
}

func (a *answer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *answer) json(value any, status int) {
	data, err := encoded(value)
	if err != nil {
		slog.Error("Request failed", failure(err)...)
		a.send(problemFile(http.StatusInternalServerError, notDone), http.StatusInternalServerError)
		return
	}
	a.send(file{kind: "application/json", data: data}, status)
}

func encoded(value any) ([]byte, error) { return jsonv2.Marshal(value, inWords) }

const notDone = "Request could not be completed"

// problemFile is the answer that says what went wrong.
func problemFile(status int, text string) file {
	data, _ := encoded(problemOf(status, text))
	return file{kind: "application/problem+json", data: data}
}

func (a *answer) send(f file, status int) {
	if a.ready != nil {
		a.ready()
	}
	if a.reserve != nil {
		if sent := a.reserve(len(f.data)); sent != nil {
			defer sent()
		} else {
			f, status = problemFile(http.StatusServiceUnavailable, busy), http.StatusServiceUnavailable
		}
	}
	h := a.Header()
	if status == http.StatusServiceUnavailable {
		h.Set("Retry-After", "30") // for a script: it passes by itself
	}
	h.Set("Content-Type", f.kind)
	h.Set("Content-Length", strconv.Itoa(len(f.data)))
	if f.cache != "" {
		h.Set("Cache-Control", f.cache)
	}
	if f.name != "" {
		h.Set("Content-Disposition", `attachment; filename="`+f.name+`"`)
	}
	a.WriteHeader(status)
	if len(f.data) < largeExport {
		a.Write(f.data) // the client may be gone; there is nobody left to tell
		return
	}
	// A large file is broken off when its reader takes nothing for a while: it holds much memory, and a place.
	until := http.NewResponseController(a.ResponseWriter)
	for last := time.Now().Add(mostSending); len(f.data) > 0; {
		next := time.Now().Add(largeStands)
		if last.Before(next) {
			next = last
		}
		until.SetWriteDeadline(next)
		n, err := a.Write(f.data[:min(len(f.data), 64<<10)])
		if err != nil {
			return
		}
		f.data = f.data[n:]
	}
}

// fail answers with an error. Only errors made for people are shown to them.
func (a *answer) fail(r *http.Request, id string, err error) {
	if a.status != 0 {
		panic(http.ErrAbortHandler) // half an answer is on its way: break it off
	}
	status, text, wait := http.StatusInternalServerError, notDone, time.Minute // most is counted by the minute
	if e, ok := errors.AsType[*app.Error](err); ok {
		status, text, wait = e.Status, e.Text, cmp.Or(e.After, wait)
	} else if e, ok := errors.AsType[*auth.Error](err); ok {
		status, text = e.Status, e.Text
	} else if e, ok := errors.AsType[*store.Error](err); ok {
		status, text = e.Status, e.Text
	} else if store.Full(err) {
		status, text = http.StatusInsufficientStorage, "Your copy of the demo is full. Use Reset demo at the top to go on."
	} else if r.Context().Err() == nil {
		if store.Away(err) {
			status, text = http.StatusServiceUnavailable, "The database cannot be reached right now. Try again in a minute."
			if isChange(r) && errors.Is(err, store.ErrSilent) {
				text = "The database did not answer, so it is not known whether this was saved. Reload in a minute and look before you try again."
			}
		}
		slog.Error("Request failed", append([]any{"reqId", id}, failure(err)...)...)
	}
	switch status {
	case http.StatusTooManyRequests:
		a.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
	case http.StatusUnauthorized:
		a.Header().Set("WWW-Authenticate", "Bearer")
	}
	if a.page && status >= 500 {
		a.send(file{kind: "text/html", data: fmt.Appendf(nil, awayPage, html.EscapeString(text))}, status)
		return
	}
	a.send(problemFile(status, text), status)
}

//go:embed away.html
var awayPage string

var requestID = regexp.MustCompile(`^[\w.-]{1,64}$`)

const contentPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'"

// ServeHTTP is around every request: it sets the headers, keeps strangers out, and writes the log.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	began, a := time.Now(), &answer{ResponseWriter: w, group: "other"}
	at, _, _ := strings.Cut(r.RequestURI, "?")
	id := r.Header.Get("X-Request-ID")
	if !requestID.MatchString(id) || s.public != nil {
		id = uuid.New().String()
	}
	defer func() {
		if p := recover(); p != nil {
			if p == http.ErrAbortHandler {
				panic(p)
			}
			slog.Error("Request failed", "reqId", id, "error", "panic", "detail", fmt.Sprint(p), "stack", string(debug.Stack()))
			a.fail(r, id, errorf(http.StatusInternalServerError, notDone))
		}
		s.finished(r, at, id, a, time.Since(began))
	}()
	h := w.Header()
	h.Set("X-Request-ID", id)
	h.Set("Cache-Control", "no-store")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", s.policy)
	h.Set("X-Content-Type-Options", "nosniff")
	// Our own form posts carry the real Origin; other sites still get no referrer.
	h.Set("Referrer-Policy", "same-origin")
	if s.public != nil && r.RequestURI != "/" {
		h.Set("X-Robots-Tag", "noindex")
	}
	if s.cfg.Live || s.public != nil {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	if s.draining.Load() {
		h.Set("Connection", "close") // the client comes back to another replica
	}

	if s.public != nil && !s.probe(r) {
		done, err := s.public.admit(a, r)
		if err != nil {
			a.fail(r, id, err)
			return
		}
		defer done()
	}

	_, host, _ := strings.Cut(s.origin, "://")
	switch {
	case r.RequestURI == "/health":
		a.json(object{"alive": true}, http.StatusOK)
	case r.RequestURI == "/ready":
		s.ready(a, r)
	case s.draining.Load():
		a.fail(r, id, errorf(http.StatusServiceUnavailable, "Shutting down"))
	case r.Host != host || !strings.HasPrefix(at, "/") || strings.HasPrefix(at, "//"):
		a.fail(r, id, errorf(denied, "Invalid host"))
	case at != "/" && path.Clean(r.URL.EscapedPath()) != r.URL.EscapedPath():
		// The router would answer these in its own way. IDs can have anything in them once they are decoded.
		s.dispatch(nil)(a, withID(r, id))
	default:
		s.mux.ServeHTTP(a, withID(r, id))
	}
}

// probe tells whether the platform asks how the program is, which no limit may refuse. In the public demo everybody can ask
// that: what came through the proxy is from a visitor.
func (s *Server) probe(r *http.Request) bool {
	return (r.RequestURI == "/health" || r.RequestURI == "/ready") && (s.public == nil || len(r.Header.Values("X-Forwarded-For")) == 0)
}

type idKey struct{}

func withID(r *http.Request, id string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), idKey{}, id))
}

func (s *Server) ready(a *answer, r *http.Request) {
	on := s.shown()
	// Visitors of the public demo share one connection to a database in memory, so nobody waits for it here. In the other
	// demo, hanging up must not cost the database, which is a connection.
	if on.now.Load() == nil || on.lacking() || s.draining.Load() || s.public == nil && on.db.Ping(context.WithoutCancel(r.Context())) != nil {
		a.json(object{"ready": false}, http.StatusServiceUnavailable)
		return
	}
	a.json(object{"ready": true, "stale": on.stale.Load(), "withoutWazuh": on.missing()}, http.StatusOK)
}

// finished counts a request and, in live mode, writes it to the log.
func (s *Server) finished(r *http.Request, at, id string, a *answer, took time.Duration) {
	status := a.status
	if s.probe(r) || status == 0 {
		return
	}
	// Fixed labels only, so that unknown paths cannot grow the metrics without limit.
	group := a.group
	s.metrics.request(group, status)
	if s.public != nil {
		at = group // a path is something a visitor can type
	}
	if (s.cfg.Live || s.public != nil) && group != "static" && !a.quiet {
		level := slog.LevelInfo
		if status >= 500 {
			level = slog.LevelError
		}
		details := []any{"reqId", id, "method", short(r.Method), "path", short(at), "status", status, "ms", took.Milliseconds()}
		if a.actor != "" {
			details = append(details, "actor", a.actor)
		}
		slog.Log(context.WithoutCancel(r.Context()), level, "request", details...)
	}
}

// short cuts what a stranger can make as long as they like, for the log.
func short(text string) string {
	const most = 200
	if len(text) <= most {
		return text
	}
	return strings.ToValidUTF8(text[:most], "") + "..."
}

// shown is the server with the data that everybody sees first.
func (s *Server) shown() *Server {
	if s.public != nil {
		return s.public.fleet.Load().Server
	}
	return s
}

// note logs what somebody did. The public demo leaves out what a visitor typed.
func (s *Server) note(c *call, msg string, details ...any) {
	if s.guest != nil {
		details = nil
	}
	slog.Info(msg, append([]any{"reqId", c.id, "actor", c.user.Actor}, details...)...)
}

//go:embed notfound.html
var notFoundPage []byte

// What happens at an address that is not in the table. None of it does anything.
var (
	missingRoute  = &entry{does: func(*Server, *call) (any, error) { return nil, errorf(missing, "Missing route") }, nothing: true}
	missingMethod = &entry{does: func(*Server, *call) (any, error) {
		return nil, errorf(http.StatusMethodNotAllowed, "This address does not know this method. Allow names those it knows.")
	}, nothing: true}
	missingPage = &entry{does: notThere, who: anybody, page: true, nothing: true}
)

// notThere is the page for a wrong address. A slash at the end is only in the way.
func notThere(s *Server, c *call) (any, error) {
	if to := strings.TrimRight(c.r.URL.EscapedPath(), "/"); isPage(to) && !strings.HasPrefix(to, "//") {
		if c.r.URL.RawQuery != "" {
			to += "?" + c.r.URL.RawQuery
		}
		return elsewhere(to), nil
	}
	return notFound(s.dress(c.ctx(), notFoundPage, "")), nil
}

func showPage(s *Server, c *call) (any, error) {
	f := s.files["/"]
	// With anything less, the browser keeps the page with all that is on it, and Back shows it after signing out.
	return file{kind: f.Type, cache: "no-store", data: s.dress(c.ctx(), f.Data, c.user.Actor)}, nil
}

var ownScript = regexp.MustCompile(`(?s)<script>(.*?)</script>`)

// pagePolicy allows the script that is part of the page, and no other one that is not a file of ours.
func pagePolicy(page []byte) string {
	script := ownScript.FindSubmatch(page)
	if script == nil {
		return contentPolicy
	}
	sum := sha256.Sum256(script[1])
	return contentPolicy + "; script-src 'self' 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

// isPage tells whether a path is one of the pages.
func isPage(at string) bool {
	parts := strings.Split(at, "/")
	return at == "/" || slices.ContainsFunc(pages, func(page string) bool {
		return slices.EqualFunc(strings.Split(page, "/"), parts, func(want, part string) bool { return want == part || strings.HasPrefix(want, "{") && part != "" })
	})
}

func (s *Server) newMux() *http.ServeMux {
	mux := http.NewServeMux()
	for path, methods := range api {
		mux.HandleFunc(path, s.dispatch(methods))
	}
	mux.HandleFunc("/", s.dispatch(nil))
	mux.HandleFunc("GET "+logoPath, s.serveLogo)
	for at, f := range s.files {
		if at == "/" {
			continue // see showPage
		}
		answer := file{kind: f.Type, cache: "no-cache", data: f.Data}
		if strings.HasPrefix(at, "/assets/") {
			answer.cache = "public, max-age=31536000, immutable" // the name changes with the content
		}
		// Style, scripts and fonts hold no data, and the sign-in page needs them before anybody is signed in.
		mux.HandleFunc("GET "+at, func(w http.ResponseWriter, r *http.Request) {
			a := asAnswer(w)
			a.group = "static"
			a.send(answer, http.StatusOK)
		})
	}
	return mux
}

// ownFiles are the scripts and styles that another version does not have.
func (s *Server) ownFiles() map[string][]byte {
	out := map[string][]byte{}
	for at, f := range s.files {
		if sharedFile.MatchString(at) {
			out[at] = f.Data
		}
	}
	return out
}

var sharedFile = regexp.MustCompile(`^/assets/[\w-]{1,80}\.(js|css)$`)

// fileOfAnother gives a script or a style of another version that runs, or ran, on this database. Anybody can ask, so few
// do at once.
func (s *Server) fileOfAnother(a *answer, r *http.Request) bool {
	at := r.URL.Path
	if !s.cfg.Live || s.db == nil || isChange(r) || !sharedFile.MatchString(at) || !s.fileReaders.enter(r.Context(), "file "+at, time.Second) {
		return false
	}
	defer s.fileReaders.leave("file " + at)
	data, err := s.db.File(store.Impatient(r.Context()), at)
	if err != nil {
		report("A file of another version cannot be read", err)
	}
	if data == nil {
		return false
	}
	kind := "text/javascript"
	if strings.HasSuffix(at, ".css") {
		kind = "text/css"
	}
	a.group = "static"
	a.send(file{kind: kind, cache: "public, max-age=31536000, immutable", data: data}, http.StatusOK)
	return true
}

func asAnswer(w http.ResponseWriter) *answer { return w.(*answer) }

// dispatch finds the line of the table for a method. HEAD is GET without the content.
func (s *Server) dispatch(methods map[string]*entry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, method := asAnswer(w), r.Method
		if method == http.MethodHead {
			method = http.MethodGet
		}
		e := methods[method]
		switch {
		case e != nil:
			if a.group = e.path(); e.page {
				a.group = "static"
			}
		case methods == nil && s.fileOfAnother(a, r):
			return
		case methods != nil:
			a.Header().Set("Allow", allowed(methods))
			e = missingMethod
		case method == http.MethodGet && r.URL.Path != "/api" && !strings.HasPrefix(r.URL.Path, "/api/"):
			e = missingPage
		default:
			e = missingRoute
		}
		s.handle(a, r, e)
	}
}

// largeExport is the size from which a file keeps a place until the reader has it. There is one such place: others can
// make and get smaller files meanwhile.
const largeExport = 16 << 20

// largeStands is how long the reader of a large file may take nothing, and largeWaits how long a second one waits.
var largeStands, largeWaits = 30 * time.Second, 30 * time.Second

var errOtherExports = errorf(http.StatusServiceUnavailable, "Other exports are being written. Try again in a minute.")

// makeExport waits for the turn to make a file: with 300,000 rows, its table takes some hundred MB for a moment. It returns
// what ends the turn, or nil when the others take too long.
func (s *Server) makeExport(c *call) (end func()) {
	select {
	case s.making <- struct{}{}:
		return sync.OnceFunc(func() { <-s.making })
	case <-time.After(reportWait):
	case <-c.ctx().Done():
	}
	return nil
}

// handle finds out who asks, checks whether that person may, and answers.
func (s *Server) handle(a *answer, r *http.Request, e *entry) {
	id := r.Context().Value(idKey{}).(string)
	if s.public != nil {
		v, err := s.public.enter(a, r, e)
		defer v.leave()
		if err != nil {
			a.fail(r, id, err)
			return
		}
		s, r, a.ready = v.Server, v.r, v.computed
	}
	if isChange(r) || s.guest != nil {
		// A change is made to the end, also when the browser hangs up. So is any question to a database in memory,
		// which ends with its connection.
		r = r.WithContext(context.WithoutCancel(r.Context()))
	}
	if !e.export && !e.upload { // these can take long, and what they ask is large
		r = r.WithContext(store.Impatient(r.Context()))
	}
	a.page = e.page
	c := &call{r: r, q: r.URL.Query(), id: id}
	var value any
	var err error
	if e.who != anybody {
		c.user, err = s.auth.Authenticate(a, r, auth.Ask{Page: e.page, Data: !e.page && !isChange(r), Reports: e.scripts, Decides: e.decides, Calendar: e.calendar})
		if a.actor = auth.TokenOf(err); c.user != nil && c.user.Script() {
			a.actor = c.user.Actor
		}
		if err == nil && c.user == nil {
			return // the sign-in has answered
		}
		if err == nil && s.cfg.Live && !c.user.Script() {
			// A tab can still be of somebody who was signed in before in this browser.
			mark := accountMark(c.user.Actor)
			a.Header().Set(accountHeader, mark)
			if shown := r.Header.Get(accountHeader); shown != "" && shown != mark && isChange(r) {
				err = errorf(conflict, "Another person is signed in in this browser now, so nothing was changed. Reload the page.")
			}
		}
		if err == nil {
			err = s.admit(c, e)
		}
		if err == nil && !e.page && !e.nothing {
			err = s.receive(c, e)
		}
	}
	if err == nil && e.export && s.cfg.Live {
		// A file is in memory until its reader has it. Each person has one at a time, so a slow one waits alone.
		if s.readers.enter(c.ctx(), c.user.Actor, reportWait) {
			defer s.readers.leave(c.user.Actor)
		} else {
			err = errOtherExports
		}
	}
	endTurn := func() {}
	if err == nil && e.export && s.cfg.Live {
		if endTurn = s.makeExport(c); endTurn == nil {
			endTurn, err = func() {}, errOtherExports
		}
	}
	defer func() { endTurn() }()
	if err == nil {
		value, err = e.does(s, c)
	}
	if f, ok := value.(file); ok && err == nil && e.export && s.cfg.Live && len(f.data) >= largeExport {
		// It waits with its turn, so that there are never more than two large files in memory.
		select {
		case s.sending <- struct{}{}:
			defer func() { <-s.sending }()
		case <-time.After(largeWaits):
			value, err = nil, errOtherExports
		case <-c.ctx().Done():
			value, err = nil, errOtherExports
		}
	}
	endTurn()
	if err != nil {
		a.fail(r, id, err)
		return
	}
	switch v := value.(type) {
	case nil:
		a.WriteHeader(http.StatusNoContent)
	case file:
		a.send(v, http.StatusOK)
	case stream:
		a.stream(r, id, v)
	case notFound:
		a.send(file{kind: "text/html", data: v}, missing)
	case elsewhere:
		a.Header().Set("Location", string(v))
		a.WriteHeader(http.StatusFound)
	case made:
		if v.at != "" {
			a.Header().Set("Location", v.at)
		}
		a.json(v.value, http.StatusCreated)
	case accepted:
		a.json(v.value, http.StatusAccepted)
	default:
		a.json(value, http.StatusOK)
	}
}

// accountHeader names the account of an answer, and in a change the one that the page belongs to.
const accountHeader = "Account"

func accountMark(actor string) string {
	sum := sha256.Sum256([]byte("account\n" + actor))
	return hex.EncodeToString(sum[:8])
}

type (
	notFound  []byte // a page
	elsewhere string // where it is instead
	accepted  struct{ value any }
)

// isChange tells whether a request could change something.
func isChange(r *http.Request) bool { return r.Method != http.MethodGet && r.Method != http.MethodHead }

// admit completes a call with the current state and refuses what the person may not do. The rest of the program relies
// on it: what is not in the line of the table is not asked again.
func (s *Server) admit(c *call, e *entry) error {
	data := !e.page
	if c.user.TeamReader && data && !e.nothing && !e.team.opens(c.user) {
		return errorf(denied, notForTeamReaders)
	}
	if s.now.Load() == nil && data {
		return errorf(http.StatusServiceUnavailable, starting)
	}
	if s.cfg.Live && data {
		if err := s.db.Sync(c.ctx()); err != nil {
			return err
		}
	}
	if e.page && c.user.TeamReader {
		s.identify(c) // a page is the same for everybody, and has no data
	} else if err := s.stateFor(c); err != nil {
		return err
	}
	if c.user.MustChange && data && !e.early {
		return errorf(denied, "Choose a new password first")
	}
	if !c.user.Reports || !e.scripts {
		switch {
		case e.who == analysts && !c.user.Edit && !(c.user.Decides && e.decides) && !(c.user.TeamDecides && e.team == onOwn):
			return errorf(denied, "Analyst role required")
		case e.who > analysts && !c.user.Admin, e.who == accountAdmins && !s.signInWays().Local:
			return errorf(denied, "Administrator role required")
		}
	}
	if !isChange(c.r) || e.nothing {
		return nil
	}
	// A script with a token sends no cookie, so no other page can make somebody send its request.
	if !c.user.Script() {
		if err := s.ours(c.r, e); err != nil {
			return err
		}
	}
	// A preview changes nothing, and neither do visitors of the public demo without a copy.
	shared, most := s.guest != nil && s.guest.name == "", changesAMinute
	if c.user.Reports {
		most = reportsAMinute
	}
	who := c.user.Actor
	if s.guest != nil {
		who = "" // one visitor, in whatever role
	}
	if !e.free && !shared && s.limits.over(who, most, time.Now()) {
		s.metrics.limited.Add(1)
		return errorf(http.StatusTooManyRequests, "Too many changes in one minute. Wait and try again.")
	}
	return nil
}

// receive checks the parameters and reads the body of a request.
func (s *Server) receive(c *call, e *entry) (err error) {
	if c.q, err = e.check(c.q); err != nil || e.takes == nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(c.r.Body, mostInput))
	if err != nil {
		return errorf(bad, "The request was not complete")
	}
	if len(raw) == mostInput {
		return errorf(tooLarge, "Request too large")
	}
	// The body can take minutes, and the account may have lost its rights meanwhile.
	if err := s.auth.Still(c.ctx(), c.user); err != nil {
		return err
	}
	c.in = reflect.New(e.takes).Interface()
	return readBody(raw, c.in)
}

// identify limits the groups of a person to the owner teams.
func (s *Server) identify(c *call) {
	user := *c.user
	user.Groups = []string{}
	for _, g := range c.user.Groups {
		if c.state != nil {
			if _, ok := c.Settings.Owners[g]; ok {
				user.Groups = append(user.Groups, g)
			}
		}
	}
	c.user = &user
	c.who = &app.User{Name: user.Name, Actor: user.Actor, Edit: user.Edit, Admin: user.Admin, Groups: user.Groups, Maker: user.Maker}
}

// limiter counts the changes of each person in the current minute.
type limiter struct {
	mu   sync.Mutex
	from map[string]*minute
}

type minute struct {
	start time.Time
	n     int
}

func (l *limiter) over(actor string, most int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.from == nil {
		l.from = map[string]*minute{}
	}
	m := l.from[actor]
	if m == nil || now.Sub(m.start) > time.Minute {
		m = &minute{start: now}
		l.from[actor] = m
	}
	m.n++
	return m.n > most
}

// ours tells whether a change comes from our own pages, in the form that the route takes.
func (s *Server) ours(r *http.Request, e *entry) error {
	kind, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	kind = strings.ToLower(strings.TrimSpace(kind))
	want := "application/json"
	if e.upload {
		want = "application/octet-stream"
	}
	// What has no body needs no type, but a form is still none of ours.
	if !auth.SameOrigin(r, s.origin) || kind != want && (kind != "" || e.takes != nil || e.upload) {
		return errorf(denied, "Invalid request origin or format")
	}
	return nil
}

// upload reads a file as it is.
func (s *Server) upload(c *call) ([]byte, error) {
	return s.uploadUpTo(c, mostUpload, "The file is larger than 32 MB")
}

func (s *Server) uploadUpTo(c *call, most int, tooMuch string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(c.r.Body, int64(most)+1))
	if err != nil {
		return nil, errorf(bad, "The request was not complete")
	}
	if len(data) > most {
		if n, _ := io.CopyN(io.Discard, c.r.Body, mostRead-mostUpload); n == mostRead-mostUpload {
			panic(http.ErrAbortHandler)
		}
		return nil, errorf(tooLarge, "%s", tooMuch)
	}
	if len(data) == 0 {
		return nil, errorf(bad, "The file is empty")
	}
	return data, nil
}
