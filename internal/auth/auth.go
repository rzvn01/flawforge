// Package auth signs people in, with an OpenID Connect provider or a local account, and says who sends a request.
package auth

import (
	"cmp"
	"context"
	"crypto/cipher"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	maxForm     = 4095             // bytes
	stateLength = 10 * time.Minute // to sign in at the provider
	maxGroups   = 200
	teamSession = 30 * time.Minute // of a team reader from the provider
	maxNext     = 2000             // characters of an address to go to after the sign-in
	signInAgain = "Your session has ended. Sign in again"
)

// Auth says who sends a request. Every replica has its own; what they share is in the store.
type Auth struct {
	cfg      *Config
	origin   string
	db       Store
	provider *provider
	sealer   cipher.AEAD // for sign-ins on their way
	// SignedIn hears of every single sign-on. It is set before the first request.
	SignedIn func(ctx context.Context, u *User, role string)
	// Counts can be replaced before the first request, so that they are kept with the other figures.
	Counts   *Counts
	demo     *User
	noTokens bool
	dummy    string // a hash to check when an account does not exist
	accounts locks
	attempts limiter
	now      func() time.Time

	// Dress makes the sign-in page look as the administrator wants it, when it is set.
	Dress func(page string) string
}

// New prepares the sign-in: it reads the description of the provider and creates the first administrator. An error
// that is not an *Error can go away by itself, so it is worth another try. The client may be nil; it is there for
// extra certificate authorities.
func New(ctx context.Context, c *Config, origin string, db Store, client *http.Client) (*Auth, error) {
	u, err := url.Parse(origin)
	if err != nil || origin != "https://"+strings.ToLower(u.Host) || u.Hostname() == "" || u.Port() == "443" {
		return nil, invalid("HTTPS origin required")
	}
	a := &Auth{cfg: c, origin: origin, db: db, now: time.Now, Counts: &Counts{}}
	if c.SSO {
		if a.sealer, err = sealer(c.clientSecret); err != nil {
			return nil, err
		}
		if a.provider, err = discover(ctx, c, origin, client); err != nil {
			return nil, err
		}
	}
	if c.Local {
		if c.proxies == 0 {
			slog.Warn("TRUST_PROXY is 0, but a proxy with HTTPS has to be in front: everybody counts as one address, so wrong passwords of one person make all others wait. Set it to the number of proxies.")
		}
		if a.dummy, err = HashPassword(ctx, random(12)); err != nil {
			return nil, err
		}
		if err := a.firstAdmin(ctx); err != nil {
			return nil, err
		}
	}
	return a, nil
}

// Demo signs everybody in as the same person. API tokens work as usual.
func Demo(db Store, admin bool) *Auth {
	return &Auth{db: db, now: time.Now, Counts: &Counts{}, demo: &User{Name: "Demo analyst", Actor: "Demo analyst", Edit: true, Admin: admin, Groups: []string{"g-platform"}}}
}

// ShowTeam makes everybody in the demo somebody who sees only the hosts of the own team.
func (a *Auth) ShowTeam() {
	a.demo.Name, a.demo.Actor, a.demo.Edit, a.demo.Admin, a.demo.TeamReader = "Demo reader", "Demo reader", false, false, true
}

// demoUser is the person of the demo, in the role that the visitor chose in the menu. A demo that shows one role keeps it.
func (a *Auth) demoUser(r *http.Request) *User {
	u := *a.demo
	c, err := r.Cookie("demo-role")
	if err != nil || !u.Admin {
		return &u
	}
	name := map[string]string{"analyst": "Demo analyst 2", "reader": "Demo reader", TeamReader: "Demo reader, own teams only", TeamAnalyst: "Demo analyst, own teams only"}[c.Value]
	if name == "" {
		return &u
	}
	u.Name, u.Actor = name, name
	u.Edit, u.Admin, u.TeamReader, u.TeamDecides = mayEdit(c.Value), false, ofTeams(c.Value), c.Value == TeamAnalyst
	return &u
}

// Visitor signs everybody in as an administrator of a demo in which nobody has accounts or API tokens.
func Visitor() *Auth {
	a := Demo(nil, true)
	a.noTokens = true
	return a
}

func (a *Auth) firstAdmin(ctx context.Context) error {
	all, err := a.db.Users(ctx)
	if err != nil {
		return err
	}
	if len(all) > 0 {
		for i := range all {
			a.tellTheWayIn(&all[i])
		}
		return nil
	}
	name, password := a.cfg.firstUser, a.cfg.firstPassword
	if name == "" || password == "" {
		slog.Warn("No local accounts yet. Set ADMIN_USERNAME and ADMIN_PASSWORD to create the first administrator.")
		return nil
	}
	if !ValidUsername(name) {
		return invalid("ADMIN_USERNAME may use letters, digits and . _ @ -")
	}
	if problem := PasswordProblem(password, name); problem != "" {
		return invalid("ADMIN_PASSWORD: " + problem)
	}
	hash, err := HashPassword(ctx, password)
	if err != nil {
		return err
	}
	now := timestamp(a.now())
	return a.db.SaveUser(ctx, Account{Username: name, Name: ShownName("", name), Role: "admin", Groups: []string{}, Hash: hash, MustChange: true, Created: now, Changed: now})
}

// SameOrigin says whether a request comes from our own pages: the Origin header matches, or the browser says so
// (a page cannot set Sec-Fetch-Site). Form posts under a strict referrer policy carry "Origin: null".
func SameOrigin(r *http.Request, origin string) bool {
	from := r.Header.Get("Origin")
	return from == origin || (from == "" || from == "null") && r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// Ask is what a request wants, as far as the sign-in has to know it. Nothing is allowed that it does not say.
type Ask struct {
	Page    bool // a page for people: a stranger gets the sign-in instead of an error
	Data    bool // something to read, also for a script with a token that reads
	Reports bool // for a script with a token that hands in reports
	Decides bool // also for a script with a token that decides

	Calendar bool // only for the token of a calendar, in the address; nothing else gets through
}

// visit is one request on its way through the sign-in.
type visit struct {
	*Auth
	what    Ask
	ctx     context.Context
	w       http.ResponseWriter
	r       *http.Request
	id      string // from the cookie
	session *Session
	browser string // to remember after the sign-in with a password
}

// Authenticate says who sends a request. Without a user and without an error it has answered the request itself, with
// the sign-in page or a redirect.
func (a *Auth) Authenticate(w http.ResponseWriter, r *http.Request, what Ask) (*User, error) {
	if what.Calendar {
		return a.calendarUser(r)
	}
	if m := bearer.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
		if a.noTokens {
			return nil, &Error{http.StatusUnauthorized, "API tokens are off in this demo."}
		}
		return a.tokenUser(r, what, m[1])
	}
	if a.demo != nil {
		return a.demoUser(r), nil
	}
	// A session or a code that was taken is used to the end, also when the browser hangs up.
	v := &visit{Auth: a, what: what, ctx: context.WithoutCancel(r.Context()), w: w, r: r}
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		v.id = c.Value
		if v.session, err = readSession(a.db.Session(v.ctx, v.id)); err != nil {
			return nil, err
		}
	}
	signedIn := v.session.valid(a.now()) && v.session.User != nil && a.cfg.accepts(v.session)
	switch path := r.URL.Path; {
	case path == "/callback" && a.cfg.SSO:
		if signedIn { // the back button, or an old link
			return nil, v.location("/", http.StatusFound)
		}
		return nil, v.callback()
	case path == "/login/sso" && a.cfg.SSO:
		// A GET must not end a session: a link from another site would sign the user out.
		if signedIn {
			return nil, v.location(v.next(), http.StatusFound)
		}
		return nil, v.startSSO()
	case path == "/login" && r.Method == http.MethodGet && a.cfg.Local && !signedIn && r.URL.Query().Has("first"):
		return nil, v.first()
	case path == "/login" && r.Method == http.MethodPost && a.cfg.Local:
		return nil, v.signIn()
	case path == "/logout" && r.Method == http.MethodPost:
		return nil, v.signOut()
	case signedIn && v.session.User.Local:
		return v.localUser()
	case signedIn:
		u := *v.session.User
		u.id = v.id
		return &u, nil
	case !what.Page:
		return nil, &Error{http.StatusUnauthorized, signInAgain}
	case a.cfg.Local, r.URL.Query().Has("signed-out"):
		return nil, v.page("", http.StatusOK)
	}
	return nil, v.startSSO()
}

// end removes the session of the cookie and returns it, to one caller only.
func (v *visit) end() (s *Session, err error) {
	if v.id != "" {
		s, err = readSession(v.db.TakeSession(v.ctx, v.id))
		v.id = ""
	}
	return
}

// begin stores a session under a new ID, so an ID known before the sign-in is worth nothing after it.
func (v *visit) begin(to string, s *Session, length time.Duration) error {
	if _, err := v.end(); err != nil {
		return err
	}
	id := random(32)
	s.Until = v.now().Add(length).UnixMilli()
	if err := v.db.SaveSession(v.ctx, id, s, length); err != nil {
		return err
	}
	v.setCookie(id, int(length.Seconds()))
	if u := s.User; u != nil {
		role := "reader"
		if u.Admin {
			role = "admin"
		} else if u.Edit {
			role = "analyst"
		} else if u.TeamDecides {
			role = TeamAnalyst
		} else if u.TeamReader {
			role = TeamReader
		}
		slog.Info("Signed in", "actor", u.Actor, "name", u.Name, "role", role)
		if !u.Local && v.SignedIn != nil {
			v.SignedIn(v.ctx, u, role)
		}
	}
	if v.browser != "" {
		v.rememberAs(v.browser, knownFor)
	}
	return v.location(to, http.StatusFound)
}

func (v *visit) startSSO() error {
	to, checks := v.provider.start()
	checks.Next = v.next()
	if err := v.keepPending(checks); err != nil {
		return err
	}
	return v.location(to, http.StatusFound)
}

func (v *visit) callback() error {
	checks := v.takePending()
	if checks == nil {
		return v.page("The sign-in took too long. Try again.", http.StatusUnauthorized)
	}
	claims, expires, err := v.provider.finish(v.ctx, v.r.URL.Query(), checks, v.now)
	if err == nil {
		// The provider has let the person in. Noting that makes a callback work once, on whichever replica it arrives.
		var first bool
		if first, err = v.db.UseOnce(v.ctx, "state:"+checks.State, stateLength); err != nil {
			return err
		} else if !first {
			err = errors.New("the callback was used before")
		}
	}
	if err != nil {
		slog.Warn("Single sign-on failed", "detail", err.Error())
		return v.page("Sign-in was cancelled or failed. Try again.", http.StatusUnauthorized)
	}
	actor := claimText(claims, v.cfg.actorClaim)
	// A session ends with the ID token, so that a disabled account or another role counts soon. It lasts an hour at least:
	// in Keycloak the token is good for five minutes only.
	length := min(v.cfg.length, max(expires.Sub(v.now()), time.Hour)).Truncate(time.Second)
	// The names of local accounts and API tokens are not for the provider to give.
	reserved := strings.HasPrefix(actor, "local:") || strings.HasPrefix(actor, "token:")
	if actor == "" || reserved || v.cfg.tenant != "" && claimText(claims, "tid") != v.cfg.tenant {
		slog.Warn("Single sign-on refused: the account ID is missing or begins like one of FlawForge, or the account is of another tenant", "claim", v.cfg.actorClaim)
		return v.page("The sign-in answer was not valid. Try again.", http.StatusForbidden)
	}
	names := claimList(claimAt(claims, v.cfg.rolesClaim))
	role := v.cfg.role(names)
	who := &User{
		Name:          cmp.Or(ShownName(claimText(claims, "name"), claimText(claims, "preferred_username"), claimText(claims, "email"), claimText(claims, "upn")), "Analyst"),
		Mail:          cmp.Or(claimText(claims, "email"), claimText(claims, "preferred_username")),
		Actor:         actor,
		SignsInAs:     cmp.Or(claimText(claims, "preferred_username"), claimText(claims, "upn"), claimText(claims, "email")),
		GroupsOverage: claimAt(claims, "_claim_names.groups") != nil,
	}
	if role == "" && v.cfg.TeamReaders() && !complete(claims, v.cfg.rolesClaim) {
		// A default role could be more than the one that is missing in the list, and a team reader would see everything with
		// it. Where nobody has that role, the default role stays what it always was.
		slog.Warn("Single sign-on refused: the account is in so many groups that the provider sends none of them, and the roles come from the groups. Have it send only the groups that are assigned to the application, or use app roles.", "actor", actor, "claim", v.cfg.rolesClaim)
		return v.page("Your account is in too many groups, so the sign-in does not say which role you have. Ask an administrator for help.", http.StatusForbidden)
	}
	if role == "" {
		role = v.cfg.defaultRole
	}
	if err := v.db.SignedInAs(v.ctx, who, cmp.Or(role, NoRole)); err != nil {
		return err
	}
	if role == "" {
		// None at all means that the provider does not put them into the ID token, or under another name.
		slog.Warn("Single sign-on without a FlawForge role", "actor", actor, "claim", v.cfg.rolesClaim, "rolesInToken", len(names))
		return v.page("Your account has no FlawForge role. Ask an administrator for access.", http.StatusForbidden)
	}
	// The server keeps only groups that are owner teams. Past 200 groups Entra sends a marker instead.
	groups := slices.DeleteFunc(claimList(claimAt(claims, v.cfg.groupsClaim)), func(g string) bool { return textLength(g) > 256 })
	who.Edit, who.Admin, who.TeamReader, who.TeamDecides, who.Groups = mayEdit(role), role == "admin", ofTeams(role), role == TeamAnalyst, groups[:min(len(groups), maxGroups)]
	if who.TeamReader {
		// What such a person sees depends on the groups, and only another sign-in tells which are left. The provider does that
		// without a question when the page is loaded again.
		length = min(length, teamSession)
	}
	return v.begin(ownAddress(checks.Next), &Session{Rules: v.cfg.rules(), User: who}, length)
}

// complete tells whether the provider sent all values of a claim. Entra sends a marker instead of more than 200 groups.
func complete(claims map[string]any, path string) bool {
	name, _, _ := strings.Cut(path, ".")
	names, _ := claims["_claim_names"].(map[string]any)
	return names[name] == nil && (name != "groups" || claims["hasgroups"] == nil)
}

func (v *visit) signIn() error {
	if !SameOrigin(v.r, v.origin) {
		return &Error{http.StatusForbidden, "Invalid origin"}
	}
	address := Sender(v.cfg.clientAddress(v.r))
	browser := browserOf(v.r)
	id := v.w.Header().Get("X-Request-ID")
	over := !v.attempts.start(address, v.now())
	if over && browser == "" {
		return v.tooMany(address, id)
	}
	form, err := v.readForm()
	if err != nil {
		return err
	}
	name, from := username(form.Get("username")), sender{browser: mark("browser", browser), address: mark("address", address), request: id}
	if over {
		// Others can use up the attempts of an address, for example behind the same proxy.
		if known, err := v.knownBrowser(name, from); err != nil {
			return err
		} else if !known {
			return v.tooMany(address, id)
		}
	}
	if browser == "" {
		browser = random(32)
		from.browser = mark("browser", browser)
	}
	if ofFirst(browser) {
		browser = random(32)
		from.next = mark("browser", browser)
	}
	u, err := v.checkPassword(v.r.Context(), name, form.Get("password"), from)
	if err != nil {
		return err
	}
	if u == nil {
		return v.page("User name or password is wrong. After many wrong ones, wait 15 minutes or use a browser that you signed in with before.", http.StatusUnauthorized)
	}
	if v.browser = browser; !over {
		v.attempts.forgive(address)
	}
	return v.begin(v.next(), &Session{User: u.user()}, v.cfg.length)
}

// tooMany refuses an address. The log has it once for each span, because it can go on for as long as they like.
func (v *visit) tooMany(address, id string) error {
	v.Counts.Refused[AddressLimit].Add(1)
	if until, first := v.attempts.refuse(address); first {
		slog.Warn("Sign-ins refused: one address has used up its attempts for all accounts", append(sender{request: id}.inLog(), "until", timestamp(until))...)
	}
	return v.page("Too many failed sign-ins. Wait ten minutes.", http.StatusTooManyRequests)
}

func (v *visit) knownBrowser(name string, from sender) (bool, error) {
	if !ValidUsername(name) {
		return false, nil
	}
	u, err := v.db.User(v.ctx, name)
	// One that has to wait, or whose account is off, would only cost the time of a hash, as often as it likes.
	return u != nil && !u.Disabled && u.knows(from.browser, v.now()) && !u.refuses(from, v.now()), err
}

// next is where a person wanted to go before the sign-in came in between.
func (v *visit) next() string {
	q := v.r.URL.Query()
	switch {
	case strings.HasPrefix(v.r.URL.Path, "/login"), !v.what.Page:
		return ownAddress(q.Get("next")) // on the way through the sign-in
	case q.Has("signed-out"):
		return "/"
	}
	return ownAddress(v.r.URL.RequestURI())
}

// ownAddress returns the address of a page here, or "/" for everything else: a link must not lead to another site after
// the sign-in, and not to the sign-in itself.
func ownAddress(text string) string {
	u, err := url.Parse(text)
	if err != nil || len(text) > maxNext || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || !strings.HasPrefix(text, "/") || strings.ContainsFunc(text, unicode.IsControl) ||
		strings.Contains(text, "\\") || strings.Contains(u.Path, "\\") || path.Clean(u.EscapedPath()) != u.EscapedPath() || strings.HasPrefix(u.Path, "//") {
		return "/"
	}
	for _, other := range []string{"/api", "/login", "/logout", "/callback"} {
		if u.Path == other || strings.HasPrefix(u.Path, other+"/") {
			return "/"
		}
	}
	return u.String()
}

func (v *visit) readForm() (url.Values, error) {
	if !strings.HasPrefix(v.r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return nil, invalid("Invalid form")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(v.w, v.r.Body, maxForm))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return nil, &Error{http.StatusRequestEntityTooLarge, "Request too large"}
	}
	if err != nil {
		return nil, invalid("Invalid form")
	}
	// A field that cannot be read stays empty and fails like a wrong password.
	form, _ := url.ParseQuery(string(raw))
	return form, nil
}

// signedOut shows the sign-in page. At "/" the provider would sign the user in again at once.
const signedOut = "/?signed-out"

func (v *visit) signOut() error {
	if !SameOrigin(v.r, v.origin) {
		return &Error{http.StatusForbidden, "Invalid origin"}
	}
	if _, err := v.end(); err != nil {
		return err
	}
	v.setCookie("", -1)
	return v.location(signedOut, http.StatusSeeOther)
}

// localUser compares the session of a local account with the account. A disabled or deleted account, or a new password,
// ends the session; a new name, role or team changes it.
func (v *visit) localUser() (*User, error) {
	old := v.session.User
	u, err := v.db.User(v.ctx, old.Username)
	if err != nil {
		return nil, err
	}
	if u == nil || u.Disabled || u.Changed != old.Changed {
		return nil, v.over()
	}
	now := u.user()
	if now.Name != old.Name || now.Edit != old.Edit || now.Admin != old.Admin || now.TeamReader != old.TeamReader || now.TeamDecides != old.TeamDecides || now.MustChange != old.MustChange || !slices.Equal(now.Groups, old.Groups) {
		left := time.Duration(v.session.Until-v.now().UnixMilli()) * time.Millisecond
		there, err := v.db.ChangeSession(v.ctx, v.id, &Session{User: now, Until: v.session.Until}, max(time.Minute, left))
		if err != nil {
			return nil, err
		}
		if !there { // signed out a moment ago
			return nil, v.over()
		}
	}
	now.session, now.id = tokenHash(v.id), v.id
	return now, nil
}

// Still tells whether a session, a local account or an API token is as it was when its request began: a body can take
// minutes.
func (a *Auth) Still(ctx context.Context, u *User) error {
	if u.token != "" {
		_, err := a.validToken(ctx, u.token)
		return err
	}
	if u.id != "" {
		s, err := readSession(a.db.Session(ctx, u.id))
		if err != nil {
			return err
		}
		if !s.valid(a.now()) || s.User == nil || !a.cfg.accepts(s) {
			return &Error{http.StatusUnauthorized, signInAgain}
		}
	}
	if !u.Local {
		return nil
	}
	now, err := a.db.User(ctx, u.Username)
	switch {
	case err != nil:
		return err
	case now == nil || now.Disabled || now.Changed != u.Changed:
		return &Error{http.StatusUnauthorized, signInAgain}
	case now.Role == "admin" != u.Admin || mayEdit(now.Role) != u.Edit || ofTeams(now.Role) != u.TeamReader || now.Role == TeamAnalyst != u.TeamDecides:
		return &Error{http.StatusForbidden, "Your role was changed. Try again"}
	case slices.ContainsFunc(u.Groups, func(g string) bool { return !slices.Contains(now.Groups, g) }): // the caller leaves out groups that are no owner team
		return &Error{http.StatusForbidden, "Your teams were changed. Try again"}
	}
	return nil
}

// over ends the session and says so.
func (v *visit) over() error {
	if _, err := v.end(); err != nil {
		return err
	}
	if !v.what.Page {
		return &Error{http.StatusUnauthorized, signInAgain}
	}
	return v.page("Your session ended. Sign in again.", http.StatusOK)
}
