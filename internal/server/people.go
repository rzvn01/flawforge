package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"uuid"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// localActor comes before the user name of a local account wherever it did something.
const localActor = "local:"

func stamp() string { return store.Stamp(time.Now()) }

// length counts characters as browsers do, so that the limit of an input field is the limit here.
func length(text string) int { return len(utf16.Encode([]rune(text))) }

// isName tells whether a text can name something that people make.
func isName(text string) bool {
	return text != "" && length(text) <= 60 && !strings.ContainsFunc(text, unicode.IsControl)
}

func commentsFor(c *call, all []store.Comment) []comment {
	rows := make([]comment, len(all))
	for i, x := range all {
		rows[i] = comment{Comment: x, Own: x.Actor == c.user.Actor && x.At >= c.user.Since}
	}
	return rows
}

// comments has an entry without a text for each comment that somebody deleted.
func (s *Server) comments(c *call) (any, error) {
	all, err := s.db.Comments(c.ctx(), c.at("cve"))
	if err != nil {
		return nil, err
	}
	gone, err := s.db.RecordsOf(c.ctx(), c.at("cve"))
	if err != nil {
		return nil, err
	}
	rows := commentsFor(c, all)
	for _, r := range gone {
		if r.Kind == store.CommentDeleted {
			rows = append(rows, comment{Comment: store.Comment{ID: r.ID, CVE: r.CVE, At: r.Written, Actor: r.Of, Name: r.OfName}, Deleted: &deletion{r.At, r.Actor, r.Name}})
		}
	}
	slices.SortStableFunc(rows, func(a, b comment) int { return strings.Compare(a.At, b.At) })
	return listed(c, rows), nil
}

// signedIn records the first single sign-on of an account, and the first with each role: these accounts are made in the
// provider, so nothing else here says since when somebody can do what.
func (s *Server) signedIn(ctx context.Context, u *auth.User, role string) {
	sum := sha256.Sum256([]byte(u.Actor + "\n" + role))
	report("The first sign-in of an account could not be recorded", s.db.AddRecordOnce(ctx, &store.Record{ID: "sign-in-" + hex.EncodeToString(sum[:12]), Kind: store.FirstSignIn, At: stamp(), Actor: u.Actor, Name: u.Name, Subject: u.Mail, Note: "Role: " + roleText(role)}))
}

// record is the entry about something that the person of this call does.
func (c *call) record(kind, subject string) *store.Record {
	return &store.Record{ID: uuid.New().String(), Kind: kind, At: stamp(), Actor: c.user.Actor, Name: c.user.Name, Subject: subject}
}

// commentIn is the comment in the path.
func (s *Server) commentIn(c *call) (*comment, error) {
	all, err := s.db.Comments(c.ctx(), c.at("cve"))
	if err != nil {
		return nil, err
	}
	for _, x := range commentsFor(c, all) {
		if x.ID == c.at("id") {
			return &x, nil
		}
	}
	return nil, errorf(missing, "There is no comment with this ID")
}

func (s *Server) showComment(c *call) (any, error) { return s.commentIn(c) }

// addComment adds to the discussion of a CVE, which stays when decisions change.
func (s *Server) addComment(c *call) (any, error) {
	cve, err := c.cve()
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(c.in.(*newComment).Text)
	if text == "" || length(text) > 2000 {
		return nil, errorf(bad, "Write a comment of up to 2,000 characters")
	}
	x := store.Comment{ID: uuid.New().String(), CVE: cve, At: stamp(), Actor: c.user.Actor, Name: c.user.Name, Text: text}
	return made{v1 + "/vulnerabilities/" + segment(cve) + "/comments/" + x.ID, comment{Comment: x, Own: true}}, s.db.AddComment(c.ctx(), x)
}

func (s *Server) deleteComment(c *call) (any, error) {
	x, err := s.commentIn(c)
	if err != nil {
		return nil, err
	}
	if !x.Own && !c.user.Admin {
		return nil, errorf(denied, "Only the author or an administrator can delete a comment")
	}
	r := c.record(store.CommentDeleted, "")
	r.ID, r.CVE, r.Of, r.OfName, r.Written = x.ID, x.CVE, x.Actor, x.Name, x.At
	if done, err := s.db.DeleteComment(c.ctx(), x.ID, r); err != nil || !done {
		return nil, cmp.Or(err, error(errorf(missing, "There is no comment with this ID")))
	}
	s.note(c, "Comment deleted", "cve", x.CVE, "comment", x.ID, "of", x.Actor)
	return nil, nil
}

const (
	// A page chosen as start page is a view under a name nobody can type, so that it follows the person too.
	startView = "<start>"
	mostViews = 50
)

// viewID names a view in an address: its own name can have any characters.
func viewID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:8])
}

func viewOf(v store.View) view {
	return view{viewID(v.Name), v.Name, viewPath(v.Page, v.Query), v.Start}
}

func (s *Server) views(c *call) (any, error) {
	all, err := s.db.Views(c.ctx(), c.user.Actor)
	if err != nil {
		return nil, err
	}
	out, rows := viewPage{}, []view{}
	for _, v := range all {
		if v.Name == startView {
			out.StartPage = optional(viewPath(v.Page, v.Query))
			continue
		}
		rows = append(rows, viewOf(v))
	}
	out.page = listed(c, rows)
	return out, nil
}

// pageIn checks the address of a page with its filters.
func pageIn(text string) (page, query string, err error) {
	page, query, _ = strings.Cut(text, "?")
	if !isPage(page) || page == "/" || length(query) > 1000 || strings.ContainsFunc(text, unicode.IsControl) || strings.Contains(text, "#") {
		return "", "", errorf(bad, "path is the address of a page, such as /hosts?agent=stale")
	}
	return page, query, nil
}

// viewIn is the view in the path, with all of the person.
func (s *Server) viewIn(c *call) (all []store.View, i int, err error) {
	all, err = s.db.Views(c.ctx(), c.user.Actor)
	if err != nil {
		return nil, 0, err
	}
	i = slices.IndexFunc(all, func(v store.View) bool { return v.Name != startView && viewID(v.Name) == c.at("id") })
	if i < 0 {
		return nil, 0, errorf(missing, "There is no saved view with this ID")
	}
	return all, i, nil
}

func (s *Server) showView(c *call) (any, error) {
	all, i, err := s.viewIn(c)
	if err != nil {
		return nil, err
	}
	return viewOf(all[i]), nil
}

func (s *Server) saveView(c *call, all []store.View, v store.View) error {
	if v.Start {
		if err := s.clearStart(c.ctx(), c.user.Actor, all, v.Name); err != nil {
			return err
		}
	}
	return s.db.SaveView(c.ctx(), c.user.Actor, v)
}

func (s *Server) addView(c *call) (any, error) {
	in := c.in.(*newView)
	name := strings.TrimSpace(in.Name)
	if !isName(name) || name == startView {
		return nil, errorf(bad, "Give the view a name of up to 60 characters")
	}
	page, query, err := pageIn(in.Path)
	if err != nil {
		return nil, err
	}
	all, err := s.db.Views(c.ctx(), c.user.Actor)
	switch {
	case err != nil:
		return nil, err
	case slices.ContainsFunc(all, func(v store.View) bool { return v.Name == name }):
		return nil, errorf(conflict, "You have a view with this name already")
	case len(all) >= mostViews:
		return nil, errorf(bad, "At most 50 saved views")
	}
	v := store.View{Name: name, Page: page, Query: query, Start: in.Start}
	return made{v1 + "/views/" + viewID(name), viewOf(v)}, s.saveView(c, all, v)
}

func (s *Server) changeView(c *call) (any, error) {
	in := c.in.(*viewChange)
	all, i, err := s.viewIn(c)
	if err != nil {
		return nil, err
	}
	v := all[i]
	if in.Path != nil {
		if v.Page, v.Query, err = pageIn(*in.Path); err != nil {
			return nil, err
		}
	}
	if in.Start != nil {
		v.Start = *in.Start
	}
	return viewOf(v), s.saveView(c, all, v)
}

func (s *Server) deleteView(c *call) (any, error) {
	all, i, err := s.viewIn(c)
	if err != nil {
		return nil, err
	}
	return nil, s.db.DeleteView(c.ctx(), c.user.Actor, all[i].Name)
}

// startPage chooses what opens first. The overview does anyway, so choosing it only takes back another choice.
func (s *Server) startPage(c *call) (any, error) {
	page, query, err := pageIn(c.in.(*startPage).Path)
	if err != nil {
		return nil, err
	}
	all, err := s.db.Views(c.ctx(), c.user.Actor)
	if err != nil {
		return nil, err
	}
	if err := s.clearStart(c.ctx(), c.user.Actor, all, ""); err != nil || page == "/overview" {
		return nil, err
	}
	return nil, s.db.SaveView(c.ctx(), c.user.Actor, store.View{Name: startView, Page: page, Query: query, Start: true})
}

// clearStart makes room for another start page.
func (s *Server) clearStart(ctx context.Context, me string, all []store.View, name string) (err error) {
	for _, v := range all {
		switch {
		case err != nil || v.Name == name:
		case v.Name == startView:
			err = s.db.DeleteView(ctx, me, v.Name)
		case v.Start:
			v.Start = false
			err = s.db.SaveView(ctx, me, v)
		}
	}
	return err
}

// tokenID names a token without telling its whole hash.
func tokenID(t store.Token) string { return t.Hash[:min(16, len(t.Hash))] }

// tokensOf adds to the tokens whether they still work.
func (s *Server) tokensOf(c *call, all []store.Token) ([]token, error) {
	people, err := s.db.Users(c.ctx())
	rows := make([]token, len(all))
	for i, t := range all {
		var signIn *makerSignIn
		ended := t.Actor == ""
		if name, local := strings.CutPrefix(t.Actor, localActor); local {
			at := slices.IndexFunc(people, func(u store.User) bool { return u.Username == name })
			ended = s.cfg.Live && !s.signInWays().Local || at < 0 || !account(&people[at]).Backs(t.Created)
		} else if !ended {
			role, err := s.db.RoleOf(c.ctx(), t.Actor)
			if err != nil {
				return nil, err
			}
			ended = role != "" && role != adminRole
			if s.cfg.Live {
				ended = ended || !s.signInWays().SSO
				if signIn, err = s.makerSignIn(c.ctx(), &t); err != nil {
					return nil, err
				}
			}
		}
		rows[i] = token{tokenID(t), t.Name, cmp.Or(t.Kind, "read"), t.By, t.Created, t.Expires, t.Used, ended, signIn, t.Team}
	}
	return rows, err
}

// makerSignIn is what a token of somebody from single sign-on depends on.
func (s *Server) makerSignIn(ctx context.Context, t *store.Token) (*makerSignIn, error) {
	last, err := accounts{s.db}.LastSignIn(ctx, t.Actor)
	if err != nil {
		return nil, err
	}
	until := s.cfg.SignIn.Suspends(last, t.Created)
	return &makerSignIn{optional(last), store.Stamp(until), !until.After(time.Now())}, nil
}

func (s *Server) tokens(c *call) (any, error) {
	all, err := s.db.Tokens(c.ctx())
	if err != nil {
		return nil, err
	}
	rows, err := s.tokensOf(c, all)
	slices.SortFunc(rows, func(a, b token) int { return triage.CompareText(a.Name, b.Name) })
	return listed(c, rows), err
}

func (s *Server) tokenIn(c *call) (*store.Token, error) {
	all, err := s.db.Tokens(c.ctx())
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(t store.Token) bool { return tokenID(t) == c.at("id") })
	if i < 0 {
		return nil, errorf(missing, "Unknown token")
	}
	return &all[i], nil
}

func (s *Server) showToken(c *call) (any, error) {
	t, err := s.tokenIn(c)
	if err != nil {
		return nil, err
	}
	rows, err := s.tokensOf(c, []store.Token{*t})
	return rows[0], err
}

func (s *Server) deleteToken(c *call) (any, error) {
	t, err := s.tokenIn(c)
	if err != nil {
		return nil, err
	}
	if err := s.db.DeleteToken(c.ctx(), t.Hash, c.record(store.TokenDeleted, t.Name)); err != nil {
		return nil, err
	}
	s.note(c, "API token deleted", "token", t.Name)
	return nil, nil
}

func (s *Server) createToken(c *call) (any, error) {
	in := c.in.(*newToken)
	all, err := s.db.Tokens(c.ctx())
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	switch {
	case !isName(name):
		return nil, errorf(bad, "Give the token a name of up to 60 characters")
	case slices.ContainsFunc(all, func(t store.Token) bool { return t.Name == name }):
		return nil, errorf(conflict, "A token with this name exists already")
	case len(all) >= 100:
		return nil, errorf(bad, "At most 100 API tokens")
	case in.Days < 1 || in.Days > 730:
		return nil, errorf(bad, "A token is valid for 1 to 730 days")
	}
	// Somebody can still have a session from before the last sign-in, which has told that the role is another one now.
	if role, err := s.db.RoleOf(c.ctx(), c.user.Actor); err != nil {
		return nil, err
	} else if role != "" && role != adminRole {
		return nil, errorf(denied, "You are no administrator any more. Sign in again")
	}
	create := auth.NewToken
	switch in.Kind {
	case "", "read":
	case auth.ReportToken:
		create = auth.NewReportToken
	case auth.DecisionToken:
		create = auth.NewDecisionToken
	case auth.CalendarToken:
		if _, known := c.Settings.Owners[in.Team]; in.Team != "" && !known {
			return nil, errorf(bad, "Unknown owner team")
		}
		create = func(name, by string, length time.Duration) (string, auth.Token) {
			return auth.NewCalendarToken(name, by, in.Team, length)
		}
	default:
		return nil, errorf(bad, "Choose what the token is for: read, reports, decisions or calendar")
	}
	if in.Team != "" && in.Kind != auth.CalendarToken {
		return nil, errorf(bad, "Only the token of a calendar has a team")
	}
	secret, t := create(name, c.user.Name, time.Duration(in.Days)*24*time.Hour)
	t.Actor = c.user.Actor
	r := c.record(store.TokenCreated, name)
	r.Note = fmt.Sprintf("To %s, valid until %s", map[string]string{"": "read", auth.ReportToken: "upload reports", auth.DecisionToken: "read and decide", auth.CalendarToken: "fetch the calendar"}[t.Kind], t.Expires)
	if err := s.db.AddToken(c.ctx(), stored(t), r); err != nil {
		return nil, err
	}
	rows, err := s.tokensOf(c, []store.Token{stored(t)})
	if err != nil {
		return nil, err
	}
	s.note(c, "API token created", "token", name, "days", in.Days, "kind", cmp.Or(t.Kind, "read"))
	return made{v1 + "/tokens/" + rows[0].ID, createdToken{rows[0], secret}}, nil
}

func (s *Server) password(c *call) (any, error) {
	if !c.user.Local {
		return nil, errorf(denied, "Only FlawForge accounts have a password here")
	}
	in := c.in.(*passwordChange)
	if err := s.auth.ChangePassword(c.ctx(), c.user, in.Current, in.Next); err != nil {
		return nil, err
	}
	s.note(c, "Password changed")
	return nil, nil
}

func (s *Server) users(c *call) (any, error) {
	all, err := s.db.Users(c.ctx())
	rows := make([]localUser, len(all))
	for i := range all {
		rows[i] = userOf(&all[i])
	}
	return listed(c, rows), err
}

// userIn is the account in the path, with how many active administrators there are besides it. There is always one left.
func (s *Server) userIn(c *call, name string) (u *store.User, admins int, err error) {
	all, err := s.db.Users(c.ctx())
	for i := range all {
		if all[i].Username == name {
			u = &all[i]
		} else if all[i].Role == "admin" && !all[i].Disabled {
			admins++
		}
	}
	if err == nil && u == nil {
		err = errorf(missing, "Unknown user")
	}
	return u, admins, err
}

func (s *Server) showUser(c *call) (any, error) {
	u, _, err := s.userIn(c, c.at("username"))
	if err != nil {
		return nil, err
	}
	return userOf(u), nil
}

// checkUser looks at what an administrator entered.
func (c *call) checkUser(u *store.User) error {
	if !slices.Contains([]string{auth.TeamReader, auth.TeamAnalyst, "reader", "analyst", "admin"}, u.Role) {
		return errorf(bad, "Choose a role")
	}
	for _, g := range u.Groups {
		if _, ok := c.Settings.Owners[g]; !ok {
			return errorf(bad, "Choose existing owner teams")
		}
	}
	return nil
}

func fullName(u *store.User) string {
	name := []rune(strings.TrimSpace(u.Name))
	return auth.ShownName(string(name[:min(120, len(name))]), u.Username)
}

// ownName refuses the name of somebody else, also of one who is gone: decisions, approvals and comments show it.
func (s *Server) ownName(c *call, u *store.User) error {
	plain := func(name string) string { return strings.ToLower(strings.Join(strings.Fields(name), " ")) }
	mine, name := localActor+u.Username, plain(u.Name)
	taken := func(actor, other string) bool { return actor != mine && actor != "" && plain(other) == name }
	people, err := s.db.Users(c.ctx())
	if err != nil {
		return err
	}
	records, err := s.db.Records(c.ctx())
	if err != nil {
		return err
	}
	if taken(c.user.Actor, c.user.Name) ||
		slices.ContainsFunc(people, func(x store.User) bool {
			return taken(localActor+x.Username, x.Name) || taken(localActor+x.Username, x.Username)
		}) ||
		c.Events.Find(func(e *triage.Event) bool { return taken(e.Actor, e.Name) }) != nil ||
		slices.ContainsFunc(s.db.Sets(), func(e triage.SetEntry) bool { return taken(e.Actor, e.Name) }) ||
		slices.ContainsFunc(records, func(r store.Record) bool {
			return taken(r.Actor, r.Name) || taken(r.Of, r.OfName) || r.Kind == store.AccountDeleted && taken(localActor+r.Subject, r.Subject)
		}) {
		return errorf(conflict, "Another person has or had this name here. Choose one that tells them apart, for example with the department")
	}
	return nil
}

func (s *Server) createUser(c *call) (any, error) {
	in := c.in.(*newUser)
	u := store.User{Username: strings.ToLower(strings.TrimSpace(in.Username)), Name: in.Name, Role: in.Role, Groups: append([]string{}, in.Groups...), MustChange: true, Temporary: true, Created: stamp()}
	// A name of dots only would be another address in a path.
	if !auth.ValidUsername(u.Username) || strings.Trim(u.Username, ".") == "" {
		return nil, errorf(bad, "User names use letters, digits and . _ @ - (up to 64)")
	}
	if err := c.checkUser(&u); err != nil {
		return nil, err
	}
	switch before, _, err := s.userIn(c, u.Username); {
	case before != nil:
		return nil, errorf(conflict, "This user name exists already")
	case err != nil && !isMissing(err):
		return nil, err
	}
	u.Name = fullName(&u)
	if err := s.ownName(c, &u); err != nil {
		return nil, err
	}
	password := auth.TemporaryPassword()
	hash, err := auth.HashPassword(c.ctx(), password)
	if err != nil {
		return nil, err
	}
	u.Hash, u.Changed = hash, u.Created
	r := c.record(store.AccountCreated, u.Username)
	r.Note = "Role: " + roleText(u.Role) + ", Name: " + u.Name
	if err := s.db.AddUser(c.ctx(), u, localActor+u.Username, r); err != nil {
		return nil, err
	}
	s.noteUser(c, "create", u.Username)
	return made{v1 + "/users/" + segment(u.Username), createdUser{userOf(&u), password}}, nil
}

func isMissing(err error) bool {
	e, ok := errors.AsType[*app.Error](err)
	return ok && e.Status == missing
}

func (s *Server) noteUser(c *call, what, name string) {
	s.note(c, "User changed", "action", what, "user", name)
}

func (s *Server) changeUser(c *call) (any, error) {
	in := c.in.(*userChange)
	u, admins, err := s.userIn(c, c.at("username"))
	if err != nil {
		return nil, err
	}
	if in.Locked != nil && *in.Locked {
		return nil, errorf(bad, "locked can only be false. To keep someone out, set disabled")
	}
	change := func(u *store.User) {
		if in.Role != nil {
			u.Role = *in.Role
		}
		if in.Groups != nil {
			u.Groups = in.Groups
		}
		if in.Name != nil {
			u.Name = *in.Name
		}
		if in.Disabled != nil {
			if *in.Disabled && !u.Disabled {
				u.Changed = stamp() // its sessions end, also those that nobody uses now
			}
			u.Disabled = *in.Disabled
		}
		if in.Locked != nil {
			forgive(u)
		}
		u.Name = fullName(u)
	}
	next := *u
	change(&next)
	asked := next
	if in.Groups == nil {
		asked.Groups = nil // a team may be gone since, which must not keep anybody from changing the rest
	}
	if err := c.checkUser(&asked); err != nil {
		return nil, err
	}
	if next.Name != u.Name {
		if err := s.ownName(c, &next); err != nil {
			return nil, err
		}
	}
	switch active := next.Role == "admin" && !next.Disabled; {
	case next.Username == c.user.Username && !active:
		return nil, errorf(bad, "You cannot remove your own administrator access")
	case admins == 0 && !active && u.Role == "admin" && !u.Disabled:
		return nil, errorf(bad, "Keep at least one active administrator")
	}
	if err := s.setUser(c.ctx(), u.Username, c.record(store.AccountChanged, u.Username), change); err != nil {
		return nil, err
	}
	s.noteUser(c, "update", u.Username)
	return userOf(&next), nil
}

func (s *Server) deleteUser(c *call) (any, error) {
	u, admins, err := s.userIn(c, c.at("username"))
	switch {
	case err != nil:
		return nil, err
	case u.Username == c.user.Username:
		return nil, errorf(bad, "You cannot delete your own account")
	case admins == 0 && u.Role == "admin" && !u.Disabled:
		return nil, errorf(bad, "Keep at least one active administrator")
	}
	if err := s.keepAdmin(c.ctx(), func(db *store.Store) error {
		return db.DeleteUser(c.ctx(), u.Username, localActor+u.Username, c.record(store.AccountDeleted, u.Username))
	}); err != nil {
		return nil, err
	}
	s.noteUser(c, "delete", u.Username)
	return nil, nil
}

func (s *Server) resetPassword(c *call) (any, error) {
	u, _, err := s.userIn(c, c.at("username"))
	switch {
	case err != nil:
		return nil, err
	case u.Username == c.user.Username:
		// It would end the own session, and nobody else may be there to let an only administrator in again.
		return nil, errorf(bad, "You cannot reset your own password here. Change it in your profile")
	}
	password := auth.TemporaryPassword()
	hash, err := auth.HashPassword(c.ctx(), password)
	if err != nil {
		return nil, err
	}
	if err := s.setUser(c.ctx(), u.Username, c.record(store.PasswordReset, u.Username), func(x *store.User) {
		x.Hash, x.MustChange, x.Temporary, x.Changed, x.Known = hash, true, true, stamp(), nil
		forgive(x)
	}); err != nil {
		return nil, err
	}
	s.noteUser(c, "reset", u.Username)
	return temporaryPassword{password}, nil
}

// forgive lets everybody try the password again.
func forgive(u *store.User) { u.Failed, u.FailedSince, u.LockedUntil, u.Tries = 0, "", "", nil }

// keepAdmin is store.KeepAdmin with words for the page.
func (s *Server) keepAdmin(ctx context.Context, work func(*store.Store) error) error {
	err := s.db.KeepAdmin(ctx, work)
	if errors.Is(err, store.ErrLastAdmin) {
		return errorf(bad, "Keep at least one active administrator")
	}
	return err
}

// accountChanges says what is different, without anything about the password.
func accountChanges(before, now *store.User) string {
	var list []string
	if before.Role != now.Role {
		list = append(list, "Role: "+roleText(before.Role)+" to "+roleText(now.Role))
	}
	if before.Disabled != now.Disabled {
		list = append(list, map[bool]string{true: "Disabled", false: "Enabled"}[now.Disabled])
	}
	if before.Name != now.Name {
		list = append(list, "Name: "+before.Name+" to "+now.Name)
	}
	if !slices.Equal(slices.Sorted(slices.Values(before.Groups)), slices.Sorted(slices.Values(now.Groups))) {
		list = append(list, "Owner teams: "+cmp.Or(strings.Join(now.Groups, " "), "none"))
	}
	if before.Failed != now.Failed || before.LockedUntil != now.LockedUntil || len(before.Tries) != len(now.Tries) {
		list = append(list, "Unlocked")
	}
	return strings.Join(list, ", ")
}

// setUser changes an account and records it. A change that changes nothing is not worth a record.
func (s *Server) setUser(ctx context.Context, name string, r *store.Record, change func(*store.User)) error {
	var saved *store.User
	err := s.keepAdmin(ctx, func(db *store.Store) (err error) {
		saved, err = db.ChangeUserWith(ctx, name, func(u *store.User) (*store.Record, bool) {
			before := *u
			change(u)
			if r.Kind != store.AccountChanged {
				return r, true
			}
			if r.Note = accountChanges(&before, u); r.Note == "" {
				return nil, true
			}
			return r, true
		})
		return err
	})
	if err == nil && saved == nil {
		return errorf(missing, "Unknown user")
	}
	return err
}

// roleText is a role as people know it: what somebody can do, and whether only on the hosts of the own teams.
func roleText(role string) string {
	if basic, own := strings.CutPrefix(role, "team-"); own {
		return basic + ", own teams only"
	}
	return role
}
