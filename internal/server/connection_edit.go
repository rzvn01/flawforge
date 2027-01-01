package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What the pages show of the connections, and what administrators change there. A password never leaves through here:
// the answers only say that there is one.

const mostLinks = 50

// connection is what everybody sees of one.
type connection struct {
	NoLists    bool     `json:"noLists,omitempty" about:"Wazuh shows no installed programs, so nothing can prove that something was fixed."`
	ListsWhy   string   `json:"listsWhy,omitempty" about:"For administrators: why the installed programs cannot be read any more."`
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Title      string   `json:"title"` // of the kind
	Scanner    string   `json:"scanner"`
	Host       string   `json:"host,omitempty"` // for administrators
	Configured bool     `json:"configured"`     // by the configuration of the server
	Changed    int      `json:"changed"`        // how many settings differ from it
	Minutes    float64  `json:"minutes,omitempty"`
	State      string   `json:"state"` // new, ok, problem, paused, waits, vanished, ignored or unreadable
	Running    bool     `json:"running"`
	Good       string   `json:"good,omitempty"` // the last fetch that worked
	Tried      string   `json:"tried,omitempty"`
	Since      string   `json:"since,omitempty"` // when it stopped working
	Next       string   `json:"next,omitempty"`
	Problem    string   `json:"problem,omitempty"`
	Do         string   `json:"do,omitempty"`
	Reports    int      `json:"reports"`
	Assets     int      `json:"assets"`
	Findings   int      `json:"findings"`
	Stopped    int      `json:"stopped"` // assets that are not listed any more, but still shown
	GoneDays   int      `json:"goneDays,omitempty"`
	Bad        []string `json:"bad,omitempty"`
	BadCount   int      `json:"badCount,omitempty"`
	Unread     []string `json:"unread,omitempty"`
	Note       string   `json:"note,omitempty"`
	Version    string   `json:"version,omitempty" about:"Which Wazuh its records show, and the highest version of its agents."`
	// Findings that are gone all at once, about which an administrator can say that this is right.
	Doubts []connect.Doubt `json:"doubts,omitempty"`
}

func moment(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return store.Stamp(t)
}

const noConnections = "Connections cannot be used in the demo"

type connectionPage struct {
	page[connection]
	Kinds   []kindInfo `json:"kinds" about:"What can be connected."`
	Editing editing    `json:"editing"`
}

// listConnections is what everybody sees, with the kinds that there could be more of.
func (s *Server) listConnections(c *call) (any, error) {
	return connectionPage{listed(c, s.connections(c)), s.kinds(c), s.editing(c)}, nil
}

func (s *Server) connections(c *call) []connection {
	list, found := []connection{}, map[string]int{}
	if s.scanner != nil || !s.cfg.Live {
		list = append(list, s.wazuhConnection(c))
	}
	if !s.cfg.Live {
		list = append(list, demoConnections(c, s.reports.Load().All())...)
		if !c.user.Admin {
			forReaders(list)
		}
		return list
	}
	for _, a := range s.reports.Load().All() {
		for _, id := range slices.Concat(a.From, a.Also) {
			if a.Stopped.IsZero() { // like the number of assets
				found[id] += a.Findings
			}
		}
	}
	for _, l := range s.allLinks() {
		x := s.connection(c.ctx(), l, c.user.Admin)
		if x.Findings = found[l.ID]; isServer(l) {
			s.shownServer(c, l, &x)
		}
		list = append(list, x)
	}
	if !c.user.Admin {
		forReaders(list)
	}
	return list
}

// forReaders leaves out why a connection fails: the sentences for administrators name hosts and files of the server.
func forReaders(list []connection) {
	for i := range list {
		x := &list[i]
		if x.Problem != "" && x.ID != "wazuh" {
			x.Problem, x.Do = "It cannot be read now. An administrator can see why.", ""
		}
		x.Unread, x.Bad = onlyNames(x.Unread), onlyNames(x.Bad)
	}
}

// onlyNames leaves out the reasons behind the names: "shop: the token may not read this".
func onlyNames(list []string) (names []string) {
	for _, text := range list {
		name, _, _ := strings.Cut(text, ": ")
		names = append(names, name)
	}
	return names
}

func (s *Server) connection(ctx context.Context, l *link, admin bool) connection {
	f, err := s.stateOf(ctx, l)
	if err != nil {
		f = cmp.Or(l.last.Load(), &fetched{})
	}
	r := f.Result
	x := connection{ID: l.ID, Name: l.Name, Title: "Unknown", State: "ok", Configured: l.entry != nil, Good: moment(f.Good), Tried: moment(f.Ended), Next: moment(f.Next), Reports: r.Units, Assets: r.Assets, Stopped: r.Stopped, Bad: r.Bad, BadCount: r.BadCount, Unread: r.Unread, Note: r.Note}
	if len(r.Doubts) > 0 {
		said := map[string]time.Time{}
		if _, err := s.db.LoadBlob(ctx, saidBlob(l.ID), &said); err != nil {
			report("What was confirmed about a connection cannot be read", err)
		}
		for _, d := range r.Doubts {
			if !said[d.Sort].After(f.Ended) { // otherwise the next round deals with it
				x.Doubts = append(x.Doubts, d)
			}
		}
	}
	if l.Kind != nil {
		x.Kind, x.Title, x.Scanner = l.Kind.ID, l.Kind.Title, assets.ScannerName(l.Kind.Scanner)
	}
	if x.Changed = l.changed(); l.saved != nil && l.saved.Config != "" {
		x.Name = l.saved.Config
	}
	if l.config != nil {
		x.Minutes = l.config.Every.Minutes()
		if l.Kind.Leaves {
			x.GoneDays = int(cmp.Or(l.config.Gone, connect.GoneAfter).Hours() / 24)
		}
		if admin {
			x.Host = l.config.Host()
		}
	}
	switch {
	case l.state != "":
		if x.State = l.state; x.State == "unreadable" {
			x.Since = s.damagedSince(damagedConnection + l.ID)
			x.Problem = "What is stored about this connection cannot be read, so the scanner is not asked."
			if x.Do = "Remove it, keep its findings, and add it again."; l.entry != nil {
				x.Do = "Choose Change, then Everything back to the configuration. What was changed on this page has to be set again."
			}
		}
	case l.paused():
		x.State = "paused"
	case l.reason != nil:
		x.State, x.Problem, x.Do = "waits", l.reason.Text, l.reason.Do
	case f.Problem != "":
		x.State, x.Problem, x.Do, x.Since = "problem", f.Problem, f.Do, moment(cmp.Or(f.Failing, f.Ended))
	case f.Good.IsZero():
		x.State = "new"
	}
	if l.entry == nil || s.cfg.Connections.Edit { // also what the configuration says can be changed on the page
		x.Do = connect.OnThePage(x.Do)
	}
	if x.Running = l.runs() && (f.running() || l.pressed.Load()); !l.runs() {
		x.Next = ""
	}
	return x
}

type kindInfo struct {
	ID     string          `json:"id"`
	Title  string          `json:"title"`
	About  string          `json:"about"`
	Local  bool            `json:"local,omitempty"`
	Fields []connect.Field `json:"fields,omitempty"` // for administrators
}

func (s *Server) kinds(c *call) []kindInfo {
	return kindsOf(connect.Kinds, c.user.Admin)
}

func kindsOf(kinds []*connect.Kind, admin bool) []kindInfo {
	list := []kindInfo{}
	for _, k := range kinds {
		x := kindInfo{ID: k.ID, Title: k.Title, About: k.About, Local: k.Local}
		if admin {
			x.Fields = k.Fields()
		}
		list = append(list, x)
	}
	return list
}

// editing says what administrators can do here.
type editing struct {
	On      bool `json:"on" about:"Whether connections can be changed in the app."`
	May     bool `json:"may" about:"Whether the person who asks can."`
	Key     bool `json:"key" about:"Whether the server has a key to store passwords with."`
	Ignored int  `json:"ignored" about:"Changes from the app that do not count, because the configuration has switched them off."`
}

func (s *Server) editing(c *call) editing {
	x := s.cfg.Connections
	ignored := 0
	if !x.Edit {
		for _, l := range s.allLinks() {
			if l.saved != nil {
				ignored++
			}
		}
	}
	return editing{s.cfg.Live && x.Edit, s.cfg.Live && x.Edit && c.user.Admin, x.Keys.Ready(), ignored}
}

type connectionDetail struct {
	Connection connection `json:"connection"`
	settingsDetail
}

// settingsDetail is what a form needs to know of a connection or a ticket system.
type settingsDetail struct {
	Mark          string                   `json:"mark" about:"Of these settings. A change has to name it."`
	Values        connect.Values           `json:"values" about:"The settings in force."`
	Set           map[string]connect.Who   `json:"set" about:"The settings that were changed in the app, and by whom."`
	Configuration connect.Values           `json:"configuration,omitempty" about:"What the configuration of the server says."`
	Password      passwordState            `json:"password"`
	Second        *passwordState           `json:"secondPassword,omitempty" about:"The same for the password of the second part, such as the Wazuh API. Only kinds that have one."`
	History       []store.ConnectionChange `json:"history"`
}

type passwordState struct {
	Set        bool   `json:"set"`
	Configured bool   `json:"configured,omitempty" about:"The configuration has one."`
	Here       bool   `json:"here,omitempty" about:"It was typed in the app."`
	By         string `json:"by,omitempty"`
	At         string `json:"at,omitempty"`
}

// showConnection has everything about one for its form, except the password.
func (s *Server) showConnection(c *call) (any, error) {
	l, err := s.linkOf(c)
	if err != nil {
		return nil, err
	}
	history, err := s.db.ConnectionChanges(c.ctx(), l.ID, 50)
	if err != nil {
		return nil, err
	}
	return connectionDetail{s.connection(c.ctx(), l, true), settingsOf(l, history)}, nil
}

func settingsOf(l *link, history []store.ConnectionChange) settingsDetail {
	out := settingsDetail{Mark: l.mark, History: history, Values: connect.Shown(l.entry, l.saved)}
	password, second := &out.Password, &passwordState{}
	typed := func(p *passwordState, id string) {
		if who, ok := l.saved.Set[id]; ok {
			p.Set, p.Here, p.By, p.At = true, true, who.By, store.Stamp(who.At)
		}
	}
	if l.entry != nil {
		out.Configuration = connect.Shown(l.entry, nil)
		password.Set, password.Configured = l.entry.HasPassword(), l.entry.HasPassword()
		second.Set, second.Configured = l.entry.HasSecond(), l.entry.HasSecond()
	}
	if l.saved != nil {
		if out.Set = l.saved.Set; l.saved.Secret != "" {
			typed(password, "password")
		}
		if l.saved.HasSecond() {
			typed(second, "secondPassword")
		}
	}
	if l.Kind != nil && l.Kind.Second != nil {
		out.Second = second
	}
	return out
}

// linkOf is the connection that the path names.
func (s *Server) linkOf(c *call) (*link, error) {
	if err := s.loadConnections(c.ctx()); err != nil {
		return nil, err
	}
	l := s.link(c.r.PathValue("id"))
	if l == nil {
		return nil, errorf(missing, "There is no such connection any more. Reload the page.")
	}
	return l, nil
}

// wanted are the settings that somebody sends.
type wanted struct {
	Values   connect.Values `json:"values,omitempty" about:"By the id of the field. null goes back to the configuration, or to the default."`
	Password string         `json:"password,omitempty"`
	Second   string         `json:"secondPassword,omitempty" about:"For kinds with a second account, such as the Wazuh API."`
}

type newConnection struct {
	Kind string `json:"kind"`
	wanted
}

type connectionCheck struct {
	Kind string `json:"kind,omitempty" about:"Of a new connection."`
	wanted
	goBack
}

type connectionEdit struct {
	Mark string `json:"mark"`
	wanted
	goBack
	Reset bool `json:"reset,omitempty" about:"Everything goes back to the configuration of the server."`
}

type goBack struct {
	Back       bool `json:"back,omitempty" about:"Take the password that was typed in the app away, so that the one of the configuration counts again."`
	SecondBack bool `json:"secondBack,omitempty" about:"The same for the second password."`
}

type connectionRemoval struct {
	Mark     string `json:"mark"`
	Findings string `json:"findings" about:"What happens with its findings: keep or forget."`
}

type connectionWorks struct {
	Works bool   `json:"works"`
	Text  string `json:"text"`
	Do    string `json:"do,omitempty" about:"What may help."`
}

// connectable refuses changes in the demo on somebody's own computer. The public one does it before.
func (s *Server) connectable() error {
	if !s.cfg.Live {
		return errorf(denied, noConnections)
	}
	return nil
}

func (s *Server) fetchConnection(c *call) (any, error) {
	if err := s.connectable(); err != nil {
		return nil, err
	}
	l, err := s.linkOf(c)
	if err != nil {
		return nil, err
	}
	if !l.runs() {
		return nil, errorf(conflict, "This connection is not in use now.")
	}
	f, err := s.stateOf(c.ctx(), l)
	if err != nil {
		return nil, err
	}
	if !f.running() && time.Since(f.Ended) < pressAgain {
		return nil, errorf(conflict, "It was asked less than a minute ago. Wait a little.")
	}
	s.note(c, "Fetch asked for", "connection", l.Name)
	s.press(l)
	return accepted{s.connection(c.ctx(), l, true)}, nil
}

type confirmation struct {
	Sort string `json:"sort" about:"One of the doubts of the connection: a severity, or without-fix."`
}

// confirmDoubt notes that there are really no findings of a sort any more. It counts until some come back.
func (s *Server) confirmDoubt(c *call) (any, error) {
	if err := s.connectable(); err != nil {
		return nil, err
	}
	l, err := s.linkOf(c)
	if err != nil {
		return nil, err
	}
	if !l.runs() {
		return nil, errorf(conflict, "This connection is not in use now.")
	}
	sort := c.in.(*confirmation).Sort
	unlock, err := s.lockReports(c.ctx()) // two people can answer two questions at once
	if err != nil {
		return nil, err
	}
	defer unlock()
	f, err := s.stateOf(c.ctx(), l)
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(f.Result.Doubts, func(d connect.Doubt) bool { return d.Sort == sort })
	if i < 0 {
		return nil, errorf(conflict, "This is not asked any more. Refresh first.")
	}
	said := map[string]time.Time{}
	if _, err := s.db.LoadBlob(c.ctx(), saidBlob(l.ID), &said); err != nil {
		return nil, err
	}
	said[sort] = time.Now()
	if err := s.db.SaveBlob(c.ctx(), saidBlob(l.ID), said); err != nil {
		return nil, err
	}
	s.note(c, "Confirmed that findings are really gone", "connection", l.Name, "sort", sort, "images", f.Result.Doubts[i].Images)
	s.press(l)
	return accepted{s.connection(c.ctx(), l, true)}, nil
}

// checkConnection tells whether a connection works, also with settings that are not saved yet. The stored password is used
// only for the address that it was typed for.
func (s *Server) checkConnection(c *call) (any, error) {
	in, err := c.in.(*connectionCheck), s.connectable()
	if err != nil {
		return nil, err
	}
	var l *link // none for a new one
	if c.r.PathValue("id") != "" {
		if l, err = s.linkOf(c); err != nil {
			return nil, err
		}
	}
	var line *connect.Line
	var reason *connect.Problem
	name := "a new one"
	if l != nil {
		line, reason, name = l.line, l.reason, l.Name
	}
	if l == nil || len(in.Values) > 0 || in.Password != "" || in.Second != "" || in.Back || in.SecondBack {
		if !s.cfg.Connections.Edit {
			return nil, errEditing
		}
		saved, _, err := s.draft(c, l, in.Kind, in.wanted, in.goBack)
		if err != nil {
			return nil, err
		}
		if connect.KindOf(saved.Kind).Desk {
			return nil, errNoScanner
		}
		var entry *connect.Entry
		if l != nil {
			entry = l.entry
		}
		var config *connect.Config
		if config, reason, _, _ = connect.Use(entry, saved, s.cfg.Connections.Keys); reason == nil {
			line, reason = s.line(config)
		}
	}
	if line == nil && reason == nil {
		return nil, errorf(conflict, "This connection is not in use now.")
	}
	ctx, cancel := context.WithTimeout(c.ctx(), checkTime)
	defer cancel()
	var text string
	if reason != nil {
		err = reason
	} else {
		text, err = line.Check(ctx)
	}
	s.note(c, "Connection checked", "connection", name, "works", err == nil)
	if err == nil {
		return connectionWorks{Works: true, Text: text}, nil
	}
	if c.ctx().Err() != nil {
		return nil, c.ctx().Err()
	}
	out := connectionWorks{Text: "It did not work. The log of FlawForge says more."}
	if errors.Is(err, context.Canceled) {
		err = context.DeadlineExceeded
	}
	host := "The source"
	if line != nil {
		host = cmp.Or(line.Host(), host)
	}
	if p, ok := errors.AsType[*connect.Problem](connect.Explain(err, host)); ok {
		out.Text, out.Do = p.Text, p.Do
		if l == nil || l.entry == nil || s.cfg.Connections.Edit {
			out.Do = connect.OnThePage(p.Do)
		}
	}
	return out, nil
}

var (
	errEditing   = errorf(conflict, "Changes on this page are switched off by the configuration of the server (CONNECTIONS_EDIT).")
	errMeanwhile = errorf(conflict, "Someone changed this connection meanwhile. Reload the page.")
	errNoScanner = errorf(bad, "Choose what to connect to")
	errNoKey     = errorf(conflict, "A password can only be stored when the server has a key for it. Set CONNECTIONS_KEY and start FlawForge again.")
)

// difference is one change for the history. Nothing in it is secret.
type difference struct {
	Field string `json:"field"`
	From  any    `json:"from"`
	To    any    `json:"to"`
}

// draft works out what the settings of a connection would be, without saving them. L is nil for a new one.
func (s *Server) draft(c *call, l *link, kindID string, in wanted, back goBack) (*connect.Saved, []difference, error) {
	now := time.Now().UTC().Truncate(time.Second)
	who := connect.Who{By: cmp.Or(c.user.Name, c.user.Actor), At: now}
	next := &connect.Saved{ID: uuid.New().String(), Kind: kindID, Values: connect.Values{}, Set: map[string]connect.Who{}}
	var entry *connect.Entry
	var before *connect.Saved
	if l != nil {
		if l.state == "vanished" {
			return nil, nil, errorf(conflict, "This connection is not in the configuration of the server any more, so its changes do nothing. They can only be removed.")
		}
		entry, before = l.entry, l.saved
		next.ID, next.Kind = l.ID, ""
		if entry != nil {
			next.Kind, next.Config = entry.Kind.ID, entry.Name()
		}
		if before != nil {
			copied := *before
			copied.Values, copied.Set = maps.Clone(before.Values), maps.Clone(before.Set)
			next = &copied
		}
	}
	kind := connect.KindOf(next.Kind)
	if kind == nil {
		return nil, nil, errorf(bad, "Choose what to connect to")
	}
	fields := map[string]connect.Field{"paused": {ID: "paused", Label: "Paused"}}
	for _, f := range kind.Fields() {
		fields[f.ID] = f
	}
	was := connect.Shown(entry, before)
	for _, id := range slices.Sorted(maps.Keys(in.Values)) {
		f, ok := fields[id]
		if !ok || f.Type == "secret" || id == "name" && entry != nil {
			return nil, nil, errorf(bad, "%q cannot be set here", id)
		}
		if raw := in.Values[id]; len(raw) == 0 || string(raw) == "null" {
			delete(next.Values, id)
			delete(next.Set, id)
		} else if string(raw) != string(next.Values[id]) {
			next.Values[id], next.Set[id] = raw, who
		}
	}
	var changes []difference
	is := connect.Shown(entry, next)
	for _, id := range slices.Sorted(maps.Keys(fields)) {
		if from, to := string(was[id]), string(is[id]); from != to {
			changes = append(changes, difference{id, was[id], is[id]})
		}
	}
	switch {
	case in.Password != "" && fields["password"].Label == "":
		return nil, nil, errorf(bad, "This kind needs no password")
	case in.Password != "":
		if !s.cfg.Connections.Keys.Ready() {
			return nil, nil, errNoKey
		}
		if len(in.Password) > 16<<10 || strings.ContainsAny(in.Password, "\x00\r\n") {
			return nil, nil, errorf(bad, "The password is too long or has a line break")
		}
		if err := next.Seal(entry, in.Password, s.cfg.Connections.Keys); err != nil {
			return nil, nil, err
		}
		next.Set["password"] = who
		changes = append(changes, difference{"password", nil, "typed here"})
	case back.Back:
		if next.Secret != "" {
			changes = append(changes, difference{"password", "typed here", nil})
		}
		next.Secret, next.Target = "", ""
		delete(next.Set, "password")
	}
	hasOne := next.Secret != "" || entry != nil && entry.HasPassword()
	if hasOne && in.Password == "" && fields["password"].Label != "" {
		goes := connect.Target(entry, next)
		if next.Secret != "" && goes != next.Target || next.Secret == "" && goes != connect.Target(entry, nil) {
			return nil, nil, errorf(bad, "Type the password again: it was given for another address or certificate, and is not sent anywhere else.")
		}
	}
	more, err := s.draftSecond(kind, entry, next, in.Second, back.SecondBack, who)
	if err != nil {
		return nil, nil, err
	}
	changes = append(changes, more...)
	if err := s.mayAdd(kind, next, entry); err != nil {
		return nil, nil, err
	}
	if _, reason, _, wrong := connect.Use(entry, next, s.cfg.Connections.Keys); len(wrong) > 0 {
		label := cmp.Or(fields[wrong[0].Field].Label, wrong[0].Field)
		return nil, nil, errorf(bad, "%s: %s", label, wrong[0].Text)
	} else if reason != nil && in.Password != "" {
		return nil, nil, errorf(conflict, "%s %s", reason.Text, reason.Do)
	}
	if !hasOne && fields["password"].Needed {
		return nil, nil, errorf(bad, "%s: is needed", fields["password"].Label)
	}
	return next, changes, nil
}

// draftSecond does for the password of the second part what draft does for the first one.
func (s *Server) draftSecond(kind *connect.Kind, entry *connect.Entry, next *connect.Saved, typed string, back bool, who connect.Who) (changes []difference, err error) {
	const field = "secondPassword"
	if kind.Second == nil {
		if typed != "" {
			return nil, errorf(bad, "This kind has no second password")
		}
		return nil, nil
	}
	if connect.SecondAddress(entry, next) == "" {
		if typed != "" {
			return nil, errorf(bad, "The second password needs an address that it is for")
		}
		back = true
	}
	switch {
	case typed != "":
		if !s.cfg.Connections.Keys.Ready() {
			return nil, errNoKey
		}
		if len(typed) > 16<<10 || strings.ContainsAny(typed, "\x00\r\n") {
			return nil, errorf(bad, "The password is too long or has a line break")
		}
		if err := next.SealSecond(entry, typed, s.cfg.Connections.Keys); err != nil {
			return nil, err
		}
		next.Set[field] = who
		return []difference{{field, nil, "typed here"}}, nil
	case back:
		if next.HasSecond() {
			changes = append(changes, difference{field, "typed here", nil})
		}
		next.Second = nil
		delete(next.Set, field)
	}
	goes := connect.SecondTarget(entry, next)
	switch here := next.HasSecond(); {
	case connect.SecondAddress(entry, next) == "":
	case here && goes != next.Second.Target, !here && entry != nil && entry.HasSecond() && goes != connect.SecondTarget(entry, nil):
		return nil, errorf(bad, "Type the password of the Wazuh API again: it was given for another address or certificate, and is not sent anywhere else.")
	case !here && (entry == nil || !entry.HasSecond()):
		return nil, errorf(bad, "Password of the Wazuh API: is needed")
	}
	return changes, nil
}

func (s *Server) addConnection(c *call) (any, error) {
	in, err := c.in.(*newConnection), s.connectable()
	if err != nil {
		return nil, err
	}
	if !s.cfg.Connections.Edit {
		return nil, errEditing
	}
	if err := s.loadConnections(c.ctx()); err != nil {
		return nil, err
	}
	next, changes, err := s.draft(c, nil, in.Kind, in.wanted, goBack{})
	if err != nil {
		return nil, err
	}
	if connect.KindOf(in.Kind).Desk {
		return nil, errNoScanner
	}
	if len(s.allLinks()) >= mostLinks {
		return nil, errorf(conflict, "There are %d connections already, which is the limit.", mostLinks)
	}
	if err := s.saveEdit(c, "add", next, "", changes); err != nil {
		return nil, err
	}
	value, err := s.saved(c, next.ID)
	return made{v1 + "/connections/" + segment(next.ID), value}, err
}

// saved is a connection after a change.
func (s *Server) saved(c *call, id string) (connection, error) {
	l := s.link(id)
	if l == nil { // somebody else removed it just now
		return connection{}, errMeanwhile
	}
	return s.connection(c.ctx(), l, true), nil
}

// editOf is the connection that somebody changes. Mark is that of the settings they saw.
func (s *Server) editOf(c *call, mark string) (*link, error) {
	if err := s.connectable(); err != nil {
		return nil, err
	}
	if !s.cfg.Connections.Edit {
		return nil, errEditing
	}
	l, err := s.linkOf(c)
	if err == nil && mark != l.mark {
		err = errMeanwhile
	}
	return l, err
}

func (s *Server) changeConnection(c *call) (any, error) {
	in := c.in.(*connectionEdit)
	l, err := s.editOf(c, in.Mark)
	if err != nil {
		return nil, err
	}
	action, to, back := "change", in.wanted, in.goBack
	if in.Reset {
		if action, to, err = l.reset(); err != nil {
			return nil, err
		}
		back = goBack{true, true}
	}
	next, changes, err := s.draft(c, l, "", to, back)
	if err == nil && l.state == "unreadable" {
		if !in.Reset {
			return nil, errorf(conflict, "What is stored about this connection cannot be read. Take everything back to the configuration first.")
		}
		changes = append(changes, difference{"settings", "not readable", nil})
	}
	if err == nil && len(changes) > 0 {
		if err = s.saveEdit(c, action, next, l.mark, changes); err == nil {
			report("The configuration checks cannot be read again at once", s.startChecksAgain(c.ctx(), l, next))
		}
	}
	if err != nil {
		return nil, err
	}
	return s.saved(c, next.ID)
}

// reset is the change that takes every other change back.
func (l *link) reset() (action string, to wanted, err error) {
	if l.entry == nil {
		return "", to, errorf(conflict, "This connection was made here, so there is no configuration to go back to.")
	}
	to.Values = connect.Values{}
	if l.saved != nil {
		for id := range l.saved.Values {
			to.Values[id] = nil
		}
	}
	return "reset", to, nil
}

func (s *Server) removeConnection(c *call) (any, error) {
	in := c.in.(*connectionRemoval)
	l, err := s.editOf(c, in.Mark)
	if err != nil {
		return nil, err
	}
	if l.entry != nil {
		return nil, errorf(conflict, "This connection comes from the configuration of the server and would be back after the next start. Pause it here, or remove it there.")
	}
	if in.Findings != "keep" && in.Findings != "forget" {
		return nil, errorf(bad, "Say what happens with the findings: keep or forget")
	}
	if isServer(l) && in.Findings == "keep" {
		return nil, errorf(bad, "The hosts of a Wazuh server leave with it. To keep them as they were read last, pause the connection instead.")
	}
	next := *l.saved
	next.DropPasswords()
	next.Leaves = in.Findings
	if next.Kind == "" { // it could not be read: its findings say which scanner it was
		for _, a := range s.reports.Load().All() {
			if i := slices.IndexFunc(connect.Kinds, func(k *connect.Kind) bool { return assets.ScannerName(k.Scanner) == assets.ScannerName(a.Scanner) }); i >= 0 && slices.Contains(a.From, l.ID) {
				next.Kind = connect.Kinds[i].ID
				break
			}
		}
	}
	if err := s.saveEdit(c, "remove", &next, l.mark, []difference{{"findings", nil, in.Findings}}); err != nil {
		return nil, err
	}
	return nil, nil
}

// saveEdit saves what somebody changed, with a line in the history, and puts it in force here at once.
func (s *Server) saveEdit(c *call, action string, next *connect.Saved, before string, changes []difference) error {
	for _, o := range s.allLinks() {
		if next.Config == "" && o.ID != next.ID && strings.EqualFold(cmp.Or(o.Name, o.ID), next.Name()) {
			return errorf(conflict, "There is a connection with this name already.")
		}
	}
	told, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	waiting, cancel := context.WithTimeout(c.ctx(), reportWait)
	defer cancel()
	entry := &store.ConnectionChange{Connection: next.ID, At: stamp(), Actor: c.user.Actor, Name: c.user.Name, Action: action, Changes: told}
	if action == "remove" {
		entry.Removed = c.record(store.ConnectionRemoved, cmp.Or(next.Config, next.Name()))
	}
	err = s.saveConnection(waiting, next, before, entry)
	if errors.Is(err, store.ErrChanged) {
		return errMeanwhile
	}
	if err != nil {
		return err
	}
	s.note(c, "Connection changed", "action", action, "connection", cmp.Or(next.Config, next.Name()), "changes", json.RawMessage(told))
	if err := s.loadConnections(c.ctx()); err != nil {
		return err
	}
	if l := s.link(next.ID); l != nil && l.runs() {
		s.press(l) // whoever changed something wants to see whether it works
	}
	s.wakeLinks()
	return nil
}

func (s *Server) wakeLinks() {
	select {
	case s.links.wake <- struct{}{}:
	default:
	}
}

func (s *Server) press(l *link) {
	l.pressed.Store(true)
	s.wakeLinks()
}

// pressLinks has all connections fetch now, except those that just did. It tells whether there are any.
func (s *Server) pressLinks() (any bool) {
	for _, l := range s.allLinks() {
		if !l.runs() {
			continue
		}
		any = true
		f := l.last.Load()
		if f != nil && f.Waits && time.Now().Before(f.Next) {
			continue // after a refused password, only an administrator asks sooner
		}
		if f == nil || f.Ended.IsZero() || time.Since(f.Ended) >= pressAgain {
			s.press(l)
		}
	}
	return any
}

// failing is a connection that cannot be read.
type failing struct {
	Name  string `json:"name"`
	Since string `json:"since"`
}

// syncingLinks adds the connections to what the line on top of every page says. Without Wazuh, they also say when
// something was read and when it will be.
func (s *Server) syncingLinks(c *call, out *syncing) {
	out.Failing, out.Synced = []failing{}, out.Checked
	var good, next time.Time
	list := s.connections(c)
	if c.user.TeamReader {
		list = s.ownConnections(c, list)
	}
	for i, x := range list {
		if x.State == "paused" || x.State == "vanished" || x.State == "ignored" {
			continue
		}
		out.Connections++
		if x.State == "problem" || x.State == "waits" || x.State == "unreadable" {
			out.Failing = append(out.Failing, failing{x.Name, x.Since})
		}
		if i == 0 && out.Wazuh {
			continue
		}
		out.Fetches = true
		out.Reading = out.Reading || x.Running
		if at, err := time.Parse(time.RFC3339, x.Good); err == nil && at.After(good) {
			good = at
		}
		if at, err := time.Parse(time.RFC3339, x.Next); err == nil && (next.IsZero() || at.Before(next)) {
			next = at
		}
	}
	if !out.Wazuh {
		out.Synced = moment(good)
		if !good.IsZero() {
			out.Checked = out.Synced
		}
		if !next.IsZero() {
			out.Next = moment(next)
		}
	} else if stamp := moment(good); stamp > out.Synced {
		out.Synced = stamp
	}
}

// wazuhConnection shows Wazuh as one of the connections. It is set by configuration only.
func (s *Server) wazuhConnection(c *call) connection {
	x := connection{ID: "wazuh", Name: "Wazuh", Kind: "wazuh", Title: "Wazuh", Scanner: "Wazuh", Configured: true, Minutes: s.pause().Minutes(), State: "ok", Good: store.Stamp(s.checked(c.Inv)), Tried: store.Stamp(s.checked(c.Inv)), Next: store.Stamp(s.checked(c.Inv).Add(s.pause()))}
	running, unfinished, other := s.readingNow(c.ctx())
	if x.Running = running; other != "" {
		x.State, x.Since = "problem", cmp.Or(moment(unfinished), x.Good)
		x.Problem, x.Do = "Another person is reading Wazuh, and this FlawForge cannot end that.", "An administrator can see why."
		if c.user.Admin {
			x.Problem, x.Do = "Another person is reading: the database user "+other+" has the lock, and this FlawForge cannot end its session.", otherUserHelp
		}
	} else if !unfinished.IsZero() {
		x.State, x.Since = "problem", store.Stamp(unfinished)
		x.Problem, x.Do = "Reading has not finished since then.", "Another replica takes over as soon as the first one has been silent for two minutes. If it stays like this, look at the log of FlawForge."
	}
	if first := c.Inv.Bare().FirstPart(); c.Inv.Several() && first != nil && !c.user.TeamReader {
		x.Assets, x.Findings = len(first.Hosts), first.Count()
	} else {
		for _, f := range c.SourceFigures() {
			if f.Scanner == triage.Wazuh {
				x.Assets, x.Findings = f.Assets, f.Findings
			}
		}
	}
	if u, err := url.Parse(s.cfg.Indexer.URL); err == nil && c.user.Admin {
		x.Host = u.Host
	}
	if s.stale.Load() && !s.missing() {
		x.State, x.Since = "problem", x.Good
		x.Problem, x.Do = "Wazuh cannot be read, so decisions about its findings are paused.", "It is tried again by itself. The log of FlawForge says what is wrong."
	}
	x.NoLists, x.ListsWhy = s.noLists(c)
	if first := c.Inv.Bare().FirstPart(); first != nil && !c.user.TeamReader { // it names the versions of all agents
		x.sayVersion(first)
	}
	if first := c.Inv.Bare().FirstPart(); first != nil && c.user.Admin {
		x.sayStatus(first)
	}
	missing := s.missing() || c.Inv.Bare().FirstPart().IsVacant()
	if missing {
		x.State, x.Good, x.Tried, x.Next, x.Since = "new", "", "", "", ""
		if p := s.problemFor(c.ctx(), c.user); p != nil {
			x.State, x.Problem, x.Do, x.Tried, x.Next = "problem", p.Text, p.Do, p.At, p.Next
		}
	} else if s.refused.Load() == nil && s.cfg.Live {
		s.tellTrouble(c, &x)
	}
	if why := s.refused.Load(); why != nil && s.stale.Load() && !missing {
		x.Problem, x.Do = why.Short, "What was read before stays, and decisions about it are paused."
		if c.user.Admin {
			x.Problem = why.Long
		}
	}
	return x
}

// sayStatus says that the status of the agents is one of long ago, for administrators.
func (x *connection) sayStatus(inv *triage.Inventory) {
	if at := inv.AgentsListed(); at > 0 && time.Since(time.Unix(at, 0)) >= triage.StatusLasts {
		x.Note = strings.TrimSpace(x.Note + " The status of the agents has not been read since " + time.Unix(at, 0).UTC().Format("2006-01-02 15:04") + " UTC and stays as it was then. If AGENT_STATUS is on, the log of FlawForge says why.")
	}
}

// sayVersion says which Wazuh it is, and what that means.
func (x *connection) sayVersion(inv *triage.Inventory) {
	var release int
	if x.Version, release = scan.Version(inv); release == 5 {
		x.Note = strings.TrimSpace(x.Note + " " + only5)
	}
}

const only5 = "Reading Wazuh 5 was tested with 5.0.0, with Linux hosts and with records of Windows hosts. macOS and the update from Wazuh 4 were tested only with a simulator. A finding whose program is no longer in the list, or whose kernel was updated, stays open there."

// demoConnections are made up: one works and one does not.
func demoConnections(c *call, reports []*assets.Asset) []connection {
	now := time.Now().UTC().Truncate(time.Minute)
	stamp := func(before time.Duration) string { return moment(now.Add(-before)) }
	list := []connection{
		{ID: "demo-cluster", Name: "Production cluster", Kind: "trivy-operator", Title: "Trivy Operator", Scanner: "Trivy", Configured: true, Changed: 1, Minutes: 30, State: "ok", Good: stamp(11 * time.Minute), Tried: stamp(11 * time.Minute), Next: stamp(-19 * time.Minute), GoneDays: 3, Stopped: 1, Host: "kubernetes.example.org:6443"},
		{ID: "demo-office", Name: "Office network", Kind: "greenbone", Title: "Greenbone", Scanner: "Greenbone", Minutes: 60, State: "problem", Good: stamp(9 * time.Hour), Tried: stamp(14 * time.Minute), Next: stamp(-46 * time.Minute), Since: moment(c.Inv.Updated.Add(-8 * time.Hour)), Host: "greenbone.example.org:9390",
			Problem: "Greenbone refused the user name or the password.", Do: "Check both. The user must be one of Greenbone itself."},
	}
	for i := range list {
		if !c.user.Admin {
			list[i].Host = ""
		}
		for _, a := range reports {
			if slices.Contains(a.From, list[i].ID) {
				list[i].Assets, list[i].Findings, list[i].Reports = list[i].Assets+1, list[i].Findings+a.Findings, list[i].Reports+1
			}
		}
	}
	return list
}
