package server

import (
	"cmp"
	"encoding/json"
	"errors"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// paused refuses decisions about findings of Wazuh while they are too old. Those that only reports know go on. About
// names CVEs, or decisions by their ID.
func (s *Server) paused(c *call, about ...string) error {
	if c.Inv.Several() {
		return s.pausedOnSeveral(c, about)
	}
	if !s.stale.Load() {
		return nil
	}
	for _, name := range about {
		if e := c.Events.Find(func(e *triage.Event) bool { return e.ID == name }); e != nil {
			name = e.CVE
		}
		if by := c.SeenBy(name); by == 0 || by&triage.ByWazuh != 0 {
			return s.tooOld()
		}
	}
	return nil
}

// pausedForAll refuses what any finding of Wazuh may be part of, such as a decision for many.
func (s *Server) pausedForAll(c *call) error {
	if c.Inv.Several() {
		return s.pausedForAllOnSeveral(c)
	}
	if s.stale.Load() {
		return s.tooOld()
	}
	return nil
}

// tooOld says why decisions are paused with one Wazuh server.
func (s *Server) tooOld() error {
	if why := s.refused.Load(); why != nil {
		return errorf(conflict, "%s Decisions are paused until it can be read again.", why.Short)
	}
	return errorf(conflict, "The inventory is being read again. Decisions are paused for a few minutes; try again when the notice at the top is gone.")
}

// catchUp gives a call the state with everything saved until now.
func (s *Server) catchUp(c *call) error {
	if s.cfg.Live {
		if err := s.db.Sync(c.ctx()); err != nil {
			return err
		}
	}
	if err := s.keepBack(c.ctx()); err != nil && !store.Full(err) {
		return err
	}
	return s.stateFor(c)
}

// again has a decision worked out and checked anew when somebody else saved something at the same moment. Whether that
// matters is for the check to say.
func again(do func(*Server, *call) (any, error)) func(*Server, *call) (any, error) {
	return func(s *Server, c *call) (any, error) {
		for try := 1; ; try++ {
			out, err := do(s, c)
			if !store.Behind(err) || try == 30 {
				return out, err
			}
			select {
			case <-c.ctx().Done():
				return nil, c.ctx().Err()
			case <-time.After(time.Duration(1+rand.IntN(5*try)) * time.Millisecond):
			}
		}
	}
}

// save adds entries to the history.
func (s *Server) save(c *call, entries []triage.Event, msg string, details ...any) error {
	if err := c.onOwnHosts(entries); err != nil {
		return err
	}
	// The history of everybody counts, also for somebody who sees a part of it.
	all := c.everybody()
	if err := all.Room(c.who.Actor, entries, cmp.Or(s.mostDecisions, app.DecisionsADay)); err != nil {
		s.metrics.limited.Add(1)
		return err
	}
	if c.user.Decides {
		if err := c.RoomThisHour(c.who.Actor, len(entries)); err != nil {
			s.metrics.limited.Add(1)
			return err
		}
	}
	if err := s.db.Append(c.ctx(), entries, all.Events.Len(), all.version); err != nil {
		return err
	}
	s.note(c, msg, details...)
	s.metrics.decisions.Add(1)
	return s.stateFor(c)
}

// saveSeveral saves decisions that belong together. The answer names them, so that the person can undo them, and counts
// those that are there already.
func (s *Server) saveSeveral(c *call, entries []triage.Event, msg string, details ...any) (any, error) {
	entries, same := c.Unchanged(entries)
	if len(entries) > 0 {
		if err := s.save(c, entries, msg, append(details, "saved", len(entries), "unchanged", len(same))...); err != nil {
			return nil, err
		}
	}
	out := saved{IDs: []string{}, Unchanged: len(same)}
	for _, e := range entries {
		out.IDs = append(out.IDs, e.ID)
		out.Waiting = out.Waiting || slices.ContainsFunc(c.Sum.Waiting, func(w *triage.Event) bool { return w.ID == e.ID })
	}
	return made{value: out}, nil
}

// byToken answers a script whose decision the rules refuse with 422 and their reason in words.
func byToken(do route) route {
	return func(s *Server, c *call) (any, error) {
		out, err := do(s, c)
		if e, ok := errors.AsType[*app.Error](err); ok && c.user.Decides && e.Status == bad {
			err = errorf(http.StatusUnprocessableEntity, "%s", e.Text)
		}
		return out, err
	}
}

// claims refuses an API token what says that something was repaired or looked at: only a person can say that.
func (c *call) claims(state *triage.State) error {
	if c.user.Decides && state != nil && (*state == "Fixed" || *state == triage.Checked) {
		return errorf(http.StatusUnprocessableEntity, "An API token cannot mark something as fixed or as checked. A person does that in the pages.")
	}
	return nil
}

func (s *Server) preview(c *call) (any, error) {
	in := c.in.(*newDecision)
	if err := s.catchUp(c); err != nil {
		return nil, err
	}
	if err := s.paused(c, in.CVE); err != nil {
		return nil, err
	}
	if err := c.claims(in.State); err != nil {
		return nil, err
	}
	p, err := c.Propose(in.request(), c.who)
	if err != nil {
		return nil, err
	}
	if err := c.onOwnHosts([]triage.Event{p.Event}); err != nil {
		return nil, err
	}
	return c.Preview(p), nil
}

func (s *Server) decide(c *call) (any, error) {
	in := c.in.(*newDecision)
	if err := s.catchUp(c); err != nil {
		return nil, err
	}
	if err := s.paused(c, in.CVE); err != nil {
		return nil, err
	}
	if err := c.claims(in.State); err != nil {
		return nil, err
	}
	entries, err := c.Decide(in.request(), c.who)
	if err != nil {
		return nil, err
	}
	if _, same := c.Unchanged(entries); len(same) > 0 {
		value, err := s.decisionWith(c, same[0].ID)
		if d, ok := value.(decision); ok {
			d.Unchanged = true
			value = d
		}
		return made{v1 + "/decisions/" + same[0].ID, value}, err
	}
	e := &entries[0]
	if err := s.save(c, entries, "Decision saved", "cve", e.CVE, "scope", e.Scope, "value", e.Value, "state", e.State, "hosts", *e.Count); err != nil {
		return nil, err
	}
	value, err := s.decisionWith(c, e.ID)
	return made{v1 + "/decisions/" + e.ID, value}, err
}

// edit makes a new version of a decision.
func (s *Server) edit(c *call) (any, error) {
	in, id := c.in.(*decisionChange), c.at("id")
	revision, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err == nil {
		err = s.paused(c, id)
	}
	if err != nil {
		return nil, err
	}
	if err := c.ofOwnTeam(id); err != nil {
		return nil, err
	}
	entries, err := c.Edit(id, revision, in.app(), c.who)
	if err == nil {
		err = c.claims(&entries[0].State)
	}
	if err != nil {
		return nil, err
	}
	e := &entries[0]
	if err := s.save(c, entries, "Decision edited", "cve", e.CVE, "replaces", id, "state", e.State, "expires", e.Expires); err != nil {
		return nil, err
	}
	return s.decisionWith(c, e.ID)
}

// onHost works out decisions on several vulnerabilities of one host.
func (s *Server) onHost(c *call) (entries []triage.Event, replaced int, err error) {
	in := c.in.(*hostDecisions)
	revision, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err == nil {
		err = s.paused(c, in.CVEs...)
	}
	if err != nil {
		return nil, 0, err
	}
	if c.user.TeamReader && in.AnyVersion {
		return nil, 0, errorf(denied, "You decide on hosts of your teams, by name. A rule is for an analyst.")
	}
	entries, replaced, err = c.Bulk(c.host(), in.AnyVersion, in.CVEs, revision, in.app(), c.who)
	if err != nil || len(in.Severities) != len(entries) {
		return entries, replaced, err
	}
	for i := range entries {
		shown := slices.IndexFunc(triage.Levels, func(l triage.Level) bool { return triage.Word(l) == in.Severities[i] })
		if shown >= 0 && slices.Index(triage.Levels, entries[i].MaxSeverity) > shown {
			return nil, 0, errorf(conflict, "%s is rated higher now than on this page. Close this, look at it, and select it again.", entries[i].CVE)
		}
	}
	return entries, replaced, nil
}

func (s *Server) previewBulk(c *call) (any, error) {
	entries, replaced, err := s.onHost(c)
	return bulkPreview{len(entries), replaced, app.Shown(entries)}, err
}

func (s *Server) bulk(c *call) (any, error) {
	entries, _, err := s.onHost(c)
	if err != nil {
		return nil, err
	}
	if shown := c.in.(*hostDecisions).Fingerprint; shown != "" && shown != app.Shown(entries) {
		return nil, errorf(conflict, "The severity of a vulnerability changed meanwhile. Preview again to see what saving does now.")
	}
	return s.saveSeveral(c, entries, "Bulk decision saved", "host", c.host(), "cves", len(entries), "state", entries[0].State)
}

func (s *Server) revoke(c *call) (any, error) {
	in, id := c.in.(*revocation), c.at("id")
	revision, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err == nil {
		err = s.paused(c, id)
	}
	if err != nil {
		return nil, err
	}
	if err := c.ofOwnTeam(id); err != nil {
		return nil, err
	}
	entries, err := c.Revoke(id, in.Reason, revision, c.who)
	if err != nil {
		return nil, err
	}
	return nil, s.save(c, entries, "Decision revoked", "cve", entries[0].CVE, "state", entries[0].State)
}

func (s *Server) approve(c *call) (any, error) {
	return nil, s.settleAll(c, []string{c.at("id")}, (*app.World).Approve, "Decisions approved")
}

func (s *Server) approveAll(c *call) (any, error) {
	return nil, s.settleAll(c, c.in.(*someIDs).IDs, (*app.World).Approve, "Decisions approved")
}

func (s *Server) undo(c *call) (any, error) {
	return nil, s.settleAll(c, []string{c.at("id")}, (*app.World).Undo, "Decisions undone")
}

func (s *Server) undoAll(c *call) (any, error) {
	return nil, s.settleAll(c, c.in.(*someIDs).IDs, (*app.World).Undo, "Decisions undone")
}

// markSame marks approvals of an account that has a name or a mail address in common with the one that asked. Accounts are
// compared and not people, so one person with two of them can approve what the other one decided.
func (s *Server) markSame(c *call, entries []triage.Event) error {
	if !slices.ContainsFunc(entries, func(e triage.Event) bool { return e.Approves != "" }) {
		return nil
	}
	same, err := s.samePerson(c)
	if err != nil {
		return err
	}
	for i := range entries {
		e := &entries[i]
		if asked := c.Events.Find(func(old *triage.Event) bool { return e.Approves != "" && old.ID == e.Approves }); asked != nil {
			// Behind what an API token saved stands whoever made the token.
			e.SamePerson = e.SamePerson || same(asked.Actor, asked.Name) || asked.Maker != "" && same(asked.Maker, "")
		}
	}
	return nil
}

// samePerson returns what tells whether an account has a name or a mail address in common with the one that asks now.
func (s *Server) samePerson(c *call) (func(actor, name string) bool, error) {
	people, err := s.db.Users(c.ctx())
	if err != nil {
		return nil, err
	}
	records, err := s.db.Records(c.ctx())
	if err != nil {
		return nil, err
	}
	plain := func(text string) string { return strings.ToLower(strings.Join(strings.Fields(text), " ")) }
	signIns := s.usernames(c.ctx())
	known := func(actor string, more ...string) map[string]bool {
		out := map[string]bool{}
		for _, u := range people {
			if localActor+u.Username == actor {
				more = append(more, u.Username, u.Name)
			}
		}
		for _, r := range records {
			if r.Kind == store.FirstSignIn && r.Actor == actor {
				more = append(more, r.Name, r.Subject)
			}
		}
		more = append(more, signIns[actor]) // can be another mail address, which the name does not have
		for _, text := range more {
			if text = plain(text); text != "" {
				out[text] = true
			}
		}
		return out
	}
	mine := known(c.user.Actor, c.user.Name, c.user.Mail)
	return func(actor, name string) bool {
		for text := range known(actor, name) {
			if mine[text] {
				return true
			}
		}
		return false
	}, nil
}

// settleAll approves decisions or takes them back.
func (s *Server) settleAll(c *call, ids []string, how func(*app.World, []string, *app.User) ([]triage.Event, error), msg string) error {
	if err := s.catchUp(c); err != nil {
		return err
	}
	if err := s.paused(c, ids...); err != nil {
		return err
	}
	entries, err := how(c.World, ids, c.who)
	if err == nil {
		err = s.markSame(c, entries)
	}
	if err != nil {
		return err
	}
	return s.save(c, entries, msg, "count", len(entries))
}

func (s *Server) showSettings(c *call) (any, error) {
	saves := s.db.Settings()
	_, changes, err := s.rules.upTo(c.ctx(), c.Configured, s.db)
	if err != nil {
		return nil, err
	}
	out := currentSettings{Values: c.Settings, Defaults: s.base, Overrides: slices.AppendSeq([]string{}, maps.Keys(saves.Last.Values)), Channels: channels{s.hasMail(), s.channels.HasWebhook(), s.eventsState(c.ctx())}, Revision: saves.N, History: []settingsSave{}}
	slices.Sort(out.Overrides)
	for _, x := range slices.Backward(changes) {
		out.History = append(out.History, settingsSave{x.At, x.Actor, x.Name, append([]string{}, x.Changed...), x.Text})
	}
	return out, nil
}

func (s *Server) changeSettings(c *call) (any, error) {
	in := c.in.(*settingsChange)
	revision, err := in.number()
	if err == nil {
		err = s.catchUp(c)
	}
	if err != nil {
		return nil, err
	}
	saves := s.db.Settings()
	if revision != saves.N {
		return nil, errorf(conflict, "Settings changed. Reload and retry.")
	}
	values := map[string]json.RawMessage{}
	for key, value := range in.Values {
		values[key] = json.RawMessage(value)
	}
	next, changed, err := c.ChangeSettings(s.base, saves.Last.Values, values, s.hasMail(), s.channels.HasWebhook())
	if err != nil {
		return nil, err
	}
	if err := s.db.SaveSettings(c.ctx(), settingsEntry(c, next, changed), revision); err != nil {
		return nil, err
	}
	s.note(c, "Settings changed", "changed", changed)
	report("What left the decisions for many findings could not be noted", s.keepBack(c.ctx())) // the read loop tries again
	if err := s.stateFor(c); err != nil {
		return nil, err
	}
	return s.showSettings(c)
}

// settingsEntry is a line in the history of the settings.
func settingsEntry(c *call, values config.Overrides, changed []string) store.SettingsChange {
	if values == nil {
		values = config.Overrides{}
	}
	return store.SettingsChange{Values: values, Changed: changed, Actor: c.user.Actor, Name: c.user.Name, At: stamp()}
}
