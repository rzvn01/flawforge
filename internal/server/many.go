package server

import (
	"cmp"
	"context"
	"log/slog"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Decisions for many findings, see app.SaveMany.

// newSet is what an analyst sends to accept many findings at once.
type newSet struct {
	triage.Choice
	Owner       string `json:"owner,omitempty" about:"ID of an owner team, or a name when there are no teams."`
	Expires     string `json:"expires" about:"Day on which it ends, such as 2027-01-31: at most 90 days from now, and 30 with high. Or never for no end date."`
	Reason      string `json:"reason,omitempty" about:"Saving needs one, whatever the settings say."`
	Again       string `json:"again,omitempty" about:"ID of the decision set that this one goes on from."`
	Fingerprint string `json:"fingerprint,omitempty" about:"From the preview. Nothing is saved when the list is another one now."`
}

func (n *newSet) app() *app.Many {
	return &app.Many{Choice: n.Choice, Owner: n.Owner, Expires: n.Expires, Reason: n.Reason, Before: n.Again, Fingerprint: n.Fingerprint}
}

type setApproval struct {
	Fingerprint string `json:"fingerprint" about:"Of today in the decision set: what you have seen is what you approve."`
}

type setEnding struct {
	Reason string `json:"reason,omitempty"`
}

// readySets gives a call everything that was saved until now, and refuses while a Wazuh server cannot be read.
func (s *Server) readySets(c *call) error {
	if err := s.catchUp(c); err != nil {
		return err
	}
	return s.pausedForAll(c)
}

func (s *Server) previewSet(c *call) (any, error) {
	if err := s.readySets(c); err != nil {
		return nil, err
	}
	out, list, err := c.PreviewMany(c.in.(*newSet).app())
	if err != nil {
		return nil, err
	}
	// To say what changed when somebody saves something else than this. Another replica does not know it, and says less.
	s.shownSets.get(out.Fingerprint, func() (*triage.Pairs, error) { return list, nil })
	return out, nil
}

func (s *Server) saveSet(c *call) (any, error) {
	if err := s.readySets(c); err != nil {
		return nil, err
	}
	in := c.in.(*newSet).app()
	shown, _ := s.shownSets.peek(in.Fingerprint)
	e, err := c.SaveMany(in, shown, c.who)
	if err != nil {
		return nil, err
	}
	if err := s.addSet(c, e, c.version, "Decision for many findings saved", "findings", e.Count, "cves", e.CVEs, "hosts", e.Hosts, "expires", e.Expires); err != nil {
		return nil, err
	}
	return made{v1 + "/decision-sets/" + e.ID, c.OneManySet(e.ID, c.who)}, nil
}

func (s *Server) addSet(c *call, e *triage.SetEntry, version, msg string, details ...any) error {
	sets, _ := c.SetsSeen()
	if err := s.db.AppendSets(c.ctx(), []triage.SetEntry{*e}, sets, c.Events.Len(), version); err != nil {
		return err
	}
	s.note(c, msg, append(details, "set", cmp.Or(e.Set, e.ID))...)
	s.metrics.decisions.Add(1)
	return s.stateFor(c)
}

func (s *Server) listSets(c *call) (any, error) { return longList(c, c.ManySets(c.who)), nil }

func (s *Server) showSet(c *call) (any, error) {
	if out := c.OneManySet(c.at("id"), c.who); out != nil {
		return out, nil
	}
	return nil, errorf(missing, "There is no such decision")
}

func (s *Server) approveSet(c *call) (any, error) {
	if err := s.readySets(c); err != nil {
		return nil, err
	}
	e, err := c.ApproveMany(c.at("id"), c.in.(*setApproval).Fingerprint, c.who)
	if err != nil {
		return nil, err
	}
	same, err := s.samePerson(c)
	if err != nil {
		return nil, err
	}
	asked := c.OneManySet(e.Set, c.who)
	e.SamePerson = same(asked.Actor, asked.Name)
	if err := s.addSet(c, e, c.version, "Decision for many findings approved"); err != nil {
		return nil, err
	}
	return s.showSet(c)
}

// endSet takes a set back. That opens findings, so it goes on while Wazuh cannot be read.
func (s *Server) endSet(c *call) (any, error) {
	if err := s.catchUp(c); err != nil {
		return nil, err
	}
	reason := ""
	if in, ok := c.in.(*setEnding); ok {
		reason = in.Reason
	}
	e, err := c.EndMany(c.at("id"), reason, c.in == nil, c.who)
	if err != nil {
		return nil, err
	}
	return nil, s.addSet(c, e, "", "Decision for many findings ended", "state", e.State)
}

func (s *Server) exportSet(c *call) (any, error) {
	rows, err := c.SetTable(c.q.Get("id"))
	if err != nil {
		return nil, err
	}
	return listFile(c, "decision-set", rows)
}

func (s *Server) exportChoice(c *call) (any, error) {
	rows, err := c.ChoiceTable(&triage.Choice{Package: c.q.Get("package"), NoFix: c.q.Get("noFix") == "yes", Group: c.q.Get("group"), Team: c.q.Get("team"), System: c.q.Get("system"), Kind: c.q.Get("kind"), Severity: c.level("severity")})
	if err != nil {
		return nil, err
	}
	return listFile(c, "findings-to-accept", rows)
}

func (c *call) level(name string) triage.Level {
	for _, l := range triage.Levels {
		if triage.Word(l) == c.q.Get(name) {
			return l
		}
	}
	return ""
}

// exploitedAge says how old the lists of exploited CVEs are that count here: the one that was read the longest ago decides,
// and one that is missing or too old counts for all.
func (s *Server) exploitedAge(lists string) (out app.ListAge) {
	if len(s.feeds.Missing(lists)) > 0 {
		return app.ListAge{}
	}
	var ages []app.ListAge
	if lists != feeds.EU {
		ages = append(ages, s.listAge(s.feeds.KEV, len(s.feeds.Exploited)))
	}
	if feeds.NeedsEU(lists) {
		ages = append(ages, s.listAge(s.feeds.EU, s.feeds.EU.Len()))
	}
	for i, x := range ages {
		old := out.Old || x.Old
		if i == 0 || x.Read.Before(out.Read) {
			out = x
		}
		out.Old = old
	}
	return out
}

// listAge says how old one of the lists is. The demo makes its own with every start.
func (s *Server) listAge(p *feeds.Part, size int) app.ListAge {
	if p == nil {
		if !s.cfg.Live && size > 0 {
			return app.ListAge{Read: time.Now()}
		}
		return app.ListAge{}
	}
	at, _ := time.Parse(time.RFC3339, p.At)
	if p.Len() == 0 {
		at = time.Time{} // an empty list says nothing about anything
	}
	return app.ListAge{Read: at, Old: p.Old(time.Now())}
}

// behind tells whether newer reports, or other hosts that wait, are saved than those of an inventory. It is asked after the
// sets were read, so an inventory that is not behind has everything that any of them was signed against. When the database
// cannot say, it counts as behind.
func (s *Server) behind(used string) bool {
	if s.guest != nil {
		return false // a copy of the demo has no other replica, and its reports are those of the fleet that all copies share
	}
	ctx, cancel := context.WithTimeout(s.quit, 10*time.Second)
	defer cancel()
	reports, err := s.db.ReportsMark(ctx)
	if err != nil {
		return true
	}
	waits, err := s.db.BlobMark(ctx, waitingBlob)
	return err != nil || reports+" "+waits != used
}

// keepBack notes for good what the sets do not hold any more. Otherwise a finding that was rated higher for a day would go back
// under its set by itself. Every state that was in use counts, also one that another has replaced since. Every replica does it,
// and one of them is first.
func (s *Server) keepBack(ctx context.Context) error {
	s.fresh()
	s.mu.Lock()
	add := s.unsaved
	s.mu.Unlock()
	if len(add) == 0 {
		return nil
	}
	if err := s.addBacks(ctx, add); err != nil {
		return err // the next states know it all the same, and the next try saves it
	}
	s.mu.Lock()
	// Somebody else can have saved the same meanwhile, and there can be more.
	s.unsaved = slices.DeleteFunc(slices.Clone(s.unsaved), func(e triage.SetEntry) bool {
		return slices.ContainsFunc(add, func(x triage.SetEntry) bool { return x.ID == e.ID })
	})
	s.mu.Unlock()
	return nil
}

// beforeChange has to come before anything that can take the reason away for which a finding left its set: another inventory,
// a report, a list of exploited CVEs, a setting. When it fails, that change waits. A replica that stops in between leaves
// nothing behind that only it knew.
func (s *Server) beforeChange(ctx context.Context) error {
	if err := s.db.SyncSets(ctx); err != nil {
		return err
	}
	now := time.Now()
	if !slices.ContainsFunc(triage.SetsOf(s.db.Sets()), func(x *triage.Set) bool { return !x.Over(now) }) {
		return nil
	}
	return s.keepBack(ctx)
}

// addBacks saves entries about what left the sets, without what is noted already.
func (s *Server) addBacks(ctx context.Context, all []triage.SetEntry) error {
	for try := 1; ; try++ {
		log, decisions := s.db.Sets(), len(s.db.Events())
		add := triage.Unnoted(log, all)
		if len(add) == 0 {
			return nil
		}
		err := s.db.AppendSets(ctx, add, len(log), decisions, "")
		if err == nil {
			n := 0
			for i := range add {
				for _, b := range add[i].Back {
					n += b.Count
				}
			}
			slog.Info("Findings left a decision for many findings", "decisions", len(add), "findings", n)
			return nil
		}
		if !store.Behind(err) || try == 30 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(1+rand.IntN(5*try)) * time.Millisecond):
		}
		if err := s.db.Sync(ctx); err != nil {
			return err
		}
	}
}

// tend is for the read loop: what is not saved yet is saved with the next round.
func (s *Server) tend(ctx context.Context) {
	report("What left the decisions for many findings could not be noted", s.keepBack(ctx))
}
