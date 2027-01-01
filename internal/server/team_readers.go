package server

import (
	"cmp"
	"context"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Somebody with the role team-reader sees FlawForge as if only the hosts of the own teams existed. Such a person gets
// another state, made from a part of the inventory, and all answers that come from it alone are right by themselves. What
// asks the database or something that everybody shares has to look after itself, or is not there for this role.
//
// So each line of the table of the API says what it is for a team reader. One that says nothing is closed.

// forTeam says what an address gives somebody who sees only the hosts of some teams.
type forTeam int

const (
	unsaid  forTeam = iota // nobody has thought about it, so it is closed, and a test fails
	closed                 // not for this role
	onOwn                  // for those who also decide on the hosts of their teams, see onOwnHosts
	inView                 // comes from the state of the call and nothing else, see TestViewsUseTheirStateOnly
	sorted                 // also uses something that is about all hosts, and leaves out the others itself
	ownOnly                // only about the person who asks
	general                // nothing about this installation
)

func (f forTeam) open() bool { return f > onOwn }

// opens tells whether an address is there for a person who sees only the hosts of some teams.
func (f forTeam) opens(u *auth.User) bool { return f.open() || f == onOwn && u.TeamDecides }

const notForTeamReaders = "This is not for your role. You see only the hosts of your teams, and this would also tell about others."

// stateFor gives a call what its person may see. Nothing else may set the state of a call. When the part cannot be made,
// there is no answer at all.
func (s *Server) stateFor(c *call) error {
	c.state = s.fresh()
	s.identify(c)
	if !c.user.TeamReader || c.state == nil {
		return nil
	}
	whole := c.state
	c.state, c.whole = nil, whole
	part, err := s.parts.of(c.ctx(), s, whole, c.user.Groups)
	c.state = part
	return err
}

// Each part of the inventory takes some MB for a site with thousands of hosts.
const (
	mostParts     = 32
	mostPartBytes = 300 << 20
	partUnused    = 10 * time.Minute
)

// parts keeps the states of team readers, one for each set of teams.
type parts struct {
	mu   sync.Mutex
	all  map[string]*teamPart // by the teams
	turn uint64
	most int         // for tests: instead of mostParts
	tick *time.Timer // drops what nobody has used, while there is something

	once   sync.Once
	making chan struct{} // holds a value while one is made: that takes memory and a processor
}

type teamPart struct {
	state *state
	from  *triage.Origin
	in    []bool // the hosts, by their number in the whole
	bytes int
	used  time.Time
	turn  uint64 // counts the uses, because a clock can stand still between two of them

	// What it was made from. It must not stay in memory because of this.
	whole weak.Pointer[state]
	inv   weak.Pointer[triage.Inventory]
}

// ready returns the one for these teams when it is made from this state.
func (p *parts) ready(key string, whole *state) *state {
	p.mu.Lock()
	defer p.mu.Unlock()
	x := p.all[key]
	if x == nil || x.whole.Value() != whole {
		return nil
	}
	p.uses(x)
	return x.state
}

func (p *parts) uses(x *teamPart) {
	p.turn++
	x.used, x.turn = time.Now(), p.turn
}

func (p *parts) of(ctx context.Context, s *Server, whole *state, teams []string) (*state, error) {
	teams = slices.Compact(slices.Sorted(slices.Values(teams)))
	key := strings.Join(teams, "\x00")
	if made := p.ready(key, whole); made != nil {
		return made, nil
	}
	p.once.Do(func() { p.making = make(chan struct{}, 1) })
	select {
	case p.making <- struct{}{}:
		defer func() { <-p.making }()
	case <-time.After(reportWait):
		return nil, errorf(http.StatusServiceUnavailable, "FlawForge is busy. Try again in a minute.")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if made := p.ready(key, whole); made != nil { // somebody else has asked for it meanwhile
		return made, nil
	}
	p.mu.Lock()
	old := p.all[key]
	p.mu.Unlock()
	next := &teamPart{in: whole.HostsOf(teams), whole: weak.Make(whole), inv: weak.Make(whole.Inv)}
	var inv *triage.Inventory
	if old != nil && old.inv.Value() == whole.Inv && slices.Equal(old.in, next.in) {
		inv, next.from = old.state.Inv, old.from // only decisions or settings are new
	} else {
		inv, next.from = whole.Inv.Part(next.in)
	}
	world, err := whole.World.PartWith(teams, inv, next.from, s.notedTeams(ctx))
	if err != nil {
		slog.Error("What a team sees could not be worked out", failure(err)...)
		return nil, errorf(http.StatusServiceUnavailable, "What your teams see could not be worked out, so nothing is shown. Ask an administrator to look into the log.")
	}
	if inv.Updated.IsZero() {
		inv.Updated = s.started
	}
	next.state = &state{World: world, feeds: whole.feeds, checks: app.NewChecks(inv, whole.assessed), others: world.OwnOthers(whole.others), teams: newCache[string, []*app.TeamFigures](5*time.Minute, 1), summaries: newCache[string, *app.Management](time.Minute, 1)}
	if old != nil {
		world.After(old.state.World)
	}
	next.bytes = sizeOfPart(inv)
	p.keep(key, next)
	return next.state, nil
}

// notedTeams says which team each host had when it was noted last. When that cannot be read, a part says nothing about
// hosts that are gone.
func (s *Server) notedTeams(ctx context.Context) map[string]string {
	known, err := s.db.KnownHosts(ctx)
	if err != nil {
		slog.Error("The hosts of the past could not be read", failure(err)...)
	}
	out := make(map[string]string, len(known))
	for _, h := range known {
		out[h.ID] = h.Team
	}
	return out
}

// sizeOfPart is about how much memory a part and what is worked out from it take.
func sizeOfPart(inv *triage.Inventory) int {
	return 40*inv.Count() + 700*len(inv.CVEs) + 1500*len(inv.Hosts)
}

func (p *parts) keep(key string, x *teamPart) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.all == nil {
		p.all = map[string]*teamPart{}
	}
	p.uses(x)
	p.all[key] = x
	for other, y := range p.all { // a new inventory has replaced theirs, so they have to be made again anyway
		if y.inv != x.inv {
			delete(p.all, other)
		}
	}
	for {
		size, oldest := 0, ""
		for other, y := range p.all {
			if size += y.bytes; other != key && (oldest == "" || y.turn < p.all[oldest].turn) {
				oldest = other
			}
		}
		if len(p.all) == 1 || len(p.all) <= cmp.Or(p.most, mostParts) && size <= mostPartBytes {
			break
		}
		delete(p.all, oldest)
	}
	if p.tick == nil {
		p.tick = time.AfterFunc(partUnused, p.drop)
	}
}

// drop forgets what nobody has used for a while.
func (p *parts) drop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for key, x := range p.all {
		if time.Since(x.used) >= partUnused {
			delete(p.all, key)
		}
	}
	if p.tick = nil; len(p.all) > 0 {
		p.tick = time.AfterFunc(partUnused/2, p.drop)
	}
}

// ownConnections are those that have read something about the hosts of a call. Wazuh stays the first one.
func (s *Server) ownConnections(c *call, all []connection) (out []connection) {
	own, servers := map[string]bool{}, map[string]bool{}
	for n := range c.Inv.Hosts {
		for _, key := range c.Inv.Servers(&c.Inv.Hosts[n]) {
			servers[key] = true
		}
	}
	for _, a := range s.reports.Load().All() {
		if c.Inv.Host(a.Host) >= 0 {
			for _, id := range slices.Concat(a.From, a.Also) {
				own[id] = true
			}
		}
	}
	for i, x := range all {
		if i == 0 && (s.scanner != nil || !s.cfg.Live) {
			if !slices.ContainsFunc(c.Inv.Hosts, func(h triage.Host) bool { return h.SeenBy()&triage.ByWazuh != 0 }) {
				x.State = "ok"
			}
			out = append(out, x)
		} else if own[x.ID] || servers[triage.KeyOf(x.ID)] {
			out = append(out, x)
		}
	}
	return out
}

// leaveOut takes away the names of the connections. That something cannot be read stays, because the figures of the person
// can be old then.
func (x *syncing) leaveOut() {
	x.Connections = min(x.Connections, 1)
	if len(x.Failing) > 0 {
		first := slices.MinFunc(x.Failing, func(a, b failing) int { return strings.Compare(a.Since, b.Since) })
		x.Failing = []failing{{"A scanner", first.Since}}
	}
}

// teamsKnown tells why somebody who sees only the hosts of the own teams sees none.
func teamsKnown(u *auth.User) (why string) {
	switch {
	case !u.TeamReader || len(u.Groups) > 0:
		return ""
	case u.GroupsOverage:
		return "Your account is in too many groups for the sign-in, so your teams are not known and you see no hosts. Ask the administrator of the sign-in to send only the groups that FlawForge needs."
	}
	return "You see only the hosts of your teams, and you are in no team that FlawForge knows. Ask an administrator to add you to one."
}

// someTeamReaders tells whether the role is in use, so that people who write a note know who can read it.
func (s *Server) someTeamReaders(ctx context.Context) bool {
	some, err := s.teamReadersSetUp(ctx)
	return some && err == nil
}

// teamReadersSetUp tells whether there can be such people: by the configuration or by an account.
func (s *Server) teamReadersSetUp(ctx context.Context) (bool, error) {
	if s.cfg.SignIn == nil || !s.cfg.Live {
		return false, nil
	}
	if s.cfg.SignIn.TeamReaders() {
		return true, nil
	}
	return s.teamReaders.get("", func() (bool, error) {
		all, err := s.db.Users(ctx)
		for i := range all {
			if all[i].Role == auth.TeamReader || all[i].Role == auth.TeamAnalyst {
				return true, err
			}
		}
		return false, err
	})
}

const notOfYourTeam = "This decision is not one of your team, or it also holds on hosts of others. Ask an analyst or an administrator."

// onOwnHosts is the last look at what somebody saves who decides only on the hosts of the own teams. Everything that such a
// person saves comes through here, so nothing else has to be right for it: each decision names its hosts, all of them are
// hosts of these teams now, and it is no rule. What is taken back is a decision of the same kind.
func (c *call) onOwnHosts(entries []triage.Event) error {
	if !c.user.TeamReader {
		// A change of what a team decided is a copy of it. The note of somebody who sees all hosts can name others.
		for i := range entries {
			entries[i].ByTeam = false
		}
		return nil
	}
	if !c.user.TeamDecides || c.whole == nil {
		return errorf(denied, notForTeamReaders)
	}
	for i := range entries {
		e := &entries[i]
		switch {
		case e.Approves != "":
			return errorf(denied, "An analyst or an administrator approves decisions.")
		case e.Revokes != "":
			if err := c.ofOwnTeam(e.Revokes); err != nil {
				return err
			}
			continue
		case e.Replaces != "":
			if err := c.ofOwnTeam(e.Replaces); err != nil {
				return err
			}
			e.Also = c.saved(e.Replaces).Also // the person does not see that another server knows these hosts
		}
		if e.Future || e.Scope != "host" && e.Scope != "selection" || len(e.Hosts) == 0 || !c.allOwn(e.Hosts) || !c.allOwn(e.Also) {
			return errorf(denied, "You decide on hosts of your teams, by name. A rule, or a decision for a group or all hosts, is for an analyst.")
		}
		if e.OwnerGroup == "" || !slices.Contains(c.user.Groups, e.OwnerGroup) {
			return errorf(bad, "Choose one of your teams as the owner")
		}
		e.ByTeam = true
	}
	return nil
}

// allOwn tells whether hosts belong to the teams of the person, by the inventory of everybody.
func (c *call) allOwn(ids []string) bool {
	for _, id := range ids {
		n := c.whole.Inv.Known(id)
		if n < 0 || c.Inv.Known(id) < 0 {
			return false
		}
		if team := c.whole.TeamOf(n); team == "" || team == "none" || !slices.Contains(c.user.Groups, team) {
			return false
		}
	}
	return true
}

// saved is an entry of the history of everybody, or nil.
func (c *call) saved(id string) *triage.Event {
	return c.whole.Events.Find(func(e *triage.Event) bool { return e.ID == id })
}

// ofOwnTeam refuses to change a decision that somebody else made, or that holds on a host of others. The answer is the same
// for one that is not there: it must not tell that there is one.
func (c *call) ofOwnTeam(id string) error {
	if !c.user.TeamReader {
		return nil
	}
	e := c.saved(id)
	if e == nil || !e.ByTeam || e.Future || !c.allOwn(e.Hosts) || !c.allOwn(e.Also) {
		return errorf(denied, notOfYourTeam)
	}
	return nil
}
