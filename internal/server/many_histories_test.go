package server

import (
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/feeds"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

var (
	manyHistories = flag.Int("manyhistories", 60, "how many random histories of a site with two servers")
	manyFirst     = flag.Int("manyfirst", 0, "the first of them")
	manySteps     = flag.Int("manysteps", 45, "steps in each")
	manyHard      = flag.Bool("manyhard", false, "also: an agent gets its earlier ID back, a report's host is joined and separated, a CVE is exploited while the host is away")
)

// The site as it really is. The servers see it only through Wazuh, reports and lists.
type thing struct {
	kind, id, name, group, os, build string
	gone                             bool
	was                              []string          // earlier IDs
	flaws, before                    map[string]*fault // by CVE, and those that are gone
}

type fault struct {
	level int
	pkgs  []string
	since time.Time
}

func (f *fault) copy() *fault { x := *f; x.pkgs = slices.Clone(f.pkgs); return &x }

// seenThing is what one read or one report said.
type seenThing struct {
	thing
	fixed map[string]bool // "CVE package"
}

// replica is a server with what it was told.
type replica struct {
	*Server
	name    string
	version int
	wazuh   map[string]*seenThing
	kev     map[string]bool
	epss    map[string]int
}

// signed is a signature under one finding. Out is why it does not count any more, and by which replica that was seen; saved
// says that the replica has had its turn to write it down.
type signed struct {
	set, cve, host, name, build string
	choice                      triage.Choice
	level                       int
	noFix                       bool
	pkgs                        []string
	events                      int
	read                        int // the read of Wazuh that the one who saved it had
	out, by                     string
	saved                       bool
}

type manyHistory struct {
	t       *testing.T
	r       *rand.Rand
	seed    int
	cfg     *config.Config
	file    string
	on      []*replica
	things  []*thing
	fixes   map[string]bool
	kev     map[string]bool
	epss    map[string]int
	reports map[string]*seenThing // by the ID of the host in the inventory
	latest  *store.Snapshot
	told    map[string]*seenThing
	version int
	list    []*signed
	log     []string
	count   map[string]int
}

var manyCVEs = []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6"}
var manyPkgs = []string{"openssl", "bash", "zlib"}

func (h *manyHistory) fail(format string, args ...any) {
	h.t.Helper()
	h.t.Fatalf("history %d: %s\n  %s", h.seed, fmt.Sprintf(format, args...), strings.Join(h.log, "\n  "))
}

func (h *manyHistory) ok(err error) {
	h.t.Helper()
	if err != nil {
		h.fail("%v", err)
	}
}

func (h *manyHistory) start(name string) *replica {
	s, err := prepare(h.cfg)
	h.ok(err)
	// Two servers write into one file here, which only this test does: each waits until the other one is through.
	s.db, err = store.OpenSQLite(h.t.Context(), h.file+"?_pragma=busy_timeout(30000)&_txlock=immediate")
	h.ok(err)
	s.auth = auth.Demo(accounts{s.db}, true)
	rep := &replica{Server: s, name: name, kev: maps.Clone(h.kev), epss: maps.Clone(h.epss)}
	s.scanner = &programs{played{func() *triage.Inventory { return h.wazuh() }}, h}
	h.ok(s.db.Sync(h.t.Context()))
	h.ok(s.startReports(h.t.Context()))
	return rep
}

// programs is that Wazuh with the lists of programs. A package is in the list of a host while a flaw of it is.
type programs struct {
	played
	h *manyHistory
}

func (x *programs) Installed(_ context.Context, agents, names []string) (map[string]map[string][]string, error) {
	out := map[string]map[string][]string{}
	for _, id := range agents {
		out[id] = map[string][]string{"base": {"1"}}
		for _, at := range x.h.things {
			if at.id != id && !strings.HasPrefix(at.id, id+"@") {
				continue
			}
			for _, f := range at.flaws {
				for _, pkg := range f.pkgs {
					out[id][pkg] = []string{"3.0.1"}
				}
			}
		}
	}
	return out, nil
}

// wazuh is what Wazuh would answer now.
func (h *manyHistory) wazuh() *triage.Inventory {
	b := triage.NewBuilder()
	for _, x := range h.things {
		if x.kind != "agent" || x.gone {
			continue
		}
		at := &triage.Host{ID: x.id, Name: x.name, OS: x.os, Group: x.group, Agent: &triage.Agent{Status: "active", LastSeen: stamp()}}
		b.AddHost(at)
		for _, cve := range slices.Sorted(maps.Keys(x.flaws)) {
			for _, pkg := range x.flaws[cve].pkgs {
				rec := &triage.Record{CVE: cve, Severity: triage.Levels[x.flaws[cve].level], Package: pkg, Version: "3.0.1", Seen: x.flaws[cve].since}
				if h.fixes[cve+" "+pkg] {
					rec.Condition = "Package less than 3.0.9"
				}
				h.ok(b.Add(at, rec))
			}
		}
	}
	return b.Finish(time.Now())
}

func (h *manyHistory) seen(x *thing) *seenThing {
	out := &seenThing{*x, maps.Clone(h.fixes)}
	out.flaws = map[string]*fault{}
	for cve, f := range x.flaws {
		out.flaws[cve] = f.copy()
	}
	return out
}

func (h *manyHistory) read(s *replica) {
	h.catch(s)
	var before *triage.Inventory
	if s.inventory != nil && s.version > 0 {
		before = s.inventory.Inventory.Base()
	}
	inv, err := s.scan(h.t.Context(), before)
	h.ok(err)
	h.version++
	told := map[string]*seenThing{}
	for _, x := range h.things {
		if x.kind == "agent" && !x.gone {
			told[x.id] = h.seen(x)
		}
	}
	h.latest, h.told = &store.Snapshot{Inventory: inv, Version: fmt.Sprint(h.version)}, told
	h.use(s)
}

// catch gives a replica the inventory that another one stored.
func (h *manyHistory) catch(s *replica) {
	h.ok(s.syncReports(h.t.Context()))
	if s.version != h.version {
		h.use(s)
	}
}

func (h *manyHistory) use(s *replica) {
	inv, err := triage.DecodeAfter(packedUp(h.latest.Inventory), nil)
	h.ok(err)
	h.ok(s.take(h.t.Context(), &store.Snapshot{Inventory: inv, Version: h.latest.Version}, time.Now()))
	s.version, s.wazuh = h.version, h.told
}

func (h *manyHistory) hand(s *replica, x *thing) {
	r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: x.kind, Name: x.name, OS: x.os}, Scanned: time.Now(), Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
	if x.kind == "image" {
		r.Asset.ID = x.build
	}
	for _, pkg := range manyPkgs {
		r.Packages.Put("deb", pkg, "9")
	}
	for _, cve := range slices.Sorted(maps.Keys(x.flaws)) {
		for _, pkg := range x.flaws[cve].pkgs {
			f := finding(cve, string(triage.Levels[x.flaws[cve].level]), "1", "")
			if f.Package = pkg; h.fixes[cve+" "+pkg] {
				f.Fixed = "2"
			}
			r.Findings = append(r.Findings, f)
			r.Packages.Put("deb", pkg, "1")
		}
	}
	got, err := s.takeReports(h.t.Context(), []parser.Report{r}, handedBy{who: "x", group: x.group})
	h.ok(err)
	if got[0].Refused != "" {
		h.fail("refused: %s", got[0].Refused)
	}
	delete(h.reports, x.id)
	x.id = s.asset(x.name).Host
	h.reports[x.id] = h.seen(x)
}

func (h *manyHistory) feed(s *replica) {
	kev, epss := &feeds.Part{Kind: "kev", Date: today(), At: store.Stamp(time.Now()), Exploited: map[string]app.Exploit{"CVE-99": {Added: "2026-01-01"}}}, &feeds.Part{Kind: "epss", Date: today(), At: store.Stamp(time.Now()), Chance: map[string]app.Probability{"CVE-99": 1}}
	for id := range h.kev {
		kev.Exploited[id] = app.Exploit{Added: today()}
	}
	for id, n := range h.epss {
		epss.Chance[id] = app.Probability(n) * 100000
	}
	s.useFeeds([]*feeds.Part{kev, epss})
	s.kev, s.epss = maps.Clone(h.kev), maps.Clone(h.epss)
}

// as makes the call of a person.
func (h *manyHistory) as(s *replica, who, id string, in any) *call {
	r := httptest.NewRequest("POST", "/", nil).WithContext(h.t.Context())
	r.SetPathValue("id", id)
	c := &call{r: r, q: url.Values{}, in: in, user: &auth.User{Name: who, Actor: who, Edit: true, Admin: who == "root", Groups: []string{}}}
	h.ok(s.db.Sync(h.t.Context()))
	c.state = s.fresh()
	s.identify(c)
	return c
}

// facts returns what a replica was told about a host of its inventory.
func (h *manyHistory) facts(s *replica, id string) *seenThing {
	x, y := s.wazuh[id], h.reports[id]
	if x == nil || y == nil {
		return cmp.Or(x, y)
	}
	both := &seenThing{x.thing, maps.Clone(x.fixed)} // a report's host that is joined with one of Wazuh
	both.flaws = maps.Clone(x.flaws)
	for cve, f := range y.flaws {
		if of := both.flaws[cve]; of == nil {
			both.flaws[cve] = f
		} else {
			all := of.copy()
			for _, pkg := range f.pkgs {
				if !slices.Contains(all.pkgs, pkg) {
					all.pkgs = append(all.pkgs, pkg)
				}
			}
			both.flaws[cve] = all
		}
		for _, pkg := range f.pkgs { // a fix is known when both have one for it
			both.fixed[cve+" "+pkg] = y.fixed[cve+" "+pkg] && (x.flaws[cve] == nil || x.fixed[cve+" "+pkg])
		}
	}
	return both
}

func teamAt(s *replica, n int) string { return s.now.Load().TeamOf(n) }

// judge looks at what a replica shows now, and takes back each signature whose finding is not as it was signed.
func (h *manyHistory) judge(s *replica) {
	h.ok(s.syncReports(h.t.Context()))
	h.ok(s.db.Sync(h.t.Context()))
	now := s.fresh()
	events := s.db.Events()
	agreed := map[string]int{}
	for i, e := range events {
		if e.Approves != "" {
			agreed[e.Approves] = i
		}
	}
	for _, x := range h.list {
		if x.out != "" {
			continue
		}
		n := now.Inv.Exactly(x.host)
		i := now.Inv.CVE(x.cve)
		out := func(why string) {
			if x.out == "" {
				x.out, x.by, x.saved = why, s.name, false
				h.count["out: "+why]++
			}
		}
		if s.kev[x.cve] && (n >= 0 || *manyHard) {
			out("exploited")
		}
		if s.epss[x.cve] >= 1000 && (n >= 0 || *manyHard) {
			out("likely")
		}
		if n < 0 {
			// The same machine under another ID, with the finding open there.
			for m := range now.Inv.Hosts {
				if *manyHard && strings.EqualFold(now.Inv.Hosts[m].Name, x.name) && i >= 0 && now.Inv.Finding(i, m) >= 0 {
					out("another ID")
				}
			}
			continue
		}
		at := &now.Inv.Hosts[n]
		for k, e := range events {
			if e.CVE != x.cve || e.Approves != "" || e.Revokes != "" {
				continue
			}
			if a, yes := agreed[e.ID]; e.Waiting {
				if !yes {
					continue
				}
				k = a
			}
			if k >= x.events && (slices.Contains(e.Hosts, x.host) || e.Future && triage.Matches(at, e.Scope, e.Value)) {
				out("decided")
			}
		}
		// What a replica read from Wazuh before the read that was signed against says nothing about what was signed: it
		// is older than it. So it cannot know that a finding is gone or another one.
		if s.version < x.read {
			continue
		}
		if i < 0 || now.Inv.Finding(i, n) < 0 {
			out("gone")
			continue
		}
		p := now.Inv.Finding(i, n)
		level := int(now.Inv.Code[p] >> 7)
		build := ""
		if at.Image != nil {
			build = at.Image.Build
		}
		switch c := x.choice; {
		case level > x.level || level == 0:
			out("rated")
		case !strings.EqualFold(at.Name, x.name):
			out("name")
		case build != x.build:
			out("build")
		case c.Group != "" && at.Group != c.Group, c.Team != "" && teamAt(s, n) != c.Team, c.System != "" && triage.OSFamily(at.OS) != c.System:
			out("moved")
		}
		if f := h.facts(s, x.host); f != nil && f.flaws[x.cve] != nil && now.Inv.Lost(p) == nil {
			known := true
			for _, pkg := range f.flaws[x.cve].pkgs {
				if !slices.Contains(x.pkgs, pkg) {
					out("package")
				}
				known = known && f.fixed[x.cve+" "+pkg]
			}
			if x.choice.Package != "" && !slices.Contains(f.flaws[x.cve].pkgs, x.choice.Package) {
				out("package")
			}
			if x.noFix && known {
				out("fix")
			}
		}
	}
}

// turn is the turn of the read loop.
func (h *manyHistory) turn(s *replica) {
	h.catch(s)
	h.judge(s)
	s.tend(h.t.Context())
	for _, x := range h.list {
		if x.by == s.name {
			x.saved = true
		}
	}
}

func (h *manyHistory) setNow(s *replica, id string) *triage.Set {
	for _, x := range triage.SetsOf(s.db.Sets()) {
		if x.ID == id {
			return x
		}
	}
	return nil
}

// check compares what a replica shows with the signatures.
func (h *manyHistory) check(s *replica, step string) {
	h.t.Helper()
	h.judge(s)
	now := s.fresh()
	total := 0
	sets := map[string]*triage.Set{}
	for _, x := range triage.SetsOf(s.db.Sets()) {
		sets[x.ID] = x
	}
	about := map[[2]string][]*signed{}
	for _, x := range h.list {
		about[[2]string{x.cve, x.host}] = append(about[[2]string{x.cve, x.host}], x)
	}
	for i := range now.Inv.CVEs {
		cve := now.Inv.CVEs[i].ID
		on := now.Sum.Applied[i]
		for p := int(now.Inv.First[i]); p < int(now.Inv.First[i+1]); p++ {
			host, by := now.Inv.Hosts[now.Inv.On[p]].ID, ""
			if on != nil && on[p-int(now.Inv.First[i])] != nil {
				e := on[p-int(now.Inv.First[i])]
				if e.State == "Risk accepted" {
					total++
				}
				if e.Scope == triage.ManyScope {
					by = e.ID
				}
			}
			var right, wrong *signed
			for _, x := range about[[2]string{cve, host}] {
				set := sets[x.set]
				force := set.Ending == nil && (!set.Waiting || set.Approval != nil && set.Approval.Actor != set.Actor) && set.Expires > today()
				if force && x.out == "" {
					right = x
				} else if x.set == by {
					wrong = x
				}
			}
			switch {
			case by != "" && right == nil:
				if wrong != nil && wrong.out != "" && !wrong.saved && wrong.by != s.name {
					continue // another replica knows, and has not had its turn
				}
				if wrong == nil {
					h.fail("after %q on %s: %s on %s is accepted and nobody has signed it", step, s.name, cve, host)
				}
				h.fail("after %q on %s: %s on %s is accepted by %s, and it came back (%s, seen by %s)", step, s.name, cve, host, wrong.set[:4], wrong.out, wrong.by)
			case by != "" && right.set != by:
				h.fail("after %q on %s: %s on %s is accepted by the wrong one", step, s.name, cve, host)
			case by != "":
				h.count["accepted"]++
			case right != nil && s.version < right.read:
				h.count["open on a replica that is behind"]++
			case right != nil:
				h.count["open earlier than needed"]++
				if len(right.pkgs) == 1 {
					h.count["the same with one package"]++
					if h.count["the same with one package"] <= 3 {
						h.t.Logf("history %d after %q on %s: %s on %s is open and nothing has happened to it", h.seed, step, s.name, cve, host)
					}
				}
				right.out, right.by = "early", s.name
			}
		}
	}
	if got := now.Figures(&app.User{Name: "x", Actor: "x"}).Totals[3]; got != total {
		h.fail("after %q: the overview says %d accepted, and there are %d", step, got, total)
	}
	if got := now.Standings()["all"].Accepted; got == nil || got[0]+got[1]+got[2]+got[3]+got[4] != total {
		h.fail("after %q: the figures of the day say %v accepted, and there are %d", step, got, total)
	}
}

func oneOf[T any](r *rand.Rand, all ...T) T { return all[r.IntN(len(all))] }

func (h *manyHistory) anyThing(kinds ...string) *thing {
	var some []*thing
	for _, x := range h.things {
		if len(kinds) == 0 || slices.Contains(kinds, x.kind) {
			some = append(some, x)
		}
	}
	return oneOf(h.r, some...)
}

func (h *manyHistory) flaw(x *thing) string {
	if len(x.flaws) == 0 {
		return ""
	}
	return oneOf(h.r, slices.Sorted(maps.Keys(x.flaws))...)
}

func (h *manyHistory) repair(x *thing, cve string) {
	x.before[cve] = x.flaws[cve]
	delete(x.flaws, cve)
}

func (h *manyHistory) newFlaw(x *thing, cve string) {
	f := &fault{level: oneOf(h.r, 0, 1, 1, 2, 2, 2, 3, 3, 4), since: time.Now().Add(-time.Duration(h.r.IntN(60)) * 24 * time.Hour)}
	for _, pkg := range manyPkgs {
		if h.r.IntN(3) == 0 {
			f.pkgs = append(f.pkgs, pkg)
		}
	}
	if len(f.pkgs) == 0 {
		f.pkgs = []string{"openssl"}
	}
	x.flaws[cve] = f
}

func (h *manyHistory) sign(s *replica, who string) string {
	r := h.r
	in := &newSet{Choice: triage.Choice{Package: oneOf(r, manyPkgs...), Severity: oneOf[triage.Level](r, "Medium", "High", "High")}, Owner: oneOf(r, "a", "b"), Reason: "x", Expires: inDays(1 + r.IntN(28))}
	if r.IntN(3) == 0 {
		in.Package, in.NoFix, in.Severity = "", true, "Medium"
	}
	if r.IntN(3) == 0 {
		in.Group = oneOf(r, "Test", "Live")
	}
	if r.IntN(4) == 0 {
		in.Team = oneOf(r, "a", "b")
	}
	if r.IntN(4) == 0 {
		in.System = "Ubuntu 22.04"
	}
	if r.IntN(6) == 0 {
		in.Kind = oneOf(r, "host", "image")
	}
	out, err := s.previewSet(h.as(s, who, "", in))
	h.ok(err)
	p := out.(*app.ManyPreview)
	if p.Count == 0 {
		return "sign: nothing on the list"
	}
	in.Fingerprint = p.Fingerprint
	to := s
	if r.IntN(3) == 0 { // the other replica saves it, when it has the same list
		to = oneOf(r, h.on...)
	}
	saved, err := again((*Server).saveSet)(to.Server, h.as(to, who, "", in))
	if err != nil {
		if to == s {
			h.fail("saving what was shown: %v", err)
		}
		return "sign: " + err.Error()
	}
	id := saved.(made).value.(*app.ManySet).ID
	set := h.setNow(to, id)
	list, err := set.Pairs.List()
	h.ok(err)
	if len(list) != p.Count {
		h.fail("%d were shown and %d are saved", p.Count, len(list))
	}
	now, events := to.fresh(), to.db.Events()
	for _, y := range list {
		at := set.Pairs.Hosts[y.Host]
		x := &signed{set: id, cve: set.Pairs.CVEs[y.CVE], host: at.ID, name: at.Name, build: at.Build, choice: *set.Choice, noFix: y.NoFix, events: len(events), read: to.version}
		n, i := now.Inv.Exactly(x.host), now.Inv.CVE(x.cve)
		pos := now.Inv.Finding(i, n)
		x.level = int(now.Inv.Code[pos] >> 7)
		f := h.facts(to, x.host)
		if now.Inv.Hosts[n].HeldSince != "" && (f == nil || f.flaws[x.cve] == nil) {
			// The host suddenly has far fewer findings, so the program keeps those of before until it is sure.
			f = &seenThing{thing: thing{flaws: map[string]*fault{x.cve: {pkgs: set.Pairs.Names[y.Names]}}}}
			h.count["signed on a host that is held"]++
		}
		if f == nil || f.flaws[x.cve] == nil {
			h.fail("%s on %s is on a list, and nobody reports it", x.cve, x.host)
		}
		x.pkgs = f.flaws[x.cve].pkgs
		known := true
		for _, pkg := range x.pkgs {
			known = known && f.fixed[x.cve+" "+pkg]
		}
		if known && x.noFix { // one that only another host of this system knows is right too
			h.fail("%s on %s: a fix is known %v, and the list says no fix %v", x.cve, x.host, known, x.noFix)
		}
		most := slices.Index(triage.Levels, x.choice.Severity)
		if x.level == 0 || x.level > most || x.level > 3 || to.kev[x.cve] || to.epss[x.cve] >= 1000 || x.choice.Package != "" && !slices.Contains(x.pkgs, x.choice.Package) || x.choice.NoFix && !x.noFix {
			h.fail("%s on %s may not be on a list: %+v", x.cve, x.host, x)
		}
		over := map[string]bool{}
		agreed := map[string]bool{}
		for _, e := range events {
			over[e.Revokes], over[e.Replaces] = true, true
			agreed[e.Approves] = true
		}
		for _, e := range events {
			if e.CVE == x.cve && e.Approves == "" && e.Revokes == "" && !over[e.ID] && (e.Expires == "" || e.Expires > today()) && slices.Contains(e.Hosts, x.host) {
				h.fail("%s on %s is on a list, and somebody has decided on it: %+v", x.cve, x.host, e)
			}
		}
		h.list = append(h.list, x)
	}
	h.count["signatures"] += len(list)
	return fmt.Sprintf("sign %s on %s (saved on %s) by %s: %+v, %d findings, waits %v", id[:4], s.name, to.name, who, in.Choice, p.Count, set.Waiting)
}

func (h *manyHistory) approve(s *replica) string {
	h.ok(s.db.Sync(h.t.Context()))
	for _, set := range triage.SetsOf(s.db.Sets()) {
		if !set.Asks(time.Now()) {
			continue
		}
		who := oneOf(h.r, "ann", "bob", "root")
		if who == set.Actor && h.r.IntN(4) > 0 {
			who = "root"
		}
		out, err := s.showSet(h.as(s, who, set.ID, nil))
		h.ok(err)
		today := out.(*app.ManySet).Today
		if today.Count == 0 {
			return "approve: nothing left"
		}
		_, err = again((*Server).approveSet)(s.Server, h.as(s, who, set.ID, &setApproval{today.Fingerprint}))
		if err != nil && slices.ContainsFunc(h.list, func(x *signed) bool { return x.set == set.ID && s.version < x.read }) {
			return "approve: on a replica that is behind"
		}
		if who == set.Actor {
			if err == nil {
				h.fail("%s approved the own decision", who)
			}
			return "approve: own"
		}
		if err != nil {
			if s.fresh().Settings.Approval == "admin" && who != "root" || s.fresh().Settings.Approval == "off" && who != "root" {
				return "approve: not allowed"
			}
			h.fail("approving what was shown: %v", err)
		}
		if a := s.fresh().Settings.Approval; who != "root" && a != "analyst" {
			h.fail("%s approved with the setting %q", who, a)
		}
		a := h.setNow(s, set.ID).Approval
		list, err := a.Pairs.List()
		h.ok(err)
		if len(list) != today.Count {
			h.fail("the approver was shown %d and approved %d", today.Count, len(list))
		}
		shown := map[string]triage.Pair{}
		for _, y := range list {
			shown[a.Pairs.CVEs[y.CVE]+" "+a.Pairs.Hosts[y.Host].ID] = y
		}
		for _, x := range h.list {
			if x.set != set.ID {
				continue
			}
			y, ok := shown[x.cve+" "+x.host]
			delete(shown, x.cve+" "+x.host)
			if !ok {
				if x.out == "" {
					x.out, x.by, x.saved = "not approved", s.name, true
				}
				continue
			}
			if x.out != "" && (x.saved || x.by == s.name) {
				h.fail("%s on %s is approved, and it came back before (%s)", x.cve, x.host, x.out)
			}
			if x.out != "" {
				continue
			}
			// The approver signs what is there now.
			f := h.facts(s, x.host)
			x.level, x.noFix = min(x.level, int(y.Level)), x.noFix || y.NoFix
			if f.flaws[x.cve] != nil {
				both := slices.DeleteFunc(slices.Clone(x.pkgs), func(p string) bool { return !slices.Contains(f.flaws[x.cve].pkgs, p) })
				if len(both) < len(x.pkgs) {
					h.count["approved with fewer packages"]++
				}
				x.pkgs = both
			}
		}
		if len(shown) > 0 {
			h.fail("the approval has findings that nobody asked for: %v", shown)
		}
		h.count["approvals"]++
		return fmt.Sprintf("approve %s on %s by %s: %d", set.ID[:4], s.name, who, today.Count)
	}
	return "approve: none waits"
}

func (h *manyHistory) decideAlone(s *replica) string {
	x := h.anyThing()
	cve := h.flaw(x)
	if cve == "" || x.gone {
		return ""
	}
	state, expires, owner, reason := oneOf[triage.State](h.r, "Risk accepted", "Investigating", "Not affected"), inDays(1+h.r.IntN(5)), "a", fmt.Sprint(len(h.log))
	in := &newDecision{CVE: cve, Scope: "host", Value: x.id, Severity: "all", terms: terms{State: &state, Owner: &owner, Expires: &expires, Reason: &reason}}
	if state == "Not affected" {
		why := "component_not_present"
		in.terms.Justification = &why
	}
	switch h.r.IntN(5) {
	case 0:
		in.Scope, in.Value, in.Future = "group", x.group, h.r.IntN(2) == 0
	case 1:
		in.Scope, in.Value, in.Future = "all", "*", h.r.IntN(3) == 0
	}
	who := oneOf(h.r, "ann", "bob")
	out, err := s.preview(h.as(s, who, "", in))
	if err != nil {
		return "alone: " + err.Error()
	}
	in.Fingerprint = out.(*app.Preview).Fingerprint
	if _, err = again((*Server).decide)(s.Server, h.as(s, who, "", in)); err != nil {
		return "alone: " + err.Error()
	}
	h.count["decisions for one CVE"]++
	return fmt.Sprintf("alone on %s by %s: %s %s %s %s later hosts %v", s.name, who, cve, state, in.Scope, in.Value, in.Future)
}

func (h *manyHistory) settleAlone(s *replica) string {
	h.ok(s.db.Sync(h.t.Context()))
	now := s.fresh()
	n := len(s.db.Events())
	if w := now.Sum.Waiting; len(w) > 0 && h.r.IntN(2) == 0 {
		_, err := again((*Server).approve)(s.Server, h.as(s, "root", oneOf(h.r, w...).ID, nil))
		return fmt.Sprint("approve one alone: ", err)
	}
	if len(now.Sum.Active) == 0 {
		return ""
	}
	e := oneOf(h.r, now.Sum.Active...)
	if h.r.IntN(2) == 0 {
		reason := fmt.Sprint("edited ", len(h.log))
		_, err := again((*Server).edit)(s.Server, h.as(s, "bob", e.ID, &decisionChange{terms{Reason: &reason}, revision{&n}}))
		h.count["edits"]++
		return fmt.Sprint("edit one alone ", e.CVE, ": ", err)
	}
	_, err := again((*Server).revoke)(s.Server, h.as(s, "bob", e.ID, &revocation{"", revision{&n}}))
	return fmt.Sprint("revoke one alone ", e.CVE, ": ", err)
}

func (h *manyHistory) setting(s *replica, key, value string) string {
	h.ok(s.db.Sync(h.t.Context()))
	n := s.db.Settings()
	revisionNow := n.N
	in := &settingsChange{Values: map[string]json.RawMessage{key: json.RawMessage(value)}, revision: revision{&revisionNow}}
	_, err := s.changeSettings(h.as(s, "root", "", in))
	return fmt.Sprintf("setting %s = %s on %s: %v", key, value, s.name, err)
}

func (h *manyHistory) restart(s *replica) *replica {
	k := slices.Index(h.on, s)
	s.Close()
	for _, x := range h.list {
		if x.out == "early" && x.by == s.name && !x.saved {
			x.out, x.by = "", "" // it was open there with an older inventory only, and nothing had happened to it
		}
	}
	h.on[k] = h.start(s.name)
	h.feed(h.on[k])
	h.use(h.on[k])
	h.count["restarts"]++
	return h.on[k]
}

// tell has a replica learn how a thing is now.
func (h *manyHistory) tell(s *replica, x *thing) {
	time.Sleep(time.Second)
	if x.kind == "agent" {
		h.read(s)
	} else {
		h.hand(s, x)
	}
	h.judge(s)
}

// thereAndBack changes one thing about a finding that somebody has signed, and takes that back at once. Where a second person
// has to agree, that one agrees in between. No replica has its turn meanwhile, and one can stop.
func (h *manyHistory) thereAndBack(s *replica) string {
	r := h.r
	h.catch(s)
	h.judge(s)
	waits := r.IntN(2) == 0
	var some []*signed
	var at []*thing
	for _, x := range h.list {
		set := h.setNow(s, x.set)
		if x.out != "" || waits && !set.Asks(time.Now()) || !waits && !set.InForce(time.Now()) {
			continue
		}
		for _, y := range h.things {
			if y.id == x.host && !y.gone && y.flaws[x.cve] != nil {
				some, at = append(some, x), append(at, y)
			}
		}
	}
	if len(some) == 0 {
		return ""
	}
	k := r.IntN(len(some))
	x, y := some[k], at[k]
	was, group, text := y.flaws[x.cve].copy(), y.group, ""
	var undo func()
	fix := func(yes bool) {
		h.fixes[x.cve+" "+was.pkgs[0]] = yes
	}
	switch op := r.IntN(6); {
	case waits && op < 2 && was.level > 1:
		text = "rated lower"
		y.flaws[x.cve].level--
	case waits && op < 4 && len(was.pkgs) > 1:
		text = "in one package less"
		y.flaws[x.cve].pkgs = slices.DeleteFunc(slices.Clone(was.pkgs), func(p string) bool { return p != cmp.Or(x.choice.Package, was.pkgs[0]) })
	case waits:
		text = "without a fix"
		for _, pkg := range was.pkgs {
			h.fixes[x.cve+" "+pkg] = false
		}
		undo = func() {
			for _, pkg := range was.pkgs {
				h.fixes[x.cve+" "+pkg] = true
			}
		}
	case op < 2:
		text = "repaired"
		delete(y.flaws, x.cve)
	case op < 3:
		text = "rated higher"
		y.flaws[x.cve].level = 4
	case op < 4:
		text = "moved"
		y.group = map[string]string{"Test": "Live", "Live": "Test"}[group]
	case op < 5:
		text = "exploited"
		h.kev[x.cve] = true
		h.feed(s)
		undo = func() { delete(h.kev, x.cve); h.feed(s) }
	default:
		text = "with a fix"
		fix(true)
		undo = func() { fix(false) }
	}
	h.tell(s, y)
	to := s
	approved := ""
	if waits {
		approved = ", " + h.approve(s)
		h.judge(s)
	} else {
		if text != "exploited" && r.IntN(3) == 0 { // the list of a server that has stopped is loaded anew
			s, to = h.restart(s), nil
			h.judge(s)
			to = s
		}
		if r.IntN(3) == 0 {
			to = oneOf(r, h.on...)
		}
	}
	y.flaws[x.cve], y.group = was, group
	if undo != nil {
		undo()
	}
	h.tell(to, y)
	h.count["there and back: "+text]++
	return fmt.Sprintf("%s on %s: %s, told to %s%s, and back, told to %s", x.cve, y.name, text, s.name, approved, to.name)
}

// step does something and says what.
func (h *manyHistory) step() string {
	r, s := h.r, oneOf(h.r, h.on...)
	what := r.IntN(100)
	switch {
	case what < 14:
		return h.sign(s, oneOf(r, "ann", "bob"))
	case what < 22:
		return h.approve(s)
	case what < 25:
		return h.decideAlone(s)
	case what < 28:
		return h.settleAlone(s)
	case what < 31:
		h.ok(s.db.Sync(h.t.Context()))
		if all := s.db.Sets(); len(all) > 0 {
			id := ""
			for _, e := range all {
				if e.Kind == triage.SetSaved && (id == "" || r.IntN(2) == 0) {
					id = e.ID
				}
			}
			var in any = &setEnding{"over"}
			if r.IntN(2) == 0 {
				in = nil
			}
			_, err := again((*Server).endSet)(s.Server, h.as(s, oneOf(r, "ann", "bob"), id, in))
			return fmt.Sprintf("end %s undo %v: %v", id[:4], in == nil, err)
		}
	case what < 34:
		return h.setting(s, "approval", oneOf(r, `"off"`, `"analyst"`, `"analyst"`, `"admin"`))
	case what < 36:
		return h.setting(s, "hostOwners", oneOf(r, `[{"match":"Test","team":"a"},{"match":"Live","team":"b"}]`, `[{"match":"Test","team":"b"},{"match":"Live","team":"b"}]`))
	case what < 38:
		cve := oneOf(r, manyCVEs...)
		if h.kev[cve] {
			delete(h.kev, cve)
		} else {
			h.kev[cve] = true
		}
		h.feed(s)
		return fmt.Sprintf("exploited %s %v, on %s", cve, h.kev[cve], s.name)
	case what < 40:
		cve := oneOf(r, manyCVEs...)
		h.epss[cve] = oneOf(r, 10, 500, 999, 1000, 3000)
		h.feed(s)
		return fmt.Sprintf("EPSS of %s is %d, on %s", cve, h.epss[cve], s.name)
	case what < 41:
		h.feed(s)
		return "lists loaded on " + s.name
	case what < 42:
		s.useFeeds([]*feeds.Part{nil, nil})
		return "lists failed on " + s.name
	case what < 45:
		if r.IntN(2) == 0 {
			h.turn(s)
		}
		h.turn(h.restart(s))
		return "restart of " + s.name
	case what < 48:
		days := 1 + r.IntN(3)
		time.Sleep(time.Duration(days) * 24 * time.Hour)
		h.read(s)
		for _, s := range h.on {
			h.catch(s)
			h.feed(s)
		}
		h.count["days"] += days
		return fmt.Sprintf("%d days pass", days)
	case what < 63:
		return h.thereAndBack(s)
	case what < 66:
		h.turn(s)
		return "turn of " + s.name
	case *manyHard && what < 71:
		x := h.anyThing("host")
		a := s.asset(x.name)
		h.catch(s)
		if a == nil {
			return ""
		}
		var err error
		if strings.HasPrefix(a.Host, "host:") {
			to := h.anyThing("agent")
			if to.gone || s.fresh().Inv.Exactly(to.id) < 0 {
				return ""
			}
			_, err = s.joinAsset(h.as(s, "root", a.ID, &joined{to.id}))
		} else {
			_, err = s.separateAsset(h.as(s, "root", a.ID, nil))
		}
		if b := s.asset(x.name); b != nil {
			delete(h.reports, x.id)
			x.id = b.Host
			h.reports[x.id] = h.seen(x)
		}
		return fmt.Sprintf("joined or separated %s: now %s (%v)", x.name, x.id, err)
	default:
		x := h.anyThing()
		cve := h.flaw(x)
		text := ""
		switch op := r.IntN(12); {
		case op < 2 || cve == "":
			cve = oneOf(r, manyCVEs...)
			h.newFlaw(x, cve)
			text = fmt.Sprintf("found %s on %s: %+v", cve, x.name, *x.flaws[cve])
		case op < 4:
			h.repair(x, cve)
			text = fmt.Sprintf("%s is gone on %s", cve, x.name)
		case op < 5 && len(x.before) > 0:
			cve = oneOf(r, slices.Sorted(maps.Keys(x.before))...)
			if x.flaws[cve] == nil {
				x.flaws[cve] = x.before[cve]
			}
			delete(x.before, cve)
			h.count["repaired and found again"]++
			text = fmt.Sprintf("%s is back on %s", cve, x.name)
		case op < 6:
			x.flaws[cve].level = r.IntN(5)
			text = fmt.Sprintf("%s on %s is %s", cve, x.name, triage.Levels[x.flaws[cve].level])
		case op < 7:
			f := x.flaws[cve]
			if pkg := oneOf(r, manyPkgs...); !slices.Contains(f.pkgs, pkg) {
				f.pkgs = append(f.pkgs, pkg)
				sort.Strings(f.pkgs)
			} else if len(f.pkgs) > 1 {
				f.pkgs = slices.DeleteFunc(f.pkgs, func(p string) bool { return p == pkg })
			}
			text = fmt.Sprintf("%s on %s is in %v", cve, x.name, f.pkgs)
		case op < 8:
			key := cve + " " + x.flaws[cve].pkgs[0]
			h.fixes[key] = !h.fixes[key]
			text = fmt.Sprintf("a fix of %s is known: %v", key, h.fixes[key])
			for _, y := range h.things {
				if y.kind != "agent" && y != x {
					h.hand(s, y)
				}
			}
		case op < 9:
			x.group = oneOf(r, "Test", "Live")
			text = fmt.Sprintf("%s is in %s", x.name, x.group)
		case op < 10:
			x.os = oneOf(r, "Ubuntu 22.04", "Debian 12")
			text = fmt.Sprintf("%s has %s", x.name, x.os)
		case x.kind == "agent" && op < 11:
			if *manyHard && len(x.was) > 0 && r.IntN(2) == 0 {
				x.id, x.was = x.was[0], append(x.was[1:], x.id)
			} else {
				x.was = append(x.was, x.id)
				x.id = fmt.Sprintf("%d@%s", 100+len(h.log), x.name)
			}
			text = "enrolled again: " + x.id
		case x.kind == "agent":
			x.gone = !x.gone
			text = fmt.Sprintf("%s is away: %v", x.name, x.gone)
		case x.kind == "image":
			if x.build = oneOf(r, "sha256:a", "sha256:b", fmt.Sprint("sha256:", len(h.log))); r.IntN(2) == 0 && cve != "" {
				h.repair(x, cve)
			}
			text = fmt.Sprintf("%s is built as %s", x.name, x.build)
		default:
			text = x.name + " is looked at again"
		}
		h.count["changes of the site"]++
		if x.kind == "agent" {
			if r.IntN(4) > 0 {
				h.read(s)
				return text + ", read by " + s.name
			}
			return text + ", nobody has read it"
		}
		time.Sleep(time.Second)
		h.hand(s, x)
		return text + ", handed to " + s.name
	}
	return ""
}

// TestManyHistories plays a site with two servers on one database, and compares after each step what they show as accepted with
// what was signed. The rule is written down here once more: judge knows nothing of what the program does.
func TestManyHistories(t *testing.T) {
	was := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer slog.SetDefault(was)
	cfg := liveSettings(t, newIndexer(t, nil), map[string]string{"FIX_CONFIRM_HOURS": "0", "OWNER_GROUPS": `{"a":"Team A","b":"Team B"}`, "HOST_OWNERS": `[{"match":"Test","team":"a"},{"match":"Live","team":"b"}]`})
	count := map[string]int{}
	for seed := *manyFirst; seed < *manyFirst+*manyHistories; seed++ {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(26*365*24*time.Hour + 12*time.Hour)
			r := rand.New(rand.NewPCG(uint64(seed), 9))
			h := &manyHistory{t: t, r: r, seed: seed, cfg: cfg, file: filepath.Join(t.TempDir(), "db"), fixes: map[string]bool{}, kev: map[string]bool{}, epss: map[string]int{}, reports: map[string]*seenThing{}, count: count}
			for i := range 4 {
				name := fmt.Sprint("web-", i)
				h.things = append(h.things, &thing{kind: "agent", id: fmt.Sprintf("00%d@%s", i, name), name: name, group: oneOf(r, "Test", "Live"), os: oneOf(r, "Ubuntu 22.04", "Debian 12"), flaws: map[string]*fault{}, before: map[string]*fault{}})
			}
			h.things = append(h.things, &thing{kind: "host", name: "box", group: "Test", os: "Ubuntu 22.04", flaws: map[string]*fault{}, before: map[string]*fault{}}, &thing{kind: "image", name: "shop/web:1", group: "Test", os: "Debian 12", build: "sha256:a", flaws: map[string]*fault{}, before: map[string]*fault{}}, &thing{kind: "image", name: "shop/web:2", group: "Live", os: "Debian 12", build: "sha256:b", flaws: map[string]*fault{}, before: map[string]*fault{}})
			for _, x := range h.things {
				for _, cve := range manyCVEs {
					if r.IntN(5) < 3 {
						h.newFlaw(x, cve)
					}
				}
			}
			for _, cve := range manyCVEs {
				for _, pkg := range manyPkgs {
					h.fixes[cve+" "+pkg] = r.IntN(2) == 0
				}
			}
			h.on = []*replica{h.start("A"), h.start("B")}
			defer func() {
				for _, s := range h.on {
					s.Close()
				}
			}()
			h.read(h.on[0])
			for _, s := range h.on {
				h.feed(s)
			}
			for _, x := range h.things {
				if x.kind != "agent" {
					h.hand(h.on[0], x)
				}
			}
			for _, s := range h.on {
				h.turn(s)
			}
			if r.IntN(2) == 0 {
				h.log = append(h.log, h.setting(h.on[0], "approval", `"analyst"`))
			}
			for range *manySteps {
				step := h.step()
				if step == "" {
					continue
				}
				h.log = append(h.log, time.Now().Format("01-02 15:04:05 ")+step)
				count["steps"]++
				time.Sleep(time.Second)
				for _, s := range h.on {
					h.judge(s)
					if r.IntN(2) == 0 {
						h.turn(s)
					}
				}
				for _, s := range h.on {
					h.check(s, step)
				}
			}
		})
		if t.Failed() {
			break
		}
		if count["histories"]++; count["histories"]%100 == 0 {
			t.Logf("%d histories", count["histories"])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(count)) {
		t.Logf("%s: %d", name, count[name])
	}
}
