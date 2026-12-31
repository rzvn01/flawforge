package app

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// manySite is a small fleet that a test can change, with everything that is saved about it.
type manySite struct {
	t         *testing.T
	now       time.Time
	hosts     []triage.Host
	found     []flaw
	settings  config.Settings
	exploited map[string]Exploit
	chance    map[string]Probability
	kev, epss ListAge
	events    []triage.Event
	sets      []triage.SetEntry
	rated     []store.Rating
	last      *World
}

type flaw struct {
	cve, host, pkg string
	level          int
	fix            bool
	seen           time.Time
}

func newManySite(t *testing.T) *manySite {
	s := &manySite{t: t, now: time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC), settings: config.Standard(), exploited: map[string]Exploit{"CVE-9": {Added: "2026-01-01"}}, chance: map[string]Probability{"CVE-1": 100 * 100000}}
	s.settings.Owners = map[string]string{"a": "Team A", "b": "Team B"}
	s.settings.HostOwners = []triage.TeamRule{{Match: "Test", Team: "a"}, {Match: "Live", Team: "b"}}
	s.kev, s.epss = ListAge{Read: s.now}, ListAge{Read: s.now}
	for i := range 4 {
		s.hosts = append(s.hosts, triage.Host{ID: fmt.Sprintf("00%d@web-%d", i, i), Name: fmt.Sprintf("web-%d", i), Group: "Test", OS: "Ubuntu 22.04"})
	}
	for i := range 4 {
		s.add(fmt.Sprintf("CVE-%d", 1+i), i, "openssl", 2, false)
		s.add(fmt.Sprintf("CVE-%d", 1+i), (i+1)%4, "openssl", 2, true)
	}
	return s
}

func (s *manySite) add(cve string, host int, pkg string, level int, fix bool) {
	s.found = append(s.found, flaw{cve, s.hosts[host].ID, pkg, level, fix, s.now.AddDate(0, 0, -20)})
}

func (s *manySite) world() *World {
	s.t.Helper()
	b, on := triage.NewBuilder(), map[string]*triage.Host{}
	for i := range s.hosts {
		h := s.hosts[i]
		on[h.ID] = &h
		b.AddHost(&h)
	}
	for _, f := range s.found {
		if on[f.host] == nil {
			continue
		}
		score := float64(f.level) * 2.4
		rec := &triage.Record{CVE: f.cve, Severity: triage.Levels[f.level], Score: &score, Package: f.pkg, Seen: f.seen}
		if f.fix {
			rec.Condition = "Package less than 3.0.9"
		}
		if err := b.Add(on[f.host], rec); err != nil {
			s.t.Fatal(err)
		}
	}
	w := NewWorldRated(slices.Clone(s.rated), b.Finish(s.now), slices.Clone(s.events), slices.Clone(s.sets), nil, &s.settings, s.exploited, s.chance, 7, 7, func() time.Time { return s.now }, nil)
	w.KEV, w.Likely = s.kev, s.epss
	return w
}

// look is what a server does with every new state: it notes what came back.
func (s *manySite) look() *World {
	s.t.Helper()
	w := s.world()
	if add := w.NewBacks(); len(add) > 0 {
		s.sets = append(s.sets, add...)
		if w = s.world(); len(w.NewBacks()) > 0 {
			s.t.Fatal("what came back is not noted")
		}
	}
	return w
}

var (
	ann  = &User{Name: "Ann", Actor: "ann", Edit: true}
	bob  = &User{Name: "Bob", Actor: "bob", Edit: true}
	root = &User{Name: "Root", Actor: "root", Edit: true, Admin: true}
)

func openssl() *Many {
	return &Many{Choice: triage.Choice{Package: "openssl", Severity: "Medium"}, Owner: "a", Expires: "2027-03-20", Reason: "Replaced in March"}
}

func (s *manySite) sign(m *Many) string {
	s.t.Helper()
	w := s.look()
	p, list, err := w.PreviewMany(m)
	if err != nil {
		s.t.Fatal(err)
	}
	m.Fingerprint = p.Fingerprint
	e, err := w.SaveMany(m, list, ann)
	if err != nil {
		s.t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	return e.ID
}

func (s *manySite) stateOn(w *World, cve string, host int) triage.State {
	s.t.Helper()
	i, n := w.Inv.CVE(cve), w.Inv.Exactly(s.hosts[host].ID)
	if i < 0 || n < 0 || w.Inv.Finding(i, n) < 0 {
		return "not there"
	}
	return triage.States[w.finding(i, w.Inv.Finding(i, n), w.today(), false).state]
}

func (s *manySite) is(cve string, host int, want triage.State) {
	s.t.Helper()
	if got := s.stateOn(s.look(), cve, host); got != want {
		s.t.Errorf("%s on host %d is %q, expected %q", cve, host, got, want)
	}
}

func (s *manySite) total(want int) {
	s.t.Helper()
	if got := s.look().Sum.Totals[3]; got != want {
		s.t.Errorf("%d findings are accepted, expected %d", got, want)
	}
}

// flawAt changes a finding. With nil it goes.
func (s *manySite) flawAt(cve string, host int, change func(*flaw)) flaw {
	s.t.Helper()
	k := slices.IndexFunc(s.found, func(f flaw) bool { return f.cve == cve && f.host == s.hosts[host].ID })
	if k < 0 {
		s.t.Fatal("no such finding")
	}
	was := s.found[k]
	if change == nil {
		s.found = slices.Delete(s.found, k, k+1)
	} else {
		change(&s.found[k])
	}
	return was
}

const review, taken triage.State = "Needs review", "Risk accepted"

func refusedFor(t *testing.T, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Errorf("got %v, expected a refusal with %q", err, part)
	}
}

// Everything that somebody could try to hide with one decision for many findings.
func TestNothingHidesUnderMany(t *testing.T) {
	const back = "back" // it has to await review, and to stay out when the reason has passed
	for name, x := range map[string]struct {
		choice func(*Many)
		do     func(s *manySite) (undo func())
		cve    string
		host   int
		why    string
	}{
		"rated higher": {do: func(s *manySite) func() {
			s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
			return func() { s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 }) }
		}, why: triage.BackHigher},
		"critical": {do: func(s *manySite) func() {
			s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 4 })
			return func() { s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 }) }
		}, why: triage.BackHigher},
		"the rating is taken back": {do: func(s *manySite) func() {
			s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 0 })
			return func() { s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 }) }
		}, why: triage.BackUnrated},
		"exploited": {do: func(s *manySite) func() {
			s.exploited["CVE-1"] = Exploit{Added: "2027-03-01"}
			return func() { delete(s.exploited, "CVE-1") }
		}, why: triage.BackExploited},
		"the list is loaded again without a new day": {do: func(s *manySite) func() {
			s.exploited = map[string]Exploit{"CVE-1": {}}
			return func() { s.exploited = map[string]Exploit{} }
		}, why: triage.BackExploited},
		"likely to be exploited": {do: func(s *manySite) func() {
			s.chance["CVE-1"] = 1000 * 100000
			return func() { s.chance["CVE-1"] = 999 * 100000 }
		}, why: triage.BackLikely},
		"a fix is known": {do: func(s *manySite) func() {
			for _, h := range []int{0, 1} {
				s.flawAt("CVE-1", h, func(f *flaw) { f.fix = true })
			}
			return func() {
				s.flawAt("CVE-1", 0, func(f *flaw) { f.fix = false })
				s.flawAt("CVE-1", 1, func(f *flaw) { f.fix = false })
			}
		}, cve: "CVE-5", why: triage.BackFix},
		"fixed and found again": {do: func(s *manySite) func() {
			was := s.flawAt("CVE-1", 0, nil)
			s.look()
			s.found = append(s.found, was)
			return func() {}
		}, why: triage.BackAnew},
		"found again with a new first day, while nobody looked": {do: func(s *manySite) func() {
			s.now = s.now.AddDate(0, 0, 3)
			s.flawAt("CVE-1", 0, func(f *flaw) { f.seen = s.now })
			return func() { s.flawAt("CVE-1", 0, func(f *flaw) { f.seen = s.now.AddDate(0, 0, -23) }) }
		}, why: triage.BackAnew},
		"another package has the flaw too": {do: func(s *manySite) func() {
			s.add("CVE-1", 0, "libssl3", 2, false)
			return func() { s.found = s.found[:len(s.found)-1] }
		}, why: triage.BackPackage},
		"the package has another name": {do: func(s *manySite) func() {
			s.flawAt("CVE-1", 0, func(f *flaw) { f.pkg = "openssl3" })
			return func() { s.flawAt("CVE-1", 0, func(f *flaw) { f.pkg = "openssl" }) }
		}, why: triage.BackPackage},
		"the host moves to another group": {choice: func(m *Many) { m.Choice.Group = "Test" }, do: func(s *manySite) func() {
			s.hosts[0].Group = "Live"
			return func() { s.hosts[0].Group = "Test" }
		}, why: triage.BackMoved},
		"the host moves to another team": {choice: func(m *Many) { m.Choice.Team = "a" }, do: func(s *manySite) func() {
			old := s.settings.HostOwners
			s.settings.HostOwners = append([]triage.TeamRule{{Match: "web-0", Team: "b"}}, old...)
			return func() { s.settings.HostOwners = old }
		}, why: triage.BackMoved},
		"the host has another system": {choice: func(m *Many) { m.Choice.System = "Ubuntu 22.04" }, do: func(s *manySite) func() {
			s.hosts[0].OS = "Ubuntu 24.04"
			return func() { s.hosts[0].OS = "Ubuntu 22.04" }
		}, why: triage.BackMoved},
		"another machine has the ID": {do: func(s *manySite) func() {
			s.hosts[0].Name = "mail"
			return func() { s.hosts[0].Name = "web-0" }
		}, why: triage.BackMachine},
		"somebody decided on it alone, and that ended": {do: func(s *manySite) func() {
			s.events = append(s.events, triage.Event{ID: "one", CVE: "CVE-1", Scope: "host", Value: s.hosts[0].ID, Hosts: []string{s.hosts[0].ID}, State: "Not affected", MaxSeverity: "Medium", Severity: "Medium", Actor: "bob", At: s.now.Format(timeText), Expires: "2027-03-02"})
			if got := s.stateOn(s.world(), "CVE-1", 0); got != "Not affected" {
				t.Errorf("a decision on one finding does not win: %s", got)
			}
			s.now = s.now.AddDate(0, 0, 2)
			return func() {}
		}, why: triage.BackDecided},
		"a small decision that lost its hold": {do: func(s *manySite) func() {
			s.events = append(s.events, triage.Event{ID: "one", CVE: "CVE-1", Scope: "host", Value: s.hosts[0].ID, Hosts: []string{s.hosts[0].ID}, State: "Risk accepted", MaxSeverity: "Low", Severity: "Low", Actor: "bob", At: s.now.Format(timeText), Expires: "2027-03-09"})
			return func() {}
		}, why: triage.BackDecided},
	} {
		t.Run(name, func(t *testing.T) {
			s, m := newManySite(t), openssl()
			if name == "a fix is known" {
				s.found = slices.DeleteFunc(s.found, func(f flaw) bool { return f.cve == "CVE-1" })
				s.add("CVE-1", 0, "openssl", 2, false)
				s.add("CVE-1", 1, "openssl", 2, false)
			}
			if x.choice != nil {
				x.choice(m)
			}
			id := s.sign(m)
			s.is("CVE-1", 0, taken)
			undo := x.do(s)
			s.is("CVE-1", 0, review)
			s.is("CVE-2", 1, taken) // the others stay
			undo()
			s.is("CVE-1", 0, review) // back means back
			view := s.look().OneManySet(id, ann)
			if len(view.Back) != 1 || view.Back[0].Why != x.why {
				t.Errorf("the record says %+v, expected %s %s", view.Back, back, x.why)
			}
		})
	}
}

// What comes later is on no list: a new CVE of the package, the same CVE on another host of the list, a new host.
func TestManyHoldsForItsListOnly(t *testing.T) {
	s := newManySite(t)
	s.sign(openssl())
	s.total(8)
	s.add("CVE-7", 0, "openssl", 1, false)
	s.add("CVE-1", 2, "openssl", 1, false)
	s.hosts = append(s.hosts, triage.Host{ID: "007@new", Name: "new", Group: "Test", OS: "Ubuntu 22.04"})
	s.add("CVE-1", 4, "openssl", 1, false)
	s.total(8)
	for _, x := range []struct {
		cve  string
		host int
	}{{"CVE-7", 0}, {"CVE-1", 2}, {"CVE-1", 4}} {
		s.is(x.cve, x.host, review)
	}
	if n := s.look().OneManySet(s.sets[0].ID, ann).New; n == nil || *n != 3 {
		t.Errorf("it does not say that three more fit: %v", n)
	}

	// Enrolled again: the same machine by its name, but nobody has looked at this one.
	s.hosts[0].ID = "050@web-0"
	for i := range s.found {
		if s.found[i].host == "000@web-0" {
			s.found[i].host = "050@web-0"
		}
	}
	s.is("CVE-1", 0, review)
	if got := s.look().OneManySet(s.sets[0].ID, ann); got.Away != 2 || got.Holds != 6 {
		t.Errorf("%d are away and %d hold", got.Away, got.Holds)
	}
}

// A rule from before the signature is about a host only since it moved there. It counts while the host is there, also when it does
// not cover the severity, and afterwards somebody has to look again.
func TestManyAndARuleFromBefore(t *testing.T) {
	for _, up := range []triage.Level{"Low", "Critical"} {
		s := newManySite(t)
		s.events = []triage.Event{{ID: "rule", CVE: "CVE-1", Scope: "group", Value: "Live", Future: true, Hosts: []string{}, State: "False positive", MaxSeverity: up, Severity: up, Actor: "bob", At: s.now.AddDate(0, -1, 0).Format(timeText)}}
		s.sign(openssl())
		s.is("CVE-1", 0, taken)
		s.hosts[0].Group = "Live"
		s.is("CVE-1", 0, map[triage.Level]triage.State{"Low": review, "Critical": "False positive"}[up])
		s.hosts[0].Group = "Test"
		s.is("CVE-1", 0, review)
		s.is("CVE-4", 0, taken)
	}
}

// The reports know that a host has another ID now. A decision on one CVE goes along with it; what was signed for many does not.
func TestManyDoesNotFollowAnID(t *testing.T) {
	s := newManySite(t)
	id := s.sign(openssl())
	s.events = append(s.events, triage.Event{ID: "one", CVE: "CVE-2", Scope: "host", Value: "000@web-0", Hosts: []string{"000@web-0"}, State: "Duplicate", MaxSeverity: "Critical", Actor: "bob", At: s.now.Format(timeText)})
	s.hosts[0].ID = "050@web-0"
	for i := range s.found {
		if s.found[i].host == "000@web-0" {
			s.found[i].host = "050@web-0"
		}
	}
	s.add("CVE-2", 0, "openssl", 2, false)
	plain := s.look()
	inv := triage.Join(plain.Inv, &triage.Reports{Scanners: []string{triage.Wazuh}, Former: map[string]string{"000@web-0": "050@web-0"}})
	if inv.Host("000@web-0") < 0 {
		t.Fatal("the inventory does not know the earlier ID")
	}
	w := NewWorldWith(inv, slices.Clone(s.events), slices.Clone(s.sets), nil, &s.settings, s.exploited, s.chance, 7, 7, func() time.Time { return s.now }, nil)
	if got := s.stateOn(w, "CVE-2", 0); got != "Duplicate" {
		t.Errorf("the decision on one CVE did not go along: %s", got)
	}
	if got := s.stateOn(w, "CVE-1", 0); got != review {
		t.Errorf("a host that nobody has looked at is accepted: %s", got)
	}
	if view := w.OneManySet(id, ann); view.Away != 2 || view.Holds != 6 {
		t.Errorf("%d away, %d hold", view.Away, view.Holds)
	}
}

// A host that is away for a while and comes back as it was keeps what was signed; one with a new first day does not.
func TestManyAndAHostThatWasAway(t *testing.T) {
	s := newManySite(t)
	s.sign(openssl())
	host, all := s.hosts[3], s.hosts
	s.hosts = s.hosts[:3]
	s.total(6)
	s.hosts = all
	s.total(8)
	s.hosts = s.hosts[:3]
	s.look()
	s.now = s.now.AddDate(0, 0, 4)
	s.hosts = append(s.hosts, host)
	s.flawAt("CVE-4", 3, func(f *flaw) { f.seen = s.now })
	s.is("CVE-4", 3, review)
	s.is("CVE-3", 3, taken)
}

// An image that is built again under the same tag has other content.
func TestManyAndImages(t *testing.T) {
	s := newManySite(t)
	s.hosts[0] = triage.Host{ID: "image:shop:latest", Name: "shop:latest", Group: "Test", Kind: "image", OS: "Debian 12", Image: &triage.Image{Name: "shop", Build: "sha256:1"}}
	s.hosts[1] = triage.Host{ID: "image:shop:2", Name: "shop:2", Group: "Test", Kind: "image", OS: "Debian 12", Image: &triage.Image{Name: "shop"}}
	s.found = nil
	s.add("CVE-1", 0, "openssl", 2, false)
	s.add("CVE-1", 1, "openssl", 2, false)
	m := openssl()
	p, _, err := s.look().PreviewMany(m)
	if err != nil || p.Count != 1 || len(p.Left) != 1 || p.Left[0] != (LeftOut{leftNoBuild, 1}) {
		t.Fatalf("an image whose build nobody knows can be signed: %+v, %v", p, err)
	}
	s.sign(m)
	s.is("CVE-1", 0, taken)
	s.hosts[0].Image = &triage.Image{Name: "shop", Build: "sha256:2"}
	s.is("CVE-1", 0, review)
	s.hosts[0].Image = &triage.Image{Name: "shop", Build: "sha256:1"}
	s.is("CVE-1", 0, review)
}

// What the design leaves out is counted and not signed, and everything belongs to one of the two.
func TestWhatIsNeverOnTheList(t *testing.T) {
	s := newManySite(t)
	s.add("CVE-5", 0, "openssl", 4, false)
	s.add("CVE-9", 0, "openssl", 1, false)
	s.add("CVE-6", 0, "openssl", 0, false)
	s.add("CVE-7", 0, "openssl", 3, false)
	s.add("CVE-8", 0, "openssl", 2, false)
	s.chance["CVE-8"] = 1000 * 100000
	s.add("CVE-10", 0, "openssl", 2, false)
	s.add("CVE-10", 0, "bash", 2, false)
	one := func(id, cve string, host int, state triage.State, waits bool) {
		s.events = append(s.events, triage.Event{ID: id, CVE: cve, Scope: "host", Value: s.hosts[host].ID, Hosts: []string{s.hosts[host].ID}, State: state, MaxSeverity: "Low", Severity: "Low", Actor: "bob", At: s.now.Format(timeText), Waiting: waits, Expires: "2027-03-09"})
	}
	one("lost its hold", "CVE-1", 0, taken, false)
	one("waits", "CVE-2", 1, taken, true)
	s.events = append(s.events, triage.Event{ID: "open", CVE: "CVE-3", Scope: "host", Value: s.hosts[2].ID, Hosts: []string{s.hosts[2].ID}, State: "Investigating", MaxSeverity: "Medium", Severity: "Medium", Actor: "bob", At: s.now.Format(timeText)})
	p, _, err := s.look().PreviewMany(openssl())
	if err != nil {
		t.Fatal(err)
	}
	left := map[string]int{}
	for _, x := range p.Left {
		left[x.Why] = x.Count
	}
	want := map[string]int{leftCritical: 1, leftExploited: 1, leftLikely: 1, leftHigher: 1, leftUnrated: 1, leftDecided: 2, leftAsked: 1}
	if p.Count != 6 && p.Count != 5 {
		t.Errorf("%d are on the list", p.Count)
	}
	for why, n := range want {
		if left[why] != n {
			t.Errorf("%s: %d left out, expected %d (%v)", why, left[why], n, left)
		}
	}
	if sum := p.Levels[1] + p.Levels[2]; sum != p.Count || p.Levels[0]+p.Levels[3]+p.Levels[4] != 0 {
		t.Errorf("by severity %v of %d", p.Levels, p.Count)
	}
	if p.Unrated == 0 {
		t.Error("nothing says that some have no value in the list of chances")
	}
}

// Without the lists nobody can tell what is dangerous.
func TestNoManyWithoutTheLists(t *testing.T) {
	for name, change := range map[string]func(*manySite){
		"the list of exploited ones is not loaded":  func(s *manySite) { s.kev, s.exploited = ListAge{}, nil },
		"the list of chances is not loaded":         func(s *manySite) { s.epss, s.chance = ListAge{}, nil },
		"the list of exploited ones is a week old":  func(s *manySite) { s.kev.Read = s.now.Add(-listsGoodFor - time.Second) },
		"the list of chances is a week old":         func(s *manySite) { s.epss.Read = s.now.Add(-listsGoodFor - time.Second) },
		"an old list was uploaded just now":         func(s *manySite) { s.kev.Old = true },
		"an old list of chances was uploaded today": func(s *manySite) { s.epss.Old = true },
	} {
		s, m := newManySite(t), openssl()
		p, list, err := s.look().PreviewMany(m)
		if err != nil {
			t.Fatal(err)
		}
		m.Fingerprint = p.Fingerprint
		change(s)
		w := s.look()
		if _, _, err := w.PreviewMany(m); err == nil {
			t.Error(name + ": there is a preview")
		}
		if _, err := w.SaveMany(m, list, ann); err == nil {
			t.Error(name + ": it can be saved")
		}
		if _, err := w.ChoiceTable(&m.Choice); err == nil {
			t.Error(name + ": there is a file")
		}

		// And one that waits cannot be approved.
		s = newManySite(t)
		s.settings.Approval = "analyst"
		id := s.sign(openssl())
		print := s.look().OneManySet(id, bob).Today.Fingerprint
		change(s)
		if _, err := s.look().ApproveMany(id, print, bob); err == nil {
			t.Error(name + ": it can be approved")
		}
	}

	// The list comes late: what was signed before and is on it comes back.
	s := newManySite(t)
	s.sign(openssl())
	s.kev, s.exploited = ListAge{}, nil
	s.is("CVE-1", 0, taken)
	s.kev, s.exploited = ListAge{Read: s.now}, map[string]Exploit{"CVE-1": {Added: "2027-02-01"}}
	s.is("CVE-1", 0, review)
}

// What was not in the preview is not saved, and the answer says what is another now.
func TestAListThatChanged(t *testing.T) {
	for part, change := range map[string]func(*manySite){
		"1 finding came":         func(s *manySite) { s.add("CVE-7", 0, "openssl", 2, false) },
		"1 finding went":         func(s *manySite) { s.flawAt("CVE-1", 0, nil) },
		"1 finding rated higher": func(s *manySite) { s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 1 }) },
		"1 finding with another": func(s *manySite) { s.add("CVE-1", 0, "bash", 2, false) },
	} {
		s, m := newManySite(t), openssl()
		if part == "1 finding rated higher" {
			change(s)
			change = func(s *manySite) { s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 }) }
		}
		if part == "1 finding with another" {
			change = func(s *manySite) { s.hosts[0].Group = "Live" }
			s.flawAt("CVE-4", 0, nil)
		}
		p, list, err := s.look().PreviewMany(m)
		if err != nil {
			t.Fatal(err)
		}
		m.Fingerprint = p.Fingerprint
		change(s)
		_, err = s.look().SaveMany(m, list, ann)
		refusedFor(t, err, part)
		_, err = s.look().SaveMany(m, nil, ann)
		refusedFor(t, err, "Nothing was saved")
	}
	s, m := newManySite(t), openssl()
	p, list, _ := s.look().PreviewMany(m)
	m.Fingerprint, m.Expires = p.Fingerprint, "2027-03-21"
	_, err := s.look().SaveMany(m, list, ann)
	refusedFor(t, err, "The choice, or the day")
	m.Fingerprint = ""
	_, err = s.look().SaveMany(m, nil, ann)
	refusedFor(t, err, "Nothing was saved")

	// A colleague decides on something else: that changes nothing here.
	m = openssl()
	s.add("CVE-7", 0, "bash", 2, false)
	p, list, _ = s.look().PreviewMany(m)
	s.events = append(s.events, triage.Event{ID: "other", CVE: "CVE-7", Scope: "all", Value: "*", Hosts: []string{s.hosts[0].ID}, State: "Duplicate", MaxSeverity: "Critical", At: s.now.Format(timeText)})
	m.Fingerprint = p.Fingerprint
	if _, err := s.look().SaveMany(m, list, ann); err != nil {
		t.Error(err)
	}
}

// What cannot be asked for, and how long it can last.
func TestLimitsOfMany(t *testing.T) {
	for part, change := range map[string]func(*Many){
		"Choose one package,":             func(m *Many) { m.Choice.Package = "" },
		"Choose one package, or":          func(m *Many) { m.Choice.NoFix = true },
		"Choose Low, Medium or High":      func(m *Many) { m.Choice.Severity = "Critical" },
		"Choose Low, Medium or":           func(m *Many) { m.Choice.Severity = "all" },
		"Choose Low, Medium":              func(m *Many) { m.Choice.Severity = "Unknown" },
		"Medium is the highest":           func(m *Many) { m.Choice = triage.Choice{NoFix: true, Severity: "High"} },
		"No one knows the package":        func(m *Many) { m.Choice.Package = triage.UnknownPackage },
		"Choose an owner team":            func(m *Many) { m.Choice.Team = "z" },
		"Choose host, image or app":       func(m *Many) { m.Choice.Kind = "car" },
		"can last 90 days":                func(m *Many) { m.Expires = "2027-05-31" },
		"can last 30 days":                func(m *Many) { m.Choice.Severity, m.Expires = "High", "2027-04-01" },
		"Choose an end date":              func(m *Many) { m.Expires = "" },
		"Choose a future end date":        func(m *Many) { m.Expires = "2027-03-01" },
		"Enter a reason":                  func(m *Many) { m.Reason = "  " },
		"Notes can be up to":              func(m *Many) { m.Reason = strings.Repeat("x", 1001) },
		"Nothing is on this list":         func(m *Many) { m.Choice.Package = "bash" },
		"that this one goes on from does": func(m *Many) { m.Before = "x" },
	} {
		s, m := newManySite(t), openssl()
		change(m)
		w := s.look()
		p, list, err := w.PreviewMany(m)
		if err == nil {
			m.Fingerprint = p.Fingerprint
			_, err = w.SaveMany(m, list, ann)
		}
		refusedFor(t, err, part)
	}
	s, m := newManySite(t), openssl()
	m.Expires = "2027-05-30" // the 90th day
	s.sign(m)
	s.now = time.Date(2027, 5, 29, 23, 59, 0, 0, time.UTC)
	s.total(8)
	s.now = time.Date(2027, 5, 30, 0, 0, 0, 0, time.UTC)
	s.total(0)

	// Whatever is in the database, it always ends.
	s, m = newManySite(t), openssl()
	s.sign(m)
	for _, ends := range []string{"", "never", "2028-01-01"} {
		s.sets[0].Expires = ends
		s.total(0)
	}
	s.sets[0].Expires = "2027-03-20"
	s.total(8)
	s.sets = append(s.sets, triage.SetEntry{ID: "x", Kind: "of a later version", Set: s.sets[0].ID})
	s.total(0)
	s.sets = s.sets[:1]
	broken := *s.sets[0].Pairs
	for _, data := range [][]byte{nil, broken.Packed[:len(broken.Packed)-1], append(slices.Clone(broken.Packed), 0), {255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255}} {
		bad := broken
		bad.Packed = data
		s.sets[0].Pairs = &bad
		s.total(0)
	}

	// Not more at once than every replica can look at.
	s = newManySite(t)
	for i := range mostLiveSets {
		s.sets = append(s.sets, triage.SetEntry{ID: fmt.Sprint("s", i), Kind: triage.SetSaved, Choice: &triage.Choice{Package: "x", Severity: "Low"}, Pairs: &triage.Pairs{}, At: s.now.AddDate(0, 0, -2).Format(timeText), Expires: "2027-03-09"})
	}
	m = openssl()
	p, list, err := s.look().PreviewMany(m)
	if err != nil {
		t.Fatal(err)
	}
	m.Fingerprint = p.Fingerprint
	_, err = s.look().SaveMany(m, list, ann)
	refusedFor(t, err, "in force or wait for approval already")
	for i := range s.sets {
		s.sets[i].At, s.sets[i].Expires, s.sets[i].Actor = s.now.Add(-time.Hour).Format(timeText), "2027-03-01", "ann"
	}
	_, err = s.look().SaveMany(m, list, ann)
	refusedFor(t, err, "in 24 hours")
}

// Somebody else approves, and gets what still qualifies on that day and nothing new.
func TestApprovalOfMany(t *testing.T) {
	s := newManySite(t)
	s.settings.Approval = "analyst"
	m := openssl()
	m.Expires = "2027-04-20"
	id := s.sign(m)
	s.total(0)
	s.is("CVE-1", 0, review)
	if d := s.look(); d.Figures(bob).ToApprove != 1 || d.Figures(ann).ToApprove != 0 {
		t.Error("nobody hears that it waits")
	}
	_, err := s.look().ApproveMany(id, s.look().OneManySet(id, ann).Today.Fingerprint, ann)
	refusedFor(t, err, "your own decision")
	_, err = s.look().ApproveMany(id, s.look().OneManySet(id, bob).Today.Fingerprint, &User{Name: "R", Actor: "reader"})
	refusedFor(t, err, "administrator")

	// Another list does not take what waits.
	_, _, err = func() (*ManyPreview, *triage.Pairs, error) { return s.look().PreviewMany(openssl()) }()
	if err != nil {
		t.Fatal(err)
	}
	if p, _, _ := s.look().PreviewMany(openssl()); p.Count != 0 || len(p.Left) != 1 || p.Left[0] != (LeftOut{leftAsked, 8}) {
		t.Errorf("a second list has what waits for approval: %+v", p)
	}

	s.now = s.now.AddDate(0, 0, 20)
	s.kev.Read, s.epss.Read = s.now, s.now
	seen := s.look().OneManySet(id, bob).Today
	s.add("CVE-7", 0, "openssl", 1, false)
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 3 })
	s.look()
	s.flawAt("CVE-1", 0, func(f *flaw) { f.level = 2 }) // for a day only
	s.exploited["CVE-2"] = Exploit{Added: "2027-03-10"}
	s.events = append(s.events, triage.Event{ID: "asked", CVE: "CVE-3", Scope: "host", Value: s.hosts[2].ID, Hosts: []string{s.hosts[2].ID}, State: "Not affected", MaxSeverity: "Medium", At: s.now.Format(timeText), Actor: "bob", Waiting: true})
	_, err = s.look().ApproveMany(id, seen.Fingerprint, bob)
	refusedFor(t, err, "Nothing was approved")
	now := s.look().OneManySet(id, bob).Today
	if now.Count != 4 {
		t.Errorf("%d would be accepted, expected 4", now.Count)
	}
	e, err := s.look().ApproveMany(id, now.Fingerprint, bob)
	if err != nil {
		t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	s.total(4)
	s.is("CVE-7", 0, review)
	s.is("CVE-1", 0, review)
	s.is("CVE-2", 1, review)
	s.is("CVE-3", 2, review)
	s.events = nil // the request is withdrawn; it stays out
	s.is("CVE-3", 2, review)
	_, err = s.look().ApproveMany(id, now.Fingerprint, bob)
	refusedFor(t, err, "Already approved")

	// One that nobody approves ends by itself.
	s = newManySite(t)
	s.settings.Approval = "admin"
	id = s.sign(openssl())
	print := s.look().OneManySet(id, root).Today.Fingerprint
	_, err = s.look().ApproveMany(id, print, bob)
	refusedFor(t, err, "administrator")
	s.now = time.Date(2027, 3, 20, 0, 0, 0, 0, time.UTC)
	s.kev.Read, s.epss.Read = s.now, s.now
	_, err = s.look().ApproveMany(id, print, root)
	refusedFor(t, err, "expired")
	if got := s.look().OneManySet(id, ann); got.State != "ended" || got.Ended.How != "expired-without-approval" {
		t.Errorf("%+v", got.Ended)
	}
}

// Who signs and who approves read as many past due as the other pages show, also where somebody rated a CVE higher. All was
// seen 20 days ago: a critical one is past due, a high one will be on the last day, a medium one has 90 days.
func TestManyCountsPastDueWithCustomRatings(t *testing.T) {
	for _, x := range []struct {
		name       string
		rated      []store.Rating
		late, then int
	}{
		{"without a rating", nil, 0, 0},
		{"rated", []store.Rating{{ID: "r1", CVE: "CVE-1", Scope: "all", Severity: "Critical"}, {ID: "r2", CVE: "CVE-2", Scope: "selection", Hosts: []string{"001@web-1"}, Severity: "High"}}, 2, 3},
		{"taken back", []store.Rating{{ID: "r1", CVE: "CVE-1", Scope: "all", Severity: "Critical"}, {ID: "r2", CVE: "CVE-1", Ends: "r1"}}, 0, 0},
	} {
		s := newManySite(t)
		s.settings.Approval, s.rated = "analyst", x.rated
		w, late := s.look(), 0
		for i := range w.Inv.CVEs {
			for p := range w.positions(i) {
				if w.finding(i, p, w.today(), false).late {
					late++
				}
			}
		}
		p, _, err := w.PreviewMany(openssl())
		if err != nil {
			t.Fatal(err)
		}
		if p.Count != 8 || p.Late != late || p.Late != x.late || p.Then != x.then {
			t.Errorf("%s: of %d findings, %d are past due and %d will be; the pages show %d, expected 8, %d and %d", x.name, p.Count, p.Late, p.Then, late, x.late, x.then)
		}
		id := s.sign(openssl())
		if p = s.look().OneManySet(id, bob).Today; p.Count != 8 || p.Late != x.late || p.Then != x.then {
			t.Errorf("%s: who approves reads that of %d findings, %d are past due and %d will be, expected 8, %d and %d", x.name, p.Count, p.Late, p.Then, x.late, x.then)
		}
	}
}

// Taking it back opens what is there, and what was fixed stays fixed. The file and the audit trail tell all of it.
func TestTakingManyBack(t *testing.T) {
	s := newManySite(t)
	id := s.sign(openssl())
	s.flawAt("CVE-1", 0, nil)
	s.look()
	s.now = s.now.Add(9 * time.Minute)
	if _, err := s.look().EndMany(id, "", true, bob); err == nil {
		t.Error("somebody else can undo it")
	}
	s.now = s.now.Add(time.Minute)
	_, err := s.look().EndMany(id, "", true, ann)
	refusedFor(t, err, "no longer be undone")
	e, err := s.look().EndMany(id, "Wrong list", false, bob)
	if err != nil {
		t.Fatal(err)
	}
	s.sets = append(s.sets, *e)
	w := s.look()
	s.total(0)
	s.is("CVE-1", 0, "not there")
	s.is("CVE-2", 1, review)
	if w.Sum.Totals[0] != 7 {
		t.Errorf("%d await review", w.Sum.Totals[0])
	}
	if _, err := w.EndMany(id, "", false, bob); err == nil {
		t.Error("it can end twice")
	}
	s.hosts = nil // years later
	rows, err := s.look().SetTable(id)
	if err != nil || len(rows) != 9 {
		t.Fatal(len(rows), err)
	}
	fates := map[string]int{}
	for _, r := range rows[1:] {
		fates[r[10]]++
		if r[1] == "" || r[4] != "Test" || r[8] != "Medium" {
			t.Errorf("the file lost what it knew: %q", r)
		}
	}
	if fates["No longer reported"] != 1 || fates["In force until the decision ended: revoked"] != 7 {
		t.Error(fates)
	}
	var what []string
	for _, x := range s.look().SetEntries() {
		what = append(what, x[1])
	}
	if got := strings.Join(what, "|"); got != "Decided for many|Findings left a decision for many|Revoked" {
		t.Error(got)
	}
}

// Every place that shows decisions knows this kind.
func TestManyIsShownEverywhere(t *testing.T) {
	s := newManySite(t)
	id := s.sign(openssl())
	w := s.look()
	d, err := w.Detail("CVE-1")
	if err != nil || d.Hosts[0].State != taken || d.Hosts[0].Many == nil || d.Hosts[0].Many.ID != id || d.Hosts[0].Many.CVEs != 4 {
		t.Errorf("the CVE: %+v %v", d.Hosts[0], err)
	}
	h, err := w.HostPage(s.hosts[0].ID)
	if err != nil || h.CVEs[0].Many == nil {
		t.Errorf("the host: %+v %v", h.CVEs[0], err)
	}
	if a := w.acceptedNow(&scope{Kind: allTeams}, "2027-02-28"); a.Findings != 8 || a.New != 8 {
		t.Errorf("the report: %+v", a)
	}
	if r := w.InForce(); len(r) != 4 || r[0].Reason != "Replaced in March" || len(r[0].Hosts) != 2 || r[0].CVE == "" {
		t.Errorf("VEX: %+v", r)
	}
	if g := w.Digest(allTeams, 7, w.Attention(7, s.now, nil)); len(g.Ending) != 0 || len(g.Back) != 0 {
		t.Errorf("%+v", g)
	}
	s.now = s.now.AddDate(0, 0, 8)
	s.exploited["CVE-1"] = Exploit{Added: "2027-03-09"}
	w = s.look()
	if g := w.Digest(allTeams, 7, w.Attention(7, s.now, nil)); len(g.Ending) != 1 || !strings.Contains(g.Ending[0].CVE, "openssl") || len(g.Back) != 1 || !strings.Contains(g.Back[0], "2 accepted findings") || !strings.Contains(g.Back[0], "known to be exploited") {
		t.Errorf("the message: %+v", g)
	}
	told := w.TellAll(nil, s.now, nil)
	if g := w.Digest(allTeams, 7, w.Attention(7, s.now, told)); len(g.Back) != 0 {
		t.Errorf("it is said twice: %q", g.Back)
	}
	if w.Sum.Totals[3] != 6 || w.Standings()["all"].Accepted[2] != 6 {
		t.Error("the figures")
	}
}

// The package and the packed form keep every finding, and the numbers of those that came back.
func TestPairsKeepAll(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for range 300 {
		p, list := &triage.Pairs{Names: [][]string{{"a"}, {"b", "c"}, {"d"}}}, []triage.Pair{}
		for h := range r.IntN(300) {
			p.Hosts = append(p.Hosts, triage.SetHost{ID: fmt.Sprint(h)})
		}
		for c := range r.IntN(20) {
			p.CVEs = append(p.CVEs, fmt.Sprint(c))
			share := r.IntN(20) + 1
			for h := range p.Hosts {
				if r.IntN(share) == 0 {
					list = append(list, triage.Pair{CVE: int32(c), Host: int32(h), Names: int32(r.IntN(3)), Level: int8(r.IntN(5)), NoFix: r.IntN(2) == 0})
				}
			}
		}
		p.Pack(list)
		got, err := p.List()
		if err != nil || !slices.Equal(got, list) {
			t.Fatalf("%d of %d: %v", len(got), len(list), err)
		}
		var some, back []int
		for k := range list {
			if r.IntN(4) == 0 {
				some = append(some, k)
			}
		}
		if !triage.EachNumber(triage.PackNumbers(some), len(list), func(n int) { back = append(back, n) }) || !slices.Equal(some, back) {
			t.Fatal("the numbers are others")
		}
		if len(some) > 0 && triage.EachNumber(triage.PackNumbers(some), some[len(some)-1], func(int) {}) {
			t.Fatal("a number above the limit is taken")
		}
	}
}
