package notify

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// severe makes rounds of five minutes in which nothing but new findings is of interest.
type severe struct {
	t      *testing.T
	r      Round
	box    *outbox
	before []string // what the history knows
}

func newSevere(t *testing.T) *severe {
	s := &severe{t: t, box: &outbox{}}
	s.r = Round{Store: newMemory(), Sender: s.box, Plan: config.Notify{Hour: 23, New: config.NewCritical, Recipients: recipients("all", "a", "b")}, Now: at("2026-12-22T00:00:00Z"), Digest: nothing, Teams: []string{"a", "b"}, Complete: true, Scanners: []string{"Wazuh"},
		New: func(_ context.Context, team string, ids []string) (*Message, error) {
			return &Message{Title: "new " + strings.Join(ids, ",")}, nil
		},
		Before: func(context.Context, []string, string) ([]string, error) { return s.before, nil }}
	return s
}

// round is the next one. It returns what was sent.
func (s *severe) round(open ...Severe) []string {
	s.t.Helper()
	s.r.Now, s.r.Severe = s.r.Now.Add(5*time.Minute), func() []Severe { return open }
	s.r.run(s.t)
	return s.box.take()
}

// rounds makes some with the same findings and returns what they sent together.
func (s *severe) rounds(n int, open ...Severe) (out []string) {
	s.t.Helper()
	for range n {
		out = append(out, s.round(open...)...)
	}
	return
}

func on(id string, teams ...string) Severe { return Severe{ID: id, Open: teams, There: teams} }

const hours4 = 4 * 12 // rounds

func TestNewFindingsAreGathered(t *testing.T) {
	s := newSevere(t)
	same(t, "what is there at the start", s.rounds(6, on("CVE-1", "a")))
	// A scan brings them one after the other.
	same(t, "the first comes", s.round(on("CVE-1", "a"), on("CVE-2", "a")))
	same(t, "and another one", s.round(on("CVE-1", "a"), on("CVE-2", "a"), on("CVE-3", "a", "b")))
	all := []Severe{on("CVE-1", "a"), on("CVE-2", "a"), on("CVE-3", "a", "b")}
	same(t, "it is quiet for five minutes", s.round(all...))
	same(t, "and for ten", s.round(all...), "all new CVE-2,CVE-3", "a new CVE-2,CVE-3", "b new CVE-3")
	same(t, "only once", s.rounds(30, all...))
	same(t, "it reaches another team", s.rounds(hours4, on("CVE-1", "a", "b"), on("CVE-2", "a"), on("CVE-3", "a", "b")), "b new CVE-1")
}

// A scan that goes on for a day makes a few messages and not one with every image.
func TestABigScanMakesFewMessages(t *testing.T) {
	s := newSevere(t)
	s.round(on("CVE-old", "a"))
	open, sent, named := []Severe{on("CVE-old", "a")}, []string{}, 0
	for i := range 24 * 12 {
		open = append(open, on(fmt.Sprintf("CVE-%03d", i), "b"))
		sent = append(sent, s.round(open...)...)
	}
	sent = append(sent, s.rounds(hours4, open...)...)
	for _, m := range sent {
		if strings.HasPrefix(m, "b ") {
			named += strings.Count(m, "CVE-")
		}
	}
	if len(sent) > 2*7 || named != 24*12 {
		t.Errorf("%d messages, %d CVEs named", len(sent), named)
	}
	if len(sent) == 0 || strings.Count(sent[0], "CVE-") != 13 {
		t.Errorf("the first one waits an hour at most: %q", sent[:min(1, len(sent))])
	}
}

// What was there before is not new, whoever took it away: a scanner that was off, an update, a person, or a repair that
// did not last.
func TestWhatComesBackIsNotNew(t *testing.T) {
	s := newSevere(t)
	s.rounds(2, on("CVE-1", "a"), on("CVE-2", "a"))
	same(t, "the scanner is away for weeks", s.rounds(20*24*12, on("CVE-2", "a")))
	same(t, "and comes back", s.rounds(hours4, on("CVE-1", "a"), on("CVE-2", "a")))

	closed := Severe{ID: "CVE-3", There: []string{"a"}}
	same(t, "somebody has accepted it already", s.rounds(6, closed))
	same(t, "and that ends", s.rounds(hours4, on("CVE-3", "a")))
	same(t, "but another team is told", s.rounds(hours4, on("CVE-3", "a", "b")), "b new CVE-3")

	s.before = []string{"CVE-4", "CVE-4 a"}
	same(t, "the history knows it from before", s.rounds(hours4, on("CVE-4", "a", "b")), "b new CVE-4")
	s.before = nil
	same(t, "and it stays known", s.rounds(hours4, on("CVE-4", "a", "b")))

	// It was named, was gone for more than a year, and that is long enough.
	s.round()
	s.r.Now = s.r.Now.AddDate(0, 0, goneDays+1)
	s.round()
	same(t, "after more than a year", s.rounds(hours4, on("CVE-1", "a")), "all new CVE-1", "a new CVE-1")
}

// The first read of an installation, and that of a scanner that was connected just now, make no message at all.
func TestTheFirstReadIsNotNew(t *testing.T) {
	s := newSevere(t)
	s.r.Complete, s.r.Teams, s.r.Scanners = false, nil, nil
	same(t, "nothing is read yet", s.rounds(3))
	s.r.Complete = true
	same(t, "there are no hosts", s.rounds(3))
	s.r.Teams, s.r.Scanners = []string{"a"}, []string{"Wazuh"}
	same(t, "they come", s.rounds(hours4, on("CVE-1", "a"), on("CVE-2", "a")))
	same(t, "one is new", s.round(on("CVE-1", "a"), on("CVE-2", "a"), on("CVE-3", "a")))
	s.r.Teams, s.r.Scanners = []string{"a", "b"}, []string{"Trivy", "Wazuh"}
	all := []Severe{on("CVE-1", "a"), on("CVE-2", "a"), on("CVE-3", "a"), on("CVE-4", "a"), on("CVE-5", "b")}
	same(t, "a second scanner comes, and what waited stays news", s.rounds(hours4, all...), "all new CVE-3", "a new CVE-3")
	same(t, "it finds something later", s.rounds(hours4, append(all, on("CVE-6", "b"))...), "all new CVE-6", "b new CVE-6")
}

func TestNewTeams(t *testing.T) {
	s := newSevere(t)
	s.r.Plan.Recipients = recipients("all", "a", "c")
	s.rounds(2, on("CVE-1", "a"), on("CVE-2", "a"))
	s.r.Teams = []string{"a", "b", "c"}
	same(t, "hosts go to a team that is new", s.rounds(hours4, on("CVE-1", "c"), on("CVE-2", "a")))
	s.r.Teams = []string{"a", "b", "c", "d"}
	s.r.Plan.Recipients = recipients("c", "d")
	same(t, "a new team with something that is new everywhere", s.rounds(hours4, on("CVE-1", "c", "d"), on("CVE-2", "a"), on("CVE-3", "d")), "d new CVE-3")
}

func TestNewFindingsThatLeaveBeforeTheMessage(t *testing.T) {
	s := newSevere(t)
	s.round(on("CVE-0", "a"))
	same(t, "it comes", s.round(on("CVE-1", "a")))
	same(t, "and is gone", s.rounds(5))
	same(t, "nobody was told, so it is news when it is back", s.rounds(3, on("CVE-1", "a")), "all new CVE-1", "a new CVE-1")
}

func TestNewFindingsAfterATrouble(t *testing.T) {
	s := newSevere(t)
	s.round()
	s.box.broken = true
	same(t, "the mail server is away", s.rounds(4, on("CVE-1", "a")))
	s.box.broken = false
	same(t, "it is tried again", s.rounds(4, on("CVE-1", "a")), "all new CVE-1", "a new CVE-1")
	same(t, "and then no more", s.rounds(2*hours4, on("CVE-1", "a")))

	// The mail of one team does not get through.
	s.r.New = func(_ context.Context, team string, ids []string) (*Message, error) {
		if team == "a" {
			return nil, errors.New("down")
		}
		return &Message{Title: "new " + strings.Join(ids, ",")}, nil
	}
	same(t, "one team is not reached", s.rounds(hours4-1, on("CVE-1", "a"), on("CVE-2", "a", "b")), "all new CVE-2", "b new CVE-2")
	s.r.New = func(_ context.Context, _ string, ids []string) (*Message, error) {
		return &Message{Title: "new " + strings.Join(ids, ",")}, nil
	}
	same(t, "it hears about it later, and nobody else twice", s.rounds(2*hours4, on("CVE-1", "a"), on("CVE-2", "a", "b")), "a new CVE-2")
}

// Two copies of the server share the database. While one sends, the other one does nothing, however long it takes.
func TestTwoCopiesSendNothingTwice(t *testing.T) {
	s := newSevere(t)
	s.round(on("CVE-1", "a"))
	open := []Severe{on("CVE-1", "a"), on("CVE-2", "a", "b")}
	s.rounds(2, open...)
	other, began := s.r, false
	s.box.during = func() {
		if !began {
			began = true
			other.Now, other.Severe = s.r.Now.Add(20*time.Minute), func() []Severe { return open }
			other.run(t)
		}
	}
	same(t, "with the other one in between", s.rounds(4, open...), "all new CVE-2", "a new CVE-2", "b new CVE-2")
	if !began {
		t.Fatal("the other one was not asked")
	}
	// The other one still has the findings of before, and then sees the new ones again.
	other.Now, other.Severe = s.r.Now.Add(time.Minute), func() []Severe { return open[:1] }
	other.run(t)
	same(t, "an older state in between", append(s.box.take(), s.rounds(2*hours4, open...)...))
}

// Whoever switches this on, or chooses more severities, does not get everything that is there.
func TestSwitchingNewFindingsOn(t *testing.T) {
	s := newSevere(t)
	s.rounds(3, on("CVE-1", "a"))
	s.r.Plan.New = config.NewHigh
	same(t, "more severities", s.rounds(5, on("CVE-1", "a"), on("CVE-2", "a")))
	same(t, "one of them", s.rounds(3, on("CVE-1", "a"), on("CVE-2", "a"), on("CVE-3", "a")), "all new CVE-3", "a new CVE-3")
	s.r.Plan.New = ""
	same(t, "off", s.rounds(5, on("CVE-1", "a"), on("CVE-4", "a")))
	s.r.Plan.New = config.NewHigh
	same(t, "on again", s.rounds(hours4, on("CVE-1", "a"), on("CVE-4", "a")))
	same(t, "a new one", s.rounds(4, on("CVE-1", "a"), on("CVE-4", "a"), on("CVE-5", "b")), "all new CVE-5", "b new CVE-5")
	// Messages as a whole were off.
	for range 3 {
		s.r.Now = s.r.Now.Add(15 * time.Minute)
		if err := Pause(t.Context(), s.r.Store, s.r.Now); err != nil {
			t.Fatal(err)
		}
	}
	s.r.Now = s.r.Now.Add(time.Hour)
	same(t, "after a pause of all messages", s.rounds(hours4, on("CVE-5", "b"), on("CVE-6", "b")))
}

func TestWhatIsGoneHasALimit(t *testing.T) {
	x, r := freshState{Gone: map[string]string{}, Level: config.NewCritical, Teams: []string{"a"}}, newSevere(t)
	for i := range mostGone + 50 {
		x.Gone[fmt.Sprint("CVE-", i)] = "2026-12-01"
	}
	x.Gone["CVE-latest"], x.Scanners = "2026-12-21", []string{"Wazuh"}
	if err := r.r.Store.SaveHeld(t.Context(), &store.Claim{}, freshBlob, x); err != nil {
		t.Fatal(err)
	}
	r.round()
	x = freshState{}
	if _, err := r.r.Store.LoadBlob(t.Context(), freshBlob, &x); err != nil || len(x.Gone) != mostGone || x.Gone["CVE-latest"] == "" {
		t.Errorf("%v, %d are remembered", err, len(x.Gone))
	}
}

func TestMessageAboutNewFindings(t *testing.T) {
	f := &Fresh{Team: "g-web", Name: "Web team", Level: config.NewHigh, CVEs: 21, Packages: []Package{
		{Name: "openssl", CVEs: []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4"}, Places: "12 hosts", Fixable: true, Update: "3.0.17", Due: "2027-01-08"},
		{Name: "curl", CVEs: []string{"CVE-2026-5"}, Places: "1 host and 2 images", Fixable: true},
		{Name: "[tar](https://example.org)", CVEs: []string{"CVE-2026-6"}, Places: "1 host"},
	}}
	for i := range 15 {
		f.Packages = append(f.Packages, Package{Name: fmt.Sprint("p", i), CVEs: []string{"CVE-2026-9"}, Places: "1 host"})
	}
	m := f.Message("https://flawforge.example.org")
	if m.Title != "Web team: 21 new critical or high vulnerabilities" || m.Link != "https://flawforge.example.org/vulnerabilities?state=open&severity=critical%2Chigh&team=g-web" {
		t.Error(m.Title, m.Link)
	}
	lines := []string{}
	for _, line := range m.Sections[0].Lines {
		lines = append(lines, fill(line, asIs, asIs))
	}
	want := []string{"openssl: CVE-2026-1, CVE-2026-2, CVE-2026-3 and 1 more on 12 hosts, update to 3.0.17, due 8 Jan 2027", "curl: CVE-2026-5 on 1 host and 2 images, updates exist"}
	if len(lines) != 16 || !slices.Equal(lines[:2], want) || !strings.HasSuffix(lines[2], "on 1 host, no fixed version known") || lines[15] != "And 3 more packages" {
		t.Errorf("%q", lines)
	}
	if one := (&Fresh{Team: "all", Name: "All teams", CVEs: 1}).Message(""); one.Title != "All teams: 1 new critical vulnerability" || one.Link != "/vulnerabilities?state=open&severity=critical" {
		t.Error(one.Title, one.Link)
	}
}
