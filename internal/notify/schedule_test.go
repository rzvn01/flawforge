package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// memory is a store that works like the database.
type memory struct {
	claims map[string]time.Time
	blobs  map[string][]byte
	holds  map[string]*store.Claim

	lost  []*store.Claim // another replica has taken over
	fails int            // so many saves fail from now on
}

func newMemory() *memory {
	return &memory{claims: map[string]time.Time{}, blobs: map[string][]byte{}, holds: map[string]*store.Claim{}}
}

func (s *memory) ClaimBlob(_ context.Context, name string, maxAge time.Duration, at time.Time) (*store.Claim, error) {
	if before, ok := s.claims[name]; ok && !before.Before(at.Add(-maxAge)) {
		return nil, nil
	}
	c := &store.Claim{}
	if before := s.holds[name]; before != nil {
		s.lost = append(s.lost, before)
	}
	s.claims[name], s.holds[name] = at, c
	return c, nil
}

func (s *memory) ReleaseBlob(_ context.Context, c *store.Claim) error {
	maps.DeleteFunc(s.claims, func(name string, _ time.Time) bool { return s.holds[name] == c })
	return nil
}

func (s *memory) RetryBlob(_ context.Context, c *store.Claim, maxAge, wait time.Duration) error {
	for name, claimed := range s.claims {
		if s.holds[name] == c {
			s.claims[name] = claimed.Add(wait - maxAge)
			return nil
		}
	}
	return store.ErrLost
}

func (s *memory) LoadBlob(_ context.Context, name string, value any) (time.Time, error) {
	raw, ok := s.blobs[name]
	if !ok {
		return time.Time{}, nil
	}
	return time.Unix(1, 0), json.Unmarshal(raw, value)
}

func (s *memory) SaveHeld(_ context.Context, c *store.Claim, name string, value any) (err error) {
	if s.fails > 0 {
		s.fails--
		return errors.New("database")
	}
	if slices.Contains(s.lost, c) {
		return store.ErrLost
	}
	s.blobs[name], err = json.Marshal(value)
	return
}

// outbox keeps what was sent.
type outbox struct {
	chat   bool
	broken bool
	down   string // who cannot be reached while the others can: first addresses, or chat
	out    []string
	during func()
}

func (o *outbox) HasMail() bool    { return true }
func (o *outbox) HasWebhook() bool { return o.chat }

func (o *outbox) away(to string) bool {
	return o.broken || slices.Contains(strings.Fields(o.down), to)
}

func (o *outbox) Mail(_ context.Context, to []string, m *Message) (refused []string, err error) {
	if o.away(to[0]) {
		return nil, errors.New("down")
	}
	o.out = append(o.out, to[0]+" "+m.Title)
	if o.during != nil {
		o.during()
	}
	if slices.Contains(to, "bad") {
		refused = []string{"bad"}
	}
	return
}

func (o *outbox) Webhook(_ context.Context, m *Message) error {
	if o.away("chat") {
		return errors.New("down")
	}
	o.out = append(o.out, "chat "+m.Title)
	return nil
}

func (o *outbox) take() (out []string) {
	out, o.out = o.out, nil
	return
}

func same(t *testing.T, why string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: got %q, want %q", why, got, want)
	}
}

func at(text string) time.Time {
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		panic(err)
	}
	return t
}

func recipients(teams ...string) (out []config.Recipient) {
	for _, team := range teams {
		out = append(out, config.Recipient{Team: team, Emails: []string{team}})
	}
	return
}

func alertFor(_ context.Context, _ string, ids []string) (*Message, error) {
	return &Message{Title: "kev " + strings.Join(ids, ",")}, nil
}

func nothing(context.Context, string, time.Time) (*Message, error) { return nil, nil }

func (r Round) run(t *testing.T) {
	t.Helper()
	if err := r.Run(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestOncePerSlot(t *testing.T) {
	tuesday := 2
	box := &outbox{chat: true}
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, Weekday: &tuesday, Recipients: recipients("a", "b")}, Teams: []string{"a", "b"}, Alert: alertFor,
		Digest: func(_ context.Context, team string, _ time.Time) (*Message, error) {
			return &Message{Title: "digest " + team, Nothing: team == "b"}, nil
		},
		Weekly: func(_ context.Context, team string) (*Message, error) { return &Message{Title: "weekly " + team}, nil },
	}
	round := func(time string, exploited ...string) []string {
		t.Helper()
		r.Now, r.KEVLoaded, r.Exploited = at(time), exploited != nil, nil
		for _, id := range exploited {
			r.Exploited = append(r.Exploited, Open{id, []string{"a"}})
		}
		r.run(t)
		return box.take()
	}
	all := []string{"chat digest all", "a digest a", "chat weekly all", "a weekly a", "b weekly b"}
	same(t, "yesterday 06:00 is too long ago", round("2026-12-22T05:55:00Z"))
	same(t, "team b has nothing to say today", round("2026-12-22T06:01:00Z"), all...)
	same(t, "another replica or a later round", round("2026-12-22T06:06:00Z"))
	box.broken = true
	same(t, "down", round("2026-12-23T06:01:00Z"))
	box.broken = false
	same(t, "tried again; the weekly report waits for its day", round("2026-12-23T06:06:00Z"), all[:2]...)

	same(t, "the first round only remembers", round("2026-12-23T07:00:00Z", "CVE-1", "CVE-2"))
	same(t, "claimed ten minutes at a time", round("2026-12-23T07:05:00Z", "CVE-1", "CVE-3"))
	box.broken = true
	same(t, "down", round("2026-12-23T07:20:00Z", "CVE-1", "CVE-3"))
	box.broken = false
	same(t, "not lost after a failure", round("2026-12-23T07:40:00Z", "CVE-1", "CVE-3"), "chat kev CVE-3", "a kev CVE-3")
	same(t, "announced once, also when it was away for an hour", round("2026-12-23T08:00:00Z", "CVE-1", "CVE-2", "CVE-3"))
	r.Digest = nothing // the daily messages are not what this is about
	round("2026-12-23T09:00:00Z", "CVE-1", "CVE-3")
	round("2026-12-24T03:00:00Z", "CVE-1", "CVE-2", "CVE-3")
	same(t, "it was back in between", round("2026-12-24T08:00:00Z", "CVE-1", "CVE-3"))
	same(t, "away for less than a day", round("2026-12-25T07:00:00Z", "CVE-1", "CVE-2", "CVE-3"))
	round("2026-12-25T08:00:00Z", "CVE-1", "CVE-3")
	round("2026-12-26T08:30:00Z", "CVE-1", "CVE-3")
	same(t, "repaired and back days later", round("2026-12-26T19:00:00Z", "CVE-1", "CVE-2", "CVE-3"), "chat kev CVE-2", "a kev CVE-2")
	same(t, "only once", round("2026-12-26T20:00:00Z", "CVE-1", "CVE-2", "CVE-3"))
}

// What a message named is only noted for those whom it reached.
func TestWhoWasTold(t *testing.T) {
	box := &outbox{}
	var told []string
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, Recipients: recipients("a", "b", "c")},
		Told: func(_ context.Context, due time.Time, failed map[string]bool) error {
			told = append(told, due.Format(time.DateOnly))
			for _, team := range []string{"a", "b", "c"} {
				if failed[team] {
					told = append(told, team)
				}
			}
			return nil
		}}
	broken := "b"
	r.Digest = func(_ context.Context, team string, _ time.Time) (*Message, error) {
		if strings.Contains(broken, team) {
			return nil, errors.New("down")
		}
		return &Message{Title: team, Nothing: team == "c"}, nil
	}
	r.Now = at("2026-12-22T06:01:00Z")
	r.run(t)
	same(t, "one did not get through", told, "2026-12-22", "b")
	told, broken, r.Now = nil, "abc", at("2026-12-23T06:01:00Z")
	r.run(t)
	same(t, "nobody was reached: it is tried again", told)
	broken, r.Now = "", at("2026-12-23T06:06:00Z")
	r.run(t)
	same(t, "and works", told, "2026-12-23")
}

// A manager wants the report of the week and nothing else.
func TestWeeklyOnly(t *testing.T) {
	tuesday := 2
	box := &outbox{}
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, Weekday: &tuesday, Recipients: recipients("a", "b")}, Now: at("2026-12-22T06:01:00Z"), Teams: []string{"a", "b"}, Alert: alertFor,
		Digest: func(_ context.Context, team string, _ time.Time) (*Message, error) {
			return &Message{Title: "digest " + team}, nil
		},
		Weekly: func(_ context.Context, team string) (*Message, error) { return &Message{Title: "weekly " + team}, nil }, KEVLoaded: true}
	r.Plan.Recipients[1].Only = config.OnlyWeekly
	r.run(t)
	same(t, "the day of the report", box.take(), "a digest a", "a weekly a", "b weekly b")
	r.Now, r.Exploited = at("2026-12-23T06:01:00Z"), []Open{{"CVE-1", []string{"a", "b"}}}
	r.run(t)
	same(t, "another day", box.take(), "a digest a", "a kev CVE-1")
}

// A team whose mail failed gets another try on the same day, and nobody else gets the report twice.
func TestTheWeeklyReportOfOneTeamFails(t *testing.T) {
	tuesday := 2
	box, kept := &outbox{down: "b c"}, newMemory()
	r := Round{Store: kept, Sender: box, Plan: config.Notify{Hour: 6, Weekday: &tuesday, Recipients: recipients("a", "b", "c")}, Digest: nothing,
		Weekly: func(_ context.Context, team string) (*Message, error) { return &Message{Title: "weekly " + team}, nil }}
	round := func(time string) []string {
		t.Helper()
		r.Now = at(time)
		r.run(t)
		return box.take()
	}
	same(t, "one of three", round("2026-12-22T06:01:00Z"), "a weekly a")
	same(t, "too early for the next try", round("2026-12-22T06:06:00Z"))
	same(t, "still down", round("2026-12-22T07:05:00Z"))
	same(t, "an hour has to pass again", round("2026-12-22T07:10:00Z"))
	box.down = "c"
	same(t, "one of the two", round("2026-12-22T08:10:00Z"), "b weekly b")
	box.down = ""
	same(t, "the other one", round("2026-12-22T09:15:00Z"), "c weekly c")
	same(t, "and no more", round("2026-12-22T10:20:00Z"))

	box.down = "b"
	same(t, "the next week", round("2026-12-29T06:01:00Z"), "a weekly a", "c weekly c")
	box.down = ""
	same(t, "the day is over: it waits for the next report", round("2026-12-29T18:05:00Z"))
	same(t, "which everybody gets", round("2027-01-05T06:01:00Z"), "a weekly a", "b weekly b", "c weekly c")

	// Sent by a version that did not note whom it reached.
	delete(kept.blobs, config.OnlyWeekly)
	same(t, "nothing is known about it", round("2027-01-05T08:01:00Z"))
}

func TestTeamsHearLater(t *testing.T) {
	box, store := &outbox{}, newMemory()
	// A list saved by an early version holds CVEs only.
	store.SaveHeld(t.Context(), nil, seenBlob, []string{"CVE-1"})
	r := Round{Store: store, Sender: box, Plan: config.Notify{Hour: 23, Recipients: recipients("a", "b", "c")}, Now: at("2026-12-22T00:00:00Z"), Digest: nothing, Alert: alertFor, KEVLoaded: true, Teams: []string{"a", "b"}}
	round := func(exploited ...Open) []string {
		t.Helper()
		r.Now, r.Exploited = r.Now.Add(15*time.Minute), exploited
		r.run(t)
		return box.take()
	}
	on := func(id string, teams ...string) Open { return Open{id, teams} }
	same(t, "known already", round(on("CVE-1", "a")))
	same(t, "new", round(on("CVE-1", "a"), on("CVE-9", "a")), "a kev CVE-9")
	same(t, "reached team b later", round(on("CVE-1", "a"), on("CVE-9", "a", "b")), "b kev CVE-9")
	r.Teams = []string{"a", "b", "c"}
	same(t, "hosts given to a new team", round(on("CVE-1", "c"), on("CVE-9", "c")))
	same(t, "the new team is known now", round(on("CVE-1", "c"), on("CVE-9", "c"), on("CVE-10", "c")), "c kev CVE-10")
}

// Whom an alert did not reach hears about it in the next round, and nobody else hears it twice.
func TestTheAlertToOneTeamFails(t *testing.T) {
	box, kept := &outbox{chat: true}, newMemory()
	r := Round{Store: kept, Sender: box, Plan: config.Notify{Hour: 23, Recipients: recipients("a", "b", "c")}, Now: at("2026-12-22T00:00:00Z"), Digest: nothing, Alert: alertFor, KEVLoaded: true, Teams: []string{"a", "b"}}
	round := func(exploited ...Open) []string {
		t.Helper()
		r.Now, r.Exploited = r.Now.Add(15*time.Minute), exploited
		r.run(t)
		return box.take()
	}
	on := func(id string, teams ...string) Open { return Open{id, teams} }
	open := []Open{on("CVE-1", "a", "b")}
	same(t, "the first round only remembers", round(open...))

	box.down = "b"
	open = append(open, on("CVE-2", "a", "b"))
	same(t, "one team is not reached", round(open...), "chat kev CVE-2", "a kev CVE-2")
	open = append(open, on("CVE-3", "a", "b"))
	same(t, "another one comes meanwhile", round(open...), "chat kev CVE-3", "a kev CVE-3")
	same(t, "still down", round(open...))
	box.down = ""
	same(t, "it hears about both", round(open...), "b kev CVE-2,CVE-3")
	same(t, "once", round(open...))

	box.down = "chat"
	open = append(open, on("CVE-4", "a"))
	same(t, "the chat channel is not reached", round(open...), "a kev CVE-4")
	box.down = ""
	same(t, "it is", round(open...), "chat kev CVE-4")
	same(t, "once", round(open...))

	// A new team hears what is new for everybody, but not what it starts with.
	box.down, r.Teams = "c", []string{"a", "b", "c"}
	open = append(open[1:], on("CVE-1", "a", "b", "c"), on("CVE-5", "c"))
	same(t, "a new team is not reached", round(open...), "chat kev CVE-5")
	box.down = ""
	same(t, "it is", round(open...), "c kev CVE-5")
	same(t, "once", round(open...))

	// The mail is out, whether that can be noted at once or not.
	open, kept.fails = append(open, on("CVE-6", "a", "b")), 1
	same(t, "the database is away for a moment", round(open...), "chat kev CVE-6", "a kev CVE-6", "b kev CVE-6")
	same(t, "nobody gets it twice", round(open...))

	box.down = "b"
	open = append(open, on("CVE-7", "a", "b"))
	box.during = func() {
		// Another replica takes its turn while this one waits for a mail server.
		box.during = nil
		other := r
		other.Now = r.Now.Add(11 * time.Minute)
		other.run(t)
	}
	same(t, "a slow round", round(open...), "chat kev CVE-7", "a kev CVE-7")
	box.down = ""
	same(t, "is made up for as well", round(open...), "b kev CVE-7")
}

func TestTroubleOnTheWay(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)

	tuesday, broken := 2, true
	box := &outbox{}
	r := Round{Store: newMemory(), Sender: box, Plan: config.Notify{Hour: 6, Weekday: &tuesday, Recipients: []config.Recipient{{Team: "a", Emails: []string{"a", "bad"}}, {Team: "b", Emails: []string{"b"}}}}, Digest: nothing, Alert: alertFor, Teams: []string{"a", "b"},
		Weekly: func(_ context.Context, team string) (*Message, error) {
			if broken {
				return nil, errors.New("database")
			}
			return &Message{Title: "w " + team}, nil
		},
	}
	r.Now = at("2026-12-22T06:01:00Z")
	r.run(t)
	broken = false
	r.Now = at("2026-12-22T06:06:00Z")
	r.run(t)
	same(t, "a message that could not be written is tried again", box.take(), "a w a", "b w b")
	if text := log.String(); strings.Count(text, "refused=[bad]") != 1 || !strings.Contains(text, "database") {
		t.Error(text)
	}

	r.KEVLoaded, r.Now = true, at("2026-12-22T07:00:00Z")
	r.run(t)
	r.Exploited, r.Now = []Open{{"CVE-1", []string{"a", "b"}}}, at("2026-12-22T07:20:00Z")
	box.during = func() {
		if len(box.out) != 2 {
			return
		}
		// Another replica takes its turn 11 minutes into this round.
		box.during = nil
		other := r
		other.Now = at("2026-12-22T07:31:00Z")
		other.run(t)
	}
	r.run(t)
	same(t, "a slow round is not repeated", box.take(), "a kev CVE-1", "b kev CVE-1")
}
