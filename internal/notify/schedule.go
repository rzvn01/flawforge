package notify

import (
	"cmp"
	"context"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// Store keeps what the replicas have to agree on. A claim is given to one of them.
type Store interface {
	ClaimBlob(ctx context.Context, name string, maxAge time.Duration, at time.Time) (*store.Claim, error)
	ReleaseBlob(ctx context.Context, c *store.Claim) error
	RetryBlob(ctx context.Context, c *store.Claim, maxAge, wait time.Duration) error
	LoadBlob(ctx context.Context, name string, value any) (saved time.Time, err error)
	SaveHeld(ctx context.Context, c *store.Claim, name string, value any) error
}

// Sender delivers messages. Mail returns the addresses the server refused although it took the message for others.
type Sender interface {
	HasMail() bool
	HasWebhook() bool
	Mail(ctx context.Context, to []string, m *Message) (refused []string, err error)
	Webhook(ctx context.Context, m *Message) error
}

// Open is an exploited CVE with open findings, and the teams whose hosts have it.
type Open struct {
	ID    string
	Teams []string
}

// Round is one look at what has to go out: the digest and the weekly report when their time has come, and CVEs newly
// known to be exploited, the monthly report, and new severe findings. The functions write the message for a team; nil means
// that there is nothing to say.
type Round struct {
	Store  Store
	Sender Sender
	Plan   config.Notify
	Now    time.Time

	// Due is the moment the digest was planned for. It is about that day, also when it goes out after midnight.
	Digest func(ctx context.Context, team string, due time.Time) (*Message, error)
	// Told is called once the digest went out, with the recipients of those that did not get through. Optional.
	Told   func(ctx context.Context, due time.Time, failed map[string]bool) error
	Weekly func(ctx context.Context, team string) (*Message, error)
	// Monthly is about the last whole month.
	Monthly func(ctx context.Context, team string) (*Message, error)
	Alert   func(ctx context.Context, team string, cves []string) (*Message, error)

	KEVLoaded bool // without the list nothing can be said about exploited CVEs
	Exploited []Open
	Teams     []string // every team that has hosts, "none" included

	// For new severe findings. Before returns the CVEs, and the CVEs with a team behind a space, that the history knows from
	// before a day.
	New      func(ctx context.Context, team string, cves []string) (*Message, error)
	Severe   func() []Severe
	Before   func(ctx context.Context, cves []string, day string) ([]string, error)
	Complete bool     // the first read is through
	Scanners []string // with findings
}

const (
	latest     = 12 * time.Hour
	alertEvery = 10 * time.Minute
	alertTime  = time.Hour // for one round: many mail servers that do not answer take longer than ten minutes
	seenBlob   = "kevseen"
	// When a team whose weekly report failed gets another try.
	weeklyTries = time.Hour
	// Since when what was announced is not open any more. After a day it is forgotten, so that its return is news again.
	goneBlob   = "kevgone"
	goneBefore = 24 * time.Hour
)

// Run sends what is due. Problems with single messages are logged; an error means that the store failed.
func (r *Round) Run(ctx context.Context) error {
	err := r.slot(ctx, "digest", nil, r.Digest, r.Told)
	if err == nil && r.Plan.Weekday != nil {
		err = r.slot(ctx, config.OnlyWeekly, r.Plan.Weekday, func(ctx context.Context, team string, _ time.Time) (*Message, error) { return r.Weekly(ctx, team) }, nil)
	}
	if err == nil && r.Plan.MonthDay > 0 {
		err = r.monthly(ctx)
	}
	if err == nil && r.KEVLoaded {
		err = r.exploited(ctx)
	}
	switch {
	case err != nil:
	case r.Plan.New == "":
		err = Pause(ctx, r.Store, r.Now)
	default:
		err = r.fresh(ctx)
	}
	return err
}

// slotMissed says which teams a message of a certain moment did not reach.
type slotMissed struct {
	Due   time.Time `json:"due"`
	Teams []string  `json:"teams"`
}

// slot sends a message once when its time has come. Told makes up for the teams that were not reached; without it they
// get another try.
func (r *Round) slot(ctx context.Context, name string, weekday *int, build func(context.Context, string, time.Time) (*Message, error), told func(context.Context, time.Time, map[string]bool) error) error {
	due := LastSlot(r.Plan.Hour, weekday, r.Now)
	// Switched on late in the day, or down for long: wait for the next one instead of sending an old message.
	if r.Now.Sub(due) > latest {
		return nil
	}
	var missed slotMissed
	if told == nil {
		if _, err := r.Store.LoadBlob(ctx, name, &missed); err != nil {
			return err
		}
	}
	again, age := missed.Due.Equal(due) && len(missed.Teams) > 0, r.Now.Sub(due)
	if again {
		age = weeklyTries
	}
	claim, err := r.Store.ClaimBlob(ctx, name, age, r.Now)
	if err != nil || claim == nil {
		return err
	}
	if again {
		return r.slotAgain(ctx, name, claim, missed, build)
	}
	ok, failed := r.broadcast(ctx, name, func(team string) (*Message, error) { return build(ctx, team, due) }, nil)
	switch {
	case !ok:
		return r.Store.ReleaseBlob(ctx, claim)
	case told != nil:
		return told(ctx, due, failed)
	case len(failed) > 0:
		return r.Store.SaveHeld(ctx, claim, name, slotMissed{due, slices.Sorted(maps.Keys(failed))})
	}
	return nil
}

// slotAgain sends a message to the teams that it did not reach.
func (r *Round) slotAgain(ctx context.Context, name string, claim *store.Claim, missed slotMissed, build func(context.Context, string, time.Time) (*Message, error)) error {
	left := slotMissed{Due: missed.Due}
	remember := func() error { return r.Store.SaveHeld(ctx, claim, name, left) }
	ok, failed := r.broadcast(ctx, name, func(team string) (*Message, error) {
		if !slices.Contains(missed.Teams, team) {
			return nil, nil
		}
		return build(ctx, team, missed.Due)
	}, remember)
	if !ok {
		return nil // they stay noted
	}
	left.Teams = slices.Sorted(maps.Keys(failed))
	return remember()
}

// broadcast sends one kind of message to every recipient; the chat channel gets the one for all teams. It returns
// false when nothing got through, so that the caller tries again. After a partial success it does not, so nobody gets
// a message twice. Delivered is called after the first success. Missing are the teams whose message reached nobody.
func (r *Round) broadcast(ctx context.Context, kind string, build func(team string) (*Message, error), delivered func() error) (ok bool, missing map[string]bool) {
	sent, failed := 0, 0
	reached := map[string]bool{} // by team, whether somebody was
	messages := map[string]*Message{}
	attempt := func(to, team string, send func(*Message) ([]string, error)) error {
		m, ok := messages[team]
		if !ok {
			var err error
			if m, err = build(team); err != nil {
				return err
			}
			messages[team] = m
		}
		if m == nil || m.Nothing {
			return nil
		}
		refused, err := send(m)
		if err != nil {
			return err
		}
		if len(refused) > 0 {
			slog.Warn("The mail server refused some addresses", "kind", kind, "to", to, "refused", refused)
		}
		reached[team] = true // also when that cannot be noted now
		if sent++; sent == 1 && delivered != nil {
			return delivered()
		}
		return nil
	}
	try := func(to, team string, send func(*Message) ([]string, error)) {
		err := attempt(to, team, send)
		reached[team] = reached[team] || err == nil
		if err != nil {
			failed++
			details := []any{"kind", kind, "to", to, "detail", err.Error()}
			if code := Code(err); code != "" {
				details = append(details, "code", code)
			}
			slog.Error("Notification failed", details...)
		}
	}
	if r.Sender.HasWebhook() {
		try("webhook", "all", func(m *Message) ([]string, error) { return nil, r.Sender.Webhook(ctx, m) })
	}
	if r.Sender.HasMail() {
		for _, to := range r.Plan.For(kind) {
			try("team "+to.Team, to.Team, func(m *Message) ([]string, error) { return r.Sender.Mail(ctx, to.Emails, m) })
		}
	}
	if sent > 0 || failed > 0 {
		slog.Info("Notifications sent", "kind", kind, "sent", sent, "failed", failed)
	}
	maps.DeleteFunc(reached, func(_ string, yes bool) bool { return yes })
	missing = map[string]bool{}
	for team := range reached {
		missing[team] = true
	}
	return failed == 0 || sent > 0, missing
}

// exploited announces CVEs once. They are remembered per CVE and per CVE and team, so a team also hears about one that
// reaches its hosts later. "* team" marks a team that is known: a new team starts with what is there instead of an
// alert about all of it.
func (r *Round) exploited(ctx context.Context) (err error) {
	claim, err := r.Store.ClaimBlob(ctx, seenBlob, alertTime, r.Now)
	if err != nil || claim == nil {
		return err
	}
	defer func() { err = cmp.Or(err, r.Store.RetryBlob(ctx, claim, alertTime, alertEvery)) }()
	var known []string
	saved, err := r.Store.LoadBlob(ctx, seenBlob, &known)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, key := range known {
		seen[key] = true
	}
	var keys []string
	add := func(key string) {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	for _, c := range r.Exploited {
		add(c.ID)
		for _, team := range c.Teams {
			add(c.ID + " " + team)
		}
	}
	for _, team := range r.Teams {
		add("* " + team)
	}
	// The first round only remembers what is there.
	first := saved.IsZero()
	stay, err := r.forget(ctx, claim, known)
	if err != nil {
		return err
	}
	remember := func() error {
		if len(keys) == 0 && !first && len(stay) == len(known) {
			return nil
		}
		return r.Store.SaveHeld(ctx, claim, seenBlob, slices.Concat([]string{}, stay, keys))
	}
	if !first && len(keys) > 0 {
		isNews := func(c Open, team string) bool {
			return team == "all" && !seen[c.ID] || slices.Contains(c.Teams, team) && !seen[c.ID+" "+team] && (seen["* "+team] || !seen[c.ID])
		}
		news := func(team string) (*Message, error) {
			var ids []string
			for _, c := range r.Exploited {
				if isNews(c, team) {
					ids = append(ids, c.ID)
				}
			}
			if len(ids) == 0 {
				return nil, nil
			}
			return r.Alert(ctx, team, ids)
		}
		// Saved after the first delivery, not after the last: a slow round must not be repeated by another replica.
		ok, missing := r.broadcast(ctx, "kev", news, remember)
		if !ok {
			return nil
		}
		if len(missing) > 0 { // they hear about it in the next round
			late := map[string]bool{}
			for _, c := range r.Exploited {
				late[c.ID] = missing["all"] && isNews(c, "all")
				for _, team := range c.Teams {
					late[c.ID+" "+team] = missing[team] && isNews(c, team)
				}
			}
			keys = slices.DeleteFunc(keys, func(key string) bool { return late[key] })
		}
	}
	return remember()
}

// forget returns what was announced and is still open, or was until a day ago.
func (r *Round) forget(ctx context.Context, claim *store.Claim, known []string) (stay []string, err error) {
	gone := map[string]time.Time{}
	if _, err := r.Store.LoadBlob(ctx, goneBlob, &gone); err != nil {
		return nil, err
	}
	open := map[string]bool{}
	for _, c := range r.Exploited {
		open[c.ID] = true
		for _, team := range c.Teams {
			open[c.ID+" "+team] = true
		}
	}
	now := map[string]time.Time{}
	for _, key := range known {
		since, noted := gone[key]
		switch {
		case open[key] || strings.HasPrefix(key, "* "): // a team
		case !noted || since.After(r.Now):
			now[key] = r.Now.UTC()
		case r.Now.Sub(since) < goneBefore:
			now[key] = since
		default:
			continue
		}
		stay = append(stay, key)
	}
	if maps.EqualFunc(gone, now, time.Time.Equal) {
		return stay, nil
	}
	return stay, r.Store.SaveHeld(ctx, claim, goneBlob, now)
}

// LastSlot is the latest moment a daily message was due, or with a weekday (Sunday is 0) a weekly one.
func LastSlot(hour int, weekday *int, now time.Time) time.Time {
	now = now.UTC()
	slot := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, time.UTC)
	if slot.After(now) {
		slot = slot.AddDate(0, 0, -1)
	}
	for weekday != nil && int(slot.Weekday()) != *weekday {
		slot = slot.AddDate(0, 0, -1)
	}
	return slot
}
