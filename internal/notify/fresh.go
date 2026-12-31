package notify

import (
	"cmp"
	"context"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// New severe findings are announced once for each CVE and team, but not at once: a scan brings them over some time, and
// hundreds of them make one message.
const (
	freshBlob = "newfindings"

	quietFor    = 10 * time.Minute // nothing else came for so long, so the scan is probably through
	waitsAtMost = time.Hour
	freshTime   = time.Hour
	restsFor    = 4 * time.Hour // from one message to the next, also when a big scan goes on for a day
	// What is gone is remembered for so long and for so many: what comes back is not new.
	goneDays = 400
	mostGone = 200_000
)

// Severe is a CVE with findings of the chosen severities, with the teams whose hosts have it. In Open are those for which
// it can be news. For the others it is there too, but closed by a decision, or it has another message.
type Severe struct {
	ID          string
	Open, There []string
}

// freshState is what the replicas know about new findings. A key is a CVE, or a CVE and a team.
type freshState struct {
	Level    string            `json:"level"`    // empty while nothing is announced
	Known    []string          `json:"known"`    // what is there and is not news any more
	Gone     map[string]string `json:"gone"`     // what was there, with the last day
	Teams    []string          `json:"teams"`    // that had hosts
	Scanners []string          `json:"scanners"` // that had findings
	Waiting  []string          `json:"waiting"`  // news that nobody was told yet
	Since    time.Time         `json:"since"`    // the first of them came
	Last     time.Time         `json:"last"`     // the latest came
	Sent     time.Time         `json:"sent"`     // the last message
}

// waits notes the news and tells whether they can go out now.
func (x *freshState) waits(news []string, now time.Time) (ready bool) {
	if len(news) == 0 || x.Since.After(now) || x.Sent.After(now) {
		x.Waiting, x.Since, x.Last = nil, time.Time{}, time.Time{}
		if x.Sent.After(now) { // the clock was wrong
			x.Sent = time.Time{}
		}
	}
	if len(news) == 0 {
		return false
	}
	if x.Since.IsZero() {
		x.Since = now
	}
	if !slices.Equal(news, x.Waiting) {
		x.Waiting, x.Last = news, now
	}
	return (now.Sub(x.Last) >= quietFor || now.Sub(x.Since) >= waitsAtMost) && now.Sub(x.Sent) >= restsFor
}

// fresh announces CVEs of the chosen severities that have come to the hosts of a team.
func (r *Round) fresh(ctx context.Context) (err error) {
	if !r.Complete {
		return nil // before the first read is through, everything would be new after it
	}
	// Many mail servers that do not answer take longer than a round. So nobody else begins meanwhile, unless this one is gone.
	claim, err := r.Store.ClaimBlob(ctx, freshBlob, freshTime, r.Now)
	if err != nil || claim == nil {
		return err
	}
	defer func() { err = cmp.Or(err, r.Store.ReleaseBlob(ctx, claim)) }()
	state := freshState{}
	if _, err := r.Store.LoadBlob(ctx, freshBlob, &state); err != nil {
		return err
	}
	now, today := r.Now.UTC().Truncate(time.Second), r.Now.UTC().Format(time.DateOnly)
	// The first round only remembers what is there: also after a pause, with more severities, and when the first hosts or a
	// new scanner come. Only what waited before stays news.
	first := state.Level == "" || state.Level != r.Plan.New && r.Plan.New != config.NewCritical || len(state.Teams) == 0 ||
		slices.ContainsFunc(r.Scanners, func(name string) bool { return !slices.Contains(state.Scanners, name) })
	known, waited := map[string]bool{}, map[string]bool{}
	for _, key := range state.Waiting {
		waited[key] = true
	}
	for _, key := range state.Known {
		known[key] = true
	}
	for key := range state.Gone {
		known[key] = true
	}
	all, there, news := r.Severe(), map[string]bool{}, map[string]bool{}
	for _, c := range all {
		there[c.ID] = true
		for _, team := range c.There {
			there[c.ID+" "+team] = true
		}
		for _, team := range c.Open {
			for _, key := range []string{c.ID, c.ID + " " + team} {
				if !known[key] && (!first || waited[key]) {
					news[key] = true
				}
			}
		}
	}
	if len(news) > 0 {
		var ids []string
		for _, c := range all {
			if len(c.Open) > 0 && slices.ContainsFunc(append([]string{""}, c.Open...), func(team string) bool { return news[strings.TrimSpace(c.ID+" "+team)] }) {
				ids = append(ids, c.ID)
			}
		}
		// The history knows what was fixed before anybody asked for these messages. What was fixed while it waited is new.
		before, err := r.Before(ctx, ids, r.Now.UTC().AddDate(0, 0, -1).Format(time.DateOnly))
		if err != nil {
			return err
		}
		for _, key := range before {
			delete(news, key)
		}
	}

	// Teams are added when nothing waits: a new one starts with what is there, and what is new everywhere is news for it too.
	teams := map[string]bool{}
	for _, team := range state.Teams {
		teams[team] = true
	}
	for key := range news {
		if id, team, of := strings.Cut(key, " "); of && !teams[team] && !news[id] {
			delete(news, key)
		}
	}
	next := freshState{Level: r.Plan.New, Gone: map[string]string{}, Teams: state.Teams, Scanners: slices.Compact(slices.Sorted(slices.Values(slices.Concat(state.Scanners, r.Scanners)))), Waiting: state.Waiting, Since: state.Since, Last: state.Last, Sent: state.Sent}
	for key := range there {
		if !news[key] {
			next.Known = append(next.Known, key)
		}
	}
	oldest := r.Now.UTC().AddDate(0, 0, -goneDays).Format(time.DateOnly)
	for key := range known {
		if day := state.Gone[key]; !there[key] && (day == "" || day > oldest) {
			if day == "" || day > today {
				day = today
			}
			next.Gone[key] = day
		}
	}
	if n := len(next.Gone) - mostGone; n > 0 {
		keys := slices.SortedFunc(maps.Keys(next.Gone), func(a, b string) int {
			if by := strings.Compare(next.Gone[a], next.Gone[b]); by != 0 {
				return by
			}
			return strings.Compare(a, b)
		})
		for _, key := range keys[:n] {
			delete(next.Gone, key)
		}
	}
	ready := next.waits(slices.Sorted(maps.Keys(news)), now)
	if len(news) == 0 {
		next.Teams = r.Teams
	}
	if !ready {
		return r.keepFresh(ctx, claim, &state, &next)
	}

	message := func(team string) (*Message, error) {
		var ids []string
		for _, c := range all {
			if team == "all" && news[c.ID] || team != "all" && news[c.ID+" "+team] {
				ids = append(ids, c.ID)
			}
		}
		if len(ids) == 0 {
			return nil, nil
		}
		return r.New(ctx, team, ids)
	}
	told := next
	told.Teams, told.Waiting, told.Since, told.Last, told.Sent = r.Teams, nil, time.Time{}, time.Time{}, now
	told.Known = slices.Concat(next.Known, slices.Collect(maps.Keys(news)))
	remember := func() error { return r.keepFresh(ctx, claim, &state, &told) }
	// Saved after the first delivery, not after the last: a slow round must not be repeated by another replica.
	ok, missing := r.broadcast(ctx, "new", message, remember)
	if !ok {
		next.Last = now // nobody got it: it is tried again after another wait
		return r.keepFresh(ctx, claim, &state, &next)
	}
	if len(missing) > 0 { // they hear about it next time
		told.Known = slices.DeleteFunc(told.Known, func(key string) bool {
			_, team, of := strings.Cut(key, " ")
			return news[key] && (of && missing[team] || !of && missing["all"])
		})
	}
	return remember()
}

// keepFresh saves the state when it is another one.
func (r *Round) keepFresh(ctx context.Context, claim *store.Claim, before, now *freshState) error {
	slices.Sort(now.Known)
	same := before.Level == now.Level && slices.Equal(before.Known, now.Known) && maps.Equal(before.Gone, now.Gone) && slices.Equal(before.Teams, now.Teams) &&
		slices.Equal(before.Scanners, now.Scanners) && slices.Equal(before.Waiting, now.Waiting) && before.Since.Equal(now.Since) && before.Last.Equal(now.Last) && before.Sent.Equal(now.Sent)
	if same {
		return nil
	}
	return r.Store.SaveHeld(ctx, claim, freshBlob, now)
}

// Pause is called while new findings are not announced, so that nobody gets everything that came meanwhile when they are
// switched on again.
func Pause(ctx context.Context, s Store, now time.Time) (err error) {
	state := freshState{}
	if _, err := s.LoadBlob(ctx, freshBlob, &state); err != nil || state.Level == "" {
		return err
	}
	claim, err := s.ClaimBlob(ctx, freshBlob, freshTime, now)
	if err != nil || claim == nil {
		return err
	}
	defer func() { err = cmp.Or(err, s.ReleaseBlob(ctx, claim)) }()
	if _, err := s.LoadBlob(ctx, freshBlob, &state); err != nil {
		return err
	}
	state.Level, state.Waiting, state.Since, state.Last = "", nil, time.Time{}, time.Time{}
	return s.SaveHeld(ctx, claim, freshBlob, &state)
}

// Package is a package with new findings.
type Package struct {
	Name    string
	CVEs    []string // the most severe first
	Places  string   // hosts, images and apps in words
	Fixable bool     // an update removes at least some of the findings
	Update  string   // the version to install at least, when it is the same everywhere
	Due     string   // the first deadline
}

// Fresh are the new findings of a team.
type Fresh struct {
	Team, Name string
	Level      string // critical or high: from this severity on
	CVEs       int
	Packages   []Package // the most findings first
}

const (
	namedPackages = 15
	namedCVEs     = 3
)

// Message writes the message about new severe findings.
func (f *Fresh) Message(origin string) *Message {
	what, severity := "critical", "critical"
	if f.Level == config.NewHigh {
		what, severity = "critical or high", "critical,high"
	}
	link := origin + "/vulnerabilities?state=open&severity=" + url.QueryEscape(severity)
	if f.Team != "all" {
		link += "&team=" + config.EncodeComponent(f.Team)
	}
	lines := []string{}
	for _, p := range f.Packages[:min(namedPackages, len(f.Packages))] {
		var ids []string
		for _, id := range p.CVEs[:min(namedCVEs, len(p.CVEs))] {
			ids = append(ids, name(id))
		}
		line := name(p.Name) + ": " + strings.Join(ids, ", ")
		if n := len(p.CVEs) - len(ids); n > 0 {
			line += " and " + strconv.Itoa(n) + " more"
		}
		line += " on " + p.Places
		switch {
		case p.Fixable && p.Update != "":
			line += ", update to " + name(p.Update)
		case p.Fixable:
			line += ", updates exist"
		default:
			line += ", no fixed version known"
		}
		if p.Due != "" {
			line += ", due " + day(p.Due)
		}
		lines = append(lines, line)
	}
	if n := len(f.Packages) - len(lines); n > 0 {
		lines = append(lines, "And "+plural(n, "more package", "more packages"))
	}
	return &Message{
		Title:    f.Name + ": " + plural(f.CVEs, "new "+what+" vulnerability", "new "+what+" vulnerabilities"),
		Link:     link,
		Sections: []Section{{Head: "By package", Lines: lines}},
	}
}
