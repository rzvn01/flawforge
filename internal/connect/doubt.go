package connect

import (
	"cmp"
	"fmt"
	"slices"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Trivy can be told to leave out severities, or what has no fix, and its reports do not say so. A filter works for all
// that a source scans. So when an image suddenly has nothing of a sort, its other images tell whether there is a filter:
// one that has such findings, scanned shortly before, and one shortly after. One side alone is not enough, because a
// filter can have been on for a while.

// Seen is what the scans of a connection have shown of one sort of findings.
type Seen struct {
	Times []time.Time `json:"times,omitempty"` // of scans that have some, the oldest first
	// The same by scope. Who can write reports in one namespace must not speak for the others.
	Scopes map[string][]time.Time `json:"scopes,omitempty"`
	Lost   []Loss                 `json:"lost,omitempty"` // of scans that had some before and have none
}

// Loss is a scan that has nothing of a sort any more.
type Loss struct {
	At    time.Time `json:"at"`
	Build string    `json:"build"`
}

// Confirmation is when an administrator said that there is really nothing of a sort any more, by connection.
type Confirmation map[string]map[string]time.Time

// Doubt is a question to an administrator about a connection.
type Doubt struct {
	Sort   string `json:"sort"`
	Text   string `json:"text"`
	Images int    `json:"images"`
}

const (
	mostApart = 48 * time.Hour // between the two scans that show that there is no filter
	seenExact = 3 * 24 * time.Hour
	seenKept  = 40 * 24 * time.Hour
)

func (b *Book) seen(line, sort string) *Seen {
	if b.Seen[line] == nil {
		b.Seen[line] = map[string]*Seen{}
	}
	if b.Seen[line][sort] == nil {
		b.Seen[line][sort] = &Seen{}
	}
	return b.Seen[line][sort]
}

// learn notes what the new reports of a unit have, and what they do not have any more. Old is the unit before, or nil.
func (b *Book) learn(k, old *Known, now time.Time) {
	before := make(map[string]report.Sorts, len(k.Covers))
	for i := range k.Covers {
		before[k.Covers[i].Asset] = 0
	}
	for _, u := range b.Units {
		if u.Line != k.Line || old != nil && u != old {
			continue
		}
		for i := range u.Covers {
			if had, ok := before[u.Covers[i].Asset]; ok {
				before[u.Covers[i].Asset] = had | u.Covers[i].Has
			}
		}
	}
	for _, c := range k.Covers {
		at := c.Scanned
		if at.IsZero() || at.After(now) {
			at = now
		}
		for _, sort := range c.Has.Names() {
			b.seen(k.Line, sort).add(at, k.Scope)
		}
		for _, sort := range (before[c.Asset] &^ c.Has).Names() {
			s := b.seen(k.Line, sort)
			if loss := (Loss{at, c.Build}); !slices.Contains(s.Lost, loss) {
				s.Lost = append(s.Lost, loss)
			}
		}
	}
}

// add notes a scan.
func (s *Seen) add(at time.Time, scope string) {
	if s.Scopes == nil {
		s.Scopes = map[string][]time.Time{}
	}
	s.Times, s.Scopes[scope] = with(s.Times, at), with(s.Scopes[scope], at)
}

func with(times []time.Time, at time.Time) []time.Time {
	if i, there := slices.BinarySearchFunc(times, at, time.Time.Compare); !there {
		return slices.Insert(times, i, at)
	}
	return times
}

// forget lets go of what is too old for a question, and of most of many in a row. The last scan that had something stays.
func (s *Seen) forget(now time.Time) {
	s.Times = thin(s.Times, now)
	for scope, times := range s.Scopes {
		if s.Scopes[scope] = thin(times, now); now.Sub(times[len(times)-1]) > seenKept {
			delete(s.Scopes, scope)
		}
	}
	s.Lost = slices.DeleteFunc(s.Lost, func(l Loss) bool { return now.Sub(l.At) > seenKept })
}

func thin(times []time.Time, now time.Time) []time.Time {
	kept := times[:0]
	for i, t := range times {
		every := time.Minute
		if now.Sub(t) > seenExact {
			every = time.Hour
		}
		if i+1 < len(times) && (now.Sub(t) > seenKept || len(kept) > 0 && times[i+1].Sub(kept[len(kept)-1]) < every) {
			continue
		}
		kept = append(kept, t)
	}
	return kept
}

func (s *Seen) last() time.Time {
	if s == nil || len(s.Times) == 0 {
		return time.Time{}
	}
	return s.Times[len(s.Times)-1]
}

// unfiltered tells whether a scan at some time surely looked for a sort. The scans of its own scope show it, or those of
// two others: who can write the reports of one namespace could say anything about the others.
func (b *Book) unfiltered(line, scope string, sort report.Sorts, at time.Time, builds map[string]bool) bool {
	if b.shows(line, scope, sort, at, builds) {
		return true
	}
	others := map[string]bool{}
	for _, s := range b.Seen[line] {
		for other := range s.Scopes {
			if other != scope && !others[other] && b.shows(line, other, sort, at, builds) {
				if others[other] = true; len(others) == 2 {
					return true
				}
			}
		}
	}
	return false
}

// shows tells it from the scans of one scope. Findings of a lower severity show it too, because nobody leaves out the
// higher ones only.
func (b *Book) shows(line, scope string, sort report.Sorts, at time.Time, builds map[string]bool) bool {
	name := sort.Names()[0]
	sorts := []string{name}
	if sort&report.Severities != 0 {
		for low := report.Severity(1); low < sort; low <<= 1 {
			sorts = append(sorts, low.Names()...)
		}
	}
	var before, after time.Time
	for _, name := range sorts {
		s := b.Seen[line][name]
		if s == nil {
			continue
		}
		times := s.Scopes[scope]
		i, there := slices.BinarySearchFunc(times, at, time.Time.Compare)
		if there {
			before, after = at, at
			break
		}
		if i > 0 && times[i-1].After(before) {
			before = times[i-1]
		}
		if i < len(times) && (after.IsZero() || times[i].Before(after)) {
			after = times[i]
		}
	}
	if before.IsZero() || after.IsZero() || after.Sub(before) > mostApart {
		return false
	}
	// Others that lost the same in between look like a filter that was on for a while.
	s := b.Seen[line][name]
	return s == nil || !slices.ContainsFunc(s.Lost, func(l Loss) bool {
		return !l.At.Before(before) && !l.At.After(after) && !builds[l.Build]
	})
}

// sure returns the sorts that all connections of an asset would have shown in their latest reports about it.
func (r *Round) sure(p *plan) report.Sorts {
	out := report.Severities | report.WithoutFix
	for _, line := range p.lines() {
		out &= r.sureOf(line, p)
	}
	return out
}

func (r *Round) sureOf(line string, p *plan) (out report.Sorts) {
	type scan struct {
		at    time.Time
		scope string
	}
	builds := map[string]bool{}
	for _, x := range p.parts {
		builds[x.Build] = true
	}
sorts:
	for sort := report.Sorts(1); sort <= report.WithoutFix; sort <<= 1 {
		name := sort.Names()[0]
		if said := r.Confirmed[line][name]; !said.IsZero() && !r.Book.Seen[line][name].last().After(said) {
			out |= sort
			continue
		}
		asked := map[scan]bool{} // most of thousands of builds can have the same time
		for _, x := range p.parts {
			at := scan{x.Scanned, x.Scope}
			if x.Line != line || x.Has&sort != 0 || asked[at] {
				continue
			}
			if !r.Book.unfiltered(line, x.Scope, sort, x.Scanned, builds) {
				continue sorts
			}
			asked[at] = true
		}
		out |= sort
	}
	return out
}

// ask makes the questions about one connection from the images whose findings wait for an answer.
func (r *Round) ask(line string, plans []*plan) (out []Doubt) {
	have, count := r.Store.Assets(), map[report.Sorts]int{}
	first := map[report.Sorts]time.Time{} // the earliest scan without the sort
	builds := map[report.Sorts]map[string]bool{}
	for _, p := range plans {
		asks := have[p.asset].Asks
		if asks == 0 || !slices.Contains(p.lines(), line) {
			continue
		}
		asks &^= r.sureOf(line, p)
		for sort := report.Sorts(1); sort <= report.WithoutFix; sort <<= 1 {
			if asks&sort == 0 {
				continue
			}
			count[sort]++
			if builds[sort] == nil {
				builds[sort] = map[string]bool{}
			}
			for _, x := range p.parts {
				if x.Line == line && x.Has&sort == 0 {
					builds[sort][x.Build] = true
					if first[sort].IsZero() || x.Scanned.Before(first[sort]) {
						first[sort] = x.Scanned
					}
				}
			}
		}
	}
	for sort := report.Sorts(1); sort <= report.WithoutFix; sort <<= 1 {
		n := count[sort]
		// One image alone was probably built anew. The next scan of another one will show it without a person.
		if n == 0 || len(builds[sort]) < 2 && r.Now().Sub(first[sort]) < mostApart {
			continue
		}
		name := sort.Names()[0]
		last := r.Book.Seen[line][name].last()
		d := Doubt{Sort: name, Images: n}
		if day := cmp.Or(last, first[sort]).UTC().Format(time.DateOnly); last.Before(first[sort]) {
			d.Text = fmt.Sprintf("No report has findings %s since %s. If that is right, confirm it.", sort.Say(), day)
		} else {
			d.Text = fmt.Sprintf("%s suddenly had no findings %s any more, and nothing shows that the scanner looked for them. The findings stay until the next scan shows it. If they are really gone, confirm it.", images(n), sort.Say())
		}
		out = append(out, d)
	}
	return out
}

func images(n int) string { return count(n, "image") }
