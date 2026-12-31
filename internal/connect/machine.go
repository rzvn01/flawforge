package connect

import (
	"context"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// Two tasks of a scanner can look at one address, and between their scans another machine can get it. This file tells
// whether two scans saw one machine.

// sight is a scan of a host in a round.
type sight struct {
	*report.Report
	unit  string
	since time.Time // the first scan of its unit that said the same about who the host is, without a break
	cover *Cover    // in the book, or nil
}

// cover returns what a unit has about an asset.
func (k *Known) cover(asset string) *Cover {
	if i := slices.IndexFunc(k.Covers, func(c Cover) bool { return c.Asset == asset }); i >= 0 {
		return &k.Covers[i]
	}
	return nil
}

// Word is what another unit says about a host: its ID and name there.
type Word struct {
	Said  string `json:"said,omitempty"`  // known to mean the same machine
	Next  string `json:"next,omitempty"`  // what it says now instead
	Last  string `json:"last,omitempty"`  // the unit that had the newest scan then
	Turns int    `json:"turns,omitempty"` // how often the newest scan was one of the other unit since Next is said
}

// mostTurns is how often two units have to take turns before a new word of one means the machine that it called another
// way before. Another machine that gets the address and gives it back between their scans looks the same for some turns.
const mostTurns = 6

// Past is a host that a unit has seen at an address, which has another one now or did not answer. When it comes back, what
// the others call it is known.
type Past struct {
	Asset string           `json:"asset"`
	Said  string           `json:"said"`
	Both  map[string]*Word `json:"both"`
}

const (
	mostPast  = 8     // hosts at one address
	mostPasts = 1_000 // in one unit
)

// past notes the hosts that a unit does not see any more. Only what other units know too is worth it.
func (k *Known) past(gone map[string]*Cover) {
	var list []Past
	for _, asset := range slices.Sorted(maps.Keys(gone)) {
		if c := gone[asset]; len(c.Both) > 0 {
			list = append(list, Past{asset, c.Said, c.Both})
		}
	}
	if len(list) == 0 {
		return
	}
	n := map[string]int{}
	k.Past = slices.DeleteFunc(append(list, k.Past...), func(p Past) bool {
		n[p.Asset]++
		return n[p.Asset] > mostPast
	})
	k.Past = slices.Clip(k.Past[:min(len(k.Past), mostPasts)])
}

// recognise takes what is known about a host out of the past.
func (k *Known) recognise(c *Cover) map[string]*Word {
	i := slices.IndexFunc(k.Past, func(p Past) bool { return p.Asset == c.Asset && sameWord(p.Said, c.Said) })
	if i < 0 {
		return nil
	}
	both := k.Past[i].Both
	k.Past = slices.Concat(k.Past[:i], k.Past[i+1:])
	return both
}

func sizeOf(both map[string]*Word) (n int) {
	for unit, w := range both {
		n += 100 + len(unit) + len(w.Said) + len(w.Next) + len(w.Last)
	}
	return n
}

// apart tells whether an older scan of the address may have seen another machine.
//
// Marks that one machine has alone decide, then the ID of the scanner, then the name. But a task without sign-in can know
// one host by the name of the reverse DNS, and one with sign-in by its own name, for as long as both run. So two names, or
// two IDs, are one machine once the tasks have said them in turns: the older one, this one, the older one, and this one
// again. When one of them had another word for this machine before, that takes more turns. Until then nobody can tell:
// another machine can have had the address between two scans of the first one. The scans stay apart.
//
// A scan that says nothing about its machine is known by its address only, and goes with the others.
func (s sight) apart(older sight) bool {
	a, b := &s.Asset, &older.Asset
	if a.Kind != "host" || b.Kind != "host" {
		return false
	}
	if slices.ContainsFunc(report.MachineKinds, func(kind string) bool { return report.OtherMarks(s.Look.Machine, older.Look.Machine, kind) }) {
		return true
	}
	x, y := ownName(a), ownName(b)
	if a.ID == "" && x == "" || b.ID == "" && y == "" {
		return false
	}
	same := slices.ContainsFunc(report.MachineKinds, func(kind string) bool {
		return len(report.MarksOf(s.Look.Machine, kind)) > 0 && len(report.MarksOf(older.Look.Machine, kind)) > 0 // one in common
	})
	if a.ID != "" && b.ID != "" {
		same = same || a.ID == b.ID
	} else {
		same = same || x != "" && y != "" && report.OneName(x, y)
	}
	if !same {
		turns := !s.since.After(older.Scanned) && !s.since.Before(older.since)
		here, there := s.cover.means(older.unit, said(b), s.unit, turns), older.cover.means(s.unit, said(a), s.unit, turns)
		if !here || !there {
			return true
		}
	}
	s.cover.learn(older.unit, said(b))
	older.cover.learn(s.unit, said(a))
	return false
}

// means tells whether a word of another unit is known to mean this host. Turns is whether the two have taken turns, which
// is enough when the unit had no other word for it before.
func (c *Cover) means(unit, word, newest string, turns bool) bool {
	if c == nil {
		return turns
	}
	w := c.Both[unit]
	switch {
	case w == nil:
		return turns
	case sameWord(w.Said, word):
		return true
	case !sameWord(w.Next, word):
		w.Next, w.Last, w.Turns = word, newest, 0
	case w.Last != newest:
		w.Last, w.Turns = newest, w.Turns+1
	}
	return w.Turns >= mostTurns
}

func (c *Cover) learn(unit, word string) {
	if c == nil {
		return
	}
	if c.Both == nil {
		c.Both = map[string]*Word{}
	}
	c.Both[unit] = &Word{Said: word}
}

// sameWord compares what said returns. A name with and without its domain is one.
func sameWord(a, b string) bool {
	id, name, _ := strings.Cut(a, "\n")
	other, called, _ := strings.Cut(b, "\n")
	return id == other && (name == called || report.OneName(name, called))
}

// said is who a scan says that a host is: its ID and its name. It is never empty.
func said(a *report.Asset) string { return a.ID + "\n" + strings.ToLower(ownName(a)) }

// since returns the first scan of a unit that said the same as this one about who a host is, without a break. The cover is
// what the unit had about the host before, or nil.
func (c *Cover) since(now *report.Report) time.Time {
	switch {
	case c == nil:
		return now.Scanned
	case c.Said == "" && c.Scanned.Equal(now.Scanned):
		return time.Time{} // the scan that an earlier version has read
	case c.Said == "":
		return now.Scanned
	}
	if sameWord(c.Said, said(&now.Asset)) {
		return c.Since
	}
	return now.Scanned
}

// ownName is the name of a host, or nothing when it is only its address.
func ownName(a *report.Asset) string {
	if a.Name == a.Address || net.ParseIP(a.Name) != nil {
		return ""
	}
	return a.Name
}

const mostUnrecalled = 3 // reports in a row

// recall notes who the hosts are in reports that an earlier version has read, while the source still has them. Without
// that, the next scan of each looks like the first one with that name. It is only for hosts that several units have, and an
// error does no harm: the scans of such a host stay apart until each unit has a new one.
func (r *Round) recall(ctx context.Context, line *Line, list *Listing) {
	units, old := map[string]int{}, false
	for _, k := range r.Book.Units {
		for i := range k.Covers {
			if c := &k.Covers[i]; strings.HasPrefix(c.Asset, "host:") {
				units[c.Asset]++
				old = old || c.Said == "" && k.Line == line.ID
			}
		}
	}
	for i, failed := 0, 0; old && i < len(list.Units) && failed < mostUnrecalled && ctx.Err() == nil; i++ {
		u := &list.Units[i]
		k := r.Book.Units[unitKey(line.ID, u.Key)]
		if k == nil || u.Later || k.Version != u.Version || !slices.ContainsFunc(k.Covers, func(c Cover) bool { return c.Said == "" && units[c.Asset] > 1 }) {
			continue
		}
		r.pause(ctx)
		reports, err := line.Get(ctx, u)
		if err == nil {
			_, err = r.expected(line, reports)
		}
		if err != nil {
			failed++
			continue
		}
		failed = 0
		who := make(map[string]*report.Report, len(reports))
		for i := range reports {
			if key := coverKey(line.ID, &reports[i].Asset); who[key] == nil {
				who[key] = &reports[i]
			}
		}
		for i := range k.Covers {
			if c := &k.Covers[i]; c.Said == "" && who[c.Asset] != nil && who[c.Asset].Scanned.Equal(c.Scanned) {
				c.Said = said(&who[c.Asset].Asset)
				r.noted += len(c.Said)
			}
		}
	}
}
