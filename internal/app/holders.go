package app

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/store"
)

// Somebody can say "I take this one": then everybody sees who takes care of a CVE on some hosts. It is no decision. State,
// deadline and approval stay as they are, and nothing is counted as less because of it.

// Holders are all of them as they are stored. Mark tells two states apart.
type Holders struct {
	Mark string
	Rows []store.Holder
}

// Holder is who takes care of a CVE on a host.
type Holder struct {
	Actor string `json:"actor"`
	Name  string `json:"name"`
	At    string `json:"at" about:"Since when."`

	host string // the ID under which it is stored: the host can have another one now
}

// holding is what a world knows about them: by the position of the CVE, and by that of the host.
type holding struct {
	of *Holders
	by map[int]map[int]*Holder
}

func (h *holding) at(cve, host int) *Holder { return h.by[cve][host] }

// SetHolders puts them in force. They change much more often than the rest of a world and nothing is worked out from them,
// so they do not make a new one. Each answer reads them once.
func (w *World) SetHolders(all *Holders) {
	if now := w.holding.Load(); all == nil || now != nil && now.of == all {
		return
	}
	next := &holding{all, map[int]map[int]*Holder{}}
	for i := range all.Rows {
		r := &all.Rows[i]
		cve, host := w.Inv.CVE(r.CVE), w.Inv.Host(r.Host)
		if cve < 0 || host < 0 {
			continue // it is kept, because the finding can come back
		}
		if next.by[cve] == nil {
			next.by[cve] = map[int]*Holder{}
		}
		// Two IDs of one machine: the later one counts.
		if old := next.by[cve][host]; old == nil || old.At < r.At {
			next.by[cve][host] = &Holder{r.Actor, r.Name, r.At, r.Host}
		}
	}
	w.holding.Store(next)
}

func (w *World) holders() *holding {
	if h := w.holding.Load(); h != nil {
		return h
	}
	return &holding{of: &Holders{}}
}

// HeldBy says in a row of a list who takes care of its findings.
type HeldBy struct {
	Hosts int      `json:"hosts" about:"On how many of the hosts that are counted here somebody takes care of it."`
	Mine  int      `json:"mine" about:"Of these, those of the person who asks."`
	Names []string `json:"names" about:"The first three people."`
}

func (b *HeldBy) add(h *Holder, me string) {
	b.Hosts++
	if h.Actor == me {
		b.Mine++
	}
	if name := h.who(); len(b.Names) < 3 && !slices.Contains(b.Names, name) {
		b.Names = append(b.Names, name)
	}
}

func (h *Holder) who() string {
	if h == nil {
		return ""
	}
	if h.Name != "" {
		return h.Name
	}
	return h.Actor
}

// Who a list of vulnerabilities is narrowed to.
const (
	heldByMe      = "me"
	heldBySomeone = "somebody"
	heldByNobody  = "nobody"
)

// HeldWords are the values of that filter.
var HeldWords = []string{heldByMe, heldBySomeone, heldByNobody}

func (f *filter) held(cve, host int) bool {
	if f.heldBy == "" {
		return true
	}
	h := f.holding.at(cve, host)
	switch f.heldBy {
	case heldByMe:
		return h != nil && h.Actor == f.me
	case heldByNobody:
		return h == nil
	}
	return h != nil
}

// countMine counts the findings that the person has taken, for the switch next to the list: under every filter but this one.
// The other numbers are kept for everybody, and this one is quick to count.
func (f *filter) countMine() (n int) {
	if f.me == "" {
		return 0
	}
	all := *f
	all.heldBy, all.marks, all.marked, all.fitting, all.fitsOf = "", nil, 0, nil, labelsOf{}
	for cve, hosts := range f.holding.by {
		if !all.cve(cve) {
			continue
		}
		_, exploited := f.w.Exploited[f.w.Inv.CVEs[cve].ID]
		if f.exploited && !f.any && !exploited {
			continue
		}
		for host, h := range hosts {
			if h.Actor != f.me {
				continue
			}
			if p := f.w.Inv.Finding(cve, host); p >= 0 {
				if _, ok := all.passes(cve, p, exploited); ok {
					n++
				}
			}
		}
	}
	return n
}

// mostHeld is how many hosts can be named at once. Without names, it is all hosts of the CVE.
const mostHeld = 5000

// heldFor is how long somebody stays noted for a finding that is gone, when there is no room for others.
const heldFor = 90 * 24 * time.Hour

// Hold is what somebody wants to take or to give back.
type Hold struct {
	CVE   string
	Hosts []string // nil for all
	Over  bool     // also what somebody else has
}

// Held is what came of it.
type Held struct {
	Hosts  int      `json:"hosts" about:"How many hosts changed."`
	Others int      `json:"others" about:"Hosts that somebody else has and that stay with them."`
	Names  []string `json:"names" about:"Who these are, the first three."`
	Taken  []string `json:"taken,omitempty" about:"IDs of the hosts that were taken now, without those that one had before. Giving back exactly these undoes it."`
}

// Mine returns those of some hosts that a person has now: two people can click at the same moment.
func (w *World) Mine(cve string, rows []store.Holder, actor string) (out []string) {
	now, i := w.holders(), w.Inv.CVE(cve)
	for _, r := range rows {
		if h := now.at(i, w.Inv.Host(r.Host)); h != nil && h.Actor == actor {
			out = append(out, r.Host)
		}
	}
	return out
}

func (w *World) heldHosts(r *Hold) (cve int, hosts []int, err error) {
	if cve = w.Inv.CVE(r.CVE); cve < 0 {
		return 0, nil, fail(notFound, "Nothing in the inventory has this CVE")
	}
	if len(r.Hosts) > mostHeld {
		return 0, nil, fail(bad, "At most "+thousands(mostHeld)+" hosts at once")
	}
	if r.Hosts == nil {
		for p := range w.positions(cve) {
			hosts = append(hosts, int(w.Inv.On[p]))
		}
		return cve, hosts, nil
	}
	has := map[int]bool{}
	for p := range w.positions(cve) {
		has[int(w.Inv.On[p])] = true
	}
	for _, id := range r.Hosts {
		if n := w.Inv.Host(id); n >= 0 && has[n] { // it can be gone since the page was read
			has[n] = false // once
			hosts = append(hosts, n)
		}
	}
	if len(hosts) == 0 {
		return 0, nil, fail(http.StatusConflict, "None of these hosts has this vulnerability any more. Reload the page.")
	}
	return cve, hosts, nil
}

// Take works out what changes when somebody takes a CVE on some hosts.
func (w *World) Take(r *Hold, u *User, at string) (c store.Holding, out *Held, err error) {
	cve, hosts, err := w.heldHosts(r)
	if err != nil {
		return c, nil, err
	}
	now, others := w.holders(), &HeldBy{Names: []string{}}
	from := &HeldBy{Names: []string{}}
	for _, n := range hosts {
		old := now.at(cve, n)
		switch {
		case old != nil && old.Actor == u.Actor:
			continue
		case old != nil && !r.Over:
			others.add(old, "")
			continue
		case old != nil:
			from.add(old, "")
			c.Drop = append(c.Drop, [2]string{old.host, old.Actor})
		}
		c.Add = append(c.Add, store.Holder{Host: w.Inv.Hosts[n].ID, Actor: u.Actor, Name: u.Name, At: at})
	}
	c.Record = func(added, _ int) *store.Record {
		return w.heldRecord(store.FindingTaken, r.CVE, added, hosts, from)
	}
	c.Prune = w.unneeded
	return c, &Held{Others: others.Hosts, Names: others.Names}, nil
}

// GiveBack works out what changes when somebody gives it back. Only what is one's own goes.
func (w *World) GiveBack(r *Hold, u *User) (c store.Holding, out *Held, err error) {
	_, hosts, err := w.heldHosts(r)
	if err != nil {
		return c, nil, err
	}
	on := map[int]bool{}
	for _, n := range hosts {
		on[n] = true
	}
	// Every row of the person, also one under an earlier ID that a later one hides.
	for _, x := range w.holders().of.Rows {
		if x.CVE == r.CVE && x.Actor == u.Actor && w.Inv.Host(x.Host) >= 0 && on[w.Inv.Host(x.Host)] {
			c.Drop = append(c.Drop, [2]string{x.Host, x.Actor})
		}
	}
	c.Record = func(_, dropped int) *store.Record {
		return w.heldRecord(store.FindingGivenBack, r.CVE, dropped, hosts, nil)
	}
	return c, &Held{Names: []string{}}, nil
}

// heldRecord is the line of the audit trail. It names one host, or says how many there were.
func (w *World) heldRecord(kind, cve string, n int, hosts []int, from *HeldBy) *store.Record {
	r := &store.Record{Kind: kind, CVE: cve, Subject: several(n, "host")}
	if n == 1 && len(hosts) == 1 {
		r.Subject = w.Inv.Hosts[hosts[0]].Name
	}
	if from != nil && from.Hosts > 0 {
		r.Note = "Reassigned from " + listed(from.Names)
		if n > from.Hosts {
			r.Note += " on " + strconv.Itoa(from.Hosts) + " of them"
		}
	}
	return r
}

// unneeded finds those about findings that are gone, and that are old.
func (w *World) unneeded(all []store.Holder) (out [][3]string) {
	before := store.Stamp(w.Now().Add(-heldFor))
	for _, h := range all {
		cve, host := w.Inv.CVE(h.CVE), w.Inv.Host(h.Host)
		if h.At < before && (cve < 0 || host < 0 || w.Inv.Finding(cve, host) < 0) {
			out = append(out, [3]string{h.CVE, h.Host, h.Actor})
		}
	}
	return out
}

// cell is what a file says about it.
func (b *HeldBy) cell() string {
	if b == nil {
		return ""
	}
	return strings.Join(b.Names, ", ")
}
