package triage

import (
	"cmp"
	"iter"
	"slices"
)

// History is what was decided, the oldest first, as an inventory sees it. Every inventory shares it: only the decisions about
// hosts that have another ID since are copies of their own.
type History struct {
	saved []Event // nobody changes these
	moved []moved // instead of some of them, in their order
}

type moved struct {
	at int
	*Event
}

// HistoryOf takes decisions as they were saved.
func HistoryOf(saved []Event) History { return History{saved: saved} }

func (h History) Len() int { return len(h.saved) }

// At returns one of them, which must not be changed.
func (h History) At(i int) *Event {
	if k, ok := slices.BinarySearchFunc(h.moved, i, func(m moved, i int) int { return cmp.Compare(m.at, i) }); ok {
		return h.moved[k].Event
	}
	return &h.saved[i]
}

// All goes through them. They must not be changed.
func (h History) All() iter.Seq2[int, *Event] {
	return func(yield func(int, *Event) bool) {
		next := h.moved
		for i := range h.saved {
			e := &h.saved[i]
			if len(next) > 0 && next[0].at == i {
				e, next = next[0].Event, next[1:]
			}
			if !yield(i, e) {
				return
			}
		}
	}
}

// Until returns the first n of them.
func (h History) Until(n int) History {
	k, _ := slices.BinarySearchFunc(h.moved, n, func(m moved, i int) int { return cmp.Compare(m.at, i) })
	return History{h.saved[:n], h.moved[:k]}
}

// Find returns the first one for which fits says so, or nil.
func (h History) Find(fits func(*Event) bool) *Event {
	for _, e := range h.All() {
		if fits(e) {
			return e
		}
	}
	return nil
}

// Translate returns the history with the IDs that the hosts have now.
func (inv *Inventory) Translate(events []Event) History {
	out := HistoryOf(events)
	if len(inv.Former) == 0 {
		return out
	}
	now := func(id string) (string, bool) {
		if find(inv.byID, id) >= 0 {
			return id, false
		}
		next, ok := inv.Former[id]
		return cmp.Or(next, id), ok && cmp.Or(next, id) != id
	}
	var from, to []string // the hosts of the one before: decisions about the same ones share them
	for i := range events {
		e, own := &events[i], false
		mine := func() {
			if !own {
				one := *e
				e, own = &one, true
				out.moved = append(out.moved, moved{i, e})
			}
		}
		if e.Scope == "host" {
			if next, ok := now(e.Value); ok {
				mine()
				e.Value = next
			}
		}
		for k, id := range e.WithoutFix {
			if next, ok := now(id); ok {
				if mine(); &e.WithoutFix[0] == &events[i].WithoutFix[0] {
					e.WithoutFix = slices.Clone(e.WithoutFix)
				}
				e.WithoutFix[k] = next
			}
		}
		if len(e.Hosts) == 0 {
			continue
		}
		if len(from) != len(e.Hosts) || &from[0] != &e.Hosts[0] {
			from, to = e.Hosts, e.Hosts
			for k, id := range from {
				if next, ok := now(id); ok {
					if &to[0] == &from[0] {
						to = slices.Clone(from)
					}
					to[k] = next
				}
			}
		}
		if &to[0] != &from[0] {
			mine()
			e.Hosts = to
		}
	}
	return out
}
