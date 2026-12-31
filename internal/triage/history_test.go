package triage

import (
	"cmp"
	"fmt"
	"math/rand/v2"
	"reflect"
	"runtime"
	"slices"
	"testing"
)

// copied is how the history was translated while every inventory had a copy of all of it.
func copied(inv *Inventory, events []Event) []Event {
	if len(inv.Former) == 0 {
		return events
	}
	now := func(id string) (string, bool) {
		if find(inv.byID, id) >= 0 {
			return id, false
		}
		next, ok := inv.Former[id]
		return cmp.Or(next, id), ok
	}
	out := slices.Clone(events)
	for i := range out {
		e := &out[i]
		if e.Scope == "host" {
			e.Value, _ = now(e.Value)
		}
		for k, id := range e.Hosts {
			if next, ok := now(id); ok {
				if &e.Hosts[0] == &events[i].Hosts[0] {
					e.Hosts = slices.Clone(e.Hosts)
				}
				e.Hosts[k] = next
			}
		}
	}
	return out
}

func TestTranslatedHistoryIsTheSame(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	ids := []string{"a", "b", "c", "old-a", "old-b", "gone", "old-c", "kept"}
	changed, shared := 0, 0
	for range 3000 {
		inv := Make([]Host{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}, {ID: "c", Name: "c"}, {ID: "kept", Name: "kept"}}, nil)
		inv.Former = map[string]string{}
		for from, to := range map[string]string{"old-a": "a", "old-b": "b", "old-c": "nowhere", "kept": "a", "x": "x", "gone": ""} {
			if r.IntN(3) == 0 {
				inv.Former[from] = to
			}
		}
		var lists [][]string
		for range 3 {
			list := []string{}
			for range r.IntN(5) {
				list = append(list, ids[r.IntN(len(ids))])
			}
			lists = append(lists, list, nil)
		}
		var events []Event
		for n := range r.IntN(12) {
			hosts := lists[r.IntN(len(lists))]
			events = append(events, Event{ID: fmt.Sprint(n), CVE: fmt.Sprint("CVE-", n%3), Scope: []string{"host", "selection", "group"}[r.IntN(3)], Value: ids[r.IntN(len(ids))], Hosts: hosts[:len(hosts)-r.IntN(2)*min(1, len(hosts))]})
		}
		before := fmt.Sprintf("%+v", events)
		want, got := copied(inv, events), inv.Translate(events)
		if fmt.Sprintf("%+v", events) != before {
			t.Fatal("what was saved has changed")
		}
		if got.Len() != len(want) {
			t.Fatal(got.Len(), len(want))
		}
		n := 0
		for i, e := range got.All() {
			if i != n || !reflect.DeepEqual(*e, want[i]) || got.At(i) != e {
				t.Fatalf("%d: %+v, want %+v", i, *e, want[i])
			}
			n++
			if same := reflect.DeepEqual(*e, events[i]); same != (e == &events[i]) {
				t.Fatalf("%d: a copy that nobody needs, or none: %+v", i, *e)
			} else if same {
				shared++
			} else {
				changed++
			}
		}
		if n != len(want) {
			t.Fatal(n)
		}
		until := r.IntN(len(events) + 1)
		k := 0
		for i, e := range got.Until(until).All() {
			if e != got.At(i) {
				t.Fatal(i)
			}
			k++
		}
		if k != until || got.Until(until).Len() != until {
			t.Fatal(k, until)
		}
		for id := range 4 {
			same := func(e *Event) bool { return e.ID == fmt.Sprint(id*3) }
			if e, i := got.Find(same), slices.IndexFunc(want, func(e Event) bool { return same(&e) }); (e == nil) != (i < 0) || e != nil && e != got.At(i) {
				t.Fatal(id, e, i)
			}
		}
	}
	if changed < 1000 || shared < 1000 {
		t.Error(changed, "changed,", shared, "shared")
	}
}

// One host with a former ID costs the decisions about that host, and not a copy of all.
func TestMemoryOfATranslatedHistory(t *testing.T) {
	const many = 20_000
	events := make([]Event, many)
	for i := range events {
		id := fmt.Sprint("h", i%2000)
		events[i] = Event{ID: fmt.Sprint(i), Scope: "host", Value: id, Hosts: []string{id}}
	}
	inv := Make([]Host{{ID: "new", Name: "new"}}, nil)
	inv.Former = map[string]string{"h7": "new"}
	kept := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := kept()
	h := inv.Translate(events)
	if more := kept() - before; more > many*20 {
		t.Errorf("%d bytes for 10 decisions of %d", more, many)
	}
	if len(h.moved) != many/2000 || h.At(7).Value != "new" || events[7].Value != "h7" {
		t.Error(len(h.moved), h.At(7).Value, events[7].Value)
	}
	runtime.KeepAlive(events)
}

// Decisions about all hosts share the list, also after one of the hosts has another ID.
func TestDecisionsAboutTheSameHostsShareThem(t *testing.T) {
	hosts := []string{"a", "old", "b"}
	inv := Make([]Host{{ID: "new", Name: "new"}}, nil)
	inv.Former = map[string]string{"old": "new"}
	h := inv.Translate([]Event{{ID: "1", Hosts: hosts}, {ID: "2", Hosts: hosts}, {ID: "3", Hosts: hosts[:2]}})
	if one, two, three := h.At(0).Hosts, h.At(1).Hosts, h.At(2).Hosts; &one[0] != &two[0] || !slices.Equal(one, []string{"a", "new", "b"}) || !slices.Equal(three, []string{"a", "new"}) || hosts[1] != "old" {
		t.Error(one, two, three, hosts)
	}
}

// A host that is there keeps its decisions, also when its ID is the former one of another host and it is the first one.
func TestAPresentHostKeepsItsDecisions(t *testing.T) {
	inv := Make([]Host{{ID: "a", Name: "A"}, {ID: "b", Name: "B"}}, nil)
	inv.Former = map[string]string{"a": "b", "b": "a"}
	for _, id := range []string{"a", "b"} {
		got := inv.Translate([]Event{{Scope: "host", Value: id, Hosts: []string{id}}}).At(0)
		if got.Value != id || got.Hosts[0] != id {
			t.Errorf("%s: %s %v", id, got.Value, got.Hosts)
		}
	}
}
