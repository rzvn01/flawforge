package connect

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

func date(day int) time.Time { return time.Date(2026, 5, day, 0, 0, 0, 0, time.UTC) }

func seen(id, name string, day int, marks ...string) *report.Report {
	r := &report.Report{Scanned: date(day)}
	r.Asset, r.Look.Machine = report.Asset{Kind: "host", ID: id, Name: name, Address: "10.0.0.5"}, marks
	return r
}

func TestApart(t *testing.T) {
	for name, x := range map[string]struct {
		now, older *report.Report
		since      int // the first day on which the task of now said this. The other one says its own since day 3
		want       bool
	}{
		"nothing is said":                    {seen("", "", 9), seen("i", "a", 5), 9, false},
		"only the address":                   {seen("", "10.0.0.5", 9), seen("i", "a", 5), 9, false},
		"the older one says nothing":         {seen("i", "a", 9), seen("", "", 5), 9, false},
		"one ID":                             {seen("i", "b", 9), seen("i", "a", 5), 9, false},
		"one name":                           {seen("", "a.example.org", 9), seen("i", "A", 5), 9, false},
		"two names, new":                     {seen("", "b", 9), seen("i", "a", 5), 6, true},
		"two names, both for long":           {seen("", "b", 9), seen("i", "a", 5), 5, false},
		"two IDs, new":                       {seen("j", "a", 9), seen("i", "a", 5), 9, true},
		"two IDs, both for long":             {seen("j", "a", 9), seen("i", "a", 5), 3, false},
		"a name and an ID, new":              {seen("", "b", 9), seen("i", "", 5), 9, true},
		"a name and an ID, for long":         {seen("", "b", 9), seen("i", "", 5), 4, false},
		"two cards, for long, with one name": {seen("i", "a", 9, "mac:1"), seen("i", "a", 5, "mac:2"), 1, true},
		"one card, two names":                {seen("", "b", 9, "mac:1"), seen("i", "a", 5, "mac:1", "mac:2"), 9, false},
		"one card, two agents":               {seen("", "a", 9, "agent:1", "mac:1"), seen("", "a", 5, "agent:2", "mac:1"), 1, true},
		"one system is no mark":              {seen("", "b", 9, "os:linux"), seen("i", "a", 5, "os:linux"), 9, true},
	} {
		if got := (sight{x.now, "now", date(x.since), nil}).apart(sight{x.older, "older", date(3), nil}); got != x.want {
			t.Errorf("%s: %t", name, got)
		}
	}
}

// Whether one host has two names shows when the tasks have said them in turns, and it is noted until one says another one.
func TestTwoNamesInTurns(t *testing.T) {
	one, two := &Cover{}, &Cover{}
	x := func(day, since int, name string) sight { return sight{seen("", name, day), "x", date(since), one} }
	y := func(day, since int, name string) sight { return sight{seen("i", name, day), "y", date(since), two} }
	for _, step := range []struct {
		what       string
		now, older sight
		want       bool
	}{
		{"y, x", x(2, 2, "a"), y(1, 1, "b"), true},
		{"y, x, y: a visitor looks like this", y(3, 1, "b"), x(2, 2, "a"), true},
		{"y, x, y, x", x(4, 2, "a"), y(3, 1, "b"), false},
		{"and then y", y(5, 1, "b"), x(4, 2, "a"), false},
		{"another one at x", y(5, 1, "b"), sight{seen("", "c", 4), "x", date(4), &Cover{}}, true},
		{"another one at y", x(6, 2, "a"), sight{seen("i", "d", 5), "y", date(5), &Cover{}}, true},
	} {
		if got := step.now.apart(step.older); got != step.want {
			t.Errorf("%s: %t", step.what, got)
		}
	}
}

// A host gets another name in the DNS, for good. The task had another word for it before, so it takes more turns.
func TestANewNameInTheDNS(t *testing.T) {
	signed, plain := &Cover{}, &Cover{}
	x := func(day int, name string, since int) sight {
		return sight{seen("", name, day), "x", date(since), plain}
	}
	y := func(day int) sight { return sight{seen("i", "a", day), "y", date(1), signed} }
	if x(2, "a", 2).apart(y(1)) {
		t.Fatal("one name")
	}
	plain = &Cover{} // it says something else now
	for day := 3; day < 20; day++ {
		now, older := x(day, "b", 3), y(day-1)
		if day%2 == 0 {
			now, older = y(day), x(day-1, "b", 3)
		}
		for range 3 { // a round that is done again is no turn
			if got, want := now.apart(older), day < 3+mostTurns; got != want {
				t.Errorf("day %d: %t", day, got)
			}
		}
	}
}

// What is known about a host stays when its address has another one for a while, and there is an end to it.
func TestPastHosts(t *testing.T) {
	k := &Known{}
	both := func(s string) map[string]*Word { return map[string]*Word{"y": {Said: s}} }
	k.past(map[string]*Cover{"h": {Said: "\na", Both: both("one")}, "alone": {Said: "\nz"}})
	k.past(map[string]*Cover{"h": {Said: "\nb", Both: both("two")}})
	if len(k.Past) != 2 || k.recognise(&Cover{Asset: "other", Said: "\na"}) != nil || k.recognise(&Cover{Asset: "h", Said: "\nc"}) != nil {
		t.Fatal(k.Past)
	}
	if w := k.recognise(&Cover{Asset: "h", Said: "\na.example.org"}); w["y"].Said != "one" || len(k.Past) != 1 {
		t.Fatal(w, k.Past)
	}
	for i := range 2 * mostPasts {
		k.past(map[string]*Cover{"h": {Said: fmt.Sprint("\nn", i), Both: both("x")}, fmt.Sprint("h", i): {Said: "\nm", Both: both("x")}})
	}
	n := 0
	for _, p := range k.Past {
		if p.Asset == "h" {
			n++
		}
	}
	if len(k.Past) != mostPasts || n != mostPast {
		t.Error(len(k.Past), n)
	}
}

func TestSinceWhenATaskSaysAName(t *testing.T) {
	day := date
	cover := func(said string) *Cover { return &Cover{Said: said, Since: day(2), Scanned: day(5)} }
	for name, x := range map[string]struct {
		before *Cover
		now    *report.Report
		want   time.Time
	}{
		"the first scan":                      {nil, seen("", "a", 9), day(9)},
		"the same":                            {cover("i\na"), seen("i", "A", 9), day(2)},
		"with its domain":                     {cover("i\na"), seen("i", "a.example.org", 9), day(2)},
		"another name":                        {cover("i\na"), seen("i", "b", 9), day(9)},
		"another ID":                          {cover("i\na"), seen("j", "a", 9), day(9)},
		"a name where there was none":         {cover("\n"), seen("", "a", 9), day(9)},
		"still none":                          {cover("\n"), seen("", "10.0.0.5", 9), day(2)},
		"the scan that an old version read":   {cover(""), seen("i", "a", 5), time.Time{}},
		"the next one, and nothing was noted": {cover(""), seen("i", "a", 9), day(9)},
	} {
		if got := x.before.since(x.now); !got.Equal(x.want) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// old is a source of an earlier version's book: each unit is about the address of the same host.
type old struct {
	Connector
	got    []string
	broken bool
}

func (o *old) Get(_ context.Context, u *Unit) ([]report.Report, error) {
	if o.got = append(o.got, u.Key); o.broken {
		return nil, errors.New("no")
	}
	r := seen("", "name-"+u.Key, 5)
	r.Scanner = "toy"
	return []report.Report{*r}, nil
}

func TestRecall(t *testing.T) {
	for name, broken := range map[string]bool{"works": false, "broken": true} {
		t.Run(name, func(t *testing.T) {
			b, list, o := &Book{}, &Listing{}, &old{broken: broken}
			newBook(b)
			for _, key := range []string{"1", "2", "3", "4", "5"} {
				list.Units = append(list.Units, Unit{Key: key, Version: "1"})
				b.Units["L/"+key] = &Known{Unit: Unit{Key: key, Version: "1"}, Line: "L", Covers: []Cover{{Asset: "host:L/10.0.0.5", Scanned: date(5)}}}
			}
			b.Units["L/5"].Covers[0].Asset = "host:L/10.0.0.6" // no other unit has it
			b.Units["L/4"].Version = "0"                       // there is a newer one
			r := &Round{Book: b, Now: time.Now}
			line := &Line{Config: &Config{ID: "L", Kind: &Kind{Scanner: "toy"}}, Connector: o}
			r.recall(t.Context(), line, list)
			if len(o.got) != 3 {
				t.Fatal("asked for ", o.got)
			}
			for _, key := range []string{"1", "2", "3", "4", "5"} {
				want := ""
				if !broken && key < "4" {
					want = "\nname-" + key
				}
				if c := b.Units["L/"+key].Covers[0]; c.Said != want || !c.Since.IsZero() {
					t.Errorf("%s: %q since %v", key, c.Said, c.Since)
				}
			}
			if o.got = nil; !broken {
				if r.recall(t.Context(), line, list); o.got != nil {
					t.Error("asked again for ", o.got)
				}
			}
			if len(r.down)+len(r.denied)+r.failed != 0 {
				t.Error("an error here stops the round")
			}
		})
	}
}
