package triage

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// An inventory of an earlier version goes on with rounds that read only what changed. Its lists of versions have no mark.
// Those that are shorter than the limit are whole. A longer one can have been cut, and when it is cut once more, it must
// not look like a whole one afterwards.
func TestListsOfAnEarlierVersion(t *testing.T) {
	const windows, alma = "Microsoft Windows 11 Pro 10.0.26100.4000", "AlmaLinux 9.4 (Seafoam Ocelot)"
	chrome := func(i int) string { return fmt.Sprintf("128.0.%d.%d", 6000+i, 100+i%50) } // 14 bytes and the end of the line
	core := func(i int) string { return fmt.Sprintf("5.14.0-%d.%d.1.el9_4", 100+i, 10+i%50) }
	for _, c := range []struct {
		what, os, text string
		version        func(int) string
		n, later       int    // versions that the earlier version noted, and that a round adds
		reported       string // above the limit, on the host that is asked for
		has            string
		want           Verdict
	}{
		{"130 of Chrome, updated", windows, "Package less than 129.0.6668.58", chrome, 130, 1, "", "131.0.6778.86", Gone},
		{"200 of Chrome, updated", windows, "Package less than 129.0.6668.58", chrome, 200, 1, "", "131.0.6778.86", Gone},
		{"200 of Chrome, not updated", windows, "Package less than 129.0.6668.58", chrome, 200, 1, "", chrome(7), There},
		{"300, more than were kept", windows, "Package less than 129.0.6668.58", chrome, 262, 30, "", "131.0.6778.86", Unsure},
		{"reported above the limit and not updated", windows, "Package less than 129.0.6668.58", chrome, 200, 1, "131.0.6778.86", "131.0.6778.86", Unsure},
		{"the same, and rounds fill the list", windows, "Package less than 129.0.6668.58", chrome, 255, 40, "131.0.6778.86", "131.0.6778.86", Unsure},
		{"the same with many of them", windows, "Package less than 100.0.0.1", chrome, 262, 60, chrome(261), chrome(261), Unsure},
		{"100 kernels, updated", alma, "Package less than 5.14.0-427.13.1.el9_4", core, 100, 5, "", "5.14.0-427.20.1.el9_4", Gone},
		{"190 kernels and more later, updated", alma, "Package less than 5.14.0-427.13.1.el9_4", core, 190, 60, "", "5.14.0-503.11.1.el9_5", Gone},
	} {
		host := func(i int) *Host {
			return &Host{ID: fmt.Sprintf("%d@h", i+1), Name: "h", OS: c.os, Agent: &Agent{Status: "active"}}
		}
		read := func(from, to int) *Inventory {
			b := NewBuilder()
			for i := from; i < to; i++ {
				v := c.version(i)
				if i == 0 && c.reported != "" {
					v = c.reported
				}
				if err := b.Add(host(i), &Record{CVE: "C", Severity: "High", Package: "p", Version: v, Condition: c.text, Seen: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(time.Now())
		}
		old, round := read(0, c.n), read(c.n, c.n+c.later)
		// As the earlier version kept it: every version until the list is full, and no mark.
		var list []string
		size := 0
		for i := range c.n {
			v := c.version(i)
			if i == 0 && c.reported != "" {
				v = c.reported
			}
			if size+len(v) >= mostVersions {
				break
			}
			list, size = append(list, v), size+len(v)+1
		}
		slices.Sort(list)
		words := *old.CVEs[0].Conditions[0].Words
		words.Versions, words.Noted = strings.Join(list, "\n"), notedBefore
		old.CVEs[0].Conditions[0].Words = &words
		joined := both(&old.CVEs[0], &round.CVEs[0], false)
		old.CVEs[0] = joined
		p := &Pending{Change: Change{CVE: "C", Host: "1@h"}, Programs: old.ProgramsOf("C", &old.Hosts[old.Host("1@h")])}
		got, left := p.verdict(Make([]Host{*host(0)}, nil), map[string]map[string][]string{"1": {"p": {c.has}}})
		if got != c.want && !(c.want == Unsure && got == There) {
			t.Errorf("%s: %d %+v, expected %d; list %d, marks %d and %d", c.what, got, left, c.want, len(words.Versions), joined.Conditions[0].Noted, p.Programs[0].Noted)
		}
	}
}

// The first start after the update reads everything, and a finding can be repaired in between, right after it or a week
// later. When a list has no mark although the last full read sets marks, it can be one that was cut.
func TestListsAfterTheUpdate(t *testing.T) {
	const windows, text, updated = "Microsoft Windows 11 Pro 10.0.26100.4000", "Package less than 129.0.6668.58", "131.0.6778.86"
	host := func(i int) *Host {
		return &Host{ID: fmt.Sprintf("%d@h", i+1), Name: "h", OS: windows, Agent: &Agent{Status: "active"}}
	}
	for _, n := range []int{130, 200, 300} {
		read := func(from int) *Inventory {
			b := NewBuilder()
			for i := from; i < n; i++ {
				if err := b.Add(host(i), &Record{CVE: "C", Severity: "High", Package: "Chrome", Version: fmt.Sprintf("128.0.%d.%d", 6000+i, 100+i%50), Condition: text, Seen: time.Now()}); err != nil {
					t.Fatal(err)
				}
			}
			if from > 0 {
				if err := b.AddHost(host(0)); err != nil {
					t.Fatal(err)
				}
			}
			return b.Finish(time.Now())
		}
		stored := func(notes int) *Inventory { // as an earlier version stores it
			inv := read(0)
			words, list := *inv.CVEs[0].Conditions[0].Words, []string{}
			for i, size := 0, 0; i < n; i++ {
				v := fmt.Sprintf("128.0.%d.%d", 6000+i, 100+i%50)
				if size+len(v) > mostVersions {
					break
				}
				list, size = append(list, v), size+len(v)+1
			}
			slices.Sort(list)
			words.Versions, words.Noted = strings.Join(list, "\n"), notedBefore
			inv.CVEs[0].Conditions[0].Words, inv.Watch = &words, &Watch{Notes: notes}
			data, err := Encode(inv)
			if err != nil {
				t.Fatal(err)
			}
			back, err := Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			return back
		}
		ask := func(prev *Inventory, has string) Verdict {
			p := &Pending{Change: Change{CVE: "C", Host: "1@h"}, Programs: prev.ProgramsOf("C", &prev.Hosts[prev.Host("1@h")])}
			v, _ := p.verdict(read(1), map[string]map[string][]string{"1": {"Chrome": {has}}})
			return v
		}
		// It is gone in the first full read already: only a list that was full can lack a version.
		if got := ask(stored(marksSince-1), updated); (got == Gone) != (n < 300) || got == There {
			t.Errorf("%d versions, repaired before the first full read: %d", n, got)
		}
		// Later, the full read has made the lists anew.
		if got := ask(read(0), updated); got != Gone {
			t.Errorf("%d versions, repaired after it: %d", n, got)
		}
		if got := ask(stored(marksSince), updated); got != Unsure {
			t.Errorf("%d versions, the mark is missing: %d", n, got)
		}
		for _, prev := range []*Inventory{stored(marksSince - 1), stored(marksSince), read(0)} {
			if got := ask(prev, "128.0.6000.100"); got != There {
				t.Errorf("%d versions, not updated: %d", n, got)
			}
		}
	}
}

// An earlier version stored a finding without its list, because that was too long. The condition that was stored with it
// decides then, and without one nobody can tell.
func TestARowWithoutItsList(t *testing.T) {
	const ubuntu, today = "Ubuntu 22.04.4 LTS", "Package less than 7.81.0-1ubuntu1.16"
	b := NewBuilder()
	if err := b.AddHost(&Host{ID: "1@h", Name: "h", OS: ubuntu, Agent: &Agent{Status: "active"}}); err != nil {
		t.Fatal(err)
	}
	if err := b.Add(&Host{ID: "2@h", Name: "o", OS: ubuntu}, &Record{CVE: "C", Severity: "High", Package: "curl", Version: "7.81.0-1ubuntu1.10", Condition: today, Seen: time.Now()}); err != nil {
		t.Fatal(err)
	}
	now := b.Finish(time.Now())
	for text, want := range map[string]Verdict{today: Gone, "": Unsure, "Package less than 7.81.0-1ubuntu1.20": There} {
		p := &Pending{Change: Change{CVE: "C", Host: "1@h"}, Programs: []Program{{Name: "curl", Condition: text}}}
		if got, left := p.verdict(now, map[string]map[string][]string{"1": {"curl": {"7.81.0-1ubuntu1.18"}}}); got != want {
			t.Errorf("%q: %d %+v, expected %d", text, got, left, want)
		}
	}
}
