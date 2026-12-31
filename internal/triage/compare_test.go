package triage

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const week = 7 * day

// read makes an inventory from lines such as "a active CVE-1 CVE-2"; the state of the agent is active, gone or none.
func read(t *testing.T, at time.Time, hosts ...string) *Inventory {
	t.Helper()
	b := NewBuilder()
	for _, line := range hosts {
		f := strings.Fields(line)
		h := Host{ID: f[0], Name: strings.ToUpper(f[0]), Group: "G", OS: "OS"}
		switch f[1] {
		case "active":
			h.Agent = &Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}
		case "gone":
			h.Agent = &Agent{Status: "disconnected", LastSeen: at.Format(time.RFC3339)}
		}
		if err := b.AddHost(&h); err != nil {
			t.Fatal(err)
		}
		for _, cve := range f[2:] {
			add(t, b, h, Record{CVE: cve, Severity: "High", Score: score(7.5), Package: "p", Seen: now.Add(-40 * day)})
		}
	}
	return b.Finish(at)
}

func many(n int) string {
	var s strings.Builder
	for i := range n {
		fmt.Fprint(&s, " CVE-", i)
	}
	return s.String()
}

func cves(list []Change) (out string) {
	for _, c := range list {
		out += c.CVE + "@" + c.Host + " "
	}
	return strings.TrimSpace(out)
}

// What a quiet host does not have any more waits like everything else, so that it stays visible. That it waits proves
// nothing: the programs decide.
func TestQuietHostsProveNothing(t *testing.T) {
	// The index of host a was emptied, but a is still listed as an agent; c had no data before.
	prev, next := read(t, now, "a none CVE-1", "b none CVE-2", "c none"), read(t, now, "b none CVE-2", "c none CVE-5", "a none")
	if gone, appeared, _ := Changes(prev, next, Options{}); cves(gone) != "CVE-1@a" || len(appeared) > 0 {
		t.Errorf("gone %v, appeared %v", gone, appeared)
	}
	waiting := []Pending{{Change: Change{CVE: "CVE-1", Host: "a"}, Since: now.Add(-30 * time.Hour), Held: true}}
	if returned, confirmed := Settle(waiting, next, day); len(returned) > 0 || len(confirmed) != 1 {
		t.Errorf("returned %v, to be asked %v", returned, confirmed)
	}
	big := read(t, now, "a none X", "b none X", "c none X")
	small := read(t, now, "a none X", "b none", "c none")
	if was, is := len(big.AgentsReporting()), len(small.AgentsReporting()); !Dropped(was, is) || Dropped(was, was) {
		t.Error("hosts without findings must not hide a half-empty index")
	}
}

func TestLastFindingsOfAHost(t *testing.T) {
	prev, next, gone := read(t, now, "a active CVE-1"), read(t, now, "a active"), read(t, now, "a gone")
	fixed, _, _ := Changes(prev, next, Options{Deadlines: Deadlines{Days: [5]int{3: 40}}})
	if len(fixed) != 1 || fixed[0].Days != 40 || fixed[0].OnTime != 1 || fixed[0].Day != "2026-12-21" {
		t.Errorf("fixed %+v", fixed)
	}
	waiting := []Pending{{Change: Change{CVE: "CVE-1", Host: "a", Day: "2026-12-20"}, Since: now.Add(-30 * time.Hour), Held: true}}
	if _, confirmed := Settle(waiting, next, day); len(ByDay(confirmed)["2026-12-20"]) != 1 {
		t.Errorf("confirmed %v", confirmed)
	}
	CarrySeen(prev, next, nil)
	if !next.Hosts[0].HadFindings {
		t.Error("the host is clean now")
	}
	if fixed, _, _ := Changes(prev, gone, Options{}); cves(fixed) != "CVE-1@a" {
		t.Errorf("a finding of a disconnected agent is shown nowhere: %v", fixed)
	}
	if _, confirmed := Settle(waiting, gone, day); len(confirmed) != 1 {
		t.Errorf("nobody asks for the programs of a disconnected agent: %v", confirmed)
	}
	// One that was removed is no host of this site any more.
	removed := read(t, now, "a gone")
	removed.Hosts[0].Agent.Status = "removed"
	if fixed, _, _ := Changes(prev, removed, Options{}); len(fixed) > 0 {
		t.Error("a host that was removed", fixed)
	}
}

func TestChangesHaveTheDayOfTheRead(t *testing.T) {
	prev, next := read(t, now, "a none CVE-1 CVE-2"), read(t, time.Date(2026, 12, 20, 23, 59, 30, 0, time.UTC), "a none CVE-2 CVE-3")
	gone, appeared, _ := Changes(prev, next, Options{})
	if cves(gone) != "CVE-1@a" || cves(appeared) != "CVE-3@a" || gone[0].Day != "2026-12-20" || appeared[0].Day != "2026-12-20" {
		t.Errorf("gone %v, appeared %v", gone, appeared)
	}
}

// A host of which Wazuh had lost everything reports again. That is told apart from what is new on a host that did report, and
// from a host that nobody knew: the history says which of it was fixed once.
func TestFindingsAreBackOnAHostWithoutAny(t *testing.T) {
	prev, next := read(t, now, "a none", "b none CVE-1"), read(t, now, "a none CVE-1 CVE-2", "b none CVE-1 CVE-3", "c none CVE-1")
	gone, appeared, again := Changes(prev, next, Options{})
	if len(gone) > 0 || cves(appeared) != "CVE-3@b" || cves(again) != "CVE-1@a CVE-2@a" {
		t.Errorf("gone %v, appeared %v, again %v", gone, appeared, again)
	}
}

func TestFirstDaysAreCarried(t *testing.T) {
	prev, next := read(t, now, "a none CVE-1"), read(t, now, "b none CVE-1", "a none CVE-1 CVE-2")
	today := uint16(now.Unix() / 86400)
	for p := range next.Seen {
		next.Seen[p] = today
	}
	// CVE-2 vanished ten days ago, when it had been open for twenty.
	waiting := []Pending{{Change: Change{CVE: "CVE-2", Host: "a", Day: isoDate(now.Add(-10 * day)), Days: 20}, Since: now}}
	if kept := CarrySeen(prev, next, waiting); kept != 2 {
		t.Errorf("%d kept", kept)
	}
	at := func(cve string) uint16 { return next.Seen[next.Finding(next.CVE(cve), next.Host("a"))] }
	if at("CVE-1") != today-40 || at("CVE-2") != today-30 {
		t.Errorf("CVE-1 %d, CVE-2 %d, today %d", at("CVE-1"), at("CVE-2"), today)
	}
}

func isoDate(t time.Time) string { return t.Format(time.DateOnly) }

func TestEmptiedHostsAreHeld(t *testing.T) {
	prev := read(t, now, "big active"+many(80), "small active"+many(3), "off active"+many(80), "other active"+many(5))
	next := read(t, now, "big active", "small active", "off gone", "other active"+many(5))
	if n := HoldRescans(prev, next, nil, now); n != 3 {
		t.Fatalf("%d hosts held, expected all that are empty", n)
	}
	big := next.Host("big")
	if next.Count() != 168 || !next.Reporting()[big] {
		t.Errorf("%d findings", next.Count())
	}
	if p := next.Finding(next.CVE("CVE-79"), big); p < 0 || next.Seen[p] != uint16(now.Unix()/86400)-40 {
		t.Error("the deadline of a held finding must not start again")
	}
	if gone, appeared, _ := Changes(prev, next, Options{}); len(gone)+len(appeared) > 0 {
		t.Errorf("gone %v, appeared %v", gone, appeared)
	}
	some := read(t, now, "big active"+many(80), "small active"+many(1), "off active"+many(80), "other active"+many(5))
	if n := HoldRescans(prev, some, nil, now); n != 0 || some.Count() != 166 {
		t.Errorf("a small host that keeps a finding is held: %d, %d findings", n, some.Count())
	}

	// The mark survives the snapshot, is not renewed by the next read, and ends.
	stored, err := Decode(encoded(next))
	if err != nil {
		t.Fatal(err)
	}
	later := read(t, now.Add(20*time.Hour), "big active", "other active"+many(5))
	if n := HoldRescans(stored, later, nil, now.Add(20*time.Hour)); n != 1 || later.Hosts[0].HeldSince != stored.Hosts[big].HeldSince {
		t.Errorf("%d held since %s", n, later.Hosts[0].HeldSince)
	}
	late := read(t, now.Add(50*time.Hour), "big active", "other active"+many(5))
	if n := HoldRescans(stored, late, nil, now.Add(50*time.Hour)); n != 0 {
		t.Error("after 48 hours the empty list is believed")
	}
	back := read(t, now, "big active"+many(80), "other active"+many(5))
	if n := HoldRescans(stored, back, nil, now); n != 0 || back.Hosts[0].HeldSince != "" {
		t.Error("the findings are back")
	}
}

// A small host was believed at once when it was empty, by an earlier version. Its findings wait as if it had been held.
func TestFixesOfASmallHostFromAnEarlierVersion(t *testing.T) {
	for hours, want := range map[int]int{30: 0, 71: 0, 72: 1} {
		waiting := []Pending{{Change: Change{CVE: "CVE-1", Host: "a"}, Since: now.Add(-time.Duration(hours) * time.Hour)}}
		if _, confirmed := Settle(waiting, read(t, now, "a active"), day); len(confirmed) != want {
			t.Errorf("after %d hours: %v", hours, confirmed)
		}
		if _, confirmed := Settle(waiting, read(t, now, "a active CVE-2"), day); len(confirmed) != 1 {
			t.Errorf("another finding is left, after %d hours: %v", hours, confirmed)
		}
	}
}

func TestFixIsConfirmedAndComesBack(t *testing.T) {
	one, two := read(t, now, "a none CVE-0 CVE-1 CVE-2", "b none CVE-0"), read(t, now, "a none CVE-0", "b none CVE-0")
	gone, _, _ := Changes(one, two, Options{})
	var waiting []Pending
	for _, c := range gone {
		waiting = append(waiting, Pending{Change: c, Since: now})
	}
	if returned, confirmed := Settle(waiting, two, day); len(waiting) != 2 || len(returned)+len(confirmed) > 0 {
		t.Errorf("%d wait, returned %v, confirmed %v", len(waiting), returned, confirmed)
	}
	if _, confirmed := Settle(waiting, two, day); len(confirmed) != 0 {
		t.Errorf("confirmed %v without another read", confirmed)
	}
	again := read(t, now.Add(25*time.Hour), "a none CVE-0", "b none CVE-0")
	if _, confirmed := Settle(waiting, again, day); len(confirmed) != 2 {
		t.Errorf("confirmed %v", confirmed)
	}
	if returned, _ := Settle(waiting, one, day); len(returned) != 2 {
		t.Errorf("returned %v", returned)
	}
	if _, appeared, _ := Changes(two, one, Options{}); cves(appeared) != "CVE-1@a CVE-2@a" {
		t.Errorf("appeared %v", appeared)
	}
}
