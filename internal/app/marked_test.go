package app

import (
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Somebody marks a finding as fixed. While a scanner reports it, that has to be confirmed in 7 days. When none reports it
// any more, nothing could confirm it, so it counts until a scanner or the list of programs says something else.
func TestMarkedFixedAndNotReported(t *testing.T) {
	day := 24 * time.Hour
	start := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann, bob := &User{Name: "Ann", Actor: "ann", Edit: true}, &User{Name: "Bob", Actor: "bob", Edit: true}
	wazuh := func(p triage.Pending) *triage.Loss {
		p.Noted, p.Kept = start.Add(-day), start.Add(-day)
		return &triage.Loss{Since: p.Noted, Noted: p.Noted, By: triage.Wazuh, Waiting: &p}
	}
	seen := func(after time.Duration) triage.Pending {
		return triage.Pending{Flawed: "Tool A 7.0", FlawedAt: start.Add(after)}
	}
	unknown, installed, early := triage.Pending{}, seen(time.Hour), seen(time.Hour)
	installed.Program, installed.Version, installed.Sure = "Tool A", "7.0", true
	report := &triage.Loss{Since: start.Add(-day), By: "Trivy", Why: triage.WhyShrunk}
	const closed, doubt = "Fixed", "Needs review, not confirmed"
	// What is known about the finding on a day after the decision; the last one before it holds.
	type known map[int]*triage.Loss
	cases := []struct {
		name string
		at   known
		want map[int]string
	}{
		{"reported all the time", known{0: nil}, map[int]string{0: closed, 6: closed, 8: doubt, 30: doubt}},
		{"no one can tell", known{0: wazuh(unknown)}, map[int]string{0: closed, 7: closed, 8: closed, 30: closed, 90: closed}},
		{"not in a report any more", known{0: report}, map[int]string{8: closed, 90: closed}},
		{"nobody can tell whether this version has it", known{0: wazuh(triage.Pending{Program: "Tool A", Version: "x"})}, map[int]string{8: closed, 90: closed}},
		{"reported again after 10 days", known{0: wazuh(unknown), 10: nil}, map[int]string{9: closed, 10: doubt}},
		{"reported, and lost after 3 days", known{0: nil, 3: wazuh(unknown)}, map[int]string{2: closed, 8: closed, 90: closed}},
		{"the old version is installed", known{0: wazuh(installed)}, map[int]string{0: closed, 6: closed, 8: doubt}},
		{"the same before it is due", known{0: wazuh(early)}, map[int]string{6: closed, 8: doubt}},
		{"the list shows the old version after 10 days", known{0: wazuh(unknown), 10: wazuh(seen(10*day - time.Hour))}, map[int]string{9: closed, 10: doubt}},
		{"the list showed the old version only before the decision", known{0: wazuh(seen(-time.Hour))}, map[int]string{0: closed, 8: closed, 90: closed}},
		{"and it is gone after 20", known{0: wazuh(installed), 20: wazuh(unknown)}, map[int]string{19: doubt, 20: closed}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var history []triage.Event
			on := func(days int) *World {
				now := start.Add(time.Duration(days) * day)
				w := small("off", now, history...)
				last := -1
				for from := range c.at {
					if from <= days && from > last {
						last = from
					}
				}
				if l := c.at[last]; l != nil {
					w.Inv.SetLost(map[int]*triage.Loss{w.Inv.Finding(w.Inv.CVE("CVE-1"), w.Inv.Host("1")): l})
				}
				return NewWorld(w.Inv, history, w.Settings, nil, nil, 7, 7, w.Now)
			}
			mark(t, on(0), &history, ann, "Fixed")
			for days, want := range c.want {
				w := on(days)
				page, err := w.HostPage("1")
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range page.CVEs {
					if x.ID != "CVE-1" {
						continue
					}
					got := string(x.State)
					if x.Unconfirmed != nil {
						got += ", not confirmed"
					}
					if got != want {
						t.Errorf("after %d days: %s instead of %s", days, got, want)
					}
					if by := x.MarkedBy; (by == "Ann") != (want == closed && x.Lost != nil) {
						t.Errorf("after %d days: marked by %q", days, by)
					}
				}
				// The figures say the same: CVE-1 is open on two other hosts, and CVE-2 on this one.
				f, open := w.Figures(ann), 3
				if want == doubt {
					open++
				}
				if n := f.Totals[0] + f.Totals[1] + f.Totals[2]; n != open || f.Unconfirmed != open-3 || f.Totals[6] != 4-open {
					t.Errorf("after %d days: %d open, %d not confirmed, %d marked", days, n, f.Unconfirmed, f.Totals[6])
				}
				if late := w.Sum.Hosts; days == 90 {
					for _, h := range late {
						if w.Inv.Hosts[h.N].ID == "1" && h.Open != 1 {
							t.Error("open on the host:", h.Open)
						}
					}
				}
			}
		})
	}

	// Where decisions need approval, one person alone cannot close what nobody reports.
	t.Run("approval", func(t *testing.T) {
		var history []triage.Event
		lost := wazuh(unknown)
		on := func(days int) *World {
			w := small("analyst", start.Add(time.Duration(days)*day), history...)
			if lost != nil {
				w.Inv.SetLost(map[int]*triage.Loss{w.Inv.Finding(w.Inv.CVE("CVE-1"), w.Inv.Host("1")): lost})
			}
			return NewWorld(w.Inv, history, w.Settings, nil, nil, 7, 7, w.Now)
		}
		state := func(days int) string {
			w := on(days)
			page, _ := w.Detail("CVE-1")
			for _, h := range page.Hosts {
				if h.ID == "1" {
					return fmt.Sprint(h.State, " ", h.Unconfirmed != nil, " ", h.Waiting != nil)
				}
			}
			return "gone"
		}
		is := func(what, got, want string) {
			t.Helper()
			if got != want {
				t.Errorf("%s: %s instead of %s", what, got, want)
			}
		}
		made := mark(t, on(0), &history, ann, "Fixed")
		is("asked for", state(0), "Needs review false true")
		approved, err := on(0).Approve([]string{made.ID}, bob)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, approved...)
		is("approved", state(30), "Fixed false false")
		owner := "Another"
		edit, err := on(0).Edit(made.ID, len(history), Terms{Owner: &owner}, ann)
		if err != nil || edit[0].Waiting {
			t.Error("a new owner needs approval:", err)
		}

		// While it is reported, nobody has to approve. When it is lost after that, two agree.
		history, lost = nil, nil
		if mark(t, on(0), &history, ann, "Fixed").Waiting {
			t.Error("needs approval although a scanner checks it")
		}
		later := wazuh(unknown)
		later.Since, later.Noted = start.Add(day), start.Add(day)
		lost = later
		is("lost after it", state(30), "Fixed false false")
		// An earlier version saved it without approval after it was lost.
		later.Since, later.Noted = start.Add(-day), start.Add(-day)
		is("lost before it", state(30), "Needs review true false")

		// A colleague opens it again, and one person takes that back: the old claim does not close it for good.
		history, lost = nil, nil
		mark(t, on(0), &history, ann, "Fixed")
		again := triage.State("Investigating")
		r := &Request{CVE: "CVE-1", Scope: "host", Value: "1", Severity: "all", Terms: Terms{State: &again, Owner: text("Web team")}}
		p, err := on(1).Propose(r, bob)
		if err != nil {
			t.Fatal(err)
		}
		r.Fingerprint = p.Fingerprint
		opened, err := on(1).Decide(r, bob)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, opened...)
		later.Since, later.Noted = start.Add(2*day), start.Add(2*day)
		lost = later
		is("opened again", state(10), "Investigating false false")
		ended, err := on(10).Revoke(opened[0].ID, "", len(history), ann)
		if err != nil {
			t.Fatal(err)
		}
		history = append(history, ended...)
		is("taken back", state(10), "Needs review true false")
	})
}

// mark saves that somebody decides on CVE-1 on the first host.
func mark(t *testing.T, w *World, history *[]triage.Event, u *User, state triage.State) triage.Event {
	t.Helper()
	r := &Request{CVE: "CVE-1", Scope: "host", Value: "1", Severity: "all", Terms: Terms{State: &state, Owner: text("Web team")}}
	p, err := w.Propose(r, u)
	if err != nil {
		t.Fatal(err)
	}
	r.Fingerprint = p.Fingerprint
	made, err := w.Decide(r, u)
	if err != nil {
		t.Fatal(err)
	}
	*history = append(*history, made...)
	return made[0]
}

// Somebody has checked that a finding is gone which nobody reports any more. When the list of programs shows the flaw after
// that, it is open again at once, and before saving the preview says how many are like that.
func TestCheckedAlthoughItIsThere(t *testing.T) {
	start := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ann := &User{Name: "Ann", Actor: "ann", Edit: true}
	lost := func(p triage.Pending) *triage.Loss {
		p.Noted, p.Kept = start.Add(-24*time.Hour), start.Add(-24*time.Hour)
		return &triage.Loss{Since: p.Noted, Noted: p.Noted, By: triage.Wazuh, Waiting: &p}
	}
	var history []triage.Event
	on := func(after time.Duration, first, second triage.Pending) *World {
		w := small("off", start.Add(after), history...)
		w.Inv.SetLost(map[int]*triage.Loss{w.Inv.Finding(w.Inv.CVE("CVE-1"), w.Inv.Host("1")): lost(first), w.Inv.Finding(w.Inv.CVE("CVE-1"), w.Inv.Host("2")): lost(second)})
		return NewWorld(w.Inv, history, w.Settings, nil, nil, 7, 7, w.Now)
	}
	state := func(w *World) (out string) {
		page, _ := w.Detail("CVE-1")
		for _, id := range []string{"1", "2"} {
			for _, h := range page.Hosts {
				if h.ID == id {
					out += string(h.State) + "; "
				}
			}
		}
		return out
	}
	is := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q instead of %q", what, got, want)
		}
	}
	before := triage.Pending{Flawed: "Tool A 7.0", FlawedAt: start.Add(-time.Hour)}
	made, what, err := on(0, before, triage.Pending{}).CheckLost(&Check{List: url.Values{}, Owner: "Web team"}, ann)
	if err != nil || what.Findings != 2 || what.StillThere != 1 || what.Such != "Tool A 7.0" {
		t.Fatalf("%+v %v", what, err)
	}
	history = made
	const both, one = triage.Checked + "; " + triage.Checked + "; ", "Needs review; " + triage.Checked + "; "
	is("nobody has looked since", state(on(time.Hour, before, triage.Pending{})), string(both))
	after := triage.Pending{Flawed: "Tool A 7.0", FlawedAt: start.Add(2 * time.Hour)}
	is("the next look shows it", state(on(3*time.Hour, after, triage.Pending{})), string(one))
	is("it is gone from the list", state(on(9*time.Hour, triage.Pending{}, triage.Pending{})), string(both))
	is("nobody can tell for months", state(on(90*24*time.Hour, triage.Pending{Program: "Tool A", Version: "x"}, triage.Pending{})), string(both))
}

// A list that is only not certain yet says nothing against a person. One that has surely lost a part does not make what was
// seen a moment ago unseen.
func TestWhatIsSeenInAPartOfAList(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, cut := range []bool{false, true} {
		w := small("off", now)
		w.Inv.Hosts[0].Agent = &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}
		if cut {
			w.Inv.Checks = &triage.Checks{Lost: map[string]string{"1": "libc6"}}
		}
		p := triage.Pending{Change: triage.Change{CVE: "CVE-9", Host: "1", Day: "2027-02-20"}, Since: now.Add(-9 * 24 * time.Hour), Kept: now.Add(-24 * time.Hour), Flawed: "tool 1.0", FlawedAt: now.Add(-6 * time.Hour),
			Programs: []triage.Program{{Name: "tool", Condition: "Package less than 2.0", Versions: "1.0"}}, Packages: []string{"tool"}}
		look := func(list map[string][]string) triage.Pending {
			_, _, seen := w.confirm([]triage.Pending{p}, nil, w.Inv, func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{"1": list} }, 24*time.Hour, nil, nil)
			if len(seen) == 1 {
				return seen[0]
			}
			return p
		}
		if got := look(map[string][]string{"other": {"1"}, triage.PartOfList: nil}); (got.Flawed != "") != cut || got.FlawedAt.IsZero() == cut {
			t.Errorf("a part without it, surely cut %v: %q %v", cut, got.Flawed, got.FlawedAt)
		}
		// The first look of this version at a row of an earlier one, which was sure of the flaw and did not note when.
		old := p
		old.Program, old.Version, old.Sure, old.Flawed, old.FlawedAt = "tool", "1.0", true, "", time.Time{}
		if l := (&triage.Loss{Waiting: &old}); !l.SeenSince(now) {
			t.Error("what an earlier version was sure of does not count")
		}
		for _, due := range []bool{true, false} {
			rows, lists := []triage.Pending{old}, func(_, _ []string) map[string]map[string][]string {
				return map[string]map[string][]string{"1": {"other": {"1"}, triage.PartOfList: nil}}
			}
			fixes, early := rows, []triage.Pending(nil)
			if !due {
				fixes, early = nil, rows
			}
			_, _, seen := w.confirm(fixes, early, w.Inv, lists, 24*time.Hour, nil, nil)
			if !cut && (len(seen) != 1 || (&triage.Loss{Waiting: &seen[0]}).SeenSince(now.Add(-time.Hour))) {
				t.Errorf("due %v: the list does not have it any more: %+v", due, seen)
			}
		}
		if got := look(map[string][]string{"tool": {"1.0"}, triage.PartOfList: nil}); got.Flawed != "tool 1.0" || !got.FlawedAt.Equal(p.FlawedAt) {
			t.Errorf("a part with it: %q %v", got.Flawed, got.FlawedAt)
		}
	}
}

// The first versions did not note which program a finding is about. When another host on the same system has the CVE, that
// one says it, and then the list can show the flaw here too. When none has it, or only one with another system, nothing
// speaks against the person.
func TestWhatIsSeenOfAFindingWithoutAProgram(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	const mine = "Ubuntu 22.04"
	for _, c := range []struct{ name, other, version, flawed string }{
		{"the flaw is there", mine, "1.0", "tool 1.0"},
		{"it is repaired", mine, "3.0", ""},
		{"it is not installed", mine, "", ""},
		{"no other host has the CVE", "", "1.0", ""},
		{"only one with another system", "Red Hat Enterprise Linux 9.4", "1.0", ""},
	} {
		b := triage.NewBuilder()
		add := func(id, os, cve string) {
			h := &triage.Host{ID: id + "@pc", Name: "pc", OS: os, Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
			if err := b.AddHost(h); err != nil {
				t.Fatal(err)
			}
			if err := b.Add(h, &triage.Record{CVE: cve, Severity: "High", Package: "tool", Version: "1.0", Condition: "Package less than 2.0", Seen: now}); err != nil {
				t.Fatal(err)
			}
		}
		add("001", mine, "CVE-2027-2")
		if c.other != "" {
			add("002", c.other, "CVE-2027-1")
		}
		inv := b.Finish(now)
		w := NewWorld(inv, nil, small("off", now).Settings, nil, nil, 7, 7, func() time.Time { return now })
		old := []triage.Pending{{Change: triage.Change{CVE: "CVE-2027-1", Host: "001@pc", Day: "2027-02-20"}, Since: now.Add(-9 * 24 * time.Hour), Kept: now.Add(-8 * 24 * time.Hour)}}
		Noted(inv, inv, old)
		list := map[string][]string{"other": {"1"}}
		if c.version != "" {
			list["tool"] = []string{c.version}
		}
		sure, updated, seen := w.confirm(old, nil, inv, func(_, _ []string) map[string]map[string][]string { return map[string]map[string][]string{"001": list} }, 24*time.Hour, nil, nil)
		got := ""
		for _, p := range seen {
			got = p.Flawed
		}
		if got != c.flawed {
			t.Errorf("%s: %q instead of %q (%d sure, %d updated, %+v)", c.name, got, c.flawed, len(sure), len(updated), seen)
		}
	}
}

// Findings that an earlier version kept open, because it was sure of the flaw: every look at the same list says the same,
// whether the finding is due or not, and a mark in between ends with the next look.
func TestTheSameListAgain(t *testing.T) {
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	for _, due := range []bool{true, false} {
		for _, earlier := range []string{"nothing", "sure", "not sure"} {
			p := triage.Pending{Change: triage.Change{CVE: "CVE-1", Host: "1", Day: "2027-02-20"}, Since: now.Add(-9 * 24 * time.Hour), Noted: now.Add(-9 * 24 * time.Hour),
				Programs: []triage.Program{{Name: "tool", Condition: "Package less than 2.0", Versions: "1.0"}}, Packages: []string{"tool"}}
			if earlier != "nothing" {
				p.Kept, p.Program, p.Version, p.Sure = now.Add(-8*24*time.Hour), "tool", "1.0", earlier == "sure"
			}
			var history []triage.Event
			at := now
			for look := range 6 {
				at = at.Add(6 * time.Hour)
				if look == 3 {
					history = append(history, triage.Event{ID: "e1", CVE: "CVE-1", Scope: "host", Value: "1", Hosts: []string{"1"}, State: triage.Checked, MaxSeverity: "Critical", Actor: "ann", At: at.Add(-time.Hour).Format(time.RFC3339)})
				}
				w := small("off", at, history...)
				w.Inv.Hosts[0].Agent = &triage.Agent{Status: "active", LastSeen: at.Format(time.RFC3339)}
				fixes, early := []triage.Pending{p}, []triage.Pending(nil)
				if !due {
					fixes, early = nil, fixes
				}
				_, _, seen := w.confirm(fixes, early, triage.Make(w.Inv.Hosts, nil), func(_, _ []string) map[string]map[string][]string {
					return map[string]map[string][]string{"1": {"tool": {"1.0"}}}
				}, 24*time.Hour, nil, nil)
				if len(seen) == 1 {
					p = seen[0]
				}
				l := &triage.Loss{Waiting: &p}
				if earlier != "not sure" && (p.Flawed != "tool 1.0" || !l.SeenSince(at.Add(-7*time.Hour)) && (look == 0 || look == 3)) {
					t.Fatalf("due %v, earlier %s, look %d: %q %v sure %v", due, earlier, look, p.Flawed, p.FlawedAt, p.Sure)
				}
				if earlier == "not sure" && look == 0 {
					t.Logf("due %v: not sure before, now %q", due, p.Flawed)
				}
			}
		}
	}
}
