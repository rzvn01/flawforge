package app_test

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// lengths is what the database keeps for the lists of programs.
type lengths struct {
	at time.Time
	of map[string]scan.ListSize
}

func (l *lengths) Listed(context.Context) (time.Time, error)               { return l.at, nil }
func (l *lengths) SetListed(_ context.Context, at time.Time) error         { l.at = at; return nil }
func (l *lengths) Sizes(context.Context) (map[string]scan.ListSize, error) { return l.of, nil }
func (l *lengths) SetSizes(_ context.Context, of map[string]scan.ListSize) error {
	l.of = of
	return nil
}

// story is a Wazuh whose hosts live on for weeks, with a round every hour.
type story struct {
	*testing.T
	x       *wazuhtest.Server
	w       *scan.Wazuh
	at      time.Time
	inv     *triage.Inventory
	db      *store.Store
	confirm time.Duration
	memory  *lengths
	every   time.Duration              // from one read to the next, an hour when it is not set
	full    bool                       // each read is a complete one
	agents  map[string]wazuhtest.Agent // those that are on
	noSigns bool                       // nobody writes the status of the agents any more
	asked   map[string]time.Time       // each host at most every six hours, as the server does
}

func (s *story) between() time.Duration { return cmp.Or(s.every, time.Hour) }

func (s *story) start() { // also a restart: only the database stays
	w, err := scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: scan.Pace{Confirm: s.confirm}},
		scan.Tools{Client: &http.Client{Transport: s.x}, Now: func() time.Time { return s.at }, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		s.Fatal(err)
	}
	w.Memory = s.memory
	s.w, s.asked = w, map[string]time.Time{}
}

func (s *story) hours(n int) {
	for end := s.at.Add(time.Duration(n) * time.Hour); !s.at.Add(s.between()).After(end); {
		s.at = s.at.Add(s.between())
		for _, a := range s.agents {
			if !s.noSigns {
				a.Seen = s.at.Add(-10 * time.Minute)
				s.x.SetAgent(a)
			}
		}
		waiting, err := s.db.Pending(s.Context())
		if err != nil {
			s.Fatal(err)
		}
		read := func(ctx context.Context, before *triage.Inventory, waiting []triage.Pending) (*triage.Inventory, error) {
			return s.w.Round(ctx, before, waiting, false)
		}
		if s.full {
			read = func(ctx context.Context, before *triage.Inventory, _ []triage.Pending) (*triage.Inventory, error) {
				next, err := s.w.Read(ctx, before)
				if err == nil {
					triage.CarrySeen(before, next, waiting)
					triage.HoldRescans(before, next, scan.Asker(ctx, s.w), s.at)
				}
				return next, err
			}
		}
		next, err := read(s.Context(), s.inv, waiting)
		if err != nil {
			s.Fatal(err)
		}
		if s.inv != nil {
			settings := config.Standard()
			world := app.NewWorld(s.inv, nil, &settings, nil, nil, 7, 7, func() time.Time { return s.at })
			if _, err := world.Record(s.Context(), s.db, next, s.confirm, s.installed); err != nil {
				s.Fatal(err)
			}
		}
		s.inv = next
	}
}

func (s *story) installed(agents, names []string) map[string]map[string][]string {
	due := slices.DeleteFunc(agents, func(id string) bool { return s.at.Sub(s.asked[id]) < 6*time.Hour })
	if len(due) == 0 {
		return map[string]map[string][]string{}
	}
	lists := scan.Asker(s.Context(), s.w)(due, names)
	for _, id := range due {
		s.asked[id] = s.at
	}
	return lists
}

func (s *story) agent(id, name, status string) {
	a := wazuhtest.Agent{ID: id, Name: name, OS: "Ubuntu 22.04.4 LTS", Status: status, Seen: s.at}
	if s.x.SetAgent(a); status == "active" {
		s.agents[id] = a
	} else {
		delete(s.agents, id)
	}
}

func (s *story) finding(id, name string, k int) wazuhtest.Record {
	return wazuhtest.Record{Agent: id, Name: name, OS: "Ubuntu 22.04.4 LTS", Package: fmt.Sprint("p", k), CVE: fmt.Sprint("CVE-", k), Severity: "High", Score: 7, Detected: s.at}
}

func (s *story) install(id, name string, findings, programs int) {
	s.agent(id, name, "active")
	for k := range programs {
		s.x.SetProgram(id, fmt.Sprint("p", k), "1")
	}
	for k := range findings {
		s.x.Write(s.finding(id, name, k), false)
	}
}

// forget takes findings away, and programs from the list, although they stay installed.
func (s *story) forget(id, name string, findings, programs int) {
	for k := range findings {
		r := s.finding(id, name, k)
		s.x.Delete(r.Key(), false)
	}
	for k := range programs {
		s.x.SetProgram(id, fmt.Sprint("p", k), "")
	}
}

// fixed counts what was recorded as fixed, of these CVEs or of all, whatever became of it.
func (s *story) fixed(of ...string) int {
	rows, err := s.db.RecentChanges(s.Context(), "2000-01-01", 1000)
	if err != nil {
		s.Fatal(err)
	}
	n := 0
	for _, r := range rows {
		if r.Kind != store.Reopened && (of == nil || slices.Contains(of, r.CVE)) {
			n++
		}
	}
	return n
}

func newStory(t *testing.T, confirm int) *story {
	s := &story{T: t, x: wazuhtest.New(1), at: time.Now().Add(-10000 * time.Hour).Truncate(time.Second), confirm: time.Duration(confirm) * time.Hour, memory: &lengths{}, agents: map[string]wazuhtest.Agent{}}
	var err error
	if s.db, err = store.OpenSQLite(t.Context(), ":memory:"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.db.Close()
		if open := s.x.Scrolls(); open > 0 {
			t.Errorf("%d scrolls are still open in the indexer", open)
		}
	})
	s.start()
	s.install("002", "stays", 20, 40)
	return s
}

// Wazuh loses findings and a part of the list of programs at the same time. Nothing was repaired, so nothing may count as
// fixed for as long as the list is doubted. What is really repaired closes.
func TestAPartOfTheListProvesNothing(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		const known, fresh = 240, 3 // for so many hours the host is there
		for _, c := range []struct {
			what string
			run  func(s *story, wait int)
			want int
		}{
			{"40 to 30", func(s *story, wait int) { s.hours(known); s.forget("001", "pc", 3, 10); s.hours(wait) }, 0},
			{"40 to 1", func(s *story, wait int) { s.hours(known); s.forget("001", "pc", 3, 39); s.hours(wait) }, 0},
			{"40, 37, 34, 31", func(s *story, wait int) {
				s.hours(known)
				for n := 3; n <= 9; n += 3 {
					s.forget("001", "pc", n, n)
					s.hours(3)
				}
				s.hours(wait - 9)
			}, 0},
			{"a new host", func(s *story, wait int) { s.hours(fresh); s.forget("001", "pc", 3, 10); s.hours(wait) }, 0},
			{"after its first round", func(s *story, wait int) { s.hours(1); s.forget("001", "pc", 3, 10); s.hours(wait) }, 0},
			{"most findings and most programs", func(s *story, wait int) { s.hours(known); s.forget("001", "pc", 19, 39); s.hours(wait) }, 0},
			{"a restart after it", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 3, 10)
				s.hours(2)
				s.start()
				s.hours(wait - 2)
			}, 0},
			{"the list is whole again later", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 3, 10)
				s.hours(wait)
				s.install("001", "pc", 0, 40)
				s.hours(wait)
			}, 0},
			{"the list is empty", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 3, 0)
				s.x.HidePrograms("001", true)
				s.hours(wait)
			}, 0},
			{"enrolled again with another ID", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 20, 40)
				s.agent("001", "pc", "")
				s.install("007", "pc", 0, 30)
				s.hours(wait)
			}, 0},
			{"another computer gets its ID", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 20, 40)
				s.agent("001", "other", "active")
				s.x.SetProgram("001", "p35", "1")
				s.hours(wait)
			}, 0},
			{"cut before the first round, for 12 hours", func(s *story, wait int) {
				s.x.CutPrograms("001", 30) // p7 to p9 are the last ones
				s.hours(1)
				for k := 7; k < 10; k++ {
					r := s.finding("001", "pc", k)
					s.x.Delete(r.Key(), false)
				}
				s.hours(11)
				s.x.CutPrograms("001", 0)
				s.hours(wait)
			}, 0},
			{"cut, four weeks in which nobody looked, still cut", func(s *story, wait int) {
				s.hours(known)
				s.x.CutPrograms("001", 12) // p1 to p18
				s.hours(3)
				s.away(28)
				s.forget("001", "pc", 1, 0) // its program is still there
				for k := 2; k < 10; k++ {
					r := s.finding("001", "pc", k)
					s.x.Delete(r.Key(), false)
				}
				s.hours(wait)
			}, 0},
			{"new and cut, then four weeks in which nobody looked", func(s *story, wait int) {
				s.x.CutPrograms("001", 12)
				s.hours(1)
				s.away(28)
				for k := 2; k < 10; k++ {
					r := s.finding("001", "pc", k)
					s.x.Delete(r.Key(), false)
				}
				s.hours(12)
				s.x.CutPrograms("001", 0)
				s.hours(wait)
			}, 0},
			// What is really repaired.
			{"an update on a new host", func(s *story, wait int) { s.hours(fresh); s.update("001", "pc", 0); s.hours(s.soon()) }, 1},
			{"a removal on a new host", func(s *story, wait int) { s.hours(fresh); s.forget("001", "pc", 1, 1); s.hours(s.removed()) }, removed(1)},
			{"an update while the list is cut", func(s *story, wait int) {
				s.hours(known)
				s.update("001", "pc", 0)
				for k := 20; k < 40; k++ {
					s.x.SetProgram("001", fmt.Sprint("p", k), "")
				}
				s.hours(s.soon())
			}, 1},
			{"an update after four weeks in which nobody looked", func(s *story, wait int) {
				s.hours(known)
				s.away(28)
				s.update("001", "pc", 0)
				s.hours(s.soon())
			}, 1},
			{"four weeks, 12 of 40 removed meanwhile, and one update", func(s *story, wait int) {
				s.hours(known)
				s.away(28)
				s.forget("001", "pc", 3, 12)
				s.update("001", "pc", 15)
				s.hours(s.soon())
				if got := s.fixed(); got != 1 && s.confirm < 7*24*time.Hour {
					s.Errorf("four weeks, 12 of 40 removed: %d fixed at first, expected the update", got)
				}
				s.hours(wait + 12)
			}, 1 + removed(3)},
			{"four weeks, 12 more programs, then cut for 12 hours", func(s *story, wait int) {
				s.hours(known)
				s.away(28)
				for k := 40; k < 52; k++ {
					s.x.SetProgram("001", fmt.Sprint("p", k), "1")
				}
				s.x.CutPrograms("001", 40) // the last ones are p5 to p9 and p50 and p51
				for k := 7; k < 10; k++ {
					r := s.finding("001", "pc", k)
					s.x.Delete(r.Key(), false)
				}
				s.hours(12)
				s.x.CutPrograms("001", 0)
				s.hours(wait)
			}, 0},
			{"2 of 40 removed", func(s *story, wait int) { s.hours(known); s.forget("001", "pc", 2, 2); s.hours(s.soon()) }, removed(2)},
			{"10 of 40 removed, a week later", func(s *story, wait int) {
				s.hours(known)
				s.forget("001", "pc", 10, 10)
				s.hours(wait + 24 + 16)
			}, removed(10)},
		} {
			for _, confirm := range testrace.Some(1, 24, 168, 720) {
				if removed(1) == 0 && confirm > 24 {
					continue // no time makes a difference
				}
				t.Run(fmt.Sprintf("%s, confirmed after %d hours", c.what, confirm), func(t *testing.T) {
					t.Parallel()
					s := newStory(t, confirm)
					s.install("001", "pc", 20, 40)
					c.run(s, max(7*24, confirm)-4)
					if got := s.fixed(); got != c.want {
						t.Errorf("%s, confirmed after %d hours: %d fixed, expected %d", c.what, confirm, got, c.want)
					}
				})
			}
		}
	})
}

// away is a time in days in which nobody counts the lists.
func (s *story) away(days int) {
	s.at = s.at.AddDate(0, 0, days)
	s.start()
}

// soon is when everything has to be fixed that nobody doubts.
func (s *story) soon() int { return int(s.confirm.Hours()) + 16 }

// removed is when a removal has to be fixed on a host whose list could not be believed before.
func (s *story) removed() int { return s.soon() + 24 }

func (s *story) update(id, name string, k int) {
	r := s.finding(id, name, k)
	s.x.Delete(r.Key(), false)
	s.x.SetProgram(id, r.Package, "9")
}

// The time to confirm is shortened a day after the update to this version: the lengths that were noted before count.
func TestAShorterTimeToConfirm(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		s := newStory(t, 720)
		s.install("001", "pc", 20, 40)
		s.hours(2)
		s.update("001", "pc", 0)
		s.forget("001", "pc", 2, 1)
		s.x.SetProgram("001", "p1", "")
		s.x.SetProgram("001", "p0", "9")
		for range 3 { // the pods are changed
			s.hours(10)
			s.start()
		}
		if got := s.fixed(); got != 1 {
			t.Fatalf("%d fixed, expected the update that is seen, and nothing else", got)
		}
		s.confirm = 24 * time.Hour
		s.start()
		s.hours(2)
		if got := s.fixed(); got != 1 {
			t.Errorf("%d fixed after the change, expected the update", got)
		}
		s.hours(30) // the list is believed since the change, and the program has to be missing for a day
		if got := s.fixed(); got != 1+removed(1) {
			t.Errorf("%d fixed a day after the change, expected the update and %d removals", got, removed(1))
		}
	})
}

// Programs come and go every day. An update closes as soon as on every host, and with the rule of before a removal some time
// later.
func TestProgramsThatChangeEveryDay(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		for _, c := range []struct {
			programs, changes int
			most              int // days until a removal is confirmed
		}{{200, 5, 3}, {40, 3, 9}, {12, 2, 40}} {
			s, r := newStory(t, 24), rand.New(rand.NewPCG(uint64(c.programs), 3))
			s.install("001", "pc", 1, 1) // a host that loses its last finding waits longer in any case
			have := map[int]bool{}
			for k := 100; len(have) < c.programs; k++ {
				have[k] = true
				s.x.SetProgram("001", fmt.Sprint("x", k), "1")
			}
			next, slowest, waits := 1000, 0, map[int]int{} // since which day a removal waits
			for day := range 90 {
				for range r.IntN(c.changes + 1) {
					if len(have) > c.programs && r.IntN(3) > 0 || len(have) >= c.programs+c.changes || r.IntN(2) == 0 && len(have) > c.programs-c.changes {
						k := slices.Min(slices.Collect(maps.Keys(have)))
						delete(have, k)
						s.x.SetProgram("001", fmt.Sprint("x", k), "")
					} else {
						have[next] = true
						s.x.SetProgram("001", fmt.Sprint("x", next), "1")
						next++
					}
				}
				// Every tenth day a finding appears, and one day later its program is updated or removed.
				switch k := 5000 + day/10; day % 10 {
				case 0:
					s.x.SetProgram("001", fmt.Sprint("p", k), "1")
					s.x.Write(s.finding("001", "pc", k), false)
				case 1:
					if k%2 == 0 {
						s.update("001", "pc", k)
					} else {
						one := s.finding("001", "pc", k)
						s.x.Delete(one.Key(), false)
						s.x.SetProgram("001", one.Package, "")
					}
					waits[k] = day
				}
				s.hours(24)
				for k, since := range waits {
					done, took := s.fixed(fmt.Sprint("CVE-", k)) > 0, day-since+1
					if k%2 == 0 && took > 2 && !done {
						t.Errorf("%d programs: the update %d is not fixed after %d days", c.programs, k, took)
					}
					if k%2 == 1 && removed(1) == 0 {
						if done {
							t.Errorf("%d programs: %d is fixed, and its program is only missing", c.programs, k)
							delete(waits, k)
						}
						continue
					}
					if done {
						delete(waits, k)
						slowest = max(slowest, took)
					} else if took > c.most {
						t.Errorf("%d programs: %d waits for %d days", c.programs, k, took)
						delete(waits, k)
					}
				}
			}
			t.Logf("%d programs with up to %d changes a day: at most %d days", c.programs, c.changes, slowest)
		}
	})
}

// FlawForge runs only while people work. Updates and removals are confirmed all the same, and a list that is cut proves
// nothing there either.
func TestOnlyDuringWork(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		for _, hours := range []int{8, 12} {
			s := newStory(t, 24)
			s.install("001", "pc", 20, 40)
			days := func(n int) {
				for range n {
					s.hours(hours)
					s.at = s.at.Add(time.Duration(24-hours) * time.Hour)
					s.start()
				}
			}
			days(8)
			s.update("001", "pc", 0)
			one := s.finding("001", "pc", 1)
			s.x.Delete(one.Key(), false)
			s.x.SetProgram("001", one.Package, "")
			days(7) // a removed program has to be missing for 24 hours in which somebody looked
			if got := s.fixed(); got != 1+removed(1) {
				t.Errorf("%d hours a day: %d fixed, expected the update and the removal", hours, got)
			}
			for k := 2; k < 12; k++ {
				one := s.finding("001", "pc", k)
				s.x.Delete(one.Key(), false)
				s.x.SetProgram("001", one.Package, "")
			}
			days(6)
			if got := s.fixed(); got != 1+removed(1) {
				t.Errorf("%d hours a day: %d fixed while the list is cut", hours, got)
			}
			days(7*24/hours + 6)
			if got := s.fixed(); got != 1+removed(11) {
				t.Errorf("%d hours a day: %d fixed in the end, expected %d", hours, got, 1+removed(11))
			}
		}
	})
}

// A finding that waits because the list of its host may be incomplete is open on the pages as soon as its time to confirm
// is over. Without any list, it takes three days.
func TestWhatWaitsForAListIsShown(t *testing.T) {
	withRealDays(t)
	for _, c := range []struct {
		what   string
		change func(s *story)
		most   int // hours after the time to confirm; the host has to be read once more
	}{
		{"a part of the list", func(s *story) { s.forget("001", "pc", 3, 10) }, 10},
		{"no list", func(s *story) { s.forget("001", "pc", 3, 0); s.x.HidePrograms("001", true) }, 60},
	} {
		s := newStory(t, 24)
		s.install("001", "pc", 20, 40)
		s.hours(240)
		c.change(s)
		s.hours(23)
		shown := func() (n int) {
			waiting, err := s.db.Pending(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			next := s.inv.Keep(slices.DeleteFunc(waiting, func(p triage.Pending) bool { return p.Kept.IsZero() })) // as the server does
			for k := range 3 {
				i, h := next.CVE(fmt.Sprint("CVE-", k)), next.Host("001@pc")
				if i >= 0 && h >= 0 && next.Finding(i, h) >= 0 {
					n++
				}
			}
			return n
		}
		if n := shown(); n != 0 {
			t.Errorf("%s: %d are shown before the time to confirm is over", c.what, n)
		}
		s.hours(c.most)
		if n := shown(); n != 3 {
			t.Errorf("%s: %d of 3 are shown %d hours after the time to confirm", c.what, n, c.most)
		}
		s.x.HidePrograms("001", false)
		s.install("001", "pc", 0, 40)
		s.hours(30)
		if n := shown(); n != 3 || s.fixed() != 0 {
			t.Errorf("%s: with the whole list %d are shown and %d fixed", c.what, n, s.fixed())
		}
	}
}

// Wazuh lost findings long ago, and their programs are still there. Then an update of the host takes programs out of its
// list for one scan. FlawForge asks in that hour, and nothing was removed.
func TestAProgramThatIsMissingForAMoment(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		const programs = 606
		for _, confirm := range testrace.Some(1, 24, 72, 720) {
			for _, c := range []struct {
				what string
				run  func(s *story)
				want int
			}{
				{"36 programs for an hour", func(s *story) { s.gap(11, 36, 1) }, 0},
				{"one program for an hour", func(s *story) { s.gap(1, 1, 1) }, 0},
				{"for an hour, every day at the same time", func(s *story) {
					for range 10 {
						s.gap(11, 36, 1)
						s.hours(23)
					}
				}, 0},
				{"for 20 hours", func(s *story) { s.gap(11, 36, 20); s.hours(48) }, 0},
				{"for an hour, and FlawForge stands still for a week meanwhile", func(s *story) {
					s.cut(11, 36)
					s.hours(1)
					s.away(7)
					s.hours(1)
					s.install("001", "pc", 0, programs)
					s.hours(48)
				}, 0},
				{"with a restart in it", func(s *story) {
					s.cut(11, 36)
					s.hours(3)
					s.start()
					s.hours(3)
					s.install("001", "pc", 0, programs)
					s.hours(48)
				}, 0},
				{"really removed", func(s *story) { s.cut(11, 36); s.hours(24 + 13) }, removed(11)},
				{"really updated", func(s *story) {
					for k := range 11 {
						s.x.SetProgram("001", fmt.Sprint("p", k), "9")
					}
					s.hours(7)
				}, 11},
			} {
				t.Run(fmt.Sprintf("%s, confirmed after %d hours", c.what, confirm), func(t *testing.T) {
					t.Parallel()
					s := newStory(t, confirm)
					s.install("001", "pc", 20, programs)
					s.hours(confirm + 24)
					for k := range 11 { // Wazuh loses these, and the programs stay
						r := s.finding("001", "pc", k)
						s.x.Delete(r.Key(), false)
					}
					s.hours(confirm + 24*slices.Max(testrace.Some(1, 4, 20))) // the 20 are also longer than a finding waits before its time begins anew
					if s.fixed() != 0 {
						t.Fatalf("%s: fixed too early", c.what)
					}
					c.run(s)
					if got := s.fixed(); got != c.want {
						t.Errorf("%s, confirmed after %d hours: %d fixed, expected %d", c.what, confirm, got, c.want)
					}
				})
			}
		}
	})
}

// cut takes programs out of the list, with those that the lost findings came from among them.
func (s *story) cut(lost, programs int) {
	clear(s.asked) // the next look comes in this hour
	for k := range lost {
		s.x.SetProgram("001", fmt.Sprint("p", k), "")
	}
	for k := range programs - lost {
		s.x.SetProgram("001", fmt.Sprint("p", 100+k), "")
	}
}

// gap does so for some hours.
func (s *story) gap(lost, programs, hours int) {
	s.cut(lost, programs)
	s.hours(hours)
	s.install("001", "pc", 0, 606)
}

// However seldom Wazuh is read, what is repaired is fixed in the end.
func TestEveryPaceComesToAnEnd(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		for _, minutes := range []int{15, 60, 360, 480, 720, 1440, 0} {
			s := newStory(t, 24)
			if s.every = time.Duration(minutes) * time.Minute; minutes == 0 {
				s.every, s.full = 24*time.Hour, true
			}
			s.start()
			s.install("001", "pc", 20, 40)
			s.hours(24 * 6)
			s.update("001", "pc", 0)
			s.remove("001", "pc", 1)
			days := 0
			wait := func(what string, want, most int) {
				t.Helper()
				for days = 0; (s.fixed() < want || removed(1) == 0) && days < most; days++ {
					s.hours(24)
				}
				if got := s.fixed(); got != want {
					t.Errorf("read every %d minutes: %s: %d fixed after %d days, expected %d", minutes, what, got, days, want)
				}
			}
			wait("an update and a removal", 1+removed(1), 5)
			for k := 2; k < 12; k++ {
				s.remove("001", "pc", k)
			}
			wait("ten removed", 1+removed(11), 18)
			s.install("003", "new", 20, 40)
			s.hours(24)
			s.update("003", "new", 0)
			s.remove("003", "new", 1)
			wait("on a new host", 2+removed(12), 8)
		}
	})
}

func (s *story) remove(id, name string, k int) {
	r := s.finding(id, name, k)
	s.x.Delete(r.Key(), false)
	s.x.SetProgram(id, r.Package, "")
}

// A finding with several programs, which go one after the other. The time begins anew with each, and ends with the last.
func TestProgramsGoOneAfterTheOther(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		s := newStory(t, 24)
		s.install("001", "pc", 20, 100)
		for k := 50; k < 53; k++ { // all have the CVE of the first one
			r := s.finding("001", "pc", 0)
			r.Package = fmt.Sprint("p", k)
			s.x.Write(r, false)
		}
		s.hours(240)
		for _, name := range []string{"p0", "p50", "p51", "p52"} {
			r := s.finding("001", "pc", 0)
			r.Package = name
			s.x.Delete(r.Key(), false)
		}
		for _, name := range []string{"p0", "p50", "p51", "p52"} {
			s.x.SetProgram("001", name, "")
			s.hours(20)
			if s.fixed() != 0 {
				t.Fatal("fixed while", name, "is missing for less than a day")
			}
		}
		s.hours(24)
		if s.fixed() != removed(1) {
			t.Errorf("%d fixed after the last one, expected %d", s.fixed(), removed(1))
		}
	})
}

// A host is switched off right after a scan in which programs were missing. FlawForge sees the same old list again and again,
// and that proves nothing.
func TestAHostThatIsOff(t *testing.T) {
	underBothRules(t, func(t *testing.T, removed func(n int) int) {
		withRealDays(t)
		for _, status := range testrace.Some(1, "disconnected", "active") { // Wazuh notices it only after some time
			for _, c := range []struct {
				what string
				run  func(s *story, off, on func())
				want int
			}{
				{"on again after 3 days, all programs are back", func(s *story, off, on func()) {
					off()
					s.hours(72)
					on()
					s.hours(1)
					s.install("001", "pc", 0, 606)
					s.hours(72)
				}, 0},
				{"on again after 3 days, really removed", func(s *story, off, on func()) {
					off()
					s.hours(72)
					if s.fixed() != 0 {
						s.Error("fixed while the host is off")
					}
					on()
					s.hours(30)
				}, removed(11)},
				{"off for ever", func(s *story, off, _ func()) { off(); s.hours(24 * 60) }, 0},
				{"off every night", func(s *story, off, on func()) {
					for range 5 {
						s.hours(10)
						off()
						s.hours(14)
						on()
					}
				}, removed(11)},
				{"nobody writes the status any more", func(s *story, _, _ func()) { s.noSigns = true; s.hours(24 * 3) }, removed(11)},
			} {
				t.Run(fmt.Sprintf("%s, shown as %s", c.what, status), func(t *testing.T) {
					t.Parallel()
					s := newStory(t, 24)
					s.install("001", "pc", 20, 606)
					s.hours(48)
					for k := range 11 {
						r := s.finding("001", "pc", k)
						s.x.Delete(r.Key(), false)
					}
					s.hours(24 * slices.Max(testrace.Some(1, 3, 10)))
					s.cut(11, 36)
					s.hours(1)
					c.run(s, func() {
						a := s.agents["001"]
						delete(s.agents, "001")
						a.Status, a.Seen = status, s.at
						s.x.SetAgent(a)
					}, func() { s.agent("001", "pc", "active") })
					if got := s.fixed(); got != c.want {
						t.Errorf("%s, shown as %s: %d fixed, expected %d", c.what, status, got, c.want)
					}
				})
			}
		}
	})
}

// underBothRules runs a test as FlawForge is, where a missing program never closes a finding, and with the rule of earlier
// versions, which shows what FlawForge knows about a list. Removed is how many of so many removals count as fixed.
func underBothRules(t *testing.T, run func(t *testing.T, removed func(n int) int)) {
	t.Run("a missing program proves nothing", func(t *testing.T) { run(t, func(int) int { return 0 }) })
	t.Run("the rule of earlier versions", func(t *testing.T) {
		triage.RemovalProves = true
		t.Cleanup(func() { triage.RemovalProves = false })
		run(t, func(n int) int { return n })
	})
}

// withRealDays has a program count as removed after a day, as in the app.
func withRealDays(t *testing.T) {
	before := triage.AwayFor
	triage.AwayFor = 24 * time.Hour
	t.Cleanup(func() { triage.AwayFor = before })
}

func (*lengths) SetUnread(context.Context, error) error { return nil }
