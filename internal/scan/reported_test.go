package scan

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What Wazuh reports has to be in the list of the host. A list without it is a part, and that stays so when Wazuh loses the
// finding as well. But when one or two programs are missing and nothing else, somebody has removed them, and the findings can
// be hours late: such a list is believed again after a week. An update that changes the list a little before the findings is
// no doubt at all.
func TestAListWithoutWhatIsReported(t *testing.T) {
	const quarters = 4
	type step struct {
		what  string
		do    func(x *wazuhtest.Server, r func(k int) wazuhtest.Record)
		hours int
		part  bool
		shown string
	}
	gone := func(x *wazuhtest.Server, r func(k int) wazuhtest.Record, k int) {
		y := r(k)
		x.Delete(y.Key(), false)
	}
	for name, steps := range map[string][]step{
		"one program is removed, and its finding goes 5 hours later": {
			{"removed", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p3", "") }, 5, true, "p3"},
			{"the finding goes", func(x *wazuhtest.Server, r func(int) wazuhtest.Record) { gone(x, r, 3) }, 6 * 24, true, "p3"},
			{"a week later", nil, 40, false, ""},
			{"another one is removed", func(x *wazuhtest.Server, r func(int) wazuhtest.Record) { x.SetProgram("001", "p2", ""); gone(x, r, 2) }, 24, false, ""},
		},
		"one program more is missing than before": {
			{"three others go", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) {
				for k := 50; k < 53; k++ {
					x.SetProgram("001", fmt.Sprint("p", k), "")
				}
			}, 5, false, ""},
			{"a reported one goes", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p3", "") }, 3, true, "p3"},
		},
		"one that is reported on and on": {
			{"missing", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p3", "") }, 40 * 24, true, "p3"},
			{"it is back", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p3", "1") }, 3, false, ""},
		},
		"three are missing, and then the findings are lost too": {
			{"cut", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) {
				for k := range 3 {
					x.SetProgram("001", fmt.Sprint("p", k), "")
				}
			}, 3, true, "p0"},
			{"nothing of it is reported", func(x *wazuhtest.Server, r func(int) wazuhtest.Record) {
				for k := range 3 {
					gone(x, r, k)
				}
			}, 40 * 24, true, "p0"},
			{"whole again", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) {
				for k := range 3 {
					x.SetProgram("001", fmt.Sprint("p", k), "1")
				}
			}, 3, false, ""},
		},
		"a quarter of the list is lost with one reported program, and then all findings": {
			{"cut", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) {
				x.SetProgram("001", "p4", "")
				for k := 40; k < 54; k++ {
					x.SetProgram("001", fmt.Sprint("p", k), "")
				}
			}, 3, true, "p4"},
			{"nothing is reported", func(x *wazuhtest.Server, r func(int) wazuhtest.Record) {
				for k := range 5 {
					gone(x, r, k)
				}
			}, 40 * 24, true, "p4"},
		},
		"removed, and the findings follow at once": {
			{"removed", func(x *wazuhtest.Server, r func(int) wazuhtest.Record) { x.SetProgram("001", "p2", ""); gone(x, r, 2) }, 5, false, ""},
		},
		"another one is missing when the first is back": {
			{"cut", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p1", "") }, 3, true, "p1"},
			{"another", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) {
				x.SetProgram("001", "p1", "1")
				x.SetProgram("001", "p4", "")
			}, 5, true, "p4"},
			{"whole", func(x *wazuhtest.Server, _ func(int) wazuhtest.Record) { x.SetProgram("001", "p4", "1") }, 3, false, ""},
		},
	} {
		l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
		l.Memory, l.x.Fits = &memory{}, true
		record := func(k int) wazuhtest.Record {
			r := l.record("001", k)
			r.Package = fmt.Sprint("p", k)
			return r
		}
		for k := range 60 {
			l.x.SetProgram("001", fmt.Sprint("p", k), "1")
		}
		for k := range 5 {
			l.x.Write(record(k), false)
		}
		other := l.record("002", 9)
		other.Package = "p9"
		l.x.Write(other, false)
		l.x.SetProgram("002", "p9", "1")
		var inv *triage.Inventory
		look := func(what string, hours int, part bool, shown string) {
			t.Helper()
			for range hours * quarters {
				inv = l.round(t, inv)
			}
			lists, err := l.Installed(t.Context(), []string{"001"}, []string{"p5"})
			if err != nil {
				t.Fatal(err)
			}
			if _, is := lists["001"][triage.PartOfList]; is != part {
				t.Errorf("%s, %s: a part %v, want %v: %+v", name, what, is, part, l.lists["001"])
			}
			if got := inv.ListWithout(&inv.Hosts[0]).Name; got != shown {
				t.Errorf("%s, %s: the page says %q, want %q", name, what, got, shown)
			}
		}
		look("whole", 60, false, "")
		for _, s := range steps {
			if s.do != nil {
				s.do(l.x, record)
			}
			look(s.what, s.hours, s.part, s.shown)
		}
	}
}

// How many questions the witness takes on a large site.
func TestWhatTheWitnessCosts(t *testing.T) {
	l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
	l.Memory, l.x.Fits = &memory{}, true
	const hosts = 1600
	for a := range hosts {
		id := fmt.Sprintf("%04d", a+1)
		for k := range 3 {
			r := l.record(id, k)
			r.Package = fmt.Sprint("p", k)
			l.x.Write(r, false)
		}
		for k := range 12 {
			l.x.SetProgram(id, fmt.Sprint("p", k), "1")
		}
	}
	inv := l.round(t, l.round(t, nil))
	asked := func(rounds int) int {
		before := l.x.Asked()["reported"]
		for range rounds {
			inv = l.round(t, inv)
		}
		return l.x.Asked()["reported"] - before
	}
	first := asked(8)
	calm := asked(4 * 24)
	for a := range 30 {
		l.x.SetProgram(fmt.Sprintf("%04d", a*50+1), "new", "1")
	}
	after := asked(8)
	t.Logf("%d hosts: %d questions at first, %d on a day without a change, %d after changes on 30 hosts", hosts, first, calm, after)
	if first > hosts/mostAgents+1 || calm > 0 || after != 1 {
		t.Errorf("%d, %d, %d questions", first, calm, after)
	}
}

// How many of the reported programs are missing tells a clean-up from a cut.
func TestAShareOfWhatIsReported(t *testing.T) {
	const day = 24 * 3600
	for _, c := range []struct {
		missing, of int
		ends        bool
	}{{4, 354, true}, {3, 50, true}, {4, 50, true}, {5, 50, false}, {3, 10, false}, {5, 10, false}, {7, 8, false}, {2, 2, true}, {1, 5, true}, {153, 609, false}} {
		names := make([]string, c.missing)
		for i := range names {
			names[i] = fmt.Sprintf("p%03d", i)
		}
		s, at := ListSize{N: 5000, Last: 5000}, int64(1_800_000_000)
		for range 6 { // Wazuh reports them for some hours more
			s.absent(names, true, true, c.of, at, 0)
			at += 3600
		}
		if !s.AbsentSure {
			t.Fatalf("%d of %d: %+v", c.missing, c.of, s)
		}
		ended := int64(0)
		for hour := range 40 * 24 {
			known := strings.Split(s.Absent, "\n") // the others are forgotten
			// Most of the others are repaired meanwhile, and a few of the missing ones are a large share then.
			if s.absent(known, false, true, len(known)+1, at, 0); s.Absent == "" {
				ended = int64(hour)
				break
			}
			at += 3600
		}
		if (ended > 0) != c.ends || c.ends && ended*3600 != 7*day {
			t.Errorf("%d of %d: ended after %d hours, %+v", c.missing, c.of, ended, s)
		}
	}
}

// Wazuh takes a program out of the list and its finding away at the same moment. But FlawForge reads a host again only when it
// has been quiet, and not often. Until then the finding that it knows is one of before, and proves nothing about the list. One
// that is really still in Wazuh does, in every rhythm.
func TestAnOldFindingIsNoWitness(t *testing.T) {
	for _, every := range []time.Duration{15 * time.Minute, time.Hour, 2 * time.Hour, 6 * time.Hour, 24 * time.Hour} {
		for _, full := range []bool{false, true} {
			for _, still := range []bool{false, true} {
				l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
				l.Memory, l.x.Fits = &memory{}, true
				record := func(k int) wazuhtest.Record {
					r := l.record("001", k)
					r.Package = fmt.Sprint("p", k)
					return r
				}
				for k := range 60 {
					l.x.SetProgram("001", fmt.Sprint("p", k), "1")
				}
				for k := range 9 {
					l.x.Write(record(k), false)
				}
				var inv *triage.Inventory
				sure := time.Duration(-1)
				look := func(d time.Duration) {
					t.Helper()
					for began := l.clock; l.clock.Sub(began) < d; {
						if full {
							l.clock = l.clock.Add(every)
							next, err := l.Read(t.Context(), inv)
							if err != nil {
								t.Fatal(err)
							}
							inv = next
						} else {
							l.clock = l.clock.Add(every - 15*time.Minute)
							inv = l.round(t, inv)
						}
						if l.lists["001"].AbsentSure && sure < 0 {
							sure = l.clock.Sub(began)
						}
					}
				}
				look(5 * 24 * time.Hour)
				// The host was read just now, because something else was repaired.
				other := record(8)
				l.x.Delete(other.Key(), false)
				look(2 * every)
				sure = -1
				gone := record(3)
				l.x.SetProgram("001", "p3", "")
				if !still {
					l.x.Delete(gone.Key(), false)
				}
				look(5 * 24 * time.Hour)
				what := fmt.Sprintf("every %v, complete reads %v, still reported %v", every, full, still)
				if !still && sure >= 0 {
					t.Errorf("%s: a part after %v", what, sure)
				}
				if most := max(12*time.Hour, 4*every); still && (sure < 0 || sure > most) {
					t.Errorf("%s: a part after %v, want %v at most", what, sure, most)
				}
				if _, part := installedOf(t, l, "001")[triage.PartOfList]; part != still {
					t.Errorf("%s: a part %v at the end", what, part)
				}
			}
		}
	}
}

func installedOf(t *testing.T, l *listener, agent string) map[string][]string {
	t.Helper()
	lists, err := l.Installed(t.Context(), []string{agent}, []string{"p5"})
	if err != nil {
		t.Fatal(err)
	}
	return lists[agent]
}
