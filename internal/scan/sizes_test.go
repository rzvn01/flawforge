package scan

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// A list with only a part of the programs is as if nobody had asked: the others would look removed. Somebody can really
// remove many, so it is believed once it has stayed like that.
func TestListsThatMayBeIncomplete(t *testing.T) {
	const hour = time.Hour
	type step struct {
		after time.Duration
		n     int
		want  bool
	}
	for name, steps := range map[string][]step{
		"nothing happens":              {{6 * hour, 200, true}, {6 * hour, 200, true}},
		"a few updates and removals":   {{6 * hour, 203, true}, {6 * hour, 190, true}, {6 * hour, 189, true}},
		"one program of a small host":  {{6 * hour, 199, true}},
		"built again":                  {{6 * hour, 3, false}, {6 * hour, 80, false}, {6 * hour, 150, false}, {6 * hour, 200, true}},
		"only a part, for six days":    {{6 * hour, 20, false}, {3 * 24 * hour, 20, false}, {3 * 24 * hour, 20, false}, {6 * hour, 200, true}},
		"most was really removed":      {{6 * hour, 20, false}, {4 * 24 * hour, 21, false}, {4 * 24 * hour, 20, true}, {6 * hour, 20, true}},
		"it goes on losing":            {{6 * hour, 150, false}, {5 * 24 * hour, 100, false}, {5 * 24 * hour, 60, false}, {8 * 24 * hour, 60, true}},
		"many more: it was incomplete": {{6 * hour, 300, false}, {6 * hour, 301, true}},
		"the clock was ahead":          {{100 * 24 * hour, 20, false}, {-100 * 24 * hour, 20, false}, {8 * 24 * hour, 20, true}},
	} {
		s, now, last := ListSize{N: 200}, testNow, 200
		for i, x := range steps {
			var yes bool
			for end := now.Add(x.after - 6*hour); now.Before(end) && x.after < 100*24*hour; { // somebody looks all the time
				now = now.Add(6 * hour)
				s, _ = s.judge(last, now, 0)
			}
			if x.after >= 100*24*hour || x.after < 0 {
				now = now.Add(x.after - 6*hour)
			}
			now, last = now.Add(6*hour), x.n
			if s, yes = s.judge(x.n, now, 0); yes != x.want {
				t.Errorf("%s, step %d: believed %v, %+v", name, i+1, yes, s)
			}
		}
	}
	for _, c := range []struct {
		had, has int
		want     bool
	}{{5, 1, false}, {5, 4, true}, {2, 1, true}, {12, 2, false}, {3, 1, false}, {1, 1, true}} {
		if _, yes := (ListSize{N: c.had}).judge(c.has, testNow, 0); yes != c.want {
			t.Errorf("a small host with %d of %d: believed %v", c.has, c.had, yes)
		}
	}
}

// A length that is new has to stay as it is for as long as a fix is confirmed.
func TestANewLengthIsConfirmed(t *testing.T) {
	const hour = time.Hour
	type step struct {
		after time.Duration
		n     int
		want  bool
	}
	fresh := ListSize{N: 200, Fresh: testNow.Unix(), Seen: testNow.Unix()}
	for name, c := range map[string]struct {
		s     ListSize
		steps []step
	}{
		"a new host":                      {fresh, []step{{1 * hour, 200, false}, {22 * hour, 201, false}, {1 * hour, 201, true}, {1 * hour, 190, true}}},
		"it was short when counted first": {ListSize{N: 100, Fresh: testNow.Unix(), Seen: testNow.Unix()}, []step{{20 * hour, 100, false}, {1 * hour, 200, false}, {20 * hour, 200, false}, {4 * hour, 200, true}}},
		"a new host loses half of it":     {fresh, []step{{1 * hour, 100, false}, {30 * hour, 100, false}, {5 * 24 * hour, 100, false}, {1 * hour, 200, true}}},
		"half of it is lost for long":     {fresh, []step{{1 * hour, 100, false}, {7 * 24 * hour, 100, true}}},
		"many were installed":             {ListSize{N: 200}, []step{{1 * hour, 300, false}, {23 * hour, 300, false}, {1 * hour, 300, true}}},
		"the clock was ahead":             {ListSize{N: 200, Fresh: testNow.AddDate(1, 0, 0).Unix()}, []step{{1 * hour, 200, false}, {24 * hour, 200, true}}},
		"known since an earlier version":  {ListSize{N: 200}, []step{{1 * hour, 200, true}}},
		"it loses a little each time":     {ListSize{N: 40}, []step{{1 * hour, 36, true}, {1 * hour, 33, false}, {1 * hour, 30, false}, {6 * 24 * hour, 30, false}, {24 * hour, 30, true}}},
		"a few less for long, then a few": {ListSize{N: 200}, []step{{1 * hour, 185, true}, {8 * 24 * hour, 185, true}, {1 * hour, 170, true}, {1 * hour, 160, false}}},
		"a few less, and they come back":  {ListSize{N: 200}, []step{{1 * hour, 185, true}, {24 * hour, 200, true}, {8 * 24 * hour, 185, true}, {1 * hour, 170, false}}},
		"it grows a little all the time":  {fresh, []step{{12 * hour, 215, false}, {12 * hour, 230, true}}},
	} {
		s, now, last := c.s, testNow, c.s.N
		for i, x := range c.steps {
			var yes bool
			for end := now.Add(x.after - hour); now.Before(end); { // somebody looks every hour, and nothing has changed
				now = now.Add(hour)
				if last > 0 {
					s, _ = s.judge(last, now, 24*hour)
				}
			}
			now, last = now.Add(hour), x.n
			if s, yes = s.judge(x.n, now, 24*hour); yes != x.want {
				t.Errorf("%s, step %d: believed %v, %+v", name, i+1, yes, s)
			}
		}
	}
}

// Only time in which somebody looked counts. FlawForge can stand still for weeks: a list that is short before and after that
// can have been whole in between, or not.
func TestABreakConfirmsNothing(t *testing.T) {
	const hour, week = time.Hour, 7 * 24 * time.Hour
	at := func(ago time.Duration) int64 { return testNow.Add(-ago).Unix() }
	for name, c := range map[string]struct {
		s    ListSize
		n    int
		want time.Duration // until it is believed, when somebody looks every hour from now on
	}{
		"short, then a break":                 {ListSize{N: 21, Short: 5, Since: at(4 * week), Seen: at(4 * week)}, 5, week - 12*hour},
		"short for five days, then a break":   {ListSize{N: 21, Short: 5, Since: at(4*week + 5*24*hour), Seen: at(4 * week)}, 5, 36 * hour},
		"new and short, then a break":         {ListSize{N: 5, Fresh: at(4 * week), Seen: at(4 * week)}, 5, 12 * hour},
		"new, and nobody knows the last look": {ListSize{N: 5, Fresh: at(4 * week)}, 5, 24 * hour},
		"whole, and short after the break":    {ListSize{N: 21, Seen: at(4 * week)}, 5, week},
		"whole before and after":              {ListSize{N: 21, Seen: at(4 * week)}, 21, 24 * hour},
		"whole before and after a weekend":    {ListSize{N: 21, Seen: at(63 * hour)}, 21, 0},
		"whole, and still for eight days":     {ListSize{N: 21, Seen: at(8 * 24 * hour)}, 21, 24 * hour},
		"whole, and short after a night":      {ListSize{N: 21, Seen: at(12 * hour)}, 5, week},
		"whole, stored without the last look": {ListSize{N: 21}, 21, 0},
		"looked at an hour ago":               {ListSize{N: 21, Short: 5, Since: at(week), Seen: at(hour)}, 5, 0},
	} {
		s, yes := c.s, false
		for h := time.Duration(0); h <= 2*week; h += hour {
			if s, yes = s.judge(c.n, testNow.Add(h), 24*hour); yes {
				if h != c.want {
					t.Errorf("%s: believed after %v, want %v", name, h, c.want)
				}
				break
			}
		}
		if !yes {
			t.Errorf("%s: never believed: %+v", name, s)
		}
	}
}

// FlawForge or the indexer runs only for some hours a day, or not at weekends. That makes a proof later and never impossible.
func TestListsAreBelievedInEveryRhythm(t *testing.T) {
	daily := func(hours int) func(h int) bool { return func(h int) bool { return h%24 < hours } }
	for _, rhythm := range []struct {
		name  string
		runs  func(h int) bool
		hours int // in a week, without the first look of a day, before which nobody was there
	}{
		{"8 hours a day", daily(8), 49}, {"12 hours a day", daily(12), 77}, {"14 hours a day", daily(14), 91}, {"always", daily(24), 168},
		{"Monday to Friday, 9 hours", func(h int) bool { return h%24 >= 9 && h%24 < 18 && h/24%7 < 5 }, 40},
	} {
		for _, confirm := range []int{24, 72, 720} {
			for _, c := range []struct {
				name        string
				had, has    int
				fresh       bool
				needs, more int // watched hours, and days that nobody can say better
			}{
				{"one program is removed", 200, 199, false, 0, 4},
				{"40 % are removed", 200, 120, false, max(168, confirm), 8},
				{"a new host", 200, 200, true, confirm, 8},
			} {
				worst := 0.0
				for start := 28 * 24; start < 35*24; start += 3 { // at any hour of the week
					s, last := ListSize{N: c.had, Seen: testNow.Unix()}, 0
					for h := 1; ; h++ {
						if h > start+400*24 {
							t.Fatalf("%s, %d hours to confirm, %s: never", rhythm.name, confirm, c.name)
						}
						if !rhythm.runs(h) {
							continue
						}
						n, at := c.had, testNow.Add(time.Duration(h)*time.Hour)
						if h >= start {
							if n = c.has; c.fresh && last < start {
								s = ListSize{N: n, Fresh: at.Unix(), Seen: at.Unix()}
							}
						}
						last = h
						var yes bool
						if s, yes = s.judge(n, at, time.Duration(confirm)*time.Hour); yes && h >= start {
							worst = max(worst, float64(h-start)/24)
							break
						}
					}
				}
				if limit := float64(c.needs)*7/float64(rhythm.hours) + float64(c.more); worst > limit {
					t.Errorf("%s, %d hours to confirm, %s: after %.1f days, more than %.1f", rhythm.name, confirm, c.name, worst, limit)
				}
				t.Logf("%-26s %3d h  %-23s %5.1f days", rhythm.name, confirm, c.name, worst)
			}
		}
	}
}

// Four days off, and once more two weeks later. The list is as long as before, so it only has to stay for the time to confirm.
func TestListsAfterHolidays(t *testing.T) {
	for hours, most := range map[int]int{24: 24, 12: 3 * 24} { // of work a day
		s, away := ListSize{N: 200, Seen: testNow.Unix()}, func(day int) bool { return day >= 5 && day < 9 || day >= 19 && day < 23 }
		for _, back := range []int{9, 23} {
			since := -1
			for h := (back - 9) * 24; h < (back+5)*24; h++ {
				if away(h/24) || h%24 >= hours {
					continue
				}
				var yes bool
				if s, yes = s.judge(200, testNow.Add(time.Duration(h)*time.Hour), 24*time.Hour); h >= back*24 && yes && since < 0 {
					since = h - back*24
				}
			}
			if since < 23 || since > most {
				t.Errorf("%d hours a day, back on day %d: believed after %d hours", hours, back, since)
			}
		}
	}
}

func TestTruthPartOfTheList(t *testing.T) {
	kept := &memory{}
	l := listen(t, 1, Pace{})
	l.Memory = kept
	l.host("001", 2)
	l.host("002", 1)
	for n := range 30 {
		l.x.SetProgram("001", fmt.Sprintf("base-%02d", n), "1")
	}
	l.x.SetProgram("001", "p", "1")
	l.x.SetProgram("002", "p", "1")
	l.round(t, nil) // the complete read counts them
	asked := func(id string) string {
		l.clock = l.clock.Add(6 * time.Hour)
		l.lists = nil // as after a restart
		lists, err := l.Installed(t.Context(), []string{id}, []string{"p"})
		return strings.ReplaceAll(fmt.Sprint(lists, err), "\x00", "")
	}
	if got := asked("001"); got != "map[001:map[p:[1]]] <nil>" {
		t.Fatal(got)
	}
	l.x.CutPrograms("001", 1)
	for range 20 {
		if got := asked("001"); got != "map[001:map[part:[]]] <nil>" {
			t.Fatal("a part of the list counts:", got)
		}
	}
	l.x.CutPrograms("001", 0)
	if got := asked("001"); got != "map[001:map[p:[1]]] <nil>" {
		t.Error("the list is complete again:", got)
	}
	// An agent that is new can still be writing its list, so the first look only counts.
	l.x.SetProgram("003", "base", "1")
	if got := asked("003"); got != "map[003:map[part:[]]] <nil>" {
		t.Error("new:", got)
	}
	if got := asked("003"); got != "map[003:map[]] <nil>" {
		t.Error("at the second look:", got)
	}
}

// While a large update runs, the old and the new versions are in the list together for some minutes. That is no longer list,
// and the usual length afterwards is no shorter one. A list that really grows is not certain before it has stopped.
func TestALongerListNeedsTwoLooks(t *testing.T) {
	const minute, hour = time.Minute, time.Hour
	type step struct {
		after time.Duration
		n     int
		want  bool
	}
	for name, c := range map[string]struct {
		from  int
		steps []step
		n     int // that is remembered in the end
	}{
		"a large update":                         {609, []step{{hour, 1147, false}, {hour, 609, true}, {hour, 609, true}}, 609},
		"seen twice within some minutes":         {609, []step{{hour, 1147, false}, {2 * minute, 1140, false}, {hour, 609, true}}, 609},
		"a small update, then a few removals":    {609, []step{{hour, 660, true}, {hour, 609, true}, {hour, 570, true}, {hour, 550, true}}, 609},
		"a few more programs":                    {609, []step{{hour, 640, true}, {hour, 640, true}, {hour, 600, true}}, 640},
		"many more programs":                     {609, []step{{hour, 800, false}, {hour, 800, false}, {21 * hour, 800, false}, {3 * hour, 800, true}}, 800},
		"it grows from look to look":             {458, []step{{hour, 520, false}, {hour, 609, false}, {hour, 700, false}, {hour, 701, false}, {20 * hour, 701, false}, {4 * hour, 701, true}}, 701},
		"it was half, and loses that much again": {458, []step{{hour, 609, false}, {hour, 609, false}, {hour, 458, false}, {30 * hour, 458, false}}, 609},
		"a day without a look in between":        {609, []step{{hour, 800, false}, {24 * hour, 800, false}, {hour, 800, false}}, 800},
	} {
		s, now := ListSize{N: c.from, Seen: testNow.Unix()}, testNow
		for i, x := range c.steps {
			yes, last := false, max(s.Long, s.N)
			if s.Short > 0 {
				last = s.Short
			}
			if x.after > hour && x.after != 24*hour { // looks go on
				for end := now.Add(x.after - hour); now.Before(end); {
					now = now.Add(hour)
					s, _ = s.judge(last, now, 24*hour)
				}
				now = now.Add(hour)
			} else {
				now = now.Add(x.after)
			}
			if s, yes = s.judge(x.n, now, 24*hour); yes != x.want {
				t.Errorf("%s, step %d: believed %v, %+v", name, i+1, yes, s)
			}
		}
		if s.N != c.n {
			t.Errorf("%s: %+v, expected %d", name, s, c.n)
		}
	}
}

// A list that was cut is whole again for a moment and a little longer than before. When it is cut once more, its time
// begins anew.
func TestAWholeListEndsTheWait(t *testing.T) {
	for _, whole := range []int{609, 612, 700} {
		s, now, yes := ListSize{N: 609, Seen: testNow.Unix()}, testNow, false
		look := func(n int, after time.Duration) {
			now = now.Add(after)
			s, yes = s.judge(n, now, 24*time.Hour)
		}
		for range 6 * 24 {
			look(456, time.Hour)
		}
		look(whole, 15*time.Minute)
		look(whole, 15*time.Minute)
		for h := range 14 * 24 {
			if look(456, time.Hour); yes {
				if h < 7*24-1 {
					t.Errorf("whole with %d: the part is believed after %d hours", whole, h+1)
				}
				break
			}
		}
		if !yes {
			t.Errorf("whole with %d: never believed", whole)
		}
	}
}

// In a part of a list, packages of Python and others prove nothing: the same one can be there in another version.
func TestTypesInAPartOfTheList(t *testing.T) {
	l := listen(t, 1, Pace{Confirm: 24 * time.Hour})
	l.Memory = &memory{}
	l.x.Types = map[string]string{"requests": "pypi", "7-Zip": "win"}
	l.host("001", 1)
	for _, name := range []string{"requests", "7-Zip", "curl", "vim"} {
		l.x.SetProgram("001", name, "9")
	}
	l.round(t, nil)
	ask := func() map[string][]string {
		got, err := l.Installed(t.Context(), []string{"001"}, []string{"requests", "7-Zip", "curl"})
		if err != nil {
			t.Fatal(err)
		}
		return got["001"]
	}
	if got := ask(); !isPart(got) || !slices.Equal(got[triage.Several], []string{"requests"}) || len(got["requests"]) != 1 || len(got["7-Zip"]) != 1 || len(got["curl"]) != 1 {
		t.Error("not known for long enough:", got)
	}
	for inv := l.round(t, nil); l.clock.Before(testNow.Add(25 * time.Hour)); { // somebody has to look all the time
		inv = l.round(t, inv)
	}
	if got := ask(); isPart(got) || len(got["requests"]) != 1 {
		t.Error("the whole list:", got)
	}
}
