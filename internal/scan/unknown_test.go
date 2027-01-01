package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Records of Wazuh 5 where nobody expects them. A whole server with Wazuh 5 is in release_test.go.

func refused(t *testing.T, what string, inv *triage.Inventory, err error, release5, among bool, count int) {
	t.Helper()
	why, ok := errors.AsType[*Unknown](err)
	if inv != nil || !ok {
		t.Errorf("%s: taken over, or another error: %v", what, err)
		return
	}
	text := "Wazuh has records without the ID of an agent"
	if release5 {
		text = map[bool]string{false: "This is Wazuh 5, and it could not be read as one.", true: "Records of Wazuh 4 and of Wazuh 5 are in the same index, so it is not known which of them are of today."}[among]
	}
	if why.Release5 != release5 || why.Count != count || !strings.HasPrefix(why.Error(), text) {
		t.Errorf("%s: %+v: %v", what, why, why)
	}
	if count > 0 && !strings.Contains(why.Error(), fmt.Sprintf(`Records like that: %d, for example "009 p CVE-0" in states-1 about CVE-0.`, count)) {
		t.Errorf("%s: no example: %v", what, why)
	}
}

func TestRecordsOfNobody(t *testing.T) {
	for _, place := range []string{wazuhtest.Release5, wazuhtest.Nowhere} {
		five := place == wazuhtest.Release5
		for _, c := range []struct {
			what         string
			known, count int
		}{{"only such records", 0, 5}, {"one of them", 2, 1}, {"many of them", 2, 10}} {
			what := place + ", " + c.what
			start := func() *listener {
				l := listen(t, 1, Pace{})
				for n := range c.known {
					l.host(fmt.Sprintf("%03d", n+1), 5)
				}
				return l
			}
			come := func(l *listener) {
				for i := range c.count {
					r := l.record("009", i)
					r.Place = place
					l.x.Write(r, false)
				}
			}
			l := start()
			come(l)
			inv, err := l.Round(t.Context(), nil, nil, false)
			refused(t, what+", the first round", inv, err, five, c.known > 0, c.count)
			inv, err = l.Read(t.Context(), nil)
			refused(t, what+", a read without rounds", inv, err, five, c.known > 0, c.count)
			if c.known == 0 {
				continue
			}
			l = start()
			before := l.round(t, nil)
			come(l)
			for range 3 {
				l.clock = l.clock.Add(15 * time.Minute)
				inv, err = l.Round(t.Context(), before, nil, false)
				refused(t, what+", a round after a good read", inv, err, five, c.known > 0, c.count)
			}
			l.clock = l.clock.Add(25 * time.Hour)
			inv, err = l.Round(t.Context(), before, nil, false)
			refused(t, what+", a complete read after a good one", inv, err, five, c.known > 0, c.count)
			if d, err := l.Detail(t.Context(), "CVE-0"); d != nil || err == nil {
				t.Errorf("%s: details with a host without a name: %+v", what, d)
			}
			// They are gone again.
			for i := range c.count {
				r := l.record("009", i)
				l.x.Delete(r.Key(), false)
			}
			if got := l.round(t, before); got.Count() != 10 {
				t.Errorf("%s: %d findings after it", what, got.Count())
			}
		}
	}
}

// An index of Wazuh 5 can be there before its first finding.
func TestAnEmptyIndex(t *testing.T) {
	l := listen(t, 1, Pace{})
	inv, err := l.Round(t.Context(), nil, nil, false)
	if inv != nil || err == nil || !strings.Contains(err.Error(), "Wazuh has no findings at all.") {
		t.Error(err)
	}
	l.x.Become5()
	inv, err = l.Round(t.Context(), nil, nil, false)
	if empty, ok := errors.AsType[*Empty](err); inv != nil || !ok || empty.Had != 0 || l.form.release != 5 {
		t.Error("an empty index of Wazuh 5:", err)
	}
}

func TestProgramsAndAgentsOfNobody(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 2)
	l.x.SetProgram("001", "p", "1")
	if got := Asker(t.Context(), l.Wazuh)([]string{"001"}, []string{"p"}); len(got["001"]["p"]) != 1 {
		t.Fatal(got)
	}
	l.x.ProgramsOfNobody = 1
	// Not nil, which would mean that there are no lists, and no list for the host: then what is gone waits.
	if got := Asker(t.Context(), l.Wazuh)([]string{"001"}, []string{"p"}); got == nil || len(got) != 0 {
		t.Error("the programs count although some belong to nobody:", got)
	}
	if list := l.agents(t.Context()); len(list) != 1 {
		t.Fatal(list)
	}
	l.x.SetAgent(wazuhtest.Agent{ID: "", Name: "x", Status: "active"})
	if list := l.agents(t.Context()); list != nil {
		t.Error("an agent was left out, so it would look removed:", len(list))
	}
}

// As long as the complete read fails, no host loses findings through the rounds between, however long it takes.
func TestNothingLeavesWhileTheCompleteReadFails(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	l.host("002", 40)
	inv := l.round(t, nil)
	fails := true
	before := l.x.Before
	l.x.Before = func(kind string) int {
		before(kind)
		if fails && kind == "full" {
			return 500
		}
		return 0
	}
	rounds := func(days int) {
		for range days * 96 {
			l.clock = l.clock.Add(15 * time.Minute)
			if next, _ := l.Round(t.Context(), inv, nil, false); next != nil {
				inv = next
			}
		}
	}
	rounds(1) // until the complete read is due
	l.x.Wipe("001")
	for i := range 3 {
		r := l.record("002", i)
		l.x.Delete(r.Key(), false)
	}
	l.x.Write(l.record("002", 99), false)
	rounds(9)
	if inv.Count() != 46 {
		t.Errorf("%d findings, although only new ones may come", inv.Count())
	}
	fails = false
	rounds(4)
	if inv.Count() != 38 {
		t.Errorf("%d findings after the complete read works again", inv.Count())
	}
}

// The numbers can differ although every record has its agent: one is written while they are counted. That is no reason to
// stop. When nobody can tell, the round fails like any other, without the claim that something is wrong with Wazuh.
func TestNumbersThatDoNotAddUp(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	inv := l.round(t, nil)
	l.x.Uncounted = 3
	l.x.Write(l.record("001", 9), false)
	if inv = l.round(t, inv); inv.Count() != 6 || l.read("nobody") != 1 {
		t.Errorf("%d findings, asked %v", inv.Count(), l.kinds)
	}
	l.x.Before = func(kind string) int {
		if kind == "nobody" {
			return 503
		}
		return 0
	}
	l.clock = l.clock.Add(15 * time.Minute)
	next, err := l.Round(t.Context(), inv, nil, false)
	if _, refused := errors.AsType[*Unknown](err); next != nil || !errors.Is(err, ErrBusy) || refused {
		t.Error("the second question failed:", err)
	}
	// One that is gone before it can be looked at.
	if err := l.ofNobody(t.Context(), l.form, l.Index, errNobody); err == nil {
		t.Error("a record without an agent was seen and forgotten")
	}
	l.x.Before = nil
	if err := l.ofNobody(t.Context(), l.form, l.Index, errNobody); !errors.Is(err, errNobody) {
		t.Error(err)
	}
}

// A part of the index can be away: its shard failed, or it is on no node, and then it counts neither as failed nor as
// answered. The answer has status 200 and only its first page tells. Every kind of search has to see that: a host whose
// records are in that part would look repaired, and a program would look removed.
func TestAPartOfTheIndexIsAway(t *testing.T) {
	for what, away := range map[string][2]int{"failed": {1, 0}, "on no node": {0, 1}} {
		for _, kind := range []string{"look", "nobody", "full", "new", "hosts", "agents", "programs", "count", "detail", "host"} {
			t.Run(kind+" "+what, func(t *testing.T) {
				l := listen(t, 2, Pace{})
				l.host("001", 5)
				l.host("002", 5)
				l.x.SetProgram("001", "p", "1")
				l.x.SetProgram("002", "p", "1")
				inv := l.round(t, l.round(t, nil))
				l.x.Absent = func(asked string) (int, int) {
					if asked == kind {
						return away[0], away[1]
					}
					return 0, 0
				}
				var err error
				switch kind {
				case "nobody":
					l.x.Uncounted = 1
					_, err = l.look(t.Context())
				case "look":
					_, err = l.look(t.Context())
				case "full":
					_, err = l.Read(t.Context(), inv)
				case "new", "hosts":
					r := l.reader(nil, inv)
					query := object{"range": object{"_seq_no": object{"gt": -1, "lte": 1 << 40}}}
					if kind == "hosts" {
						query = object{"terms": object{"agent.id": []string{"001"}}}
					}
					err = r.all(t.Context(), "", query, true, func(context.Context, time.Duration) error { return nil })
				case "agents":
					if list := l.agents(t.Context()); list != nil {
						t.Error("a part of the list of agents was used:", len(list))
					}
					return
				case "programs":
					var got map[string]map[string][]string
					if got, err = l.Installed(t.Context(), []string{"001"}, []string{"p"}); len(got) > 0 {
						t.Error("a part of the list of programs was used")
					}
				case "count":
					_, err = l.count(t.Context())
				case "detail":
					_, err = l.Detail(t.Context(), "CVE-1")
				case "host":
					_, err = l.PackagesOf(t.Context(), "001@h001")
				}
				if err == nil || !strings.Contains(err.Error(), "partial index result") {
					t.Error("not noticed:", err)
				}
			})
		}
	}
}
