package triage

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// promise is a second and deliberately simple reading of what Judge promises, written by somebody who did not write Judge.
// Versions are "1.N" here, and "1.N-1" for packages of a system, which are there once. Doubt is what it takes for granted when it says fixed.
func promise(m *Missing, e *Evidence) (fixed bool, doubt string) {
	if e == nil || e.At.Before(m.Gone) || e.Thing != Yes || e.Ignored || e.Build == Yes || e.Newer == No {
		return false, "never"
	}
	num := func(v string) int {
		n, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(v, "1."), "-1"))
		return n
	}
	// A limit of the release before says nothing, not even that a lower version has the flaw.
	below := func(p Flawed, v string) bool {
		return p.Fixed != "" && num(v) < num(p.Fixed) && !(e.Release == No && strings.HasSuffix(p.Version, "-1"))
	}
	covers := e.Packages != nil && e.Packages.Worth == report.Complete && len(m.Kinds) > 0
	for _, k := range m.Kinds {
		covers = covers && slices.Contains(e.Packages.Kinds, k)
	}
	all, still, unknown := len(m.Packages) > 0 && !m.More, false, false
	for _, p := range m.Packages {
		var now, there []string
		if e.Packages != nil {
			there = e.Packages.Versions[p.Name]
		}
		for _, v := range there { // without those that are only its neighbours
			if !slices.Contains(p.Beside, v) {
				now = append(now, v)
			}
		}
		if e.Packages != nil && !covers && len(p.Beside) > 0 {
			now = nil // the one that is named can be a neighbour with an update
			for _, v := range there {
				if v == p.Version {
					now = []string{v}
				}
			}
			if now == nil && slices.ContainsFunc(there, func(v string) bool { return !slices.Contains(p.Beside, v) && below(p, v) }) {
				all, still = false, true
				continue
			}
		}
		switch {
		case len(now) > 0:
			for _, v := range now {
				if v == p.Version || below(p, v) {
					all, still = false, true
				} else if p.Fixed == "" || e.Release != Yes && strings.HasSuffix(p.Version, "-1") { // it can be from another release of the system
					all, unknown = false, true
				}
			}
			if !covers {
				if doubt = "a list without all, but the package is there once"; !strings.HasSuffix(p.Version, "-1") || len(now) > 1 {
					all = false
				}
			}
		case !covers || e.Asked != nil && !e.Asked[p.Name]:
			all = false
		}
	}
	if all {
		return true, doubt
	}
	return !still && !unknown && e.Network && e.Looked && e.Thing == Yes && e.Check == Yes, ""
}

// Two readings of one promise have to agree, whatever the evidence is.
func TestJudgeKeepsItsPromise(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 1))
	some := func(p float64) bool { return r.Float64() < p }
	day := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	doubts, fixes, bad := map[string]int{}, 0, 0
	for range 200_000 {
		end := []string{"", "-1"}[r.IntN(2)]
		m := &Missing{More: some(.05), Gone: day}
		for _, n := range []string{"a", "b", "c"}[:r.IntN(4)] {
			p := Flawed{Name: n, Version: fmt.Sprint("1.", r.IntN(6), end)}
			if some(.7) {
				p.Fixed = fmt.Sprint("1.", 3+r.IntN(5), end)
			}
			for some(.2) {
				if v := fmt.Sprint("1.", r.IntN(9), end); v != p.Version {
					p.Beside = append(p.Beside, v)
				}
			}
			m.Packages = append(m.Packages, p)
		}
		if some(.8) {
			m.Kinds = []string{"deb", "npm"}[:1+r.IntN(2)]
		}
		e := &Evidence{At: day.Add(time.Duration(r.IntN(5)-1) * time.Hour), Release: Sameness(r.IntN(3)), Thing: Sameness(r.IntN(3)), Build: Sameness(r.IntN(3)), Newer: Sameness(r.IntN(3)), Check: Sameness(r.IntN(3)), Looked: some(.5), Network: some(.3), Ignored: some(.05)}
		if some(.9) {
			e.Packages = &report.Packages{Worth: []report.Worth{report.Complete, report.Affected, report.Unknown}[r.IntN(3)], Kinds: []string{"deb", "npm"}[:r.IntN(3)]}
			for _, n := range []string{"a", "b", "c"} {
				for range r.IntN(3) {
					e.Packages.Add(n, fmt.Sprint("1.", r.IntN(9), end))
				}
			}
		}
		if some(.1) {
			e.Asked = map[string]bool{"a": some(.5), "b": some(.5)}
		}
		got := Judge(m, e)
		want, doubt := promise(m, e)
		if (got.Word == FateFixed) != want {
			if bad++; bad < 6 {
				t.Errorf("Judge %d %q, promise %v: %+v %+v %+v", got.Word, got.Why, want, m, e, e.Packages)
			}
		}
		if want {
			fixes++
			doubts[doubt]++
		}
		// What leaves without a repair needs its reason, and somebody who looked or left it out.
		if got.Word == FateNewVersion && (!e.Looked || e.Thing == No || got.Why == "") || got.Word == FateUnreported && !e.Ignored {
			t.Fatalf("leaves without a reason: %+v %+v", m, e)
		}
	}
	if fixes < 1000 {
		t.Error("hardly ever fixed:", fixes)
	}
	t.Logf("%d fixed, %d differences, by what they assume: %v", fixes, bad, doubts)
}

// The version is the same as ever. Another host shows that the limit works, and the limit has an epoch.
func TestNothingChanged(t *testing.T) {
	v, l := askOne("Red Hat Enterprise Linux 9.7", []Program{{Name: "tool", Condition: "Package less than 1:2.0-3.el9", Versions: "1.0-1.el9\n5.0-1.el9"}}, map[string][]string{"tool": {"5.0-1.el9"}})
	if v == Gone {
		t.Errorf("WRONG FIXED: tool 5.0-1.el9 had the finding and is still 5.0-1.el9: %s", l.Proof)
	} else {
		t.Log(v, l)
	}
}
