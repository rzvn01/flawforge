package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// everything is what the lists, the files and the plan say.
func everything(t *testing.T, w *World) (out map[string]string) {
	t.Helper()
	out = map[string]string{}
	u := &User{Groups: []string{"red"}}
	keep := func(what string, x any, err error) {
		text, bad := json.Marshal(x)
		if bad != nil {
			t.Error(bad)
		}
		out[what] = fmt.Sprint(string(text), err)
	}
	keep("overview", w.Figures(u), nil)
	for _, text := range []string{"", "fix=yes", "sort=pkg", "q=a", "kind=packages", "kind=packages&asset=host", "kind=packages&asset=image", "kind=packages&source=Wazuh", "kind=packages&source=Trivy&asset=host", "kind=assets"} {
		q, _ := url.ParseQuery(text)
		list, err := w.List(q, u, true)
		keep("list "+text, list, err)
		table, err := w.Table(q, u)
		keep("file "+text, table, err)
	}
	for _, text := range []string{"", "take=50", "asset=host&take=50", "asset=image", "first=critical", "team=none"} {
		q, _ := url.ParseQuery(text)
		plan, err := w.Plan(q)
		keep("plan "+text, plan, err)
		table, err := w.PlanTable(q)
		keep("plan file "+text, table, err)
		if err == nil && len(plan.Steps) > 0 {
			q.Set("update", plan.Steps[len(plan.Steps)-1].Key)
			table, err = w.PlanTable(q)
			keep("one update "+text, table, err)
		}
	}
	return out
}

// What a world takes over from the one before never shows: after decisions, other settings and another day it says the same
// as one that works out everything itself. Requests of both can be running at the same time.
func TestAWorldAfterAnother(t *testing.T) {
	compared, taken := 0, 0
	for seed := range uint64(16) {
		f, chance := newPatchFleet(seed)
		if seed%2 == 1 {
			f.addReports()
		}
		f.judge()
		make := func() *World {
			return NewWorld(f.inv, slices.Clone(f.events), &f.settings, f.exploited, chance, 7, 7, func() time.Time { return f.now })
		}
		before := make()
		before.Warm()
		for range 4 {
			for range 3 {
				f.act()
			}
			f.now = f.now.Add(30 * time.Hour)
			f.judge()
			w, fresh := make(), make()
			w.After(before)
			if w.repairs != before.repairs {
				if w.Inv == before.Inv {
					t.Fatal("nothing was taken over")
				}
			} else {
				taken++
			}
			var got, old map[string]string
			var both sync.WaitGroup
			both.Go(func() { got = everything(t, w) })
			both.Go(func() { old = everything(t, before) })
			both.Wait()
			want := everything(t, fresh)
			for what, text := range want {
				if compared++; got[what] != text {
					t.Fatalf("seed %d, %s:\n%.600s\ninstead of\n%.600s", seed, what, got[what], text)
				}
			}
			if len(old) != len(got) && len(old) == 0 {
				t.Error("the world before answers no more")
			}
			before = w
		}
	}
	if compared < 1500 || taken < 10 {
		t.Errorf("only %d answers were compared, %d worlds took something over", compared, taken)
	}
	// Another inventory takes nothing, also when it says the same.
	f, _ := newPatchFleet(1)
	f.judge()
	inv, err := triage.Encode(f.inv.Base())
	if err != nil {
		t.Fatal(err)
	}
	a, err := triage.Decode(inv)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := triage.Decode(inv)
	x, y := NewWorld(a, nil, &f.settings, nil, nil, 7, 7, time.Now), NewWorld(b, nil, &f.settings, nil, nil, 7, 7, time.Now)
	if y.After(x); y.repairs == x.repairs {
		t.Error("what lasts belongs to another inventory")
	}
}
