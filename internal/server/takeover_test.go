package server

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Two replicas, decisions at the same moment, reads and reports that come in between. Whatever a replica takes over, it
// says what a world says that works out everything itself.
func TestTakeoverWhileOthersWork(t *testing.T) {
	found := func(n int) map[string][]string {
		out := map[string][]string{}
		for h := range 6 {
			for c := range 12 {
				if (h*7+c*3+n)%4 > 0 {
					name := fmt.Sprintf("web%d", h)
					out[name] = append(out[name], fmt.Sprintf("CVE-2026-%04d", c))
				}
			}
		}
		return out
	}
	x := newIndexer(t, found(0))
	c := liveSettings(t, x, map[string]string{"FIX_CONFIRM_HOURS": "0", "DECISION_APPROVAL": "off"})
	file := filepath.Join(t.TempDir(), "two.db")
	a, b := onFile(t, c, file, "a"), onFile(t, c, file, "b")
	readNow(t, a, "0")
	readNow(t, b, "0")
	taken, compared := 0, 0
	check := func(when string, s *Server) {
		t.Helper()
		ok(t, s.db.Sync(t.Context()))
		now := s.fresh()
		settings, _ := s.settings()
		alone := app.NewWorld(now.Inv, s.db.Events(), settings, now.Exploited, now.Chance, c.FixVerifyDays, c.StaleDays, time.Now)
		alone.ReportDays = c.ReportDays
		for _, q := range []string{"kind=packages", "kind=packages&source=trivy", "kind=packages&asset=image", "", "state=open", "group=web"} {
			values, _ := url.ParseQuery(q)
			say := func(w *app.World) string {
				list, err := w.List(values, &app.User{}, true)
				plan, bad := w.Plan(url.Values{"take": {"50"}, "group": values["group"]})
				table, wrong := w.PlanTable(url.Values{"take": {"50"}, "asset": values["asset"]})
				text, _ := json.Marshal([]any{list, plan, table, w.Figures(&app.User{})})
				return fmt.Sprint(string(text), err, bad, wrong)
			}
			if compared++; say(now.World) != say(alone) {
				t.Errorf("%s, %q:\n%.500s\ninstead of\n%.500s", when, q, say(now.World), say(alone))
			}
		}
	}
	me := &person{t: t}
	var mu sync.Mutex
	decide := func(s *Server, k int, state string) { // another decision can come first, then it is asked again
		who := &person{t: t}
		last := ""
		for range 12 {
			in := object{"cve": fmt.Sprintf("CVE-2026-%04d", k%12), "scope": "all", "value": "*", "severity": "all", "state": state, "owner": "g-ot"}
			data, _ := json.Marshal(in)
			w := who.send(s, "POST", v1+"/decisions/preview", "application/json", data)
			var got map[string]any
			json.Unmarshal(w.Body.Bytes(), &got)
			in["fingerprint"] = got["fingerprint"]
			data, _ = json.Marshal(in)
			if w = who.send(s, "POST", v1+"/decisions", "application/json", data); w.Code == 201 {
				mu.Lock()
				taken++
				mu.Unlock()
				return
			}
			last = w.Body.String()
			time.Sleep(25 * time.Millisecond)
		}
		t.Error("no decision went through: ", last)
	}
	forgive := func() {
		for _, s := range []*Server{a, b} {
			s.limits.mu.Lock()
			s.limits.from = nil
			s.limits.mu.Unlock()
		}
	}
	for round := range 8 {
		forgive()
		x.set(found(round+1), nil)
		var all sync.WaitGroup
		all.Go(func() { decide(a, round, "not-affected") })
		all.Go(func() { decide(a, round, "remediation-required") })
		all.Go(func() { decide(a, round+3, "false-positive") })
		all.Go(func() { // whoever looks meanwhile
			for range 20 {
				me := &person{t: t}
				me.send(a, "GET", v1+"/packages", "", nil)
				me.send(a, "GET", v1+"/plan", "", nil)
			}
		})
		readNow(t, a, fmt.Sprint(round+1))
		all.Wait()
		ok(t, b.db.Sync(t.Context()))
		decide(b, round+5, "duplicate") // the other replica, on the inventory that it still has
		check(fmt.Sprint("round ", round, ", the one that reads"), a)
		check(fmt.Sprint("round ", round, ", the other"), b)
		if round%3 == 1 {
			hand(t, a, "trivy", "image", fmt.Sprint("shop:", round), finding("CVE-2026-0001", "High", "1", "2"), finding(fmt.Sprintf("CVE-2026-01%02d", round), "Critical", "1", "2"))
			check("after a report", a)
			hand(t, a, "trivy", "host", "web1", finding("CVE-2026-0002", "Critical", "1", "9"))
			check("after a report about a known host", a)
		}
		readNow(t, b, fmt.Sprint(round+1))
		check("the other has read", b)
	}
	forgive()
	before := a.fresh()
	me.decide(a, "CVE-2026-0005", "Duplicate")
	if a.fresh() == before || a.fresh().Inv != before.Inv {
		t.Error("the case is gone: a decision keeps the inventory")
	}
	check("at the end", a)
	t.Log(compared, "comparisons,", taken, "decisions")
}

// What the first pages need takes seconds on a large site. Meanwhile nobody waits, and nothing that is saved gets lost.
func TestNobodyWaitsForANewInventory(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-2"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"DECISION_APPROVAL": "off"}), ":memory:", "a")
	readNow(t, s, "0")
	me := &person{t: t}
	for _, c := range []struct {
		what string
		do   func()
	}{
		{"nothing", func() {}},
		{"a decision", func() { me.decide(s, "CVE-1", "Duplicate") }},
		{"a list of exploited CVEs", func() {
			s.useFeeds([]*feeds.Part{{Kind: "kev", Date: today(), At: store.Stamp(time.Now()), Exploited: map[string]app.Exploit{"CVE-2": {Added: "2026-01-01"}}}})
		}},
		{"the configuration checks", func() { s.useChecks(&scan.Assessment{}) }},
		{"a report", func() { hand(t, s, "trivy", "image", "shop:1", finding("CVE-3", "High", "1", "2")) }},
	} {
		before := s.fresh()
		data, err := triage.Encode(before.Inv.Base())
		ok(t, err)
		inv, err := triage.Decode(data)
		ok(t, err)
		next := s.prepare(&store.Snapshot{Inventory: inv, Version: c.what})
		if !s.mu.TryLock() {
			t.Fatal("whoever asks for a page now has to wait")
		}
		s.mu.Unlock()
		c.do()
		if now := s.fresh(); now.version == c.what || c.what == "a decision" && now.Inv != before.Inv {
			t.Errorf("%s: the state before is not shown", c.what)
		}
		got, err := s.switchTo(t.Context(), next)
		ok(t, err)
		if got.version != c.what || s.fresh() != got {
			t.Errorf("%s: something is missing in the new state, or it is not in force", c.what)
		}
		settings, _ := s.settings()
		s.mu.Lock()
		alone := app.NewWorld(got.Inv, s.db.Events(), settings, s.feeds.Exploited, s.feeds.Chance, s.cfg.FixVerifyDays, s.cfg.StaleDays, time.Now)
		if got.feeds != s.feeds || got.assessed != s.assessed {
			t.Errorf("%s: older lists are in force", c.what)
		}
		s.mu.Unlock()
		say := func(w *app.World) string {
			list, _ := w.List(url.Values{}, &app.User{}, true)
			packages, _ := w.List(url.Values{"kind": {"packages"}}, &app.User{}, true)
			text, _ := json.Marshal([]any{list, packages, w.Figures(&app.User{})})
			return string(text)
		}
		if a, b := say(got.World), say(alone); a != b {
			t.Errorf("%s:\n%.600s\ninstead of\n%.600s", c.what, a, b)
		}
	}
}

// Whoever comes first does not wait: what the first page needs is there before an inventory is in use.
func TestANewInventoryIsWarm(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, nil), ":memory:", "a")
	readNow(t, s, "0")
	me := &person{t: t}
	for _, c := range []struct {
		path string
		want bool
	}{{"", true}, {"/hosts", true}, {"", true}} {
		if c.path != "" {
			me.send(s, "GET", v1+c.path, "", nil)
		}
		packed, err := triage.Encode(s.fresh().Inv.Base())
		ok(t, err)
		inv, err := triage.Decode(packed)
		ok(t, err)
		next := s.prepare(&store.Snapshot{Inventory: inv, Version: "next"})
		warm := false // the packages of the first page leave this
		(*sync.Map)(reflect.ValueOf(next.World).Elem().FieldByName("repairs").UnsafePointer()).Range(func(any, any) bool { warm = true; return false })
		if warm != c.want {
			t.Errorf("after %q: warm is %v", c.path, warm)
		}
	}
}
