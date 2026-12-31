package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// upgraded is a server that reads an indexer whose records change their shape.
type upgraded struct {
	*testing.T
	*Server
	x      *wazuhtest.Server
	n      int
	record func(agent string, cve int) wazuhtest.Record
}

func newUpgraded(t *testing.T) *upgraded {
	time.Sleep(26 * 365 * 24 * time.Hour)
	c, problems := config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
		"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	u := &upgraded{T: t, x: wazuhtest.New(1), record: func(agent string, cve int) wazuhtest.Record {
		return wazuhtest.Record{Agent: agent, Name: "pc-" + agent, OS: "Ubuntu 22.04", Package: "p", CVE: fmt.Sprint("CVE-2026-", cve), Severity: "High", Score: 7, Detected: time.Now().AddDate(0, 0, -30)}
	}}
	var err error
	if u.Server, err = prepare(c); err != nil {
		t.Fatal(err)
	}
	u.db, err = store.OpenSQLite(t.Context(), ":memory:")
	ok(t, err)
	u.auth = auth.Demo(accounts{u.db}, true)
	u.scanner, err = scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: scan.Pace{Full: 24 * time.Hour, Confirm: 24 * time.Hour}}, scan.Tools{Client: &http.Client{Transport: u.x}})
	ok(t, err)
	for a := range 10 {
		id := fmt.Sprintf("%03d", a+1)
		u.x.SetAgent(wazuhtest.Agent{ID: id, Name: "pc-" + id, OS: "Ubuntu 22.04", Status: "active"})
		for i := range 5 {
			u.x.Write(u.record(id, i), false)
		}
	}
	return u
}

// round is a turn of the loop.
func (u *upgraded) round() error {
	time.Sleep(15 * time.Minute)
	var before *triage.Inventory
	if u.inventory != nil {
		before = u.inventory.Inventory.Base()
	}
	next, err := u.scan(u.Context(), before)
	u.reading.Store(false)
	u.letGo()
	if next != nil {
		u.n++
		ok(u.T, u.take(u.Context(), &store.Snapshot{Inventory: next, Version: fmt.Sprint(u.n)}, time.Now()))
	}
	return err
}

func (u *upgraded) fixed() (n int) {
	all, err := u.db.RecentChanges(u.Context(), "2000-01-01", 10000)
	ok(u.T, err)
	for _, c := range all {
		if c.Kind != store.Reopened {
			n++
		}
	}
	return n
}

// The records of a known host change to the shape of Wazuh 5 while all others stay, and nobody can read which programs
// are installed. For ten days, nothing may leave and nothing may count as fixed. The shape is assumed, see wazuhtest.
func TestAHostWhoseRecordsChange(t *testing.T) {
	for _, place := range []string{wazuhtest.Release5, wazuhtest.Nowhere} {
		t.Run(place, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				u := newUpgraded(t)
				defer u.db.Close()
				ok(t, u.round())
				ok(t, u.round())
				u.x.Wipe("001")
				for i := range 5 {
					r := u.record("001", i)
					r.Place = place
					u.x.Write(r, false)
				}
				for n := range 10 * 96 {
					_ = u.round()
					if now := u.now.Load().Inv; now.Count() != 50 || u.fixed() != 0 {
						t.Fatalf("after %d hours: %d findings, %d fixed", n/4+1, now.Count(), u.fixed())
					}
				}
			})
		})
	}
}

// Decisions pause at once, on every replica, and everybody is told why. Once Wazuh can be read, all goes on.
func TestWazuhThatNobodyCanRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		ok(t, u.round())
		other, err := prepare(u.cfg)
		ok(t, err)
		other.db, other.scanner, other.auth = u.db, u.scanner, u.auth
		ok(t, other.take(t.Context(), &store.Snapshot{Inventory: u.inventory.Inventory.Base(), Version: "1"}, time.Now()))
		both := func(what string, look func(s *Server, me *person)) {
			t.Helper()
			for _, s := range []*Server{u.Server, other} {
				ok(t, s.syncRefused(t.Context())) // as every turn does
				s.checkAge()
				look(s, &person{t: t})
			}
		}
		decision := object{"cve": "CVE-2026-1", "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "none", "reason": "x"}
		r := u.record("011", 1)
		r.Place = wazuhtest.Release5
		u.x.Write(r, false)
		err = u.round()
		if err == nil {
			t.Fatal("it was read")
		}
		u.wentWrong(t.Context(), err)
		const why = "Records of Wazuh 4 and of Wazuh 5 are in the same index, so it is not known which of them are of today."
		both("refused", func(s *Server, me *person) {
			sum := me.v1(s, "GET /summary", nil, 200)
			equal(t, "summary", []any{sum["stale"], sum["problem"]}, "[true "+why+"]")
			row := me.v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			if text := fmt.Sprint(row["problem"]); row["state"] != "problem" || text != why+` Records like that: 1, for example "011 p CVE-2026-1" in states-1 about CVE-2026-1.` {
				t.Error(row["state"], text)
			}
			if text := fmt.Sprint(me.v1(s, "POST /decisions/preview", decision, 409)); text == "" {
				t.Error("no reason")
			}
			equal(t, "findings", s.fresh().Inv.Count(), 50)
		})
		u.x.Delete(r.Key(), false)
		ok(t, u.round())
		both("read again", func(s *Server, me *person) {
			sum := me.v1(s, "GET /summary", nil, 200)
			equal(t, "summary", []any{sum["stale"], sum["problem"]}, "[false <nil>]")
		})
	})
}

func TestTwoReplicasRefuse(t *testing.T) {
	address := schema(t)
	x := wazuhtest.New(1)
	x.SetAgent(wazuhtest.Agent{ID: "001", Name: "web", OS: "Ubuntu 22.04", Status: "active"})
	r := wazuhtest.Record{Agent: "001", Name: "web", OS: "Ubuntu 22.04", Package: "openssl", CVE: "CVE-1", Severity: "High", Score: 7.5, Detected: time.Now().AddDate(0, 0, -40)}
	x.Write(r, false)
	web := httptest.NewTLSServer(x)
	t.Cleanup(web.Close)
	c := liveSettings(t, &indexer{Server: web}, map[string]string{"DATABASE_URL": address, "LISTEN_MINUTES": "15", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
	c.Listen = 200 * time.Millisecond
	var on []*Server
	for range 2 {
		s, err := New(t.Context(), c)
		ok(t, err)
		s.poll = 50 * time.Millisecond
		s.Start()
		defer s.Close()
		on = append(on, s)
	}
	for _, s := range on {
		eventually(t, "the first read", func() bool { return s.now.Load() != nil && !s.missing() })
	}
	r.CVE, r.Place = "CVE-2", wazuhtest.Release5
	x.Write(r, false)
	for _, s := range on {
		eventually(t, "both refuse", func() bool { return s.stale.Load() && s.refused.Load() != nil })
		equal(t, "findings", s.now.Load().Inv.Count(), 1)
	}
}

// Without lists of programs the page of the scanners says what to do. It says nothing right after the start.
func TestNoListsOfPrograms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.cfg.Listen = 15 * time.Minute
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		told := func() any {
			row := (&person{t: t}).v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			return row["noLists"]
		}
		ok(t, u.round())
		equal(t, "right after the start", told(), nil)
		for range 12 {
			ok(t, u.round())
		}
		equal(t, "later", told(), true)
		u.x.SetProgram("001", "p", "1")
		for range 5 {
			ok(t, u.round())
		}
		equal(t, "with lists", told(), nil)
	})
}

// Wazuh has no findings at all any more, and nothing shows a repair. Everything stays, decisions pause, and the page says
// why. With the findings back, or a proof for all of them, it goes on.
func TestWazuhIsEmpty(t *testing.T) {
	for _, proven := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			u := newUpgraded(t)
			defer u.db.Close()
			admin := &person{t: t}
			for a := range 10 {
				u.x.SetProgram(fmt.Sprintf("%03d", a+1), "p", "1")
			}
			for range 4 * 26 { // the lists of programs have to be known for a day
				ok(t, u.round())
			}
			for a := range 10 {
				u.x.Wipe(fmt.Sprintf("%03d", a+1))
			}
			for range 3 {
				err := u.round()
				if err == nil {
					t.Fatal("an empty index was taken over")
				}
				u.wentWrong(t.Context(), err)
			}
			sum := admin.v1(u.Server, "GET /summary", nil, 200)
			equal(t, "summary", []any{sum["stale"], sum["problem"]}, "[true Wazuh has no findings at all any more, and nothing shows that they were repaired.]")
			row := admin.v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			equal(t, "row", []any{row["state"], row["problem"]}, "[problem Wazuh has no findings at all any more. Of the last 50, the installed programs do not show that 50 were repaired, so all of them stay.]")
			decision := object{"cve": "CVE-2026-1", "scope": "all", "value": "*", "severity": "all", "state": "duplicate", "owner": "none", "reason": "x"}
			admin.v1(u.Server, "POST /decisions/preview", decision, 409)
			equal(t, "findings", []any{u.fresh().Inv.Count(), u.fixed()}, "[50 0]")
			for a := range 10 {
				id := fmt.Sprintf("%03d", a+1)
				if proven {
					u.x.SetProgram(id, "p", "")
					u.x.SetProgram(id, "other", "1")
					continue
				}
				for i := range 5 {
					u.x.Write(u.record(id, i), false)
				}
			}
			ok(t, u.round())
			u.checkAge()
			sum = admin.v1(u.Server, "GET /summary", nil, 200)
			equal(t, "it goes on", []any{sum["stale"], sum["problem"]}, "[false <nil>]")
		})
	}
}

// Everything is removed on the first day, when no list of programs proves anything yet. An empty Wazuh is not believed
// then. That ends by itself when the lists have been known for a day.
func TestWazuhIsEmptyOnTheFirstDay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		for a := range 10 {
			id := fmt.Sprintf("%03d", a+1)
			u.x.SetProgram(id, "p", "1")
			for i := range 20 {
				u.x.SetProgram(id, fmt.Sprintf("other-%02d", i), "1")
			}
		}
		for range 4 {
			ok(t, u.round())
		}
		for a := range 10 {
			id := fmt.Sprintf("%03d", a+1)
			u.x.Wipe(id)
			u.x.SetProgram(id, "p", "") // an update that is seen would count at once
		}
		failed := 0
		for ; failed < 4*24*8 && u.round() != nil; failed++ {
			if u.fresh().Inv.Count() != 50 || u.fixed() != 0 {
				t.Fatal("something is gone while nobody can tell")
			}
		}
		if hours := failed / 4; hours < 20 || hours > 25 {
			t.Errorf("believed after %d hours", hours)
		}
		// A host that loses everything at once is held for two days, and then a fix has to be confirmed.
		for range 4 * 24 * 4 {
			ok(t, u.round())
		}
		// Wazuh is believed, and that a program is only missing proves no repair: a person closes these.
		equal(t, "four days later", []int{u.fresh().Inv.Count(), u.fixed()}, "[50 0]")
		equal(t, "for a person", (&person{t: t}).v1(u.Server, "GET /summary", nil, 200)["unlisted"], 50)
	})
}

// The status of the agents can be unreadable for days while the findings are read. The row of Wazuh says so to administrators.
func TestTheRowOfWazuhSaysThatTheStatusOfTheAgentsIsOld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		told := func(want string) {
			t.Helper()
			x := (&person{t: t}).v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			if note, _ := x["note"].(string); x["state"] != "ok" || !strings.Contains(note, want) || want == "" && note != "" {
				t.Errorf("state %v, note %q, expected %q", x["state"], note, want)
			}
		}
		ok(t, u.round())
		read := time.Unix(u.now.Load().Inv.AgentsListed(), 0).UTC().Format("2006-01-02 15:04")
		u.x.Before = func(kind string) int {
			if kind == "agents" {
				return http.StatusForbidden
			}
			return 0
		}
		for range 4 * 24 {
			ok(t, u.round())
		}
		told("")
		for range 4*24 + 4 {
			ok(t, u.round())
		}
		told("The status of the agents has not been read since " + read + " UTC")
		u.x.Before = nil
		for range 30 { // what the page shows is a few hours old when nothing changes
			ok(t, u.round())
		}
		told("")
	})
}

// The page Scanners says which Wazuh it is, also after an update, and that version 5 was tried only with a stand-in.
func TestWhichWazuhItIs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		row := func(want ...any) {
			t.Helper()
			x := (&person{t: t}).v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			equal(t, "row", []any{x["version"], x["note"], x["state"], x["findings"]}, want)
		}
		ok(t, u.round())
		row("Wazuh 4", nil, "ok", 50)
		u.x.Become5()
		if err := u.round(); err == nil {
			t.Fatal("an empty Wazuh 5 was taken over")
		} else {
			u.wentWrong(t.Context(), err)
		}
		row("Wazuh 4", nil, "problem", 50)
		for a := range 10 {
			for i := range 5 {
				u.x.Write(u.record(fmt.Sprintf("%03d", a+1), i), false)
			}
		}
		for range 8 {
			ok(t, u.round())
			ok(t, u.syncRefused(t.Context()))
		}
		u.checkAge()
		row("Wazuh 5, agents up to 5.0.0", only5, "ok", 50)
		// A later version of it that nobody knows.
		u.x.Without = []string{"vulnerability.scanner.condition"}
		err := u.round()
		if err == nil {
			t.Fatal("it was read")
		}
		u.wentWrong(t.Context(), err)
		x := (&person{t: t}).v1(u.Server, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
		if text := fmt.Sprint(x["problem"]); text != "This version of Wazuh is not supported yet. Its index wazuh-states-vulnerabilities has no field vulnerability.scanner.condition." || u.fresh().Inv.Count() != 50 || u.fixed() != 0 {
			t.Error(text)
		}
	})
}

// After the update, Wazuh 5 lists a program under another name or not at all, and reports nothing about it. For twenty days that
// must not look like a removal. A new kernel proves nothing either, because nobody says which one runs. An update does.
func TestWhatWazuh5DoesNotList(t *testing.T) {
	const kernel = "linux-image-6.1.0-28-amd64"
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		install := func(five bool) {
			for a := range 10 {
				id := fmt.Sprintf("%03d", a+1)
				for i := range 60 {
					u.x.SetProgram(id, fmt.Sprintf("base-%c%c", 'a'+i/20, 'a'+i%20), "1")
				}
				for i, name := range []string{"requests", kernel, "openssl", "curl"} {
					r := u.record(id, 10+i)
					r.Package, r.Condition = name, "Package less than 9"
					switch {
					case !five, name == "curl":
						u.x.SetProgram(id, name, "1")
						u.x.Write(r, false)
					case name == "requests":
						u.x.SetProgram(id, "python3-requests", "1")
					default:
						u.x.SetProgram(id, name, "9")
					}
				}
			}
		}
		for a := range 10 {
			u.x.Wipe(fmt.Sprintf("%03d", a+1))
		}
		install(false)
		for range 96 {
			ok(t, u.round())
		}
		u.x.Become5()
		install(true)
		for range 20 * 96 {
			_ = u.round()
		}
		waits, err := u.db.Pending(t.Context())
		ok(t, err)
		open, why := map[string]int{}, map[string]string{}
		all := u.inventory.Inventory.Base().Keep(waits)
		for i, c := range all.CVEs {
			open[c.ID] = int(all.First[i+1] - all.First[i])
		}
		for _, p := range waits {
			why[p.CVE] = p.Why
		}
		equal(t, "open", []any{open["CVE-2026-10"], open["CVE-2026-11"], open["CVE-2026-12"], open["CVE-2026-13"]}, []any{10, 10, 0, 10})
		equal(t, "why", []any{why["CVE-2026-10"], why["CVE-2026-11"]}, []any{triage.WhyWazuh5, triage.WhyKernelSeen})
		equal(t, "fixed", u.fixed(), 10)
	})
}
