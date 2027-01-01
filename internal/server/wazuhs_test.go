package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// duo has two Wazuh servers, x and y, on one FlawForge without PostgreSQL.
type duo struct {
	*testing.T
	*Server
	x, y   *wazuhtest.Server
	stored *store.Snapshot
	n      int
	clock  time.Duration // from one round to the next
}

func newDuo(t *testing.T, confirm time.Duration) *duo { return newDuoWith(t, confirm, nil) }

func newDuoWith(t *testing.T, confirm time.Duration, more map[string]string) *duo {
	env := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
		"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off"}
	maps.Copy(env, more)
	cfg, problems := config.Load(environment(env))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	cfg.FixConfirm = confirm
	s, err := prepare(cfg)
	ok(t, err)
	s.db, err = store.OpenSQLite(t.Context(), ":memory:")
	ok(t, err)
	d := &duo{T: t, Server: s, x: wazuhtest.New(1), y: wazuhtest.New(1), clock: 15 * time.Minute}
	pace := scan.Pace{Full: 24 * time.Hour, Confirm: confirm}
	first, err := scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: pace, Turn: s.turns.first}, scan.Tools{Client: &http.Client{Transport: d.x}})
	ok(t, err)
	first.Memory, s.scanner = &programMemory{s: s}, first
	s.links.all = []*link{d.link()}
	return d
}

// link is a new connection to y.
func (d *duo) link() *link {
	pace := scan.Pace{Full: 24 * time.Hour, Confirm: d.cfg.FixConfirm}
	second, err := scan.NewWazuh(scan.WazuhConfig{URL: "https://second.example", User: "u", Password: "p", Pace: pace, Server: secondKey, Turn: d.turns.others}, scan.Tools{Client: &http.Client{Transport: d.y}})
	ok(d.T, err)
	second.Memory = &programMemory{d.Server, secondKey}
	l := &link{ID: "second", Name: "Second", Kind: connect.KindOf(connect.WazuhID), config: &connect.Config{Every: 15 * time.Minute}, line: &connect.Line{}, wazuh: &further{Wazuh: second}}
	l.last.Store(&fetched{Good: time.Now()})
	return l
}

// keep stores an inventory and takes it back as another replica would get it.
func (d *duo) keep(before, next *triage.Inventory, began time.Time) {
	d.Helper()
	first, rows, err := apart(nil, next)
	ok(d.T, err)
	inv, err := triage.Decode(packedUp(first))
	ok(d.T, err)
	if len(rows) > 0 {
		inv, err = d.joinParts(inv, rows)
		ok(d.T, err)
	}
	if !maps.Equal(findings(inv), findings(next)) {
		d.Fatal("another replica gets other findings")
	}
	d.n++
	d.stored = &store.Snapshot{Inventory: inv, Version: fmt.Sprint(d.n)}
	ok(d.T, d.take(d.Context(), d.stored, began))
}

func (d *duo) before() *triage.Inventory {
	if d.inventory == nil {
		return nil
	}
	return d.inventory.Inventory.Base()
}

func (d *duo) readX() error {
	before := d.before()
	next, err := d.scan(d.Context(), before)
	d.reading.Store(false)
	if next != nil {
		d.keep(before, next, time.Now())
	}
	return err
}

func (d *duo) readY() error {
	before, l := d.before(), d.links.all[0]
	part := triage.Part{Key: secondKey, Link: l.ID, Name: l.Name}
	var was *triage.Inventory
	if old := before.Server(secondKey); old != nil {
		was, part.Twins = old.Inv, old.Twins
	}
	next, same, err := d.readPart(d.Context(), l, nil, part, was, before)
	f := &fetched{Good: l.last.Load().Good, Failures: l.last.Load().Failures + 1}
	if err == nil {
		f.Good, f.Failures = time.Now(), 0
	}
	l.last.Store(f)
	if next != nil {
		part.Inv = next
		part.CarryFrom(before)
		all, failed := d.putTogether(d.Context(), before, &handed{part: part, was: was, same: same})
		ok(d.T, failed)
		if all != nil {
			d.keep(before, all, time.Now())
		}
	}
	return err
}

// rounds has both servers read again and again.
func (d *duo) rounds(n int) {
	d.Helper()
	for range n {
		ok(d.T, d.readX())
		ok(d.T, d.readY())
		time.Sleep(d.clock)
	}
}

// open are the findings that people see, "CVE host", with the first day.
func (d *duo) open() map[string]int {
	d.Helper()
	waits, err := d.db.Pending(d.Context())
	ok(d.T, err)
	inv, out := d.before().Keep(waits), map[string]int{}
	for i, c := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			out[c.ID+" "+inv.Hosts[inv.On[p]].ID] = int(inv.Seen[p])
		}
	}
	return out
}

func (d *duo) fixes() (out []string) {
	d.Helper()
	rows, err := d.db.RecentChanges(d.Context(), "2000-01-01", 100000)
	ok(d.T, err)
	for _, r := range rows {
		if r.Kind != store.Reopened {
			out = append(out, r.CVE+" "+r.Host)
		}
	}
	slices.Sort(out)
	return out
}

func agentAt(id, name, ip string) wazuhtest.Agent {
	return wazuhtest.Agent{ID: id, Name: name, OS: "Ubuntu 22.04", Status: "active", IP: ip}
}

func flaw(id, name, cve, pkg string) wazuhtest.Record {
	return wazuhtest.Record{Agent: id, Name: name, OS: "Ubuntu 22.04", Package: pkg, CVE: cve, Severity: "High", Score: 7.5, Type: "deb", Detected: time.Now().AddDate(0, 0, -20)}
}

// fill gives a server some hosts of its own, so that one host is not all of it.
func fill(w *wazuhtest.Server, prefix string) {
	for n := 101; n < 106; n++ {
		id, name := fmt.Sprint(n), fmt.Sprint(prefix, n)
		w.SetAgent(agentAt(id, name, fmt.Sprintf("10.%d.0.%d", len(prefix), n)))
		w.SetProgram(id, "common", "1")
		w.Write(flaw(id, name, "CVE-2026-900", "common"), false)
		for i := range 30 {
			w.SetProgram(id, fmt.Sprintf("base-%d", i), "1")
		}
	}
}

func quietly(t *testing.T) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(before) })
}

// The hosts of the first server stay as they are when another one comes, is away and goes: their IDs, their findings with
// the first days, and what was decided. Agents of both have the same number.
func TestASecondServerLeavesTheFirstAlone(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		ok(t, d.readX())
		time.Sleep(d.clock)
		ok(t, d.readX())
		alone := d.open()
		equal(t, "findings of the first", len(alone), 5)
		if d.stored.Several() {
			t.Fatal("one server has parts")
		}
		same := func(when string) {
			t.Helper()
			now := d.open()
			for f, day := range alone {
				if got, there := now[f]; !there || got != day {
					t.Fatalf("%s: %s has the day %d, before %d", when, f, got, day)
				}
			}
			equal(t, when+": fixes", fmt.Sprint(d.fixes()), "[]")
		}
		d.rounds(5)
		same("with the second")
		equal(t, "findings of both", len(d.open()), 10)
		if n := d.stored.Host(secondKey + ".101@other-machine-101"); n < 0 {
			t.Fatal("a host of the second is missing")
		}
		// The second is away for days. Its hosts stay, and those of the first go on.
		d.y.Before = func(string) int { return http.StatusInternalServerError }
		d.x.Write(flaw("101", "pc-101", "CVE-2026-901", "common"), false)
		for range 3 * 24 * 4 {
			ok(t, d.readX())
			if d.readY() == nil {
				t.Fatal("a server that is away was read")
			}
			time.Sleep(d.clock)
		}
		same("the second is away")
		equal(t, "with a new one on the first", len(d.open()), 11)
		if why := d.servers()[secondKey]; why.Trouble == "" || !why.Paused {
			t.Errorf("nobody says that the second is away: %+v", why)
		}
		// And the other way round.
		d.y.Before, d.x.Before = nil, func(string) int { return http.StatusInternalServerError }
		d.y.Write(flaw("101", "other-machine-101", "CVE-2026-902", "common"), false)
		for range 8 {
			if d.readX() == nil {
				t.Fatal("a server that is away was read")
			}
			ok(t, d.readY())
			time.Sleep(d.clock)
		}
		same("the first is away")
		equal(t, "with a new one on the second", len(d.open()), 12)
		d.x.Before = nil
		// The second is removed. That is no fix, and nothing waits.
		before := d.before()
		next, err := d.putTogether(t.Context(), before, &handed{part: triage.Part{Key: secondKey}, gone: true})
		ok(t, err)
		d.keep(before, next, time.Now())
		same("the second is gone")
		equal(t, "without the second", len(d.open()), 6)
		if d.stored.Several() {
			t.Error("one server has parts")
		}
		waits, err := d.db.Pending(t.Context())
		ok(t, err)
		equal(t, "what waits", len(waits), 0)
	})
}

// What one server brings is no look at the hosts of another one: nothing is decided about them before their own is read.
func TestAReadJudgesItsOwnHosts(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		d.x.Write(flaw("101", "pc-101", "CVE-2026-901", "base-1"), false) // so that the host does not look empty
		d.rounds(8)
		d.x.SetProgram("101", "common", "9")
		d.x.Delete((&wazuhtest.Record{Agent: "101", Package: "common", CVE: "CVE-2026-900"}).Key(), false)
		for try := 0; ; try++ {
			ok(t, d.readX())
			waits, err := d.db.Pending(t.Context())
			ok(t, err)
			if len(waits) > 0 {
				break
			}
			if try > 50 {
				t.Fatal("nobody noticed that it is gone")
			}
			time.Sleep(d.clock)
		}
		for i := range 6 {
			d.y.Write(flaw("102", "other-machine-102", fmt.Sprintf("CVE-2026-95%d", i), "common"), false)
			time.Sleep(d.clock)
			ok(t, d.readY())
		}
		equal(t, "after reads of the other server", d.fixes(), []string(nil))
		time.Sleep(d.clock)
		ok(t, d.readX())
		equal(t, "after a read of its own", d.fixes(), []string{"CVE-2026-900 101@pc-101"})
	})
}

// A damaged row of the second server takes nothing away while somebody has it in memory, and is an error for everybody else.
func TestADamagedRowOfAServer(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		d.rounds(3)
		first, rows, err := apart(nil, d.before())
		ok(t, err)
		rows[0].Data = rows[0].Data[:len(rows[0].Data)/2]
		inv, err := d.joinParts(first, rows)
		ok(t, err)
		equal(t, "findings", inv.Count(), 10)
		fresh := newDuo(t, 0)
		defer fresh.db.Close()
		if _, err := fresh.joinParts(first, rows); err == nil || !strings.Contains(err.Error(), "Second") {
			t.Errorf("the hosts are missing without a word: %v", err)
		}
	})
}

// One machine has an agent at both servers. It is one host, each of its flaws counts once, and one of them is fixed only
// when no server reports it and both lists of programs show it.
func TestAMachineAtTwoServers(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 0)
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		d.x.SetAgent(agentAt("001", "Both", "10.0.0.5"))
		d.y.SetAgent(agentAt("007", "both", "10.0.0.5"))
		// The same name at both, but nobody can tell whether it is the same machine.
		d.x.SetAgent(agentAt("002", "kiosk", "10.0.0.6"))
		d.y.SetAgent(agentAt("002", "kiosk", "10.0.0.7"))
		for _, w := range []*wazuhtest.Server{d.x, d.y} {
			id, name := "001", "Both"
			if w == d.y {
				id, name = "007", "both"
			}
			for i := range 30 {
				w.SetProgram(id, fmt.Sprintf("base-%d", i), "1")
				w.SetProgram("002", fmt.Sprintf("base-%d", i), "1")
			}
			for _, p := range []string{"one", "two", "three"} {
				w.SetProgram(id, p, "1")
			}
			w.SetProgram("002", "one", "1")
			w.Write(flaw("002", "kiosk", "CVE-2026-1", "one"), false)
			w.Write(flaw(id, name, "CVE-2026-1", "one"), false)
			w.Write(flaw(id, name, "CVE-2026-2", "two"), false)
		}
		d.y.Write(flaw("007", "both", "CVE-2026-3", "three"), false) // only one of them knows
		of := func(cve string) (hosts []string) {
			for f := range d.open() {
				if c, host, _ := strings.Cut(f, " "); c == cve {
					hosts = append(hosts, host)
				}
			}
			slices.Sort(hosts)
			return hosts
		}
		second := func(own string) string { return secondKey + "." + own }
		d.rounds(6)
		kiosks := []string{"002@kiosk", second("002@kiosk")}
		slices.Sort(kiosks)
		want := append(slices.Clone(kiosks), "001@Both")
		slices.Sort(want)
		equal(t, "the first flaw", of("CVE-2026-1"), want)
		equal(t, "the second flaw", of("CVE-2026-2"), []string{"001@Both"})
		equal(t, "what only the second reports", of("CVE-2026-3"), []string{"001@Both"})
		equal(t, "agents", *d.stored.Agents, 5+5+1+2)

		// Another address does not make two of it.
		d.y.SetAgent(agentAt("007", "both", "10.9.9.9"))
		d.rounds(8)
		equal(t, "after a new address", of("CVE-2026-2"), []string{"001@Both"})

		// The first loses a finding. The second still has it.
		d.x.Delete((&wazuhtest.Record{Agent: "001", Package: "two", CVE: "CVE-2026-2"}).Key(), false)
		d.rounds(40)
		equal(t, "lost by one", of("CVE-2026-2"), []string{"001@Both"})
		// Both lose it, and the second is away. Its list shows the program at first, and then nobody can ask.
		d.y.Delete((&wazuhtest.Record{Agent: "007", Package: "two", CVE: "CVE-2026-2"}).Key(), false)
		d.rounds(40)
		equal(t, "lost by both, still installed", of("CVE-2026-2"), []string{"001@Both"})
		d.x.SetProgram("001", "two", "9") // only the list of the first is new
		d.rounds(40)
		equal(t, "updated in one list", of("CVE-2026-2"), []string{"001@Both"})
		equal(t, "nothing is fixed", d.fixes(), []string(nil))
		d.y.SetProgram("007", "two", "9")
		d.rounds(40)
		equal(t, "updated in both", of("CVE-2026-2"), []string(nil))
		equal(t, "fixed once", d.fixes(), []string{"CVE-2026-2 001@Both"})

		// The agent at the first server is removed: the machine goes on with that of the second, with everything that was open,
		// also what waits for a proof, and with its first days.
		d.x.Delete((&wazuhtest.Record{Agent: "001", Package: "one", CVE: "CVE-2026-1"}).Key(), false)
		d.y.Delete((&wazuhtest.Record{Agent: "007", Package: "one", CVE: "CVE-2026-1"}).Key(), false)
		d.rounds(40)
		before := d.open()
		d.x.SetAgent(wazuhtest.Agent{ID: "001"})
		d.x.Wipe("001")
		d.clock = 2 * time.Hour
		d.rounds(40)
		now := second("007@both")
		want = append(slices.Clone(kiosks), now)
		slices.Sort(want)
		equal(t, "waits with the other agent", of("CVE-2026-1"), want)
		equal(t, "goes on with the other agent", of("CVE-2026-3"), []string{now})
		for _, cve := range []string{"CVE-2026-1", "CVE-2026-3"} {
			if after := d.open(); after[cve+" "+now] != before[cve+" 001@Both"] {
				t.Errorf("%s: another first day: %d, before %d", cve, after[cve+" "+now], before[cve+" 001@Both"])
			}
		}
		equal(t, "nothing more is fixed", d.fixes(), []string{"CVE-2026-2 001@Both"})
		d.y.SetProgram("007", "one", "9")
		d.y.SetProgram("007", "three", "9")
		d.y.Delete((&wazuhtest.Record{Agent: "007", Package: "three", CVE: "CVE-2026-3"}).Key(), false)
		d.rounds(40)
		equal(t, "fixed there", d.fixes(), []string{"CVE-2026-1 " + now, "CVE-2026-2 001@Both", "CVE-2026-3 " + now})
	})
}

// What only one of two servers says about a machine of both is a part.
func TestThePackagesWhileOneServerIsAway(t *testing.T) {
	onDuo(t, func(t *testing.T, d *duo) {
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		twinAgent(d.x, "001", "pc", "one 1")
		twinAgent(d.y, "007", "pc", "one 1", "two 1")
		d.x.Write(flaw("001", "pc", "CVE-2026-1", "one"), false)
		d.y.Write(flaw("007", "pc", "CVE-2026-2", "two"), false)
		d.rounds(3)
		ask := func(when string, whole bool, cves ...string) {
			t.Helper()
			found, partial, err := d.packagesOf(t.Context(), d.fresh(), "001@pc")
			ok(t, err)
			equal(t, when, slices.Sorted(maps.Keys(found)), cves)
			equal(t, when+": a part", partial, !whole)
			_, err = d.askBehind(t.Context(), d.fresh(), "CVE-2026-1", "001@pc")
			equal(t, when+": behind one finding", err == nil, whole)
		}
		d.y.Before = func(string) int { return http.StatusInternalServerError }
		ask("one is away", false, "CVE-2026-1")
		d.y.Before = nil
		all := d.links.all
		d.links.all = nil
		ask("one is not read", false, "CVE-2026-1")
		d.links.all = all
		ask("both answer", true, "CVE-2026-1", "CVE-2026-2")
	})
}

// Two servers have an agent with the same name, address and system: mostly one machine, and in some histories two machines
// that look like one. Both have a random life. The servers lose, delay and hide things and are away, agents are disconnected
// with an old list, deleted, enrolled again and renamed, one server can have no lists, and the second one is removed from
// the settings and added again. As long as a flaw is there and was seen once, it is open and never counts as fixed.
func TestRandomMachinesAtTwoServers(t *testing.T) {
	quietly(t)
	defer debug.SetGCPercent(debug.SetGCPercent(400))
	t.Run("all", func(t *testing.T) {
		for seed := *firstSeed; seed < *firstSeed+*seeds/4+1; seed++ {
			t.Run(fmt.Sprint(seed), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) { playTwins(t, seed) })
			})
		}
	})
}

// twin is the agent at one of two servers.
type twin struct {
	w        *wazuhtest.Server
	key      string
	id, name string
	n        int               // how many agents there were
	lists    bool              // the server has lists of programs
	state    string            // empty when it is active, or "disconnected", or "gone"
	away     int               // rounds
	here     map[string]bool   // the flaws that the server shows
	truth    map[string]bool   // those that the machine has
	versions map[string]string // of its programs
	shown    map[string]bool   // of truth, those that FlawForge had from this server
	had      map[string]bool   // those that this server reported since they were repaired last
	given    map[string]bool   // of these, those that the other agent was reported with too when an agent of this one left
	by       map[string]string // of these, the agent that had it last
	records  map[string]wazuhtest.Record
}

func (s *twin) host() string { return triage.OnServer(s.key, s.id+"@"+s.name) }

func twinProgram(cve string) string {
	return "p-" + string(rune('a'+int(cve[len(cve)-2]-'0'))) + string(rune('a'+int(cve[len(cve)-1]-'0')))
}

func (s *twin) install(pkg, version string) {
	s.versions[pkg] = version
	if s.lists && s.state == "" {
		s.w.SetProgram(s.id, pkg, version)
	}
}

func (s *twin) show(cve string) {
	r := flaw(s.id, s.name, cve, twinProgram(cve))
	s.here[cve], s.records[cve] = true, r
	s.w.Write(r, false)
}

func (s *twin) hide(cve string) {
	if r, ok := s.records[cve]; ok {
		s.w.Delete(r.Key(), false)
	}
	delete(s.here, cve)
	delete(s.records, cve)
}

// enroll adds the agent, or sets how it is, and writes everything that it says now.
func (s *twin) enroll(ip string, some func() bool) {
	s.state = ""
	s.w.SetAgent(agentAt(s.id, s.name, ip))
	if s.lists {
		for i := range 40 {
			s.w.SetProgram(s.id, fmt.Sprintf("base-%d", i), "1")
		}
		for pkg, version := range s.versions {
			s.w.SetProgram(s.id, pkg, version)
		}
	}
	for cve := range s.here {
		if !s.truth[cve] {
			s.hide(cve)
		}
	}
	for cve := range s.truth {
		if some() {
			s.show(cve)
		}
	}
}

func playTwins(t *testing.T, seed int) {
	time.Sleep(26 * 365 * 24 * time.Hour)
	r := rand.New(rand.NewPCG(uint64(seed), 233))
	d := newDuo(t, 6*time.Hour)
	defer d.db.Close()
	second := d.links.all[0]
	two := seed%5 == 4 // two machines
	noLists := map[int]int{3: 0, 8: 1, 9: 1}
	without, some := noLists[seed%10]
	twins := []*twin{{w: d.x, id: "001"}, {w: d.y, id: "007", key: secondKey}}
	for k, s := range twins {
		s.name, s.lists = "both", !some || without != k
		s.had, s.given, s.by = map[string]bool{}, map[string]bool{}, map[string]string{}
		s.here, s.truth, s.versions, s.shown, s.records = map[string]bool{}, map[string]bool{}, map[string]string{}, map[string]bool{}, map[string]wazuhtest.Record{}
		if prefix := []string{"pc-", "other-machine-"}[k]; s.lists {
			fill(s.w, prefix)
		} else {
			for n := 101; n < 106; n++ {
				id, name := fmt.Sprint(n), fmt.Sprint(prefix, n)
				s.w.SetAgent(agentAt(id, name, fmt.Sprintf("10.%d.0.%d", len(prefix), n)))
				s.w.Write(flaw(id, name, "CVE-2026-900", "common"), false)
			}
		}
		ip := "10.0.0.5"
		if k == 1 && seed%3 == 0 {
			ip = "10.0.0.99" // at first they look like two
		}
		s.enroll(ip, func() bool { return true })
	}
	touched, connected, log := map[string]bool{}, true, []string{}
	note := func(format string, args ...any) { log = append(log, fmt.Sprintf(format, args...)) }
	defer func() {
		if t.Failed() {
			t.Log(strings.Join(log[max(0, len(log)-60):], "\n"))
		}
	}()
	present := func(s *twin) bool { return s.state != "gone" && (s.key == "" || connected) }
	// joined tells whether FlawForge knows both as one machine, by the names that they have now, and as agents that are there.
	joined := func() bool {
		inv := d.before()
		for _, s := range twins {
			p := inv.Server(s.key)
			if p == nil || p.Inv.Host(s.host()) < 0 {
				return false
			}
			if a := p.Inv.Hosts[p.Inv.Host(s.host())].Agent; a == nil || a.Status == "removed" {
				return false
			}
		}
		return slices.Contains(inv.OwnHosts(inv.HostOf(twins[1].host())), twins[0].host())
	}
	// leaves is for an agent that is not at its server any more. When its machine goes on at the other one, everything that
	// was seen there has to stay open, and otherwise it leaves with its host.
	leaves := func(s, other *twin, stays bool) {
		if stays && !two {
			for cve := range s.shown {
				if other.truth[cve] {
					other.shown[cve] = true
				}
			}
			// What the other one was reported with too can go on with that one alone, and leaves with its server.
			for cve := range s.had {
				s.given[cve] = other.had[cve]
			}
		} else { // under another name it is another host, and what was known about this one goes with it
			clear(s.had)
			clear(s.given)
		}
		clear(s.shown)
	}
	of := func(s *twin) []*twin { // the agents on the same machine
		if two {
			return []*twin{s}
		}
		return twins
	}
	step := func() {
		cve := fmt.Sprintf("CVE-2026-%02d", r.IntN(40))
		k := r.IntN(2)
		s, other := twins[k], twins[1-k]
		quiet := s.state == "disconnected" || other.state == "disconnected"
		switch p := r.IntN(120); {
		case p < 34 && !s.truth[cve] && !(quiet && touched[cve]): // an old list can have the repair of an earlier time
			only := r.IntN(4)
			note("%s appears at %d, shown by %d", cve, k, only)
			for _, x := range of(s) {
				delete(x.had, cve) // that was the flaw that is repaired
				delete(x.given, cve)
				x.truth[cve] = true
				x.install(twinProgram(cve), "1")
				if x.state == "" && (only > 1 || x == twins[only] || two) {
					x.show(cve)
				}
			}
		case p < 54 && s.truth[cve]:
			version := []string{"9", "9", ""}[r.IntN(3)]
			note("%s repaired at %d with %q", cve, k, version)
			touched[cve] = true
			for _, x := range of(s) {
				delete(x.truth, cve)
				delete(x.shown, cve)
				x.install(twinProgram(cve), version)
				if x.state == "" {
					x.hide(cve)
				}
			}
		case p < 74 && s.here[cve] && s.truth[cve] && s.state == "":
			note("%s lost by %d", cve, k)
			s.hide(cve)
		case p < 84 && s.state == "":
			note("all shown by %d", k)
			for cve := range s.truth {
				s.show(cve)
			}
		case p < 88:
			note("%d is away", k)
			s.away = 1 + r.IntN(60)
		case p < 92 && s.state == "":
			s.w.CutPrograms(s.id, r.IntN(30))
		case p < 94 && twins[1].state == "":
			twins[1].w.SetAgent(agentAt(twins[1].id, twins[1].name, "10.0.0.5"))
		case p < 97 && s.state == "":
			note("%d is disconnected", k)
			s.state = "disconnected"
			dead := agentAt(s.id, s.name, "10.0.0.5")
			dead.Status, dead.Seen = "disconnected", time.Now()
			s.w.SetAgent(dead)
		case p < 100 && s.state != "gone":
			note("%d is deleted", k)
			leaves(s, other, present(other) && joined())
			s.w.SetAgent(wazuhtest.Agent{ID: s.id})
			s.w.Wipe(s.id)
			s.state = "gone"
			clear(s.here)
			clear(s.records)
		case p < 114 && s.state != "":
			if s.state == "gone" && r.IntN(2) == 0 {
				s.n++
				s.id = fmt.Sprint([]string{"02", "03"}[k], s.n%10)
			}
			note("%d is there again as %s, before %q", k, s.host(), s.state)
			s.enroll("10.0.0.5", func() bool { return r.IntN(2) == 0 })
		case (p < 102 || s.name != "both" && p < 117) && s.state == "":
			stays := present(other) && joined()
			leaves(s, other, stays)
			if s.n++; s.name == "both" {
				s.name = fmt.Sprint("both-", k, s.n)
			} else {
				s.name = "both"
			}
			note("%d is renamed: %s", k, s.host())
			s.w.SetAgent(agentAt(s.id, s.name, "10.0.0.5"))
			for cve := range s.here {
				s.hide(cve)
				s.show(cve)
			}
		case p > 117 || !connected && p > 104:
			if connected = !connected; connected {
				note("the second server is added")
				d.links.all = []*link{second}
				return
			}
			note("the second server is removed")
			before := d.before()
			next, err := d.putTogether(t.Context(), before, &handed{part: triage.Part{Key: secondKey}, gone: true})
			ok(t, err)
			d.keep(before, next, time.Now())
			d.links.all = nil
			for _, name := range []string{watchBlob, sizesBlob, programBlob, programsBlob, cameBackBlob} {
				ok(t, d.db.DropBlob(t.Context(), blobOf(name, secondKey)))
			}
			second = d.link()
			clear(twins[1].shown)
			clear(twins[1].had)
			// What stayed on the machine of the first one after an agent of the second had left goes, too.
			first := twins[0]
			maps.DeleteFunc(first.shown, func(cve string, _ bool) bool {
				return !first.had[cve] || first.given[cve] || first.by[cve] != first.host()
			})
			waits, err := d.db.Pending(t.Context())
			ok(t, err)
			for _, p := range waits {
				if triage.ServerOf(p.Host) != "" {
					t.Fatalf("seed %d: %s still waits for the server that was removed", seed, p.CVE)
				}
			}
		}
	}
	fixed := map[string]int{}
	check := func(round int) {
		t.Helper()
		open, inv := map[string]bool{}, d.before()
		for f := range d.open() {
			if cve, host, _ := strings.Cut(f, " "); strings.Contains(host, "@both") {
				open[cve] = true
			}
		}
		now := map[string]int{} // by finding
		for _, f := range d.fixes() {
			if strings.Contains(f, "@both") {
				now[f]++
			}
		}
		for k, s := range twins {
			if p := inv.Server(s.key); p != nil && present(s) && p.Inv.Host(s.host()) >= 0 {
				for i, c := range p.Inv.CVEs {
					if p.Inv.Finding(i, p.Inv.Host(s.host())) >= 0 {
						delete(s.given, c.ID)
						s.had[c.ID] = true // also what is repaired already and still listed
						s.by[c.ID] = s.host()
						if s.truth[c.ID] {
							s.shown[c.ID] = true
						}
					}
				}
			}
			for cve := range s.truth {
				if s.shown[cve] && !open[cve] {
					t.Fatalf("seed %d, round %d: %s of %d is not open any more", seed, round, cve, k)
				}
				if f := cve + " " + inv.HostOf(s.host()); s.shown[cve] && now[f] > fixed[f] {
					t.Fatalf("seed %d, round %d: %s counts as fixed and %d still has it", seed, round, cve, k)
				}
			}
		}
		for f, n := range now {
			if n <= fixed[f] {
				continue
			}
			cve, host, _ := strings.Cut(f, " ")
			there := slices.DeleteFunc(slices.Clone(twins), func(s *twin) bool { return !present(s) || inv.HostOf(s.host()) != host })
			still := slices.DeleteFunc(slices.Clone(there), func(s *twin) bool { return !s.truth[cve] })
			// Of two machines that look like one, the other one can have a flaw that nobody ever reported.
			if len(there) == len(still) || !two && len(still) > 0 {
				t.Fatalf("seed %d, round %d: %s counts as fixed, and the flaw is still there", seed, round, f)
			}
			for _, s := range there {
				if !s.truth[cve] {
					delete(s.had, cve)
				}
			}
		}
		fixed = now
	}
	read := func(round int) {
		t.Helper()
		for k, s := range twins {
			s.w.Before = nil
			if s.away > 0 {
				s.away--
				s.w.Before = func(string) int { return http.StatusBadGateway }
			}
			if s.key != "" && !connected {
				continue
			}
			err := d.readX
			if k == 1 {
				err = d.readY
			}
			if err := err(); err != nil && s.w.Before == nil && !errors.Is(err, scan.ErrTurn) {
				t.Fatalf("seed %d, round %d: %v", seed, round, err)
			}
			check(round)
		}
	}
	ok(t, d.readX())
	for round := range 300 {
		for range r.IntN(3) {
			step()
		}
		read(round)
		time.Sleep(15 * time.Minute)
	}
	// Rest: everything is written and complete, and what is repaired closes. A person decides about programs that are not
	// in a list any more, and about what only an agent had that is gone.
	connected, d.links.all = true, []*link{second}
	for _, s := range twins {
		s.away = 0
		if s.name = "both"; s.state != "gone" {
			s.w.CutPrograms(s.id, 0)
		}
		s.enroll("10.0.0.5", func() bool { return true })
	}
	for range 80 {
		read(999)
		time.Sleep(5 * time.Hour)
	}
	waits, err := d.db.Pending(t.Context())
	ok(t, err)
	// Which versions have the flaw is not known any more when the server that said it was removed. A person decides then.
	unknown := func(p triage.Pending) bool {
		return p.Why == triage.WhyNoPackage || !slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return x.Condition != "" })
	}
	for _, p := range waits {
		k := 0
		if triage.ServerOf(p.Host) != "" {
			k = 1
		}
		if s := twins[k]; p.Host == s.host() && s.lists && !s.truth[p.CVE] && p.Why != triage.WhySignedIn && !unknown(p) {
			t.Errorf("seed %d: %s on %s is repaired and still open: %q", seed, p.CVE, p.Host, p.Why)
		}
	}
}

// A complete read of one server at a time, and the first one does not wait for the others.
func TestTurns(t *testing.T) {
	turns := turns{busy: make(chan struct{}, 1)}
	reading, done, mine := turns.others(t.Context())
	equal(t, "a turn", mine, true)
	if _, _, second := turns.others(t.Context()); second {
		t.Fatal("two at the same time")
	}
	began := make(chan struct{})
	go func() {
		_, done, _ := turns.first(t.Context())
		close(began)
		done()
	}()
	<-reading.Done()
	if _, _, second := turns.others(t.Context()); second {
		t.Fatal("two at the same time")
	}
	select {
	case <-began:
		t.Fatal("the first began beside another one")
	default:
	}
	done()
	<-began
	eventually(t, "the turn is free", func() bool { return !turns.taken() })
	ctx, cancel := context.WithCancel(t.Context())
	_, done, _ = turns.others(ctx)
	cancel()
	done()
	equal(t, "free after all", cmp.Or(turns.taken(), false), false)
}
