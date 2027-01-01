package server

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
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

var (
	seeds     = flag.Int("seeds", 120, "how many random histories TestRandomHistories plays")
	firstSeed = flag.Int("first", 0, "the seed of the first one, also of the other random tests")
	story     = flag.String("story", "", "a file for everything that happens in the first history")
)

// history is a fleet with a random life. What is installed decides which findings are true; Wazuh only shows them.
type history struct {
	*testing.T
	*rand.Rand
	seed   int
	x      *wazuhtest.Server
	y      *wazuhtest.Server // a second one, or nil
	rows   []store.PartRow   // what is stored of it
	brings *handed           // what a round of the second one has read, and nobody has taken over yet
	goodY  []int
	cfg    *config.Config
	pace   scan.Pace
	shards int

	agents map[string]*machine
	next   int // agent
	round  int
	good   []int // rounds that succeeded

	db       *store.Store
	stored   *store.Snapshot // like the row in PostgreSQL
	data     []byte
	on       [2]*Server
	shown    map[string]int  // code by finding, after the last round
	truth    map[string]int  // the same, as it should be, by "CVE agent": a change of name is no change of the machine
	seen     map[string]int  // the highest severity that was shown for it, under any name
	rated    map[string]int  // the round in which each of them got its severity and score
	mended   map[string]int  // the round in which each flaw was repaired last
	repaired map[string]int  // the round of the last repair of each finding
	lived    map[string]bool // the hosts that were seen with an agent that is there
	shownOn  map[string]int  // what was shown in the round before, with the host
	gone     map[string]bool // findings that disappeared from an active host
	recorded map[string]int  // how often a finding was fixed more than reopened
	fixed    map[string]bool
	held     map[string]bool
	compared map[int64]bool
	nodes    []string
	stuck    *stuck
	holding  map[string]holding
	early    int  // short lists that were believed before their time
	small    bool // hosts have 60 findings at most, and Wazuh empties many of them
	lists    bool // Wazuh knows what is installed, and sometimes loses the findings of all programs of a host
	losses   int
	behind   map[string]map[string]bool // the packages with which a finding was shown
	told     [2]map[string]bool         // the packages with which each CVE was reported on some host, in the round before and in this one
	log      func(string, ...any)
	second   bool // the last round was one of the second server
	life     life
	moved    int             // the round of the update to Wazuh 5
	removed  map[string]bool // findings whose program was removed: a list of Wazuh 5 does not prove that
	fresh    bool            // and what it had read counted at once
	begun    [2]int          // the round in which each replica began again
	cut      int             // the round of the last read that wrote the history and whose inventory nobody stored then
	back     map[string]int  // how often each finding was recorded as reopened
	unstored map[string]bool // findings that came back only in such a read: no stored inventory has had them since
	listed   map[string]int  // how often the lists of programs of each server were asked for
	looked   map[string]time.Time
	still    map[string]time.Time // when somebody looked at them again after more than three days
}

type machine struct {
	wazuhtest.Agent
	on      *wazuhtest.Server
	key     string // of that server
	records map[string]wazuhtest.Record
	rewrite []string // keys that a re-scan has not written again yet
	stalled int      // rounds in which it does not go on
	half    bool     // the query that deletes its records stopped half way
	emptied bool     // all of its records are gone until it goes on
	lost    bool     // the same for those of its programs, which are still installed
	names   []string // the IDs that its host had before
	shown   bool     // these are so many that they must be shown all the time
	// The CVEs whose program was removed, and whether people saw the finding then: it stays open, because nothing proves it.
	removed map[string]bool
	list    map[string]string // the versions of its programs
	apart   bool              // the server was updated to Wazuh 5, and its agent was not yet
}

// life is what kind of history it is.
type life struct {
	two   bool // servers
	five  bool // it is Wazuh 5 from the beginning
	moves bool // it is updated to Wazuh 5 on the way
}

type holding struct {
	since time.Time
	size  int
}

// stuck is a Wazuh server that repeats the first request in its queue and does nothing else.
type stuck struct {
	node   string
	rounds int      // how long
	host   *machine // half of its records are deleted
	other  *machine // comes before it in the same request, so it is written again and again; may be nil
	resend int      // how long, before the indexer refuses that too
}

func (h *history) chance(p float64) bool { return h.Float64() < p }

// agent and host are the IDs of a machine among those of both servers.
func (m *machine) agent() string { return triage.OnServer(m.key, m.ID) }
func (m *machine) host() string  { return m.agent() + "@" + m.Name }

// secondKey is that of the second server, which has agents with the same numbers.
var secondKey = triage.KeyOf("second")

// servers are the stand-ins with their keys.
func (h *history) servers() map[string]*wazuhtest.Server {
	if h.y == nil {
		return map[string]*wazuhtest.Server{"": h.x}
	}
	return map[string]*wazuhtest.Server{"": h.x, secondKey: h.y}
}

// among gives a finding of the stand-in, "CVE agent@name", the ID that its host has among those of both.
func among(key, f string) string {
	cve, host, _ := strings.Cut(f, " ")
	return cve + " " + triage.OnServer(key, host)
}

func (h *history) record(m *machine, cve int) wazuhtest.Record {
	levels := []string{"Low", "Medium", "High", "Critical"}
	n, from := h.IntN(4), fmt.Sprint("p", h.IntN(2))
	if h.lists {
		// Every flaw has a program of its own on a host, so that a fix of one is not a fix of another. Names that
		// differ only in numbers would be versions of one program.
		if from = fmt.Sprintf("p-%c%c%c", 'a'+(len(m.first())+int(m.ID[len(m.ID)-1]))%2, 'a'+cve/20, 'a'+cve%20); cve%6 == 0 {
			from = "" // no package: nothing can prove that it was fixed
		}
	}
	return wazuhtest.Record{Agent: m.ID, Name: m.Name, OS: m.OS, Package: from, CVE: fmt.Sprint("CVE-2026-", cve), Severity: levels[n], Score: float64(2*n+1) + 0.1*float64(h.IntN(10)),
		Detected: time.Now().Add(-time.Duration(h.IntN(900)) * time.Hour), Evaluating: h.chance(0.2)}
}

func (h *history) write(m *machine, r wazuhtest.Record) {
	m.records[r.Key()] = r
	delete(m.removed, r.CVE)
	h.install(m, r, "1")
	m.on.Write(r, h.chance(0.2))
}

// install changes the version of the program behind a record. Every version below 9 has the flaw.
func (h *history) install(m *machine, r wazuhtest.Record, version string) {
	if h.lists && r.Package != "" {
		if m.list == nil {
			m.list = map[string]string{}
		}
		if m.list[r.Package] = version; !m.apart {
			m.on.SetProgram(m.ID, r.Package, version)
		}
	}
}

// update makes the first server one with Wazuh 5. The machines keep their IDs. Its indexes are empty, and each agent fills them
// again when its own update comes, over days.
func (h *history) update() {
	h.moved, h.stuck = h.round, nil
	h.x.Become5()
	for _, id := range slices.Sorted(maps.Keys(h.agents)) {
		if m := h.agents[id]; m.on == h.x {
			m.rewrite, m.half, m.lost, m.shown = m.keys(), false, false, false
			m.apart, m.emptied, m.stalled = true, true, h.IntN(120)
		}
	}
	if h.log != nil {
		h.log("round %d: updated to Wazuh 5", h.round)
	}
}

// stays tells whether a finding was repaired in a way that no list of Wazuh 5 proves: its program was removed.
func (h *history) stays(f string) bool {
	return (h.life.five || h.moved > 0) && h.removed[machineOf(f)]
}

// provable tells whether the list of programs can show that a CVE was fixed.
func (h *history) provable(cve string) bool {
	n, _ := strconv.Atoi(cve[strings.LastIndex(cve, "-")+1:])
	return h.lists && n%6 != 0
}

// asSevere tells whether a finding that waits is reported again on its host with a lower severity, while another host still
// has the CVE as severe. Then nobody can tell whether it is the same one. Here each host has a severity of its own; Wazuh
// has one for each CVE.
func (h *history) asSevere(p triage.Pending) bool {
	severity, again, other := max(p.Severity, int(p.Code>>7)), false, false
	for _, m := range h.agents {
		if code, ok := m.findings()[p.CVE+" "+m.host()]; ok && p.Host == m.host() {
			again = code>>7 < severity
		} else if ok {
			other = other || code>>7 >= severity
		}
	}
	return again && other
}

// lose has Wazuh forget the findings of all programs of a host, for up to 100 hours. The programs stay.
func (h *history) lose(m *machine) {
	had, lost := max(h.known(m), len(m.findings())), map[string]bool{}
	for _, key := range m.keys() {
		if r := m.records[key]; r.Package != "" {
			m.on.Delete(key, false)
			m.rewrite = append(m.rewrite, key)
			if h.shown[r.CVE+" "+m.host()] > 0 {
				lost[r.CVE] = true
			}
		}
	}
	h.losses++
	m.lost, m.stalled, m.shown = true, 4+h.IntN(396), len(m.rewrite) == len(m.records) || len(lost) >= 60 && len(lost)*4 > had
	if h.chance(0.3) {
		m.on.HidePrograms(m.ID, true) // also the list, for a while
	} else if h.chance(0.5) {
		m.on.CutPrograms(m.ID, 1+h.IntN(100)) // or most of it
	}
}

func (h *history) join(id, node string) *machine { return h.joinTo(h.x, "", id, node) }

func (h *history) joinTo(on *wazuhtest.Server, key, id, node string) *machine {
	m := &machine{on: on, key: key, Agent: wazuhtest.Agent{ID: id, Name: fmt.Sprint("host-", h.next), OS: "Ubuntu 22.04", Status: "active", Node: node, IP: fmt.Sprintf("10.%d.%d.1", h.next/200, h.next%200)}, records: map[string]wazuhtest.Record{}, removed: map[string]bool{}}
	h.next++
	h.agents[m.agent()] = m
	on.SetAgent(m.Agent)
	for n := range 200 {
		h.install(m, wazuhtest.Record{Package: fmt.Sprint("base-", n)}, "1")
	}
	most := 40
	if h.chance(0.4) {
		most = 160 // long enough to be held
	}
	if h.small {
		most = 60
	}
	for range 1 + h.IntN(most) {
		h.write(m, h.record(m, h.IntN(200)))
	}
	return m
}

func (h *history) any() *machine {
	ids := slices.Sorted(maps.Keys(h.agents))
	return h.agents[ids[h.IntN(len(ids))]]
}

func (m *machine) keys() []string { return slices.Sorted(maps.Keys(m.records)) }

// first is the name that it had first. The programs of its records keep their names when it gets another one.
func (m *machine) first() string {
	if len(m.names) == 0 {
		return m.Name
	}
	_, name, _ := strings.Cut(m.names[0], "@")
	return name
}

// findings are what is true about the host, whatever Wazuh shows: the highest severity and score of each CVE.
func (m *machine) findings() map[string]int {
	out := map[string]int{}
	for _, r := range m.records {
		f := r.CVE + " " + m.host()
		out[f] = max(out[f], slices.Index(triage.Levels, triage.Level(r.Severity))<<7+int(math.Round(r.Score*10))+1)
	}
	return out
}

func (h *history) fix(m *machine, key string) {
	version := "9"
	if len(key)%2 == 0 {
		version = "" // removed
		if cve := m.records[key].CVE; h.provable(cve) {
			m.removed[cve] = h.shown[cve+" "+m.host()] > 0 && h.sure(m)
		}
	}
	h.install(m, m.records[key], version)
	if h.repaired == nil {
		h.repaired = map[string]int{}
	}
	h.repaired[m.records[key].CVE+" "+m.host()] = h.round
	if version == "" {
		h.removed[machineOf(m.records[key].CVE+" "+m.host())] = true
	}
	delete(m.records, key)
	if at := slices.Index(m.rewrite, key); at >= 0 {
		m.rewrite = slices.Delete(m.rewrite, at, at+1)
	}
	m.on.Delete(key, h.chance(0.2))
}

// step changes something.
func (h *history) step() {
	m := h.any()
	if h.waits(m) {
		if m.emptied && h.chance(0.1) {
			h.connect(m)
		}
		if m.lost && len(m.rewrite) > 0 && h.chance(0.3) {
			h.fix(m, m.rewrite[h.IntN(len(m.rewrite))])
			m.shown = false
		}
		return
	}
	if h.lists && len(m.rewrite) == 0 && len(m.records) > 0 && h.chance(0.06) {
		h.lose(m)
		return
	}
	keys := m.keys()
	if h.small && len(m.rewrite) == 0 && h.chance(0.15) && 2*h.full() > len(h.agents) {
		if h.chance(0.3) { // everything is patched
			for _, key := range keys {
				h.fix(m, key)
			}
			return
		}
		m.on.Wipe(m.ID)
		m.rewrite, m.stalled, m.emptied = keys, h.IntN(160), true // up to 40 hours
		return
	}
	switch p := h.IntN(100); {
	case p < 22:
		h.write(m, h.record(m, h.IntN(200)))
	case p < 44 && len(keys) > 1:
		h.fix(m, keys[h.IntN(len(keys))])
	case p < 54 && len(keys) > 0: // another severity in place
		r := h.record(m, 0)
		old := m.records[keys[h.IntN(len(keys))]]
		old.Severity, old.Score = r.Severity, r.Score
		if !slices.Contains(m.rewrite, old.Key()) {
			h.write(m, old)
		}
	case p < 66: // written again without a change, with a new date
		for _, key := range keys {
			if r := m.records[key]; h.chance(0.3) && !slices.Contains(m.rewrite, key) {
				r.Detected = time.Now()
				h.write(m, r)
			}
		}
	case p < 74 && len(m.rewrite) == 0: // scanned anew
		m.on.Wipe(m.ID)
		m.rewrite, m.stalled = keys, 0
		if h.known(m) >= 60 && h.chance(0.5) {
			m.stalled = h.IntN(80) // the list is long enough to be held
		}
	case p < 77 && len(keys) > 0: // patch day, also while the host is written again
		for _, key := range keys[1:] {
			if h.chance(0.7) {
				h.fix(m, key)
			}
		}
	case p < 80 && len(m.rewrite) == 0 && m.Status == "active": // another name
		m.names = append(m.names, m.host())
		m.Name = fmt.Sprint("host-", h.next)
		h.next++
		m.on.SetAgent(m.Agent)
		for _, key := range keys {
			r := m.records[key]
			r.Name = m.Name
			m.records[key] = r
			m.on.Write(r, false)
		}
	case p < 83 && len(h.agents) > 5: // removed, and perhaps the ID is used again
		m.on.SetAgent(wazuhtest.Agent{ID: m.ID})
		m.on.Wipe(m.ID)
		for _, r := range m.records {
			h.install(m, r, "")
		}
		delete(h.agents, m.agent())
		for _, old := range []map[string]int{h.truth, h.seen} { // whoever gets the ID is another machine
			maps.DeleteFunc(old, func(f string, _ int) bool { return strings.HasSuffix(f, " "+m.agent()) })
		}
		maps.DeleteFunc(h.removed, func(f string, _ bool) bool { return strings.HasSuffix(f, " "+m.agent()) })
		if h.chance(0.5) {
			h.joinTo(m.on, m.key, m.ID, m.Node)
		}
	case p < 86 && len(h.agents) < 10:
		h.joinTo(m.on, m.key, fmt.Sprintf("%03d", h.next), m.Node)
	case p < 90: // new knowledge about an old flaw
		cve := h.IntN(200)
		for _, id := range slices.Sorted(maps.Keys(h.agents)) {
			if h.chance(0.6) && !h.waits(h.agents[id]) {
				r := h.record(h.agents[id], cve)
				r.Detected = time.Now().AddDate(-2, 0, 0)
				h.write(h.agents[id], r)
			}
		}
	case p < 96:
		h.connect(m)
	case p < 98 && h.stuck == nil && len(m.rewrite) == 0 && h.known(m) >= 80:
		h.stopHalfWay(m)
	case p == 99 && h.chance(0.2): // the index is made again
		if m.on != h.x {
			return
		}
		if h.stuck != nil && h.stuck.host.on == h.x { // the second server goes on repeating its request
			h.stuck = nil
		}
		name := "states-"
		if h.life.five || h.moved > 0 {
			name = "wazuh-states-vulnerabilities-" // Wazuh 5 has no other names
		}
		h.x.Recreate(fmt.Sprint(name, h.next), h.shards)
		h.next++
		for _, id := range slices.Sorted(maps.Keys(h.agents)) {
			m := h.agents[id]
			if m.on != h.x {
				continue
			}
			m.rewrite = nil
			m.half = false
			h.found(m)
			for _, key := range m.keys() {
				h.x.Write(m.records[key], false)
			}
		}
	}
}

// full counts the hosts that have records.
func (h *history) full() (n int) {
	for _, m := range h.agents {
		if len(m.records) > 0 && !m.emptied {
			n++
		}
	}
	return
}

// connect ends the connection of an agent, or begins it again.
func (h *history) connect(m *machine) {
	if m.Status == "active" {
		m.Status = "disconnected"
	} else {
		m.Status = "active"
	}
	m.on.SetAgent(m.Agent)
}

// known counts the findings of a host that people see.
func (h *history) known(m *machine) (n int) {
	for f := range m.findings() {
		if h.shown[f] > 0 {
			n++
		}
	}
	return
}

// waits tells whether nothing of a host can reach the index.
func (h *history) waits(m *machine) bool {
	return m.half || m.emptied || m.lost || h.stuck != nil && h.stuck.node == m.Node
}

// stopHalfWay has the query that deletes a host stop. Wazuh sends it again every second, together with what is before it
// in the same request, and everything after it waits: see the dispatcher in indexerConnector.cpp. That can take long
// when the indexer refuses it, or when the server is down; its agents then go to another one.
func (h *history) stopHalfWay(m *machine) {
	for _, id := range slices.Sorted(maps.Keys(h.agents)) {
		if o := h.agents[id]; o.Node == m.Node { // what was in the queue before
			h.writeAgain(o, len(o.rewrite))
		}
	}
	h.stuck = &stuck{node: m.Node, rounds: 1 + h.IntN(80), host: m, resend: h.IntN(12)}
	left := map[string]int{}
	for _, r := range m.records {
		left[r.CVE]++
	}
	lost := 0
	keys := m.keys()
	h.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	most := 50 + h.IntN(h.known(m)-50) // enough to be held, and something is left
	for _, key := range keys {
		cve := m.records[key].CVE
		if left[cve] == 1 && h.shown[cve+" "+m.host()] > 0 {
			if lost == most {
				continue
			}
			lost++
		}
		left[cve]--
		m.on.Delete(key, false)
	}
	m.half = true
	for range 3 {
		if o := h.any(); o != m && o.Node == m.Node && len(o.rewrite) == 0 {
			h.stuck.other = o
		}
	}
	if len(h.nodes) > 1 && m.on == h.x && h.chance(0.3) { // the server is down
		h.stuck.other = nil
		for _, id := range slices.Sorted(maps.Keys(h.agents)) {
			if o := h.agents[id]; o.Node == h.stuck.node {
				if o.Node = h.nodes[0]; h.stuck.node == o.Node {
					o.Node = h.nodes[1]
				}
				h.x.SetAgent(o.Agent)
			}
		}
	}
}

// retry is what a server that is stuck does until the next round.
func (h *history) retry(all bool) {
	s := h.stuck
	if s == nil {
		return
	}
	if s.rounds--; s.rounds > 0 && !all {
		if s.resend--; s.other != nil && s.resend > 0 {
			again := h.chance(0.5) // it was deleted first, too
			for _, key := range s.other.keys() {
				if again {
					s.other.on.Delete(key, false)
				}
			}
			for _, key := range s.other.keys() {
				s.other.on.Write(s.other.records[key], false)
			}
		}
		return
	}
	s.host.on.Wipe(s.host.ID)
	s.host.half, s.host.rewrite = false, s.host.keys()
	h.stuck = nil
}

// goOn writes a part of what the re-scans still have to write.
func (h *history) goOn(all bool) {
	h.retry(all)
	for _, id := range slices.Sorted(maps.Keys(h.agents)) {
		m := h.agents[id]
		n := min(len(m.rewrite), 1+h.IntN(30))
		if all {
			n = len(m.rewrite)
		} else if m.stalled > 0 {
			m.stalled--
			continue
		} else if h.waits(m) && !m.emptied && !m.lost {
			continue
		}
		h.found(m)
		h.writeAgain(m, n)
	}
}

// found ends the time in which Wazuh has lost something of a host.
func (h *history) found(m *machine) {
	if m.lost {
		m.on.HidePrograms(m.ID, false)
		m.on.CutPrograms(m.ID, 0)
	}
	if m.apart { // its agent was updated, and brings the list first
		m.apart = false
		for _, name := range slices.Sorted(maps.Keys(m.list)) {
			if m.list[name] != "" {
				m.on.SetProgram(m.ID, name, m.list[name])
			}
		}
	}
	m.stalled, m.emptied, m.lost = 0, false, false
}

func (h *history) writeAgain(m *machine, n int) {
	for i, key := range m.rewrite[:n] {
		r := m.records[key]
		r.Detected = time.Now()
		m.records[key] = r
		m.on.Write(r, i > 0 && h.chance(0.2)) // so that a look never finds it at rest
	}
	m.rewrite = m.rewrite[n:]
}

func (h *history) replica() *Server {
	s, err := prepare(h.cfg)
	if err != nil {
		h.Fatal(err)
	}
	s.db = h.db
	s.scanner, err = scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: h.pace}, scan.Tools{Client: &http.Client{Transport: h.x}})
	if err != nil {
		h.Fatal(err)
	}
	s.scanner.(*scan.Wazuh).Memory = &programMemory{s: s}
	if h.y != nil {
		w, err := scan.NewWazuh(scan.WazuhConfig{URL: "https://second.example", User: "u", Password: "p", Pace: h.pace, Server: secondKey}, scan.Tools{Client: &http.Client{Transport: h.y}})
		if err != nil {
			h.Fatal(err)
		}
		w.Memory = &programMemory{s, secondKey}
		l := &link{ID: "second", Name: "Second", Kind: connect.KindOf(connect.WazuhID), config: &connect.Config{Every: 15 * time.Minute}, line: &connect.Line{}, wazuh: &further{Wazuh: w}}
		l.last.Store(&fetched{})
		s.links.all = []*link{l}
	}
	return s
}

// readOn has a replica do what store.Snapshot makes it do. It may stop at every step.
func (h *history) readOn(n int, stops bool) (done bool) {
	s := h.on[n]
	stop := func() bool {
		if !stops || !h.chance(0.06) {
			return false
		}
		h.on[n], h.begun[n] = h.replica(), h.round
		return true
	}
	take := func(snapshot *store.Snapshot) {
		if err := s.take(h.Context(), snapshot, time.Now()); err != nil {
			h.Fatal(err)
		}
	}
	if h.stored != nil && (s.inventory == nil || s.inventory.Version != h.stored.Version) {
		inv, err := triage.Decode(h.data)
		if err == nil && len(h.rows) > 0 {
			inv, err = s.joinParts(inv, h.rows)
		}
		if err != nil {
			h.Fatal(err)
		}
		take(&store.Snapshot{Inventory: inv, Version: h.stored.Version})
	}
	ctx, cancel := context.WithCancel(h.Context())
	defer cancel()
	left, stepped := -1, false
	if stops && h.chance(0.15) {
		left = h.IntN(8)
	}
	busy := stops && h.chance(0.1)
	interrupts := func(kind string) int {
		if left--; left == -1 {
			if busy {
				return http.StatusTooManyRequests
			}
			cancel()
		}
		if stops && h.chance(0.15) {
			h.step()
			stepped = true
		}
		if stops && h.life.moves && h.moved == 0 && h.round >= 30 && h.chance(0.3) {
			h.update() // in the middle of a read
		}
		return 0
	}
	for _, x := range h.servers() {
		x.Before = interrupts
		defer func() { x.Before = nil }()
	}
	var before *triage.Inventory
	if s.inventory != nil {
		before = s.inventory.Inventory.Base()
	}
	second := h.y != nil && h.stored != nil && h.chance(0.5)
	pressed := h.chance(0.15) // somebody presses Sync
	s.pressed = s.pressed || pressed
	for _, l := range s.links.all {
		l.pressed.Store(pressed)
	}
	read := s.scan
	if second {
		read = h.readSecond(s)
	}
	had := len(h.x.Findings())
	if second {
		had = len(h.y.Findings())
	}
	next, err := read(ctx, before)
	h.tell(n, next, err)
	if h.brings != nil {
		h.cut = h.round // kept for later
	}
	s.reading.Store(false)
	if err != nil && next == nil {
		// All can be repaired while the lists of programs prove nothing yet. The end of the history shows that this passes.
		if ctx.Err() == nil && h.moved != h.round && !strings.Contains(err.Error(), "429") && !strings.Contains(err.Error(), "drop") && !strings.Contains(err.Error(), "do not show that") && !errors.Is(err, errOutdated) && !h.refusedOnce(n, err, second, stepped, had) {
			h.Fatalf("seed %d: %v", h.seed, err)
		}
		if ctx.Err() != nil {
			h.on[n], h.begun[n], h.cut = h.replica(), h.round, h.round
		}
		return false
	}
	if stop() {
		h.cut = h.round
		return false
	}
	if next != nil {
		h.stored = &store.Snapshot{Inventory: next, Version: fmt.Sprint(h.round)}
		h.store(before, next)
		if stop() {
			return false
		}
		take(h.stored)
	}
	if h.second = second; second && err == nil {
		if h.fresh { // it was read and taken over in this round
			h.goodY = append(h.goodY, h.round)
		}
		return false // that says nothing about the first one
	}
	return err == nil
}

// refusedOnce tells whether a read was refused because the index had nothing at that moment, in a way that the next look does
// not repeat.
//
// A server that was never read and has no findings just then proves nothing, and neither does an index whose last findings
// went in the middle of the read. And after the update a replica asks as for Wazuh 4, like what is stored, until one has finished a read:
// when the last records go between two questions of its look, the answers do not fit together.
func (h *history) refusedOnce(n int, err error, second, stepped bool, had int) bool {
	read := h.x
	if second {
		read = h.y
	}
	if len(read.Findings()) > 0 {
		return false
	}
	lostInIt := stepped && had > 0
	if e, ok := errors.AsType[*scan.Empty](err); ok && e.Had == 0 {
		return lostInIt || second && h.stored.Server(secondKey) == nil
	}
	old := h.stored == nil || h.stored.Asked() == nil || h.stored.Asked().Release != 5
	return err.Error() == "no findings in the index" && lostInIt && h.moved > 0 && old
}

// lookedAt notes when the lists of programs of each server were asked for. After more than three days without a look, a
// list has to stay once more before it proves anything, see standstill in scan.
func (h *history) lookedAt() {
	for key, x := range h.servers() {
		asked := x.Asked()
		n := asked["count"] + asked["programs"] + asked["core"] + asked["reported"]
		if n == h.listed[key] {
			continue
		}
		if at, ok := h.looked[key]; ok && time.Since(at) > 3*24*time.Hour {
			h.still[key] = time.Now()
		}
		h.listed[key], h.looked[key] = n, time.Now()
	}
}

// stoodStill tells whether the list of a host is new again since such a break. Until it has stayed for long enough, a program
// that is missing in it is no removal, and the finding says that the list may be a part.
func (h *history) stoodStill(host string) bool {
	key := triage.ServerOf(host)
	since, ok := h.still[key]
	if !ok {
		return false
	}
	sizes, err := (&programMemory{h.on[0], key}).Sizes(h.Context())
	return err == nil && sizes[triage.AgentID(host)].Fresh >= since.Unix()
}

// store keeps an inventory as PostgreSQL does.
func (h *history) store(before, next *triage.Inventory) {
	first, rows, err := apart(before, next)
	if err != nil {
		h.Fatal(err)
	}
	h.data = packedUp(first)
	for _, r := range rows {
		h.rows = append(slices.DeleteFunc(h.rows, func(o store.PartRow) bool { return o.Key == r.Key }), r)
	}
}

// readSecond has a replica read the second server. What it brings is sometimes taken over only after somebody else has stored
// something: then it counts when nobody has read the same server meanwhile.
func (h *history) readSecond(s *Server) func(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	return func(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
		h.fresh = false
		if late := h.brings; late != nil {
			h.brings = nil
			if h.log != nil {
				h.log("round %d takes over what an earlier one has read", h.round)
			}
			return s.putTogether(ctx, before, late)
		}
		part := triage.Part{Key: secondKey, Link: "second", Name: "Second"}
		var was *triage.Inventory
		if old := before.Server(secondKey); old != nil {
			was = old.Inv
		}
		next, same, err := s.readPart(ctx, s.links.all[0], nil, part, was, before)
		if h.fresh = true; next == nil {
			return nil, err
		}
		part.Inv = next
		if h.brings = (&handed{part: part, was: was, same: same}); h.chance(0.2) {
			h.fresh = false
			if h.log != nil {
				h.log("round %d keeps what it has read for later", h.round)
			}
			return nil, err
		}
		late := h.brings
		h.brings = nil
		all, failed := s.putTogether(ctx, before, late)
		return all, cmp.Or(failed, err)
	}
}

// tell logs what a replica knows after its round.
func (h *history) tell(n int, next *triage.Inventory, err error) {
	if h.log == nil {
		return
	}
	h.log("replica %d is done, news: %v, error: %v", n, next != nil, err)
	if next != nil {
		for _, id := range slices.Sorted(maps.Keys(next.Watch.Agents)) {
			h.log("  %s %+v", id, *next.Watch.Agents[id])
		}
	}
	waiting, _ := h.db.Pending(h.Context())
	slices.SortFunc(waiting, func(a, b triage.Pending) int { return strings.Compare(a.Host+a.CVE, b.Host+b.CVE) })
	for _, p := range waiting {
		h.log("  waits: %s on %s since %v", p.CVE, p.Host, p.Since)
	}
}

func findings(inv *triage.Inventory) map[string]int {
	out := map[string]int{}
	for i, c := range inv.CVEs {
		for p := inv.First[i]; p < inv.First[i+1]; p++ {
			out[c.ID+" "+inv.Hosts[inv.On[p]].ID] = int(inv.Code[p])<<8 | int(inv.Eval[p])
		}
	}
	return out
}

// onlyScore tells whether a finding of the second server has a lower score in the same severity after its host was read
// completely. While one of its packages has lost its record for longer than a host is held, the others say the score, as with
// one server. No severity gets lower by that. The second server is read less often, so its hosts wait that long now and then.
// The same for a host with another name: what the earlier one had goes on only where the new one is less severe.
func (h *history) onlyScore(f string, now, is int) bool {
	_, host, _ := strings.Cut(f, " ")
	n := h.stored.Host(host)
	m := h.agents[triage.AgentID(host)]
	return (triage.ServerOf(host) != "" || m != nil && len(m.names) > 0) && n >= 0 && now>>7 == is>>7 && h.stored.Hosts[n].HeldSince == "" && !h.stored.Behind(&h.stored.Hosts[n])
}

// check compares what people see with what Wazuh showed all the time.
func (h *history) check() {
	// What waits for a proof is shown too. So nothing disappears from the pages without one.
	waits, err := h.db.Pending(h.Context())
	if err != nil {
		h.Fatal(err)
	}
	now, always := findings(h.stored.Keep(waits)), map[string]int{}
	rows, err := h.db.RecentChanges(h.Context(), "2000-01-01", 1000000)
	if err != nil {
		h.Fatal(err)
	}
	h.recorded = map[string]int{}
	back, inStore := map[string]int{}, findings(h.stored.Inventory)
	for _, r := range rows {
		if r.Kind != store.Reopened { // also one that does not count, because it came back
			h.recorded[r.CVE+" "+r.Host]++
		} else {
			h.recorded[r.CVE+" "+r.Host]--
			back[r.CVE+" "+r.Host]++
		}
	}
	// The history says that it is back, and the inventory that had it was never stored. See lostUnseen in app.
	for f, n := range back {
		if _, stored := inStore[f]; stored {
			delete(h.unstored, f)
		} else if n > h.back[f] && h.cut == h.round {
			h.unstored[f] = true
		}
	}
	h.back = back
	for key, x := range h.servers() {
		for f, since := range x.Findings() {
			always[among(key, f)] = since
		}
	}
	// Nothing goes that was there and stayed. What is new gets there after three good rounds.
	limit := 0
	if len(h.good) >= 3 {
		limit = h.good[len(h.good)-3]
	}
	limitY := 0
	if len(h.goodY) >= 3 {
		limitY = h.goodY[len(h.goodY)-3]
	}
	// The same for what is true while Wazuh has deleted it for a moment, and for how severe it is.
	truth, seen, was := map[string]int{}, h.byMachine(now), h.byMachine(h.shownOn)
	for _, m := range h.agents {
		for f, code := range m.findings() {
			truth[machineOf(f)] = code
		}
	}
	// The second server is read less often, so what is new there has the time that new findings have.
	fresh := func(k string, code int) bool {
		if h.rated == nil {
			h.rated = map[string]int{}
		}
		if h.truth[k] != code {
			h.rated[k] = h.round
		}
		_, agent, _ := strings.Cut(k, " ")
		return triage.ServerOf(agent) != "" && h.rated[k] >= limitY
	}
	for _, m := range h.agents {
		for f, code := range m.findings() {
			k := machineOf(f)
			if before, still := h.truth[k]; !fresh(k, code) && still && before == code && h.seen[k] >= code && was[k] >= code && seen[k] < code && !h.unseen(f, h.told[1]) && !h.onlyScore(f, seen[k], code) && !(seen[k] == 0 && h.fixedAndBack(f)) {
				h.Fatalf("seed %d, round %d: %s has %x, before %x, true is %x%s", h.seed, h.round, f, seen[k], h.seen[k], code, h.describe())
			}
		}
	}
	// What was removed is open too, although Wazuh and the list do not have it any more.
	for _, m := range h.agents {
		for cve, seen := range m.removed {
			if f := cve + " " + m.host(); seen && h.byMachine(now)[machineOf(f)] == 0 {
				h.Fatalf("seed %d, round %d: %s is not open any more, and its program is only missing%s", h.seed, h.round, f, h.describe())
			}
		}
	}
	before := h.truth
	h.truth, h.seen, h.shownOn = truth, seen, now
	if h.mended == nil {
		h.mended = map[string]int{}
	}
	for k := range before {
		if truth[k] == 0 {
			h.mended[k] = h.round
		}
	}
	for f := range h.shown {
		_, host, _ := strings.Cut(f, " ")
		if m := h.agents[triage.AgentID(host)]; now[f] == 0 && m != nil && m.Status == "active" && host == m.host() {
			h.gone[f] = true
		}
	}
	for f, since := range always {
		limit := limit
		if _, host, _ := strings.Cut(f, " "); triage.ServerOf(host) != "" {
			limit = limitY
		}
		// What waits is closed as soon as the list has the repaired program, and Wazuh can show the old record for some more rounds.
		if k := machineOf(f); h.mended[k] > 0 && truth[k] == 0 && h.round-h.mended[k] <= 3 {
			continue
		}
		if _, ok := now[f]; !ok && (h.shown[f] > 0 && since < h.round || h.shards == 1 && since < limit) {
			h.Fatalf("seed %d, round %d: %s is missing, shown before: %v, there since round %d; good %v%s", h.seed, h.round, f, h.shown[f], since, h.good, h.describe())
		}
	}
	noted := map[string]bool{}
	for _, p := range waits {
		for _, name := range p.Packages {
			noted[p.CVE+" "+p.Host+" "+name] = true
		}
	}
	for i, c := range h.stored.CVEs {
		for at := int(h.stored.First[i]); at < int(h.stored.First[i+1]); at++ {
			for _, name := range h.stored.NamesAt(i, at) {
				noted[c.ID+" "+h.stored.Hosts[h.stored.On[at]].ID+" "+name] = true
			}
		}
	}
	h.shown = map[string]int{}
	for f, code := range now {
		h.shown[f] = code >> 8
	}
	// Only what was read counts, whether it is still true or not. Wazuh can delete a record before that.
	for key := range noted {
		at := strings.LastIndexByte(key, ' ')
		if f := key[:at]; now[f] > 0 {
			f = machineOf(f)
			if h.behind == nil {
				h.behind = map[string]map[string]bool{}
			}
			if h.behind[f] == nil {
				h.behind[f] = map[string]bool{}
			}
			h.behind[f][key[at+1:]] = true
		}
	}

	h.told[0], h.told[1] = h.told[1], map[string]bool{}
	for _, c := range h.stored.CVEs {
		for _, k := range c.Conditions {
			h.told[1][c.ID+" "+k.Pkg] = true
		}
	}
	sizes, had := map[string]int{}, map[string]bool{}
	for f := range h.shown {
		_, host, _ := strings.Cut(f, " ")
		had[host] = true
	}
	for f := range now {
		_, host, _ := strings.Cut(f, " ")
		sizes[host]++
	}
	for _, host := range h.stored.Hosts {
		if was := h.holding[host.ID]; had[host.ID] && sizes[host.ID] == 0 && host.Agent.Status == "active" && time.Since(was.since) < triage.HoldFor {
			h.Fatalf("seed %d, round %d: %s is empty, held since %v%s", h.seed, h.round, host.ID, was.since, h.describe())
		}
		if was, ok := h.holding[host.ID]; ok && host.HeldSince == "" && was.size-sizes[host.ID] >= 50 && time.Since(was.since) < triage.HoldFor {
			h.early++
		}
		delete(h.holding, host.ID)
		if since, err := time.Parse(time.RFC3339, host.HeldSince); err == nil {
			h.held[host.ID+host.HeldSince] = true
			h.holding[host.ID] = holding{since, sizes[host.ID]}
		}
	}
	for _, r := range rows {
		id := r.Day + r.CVE + r.Host
		if r.Kind == store.Reopened || h.fixed[id] {
			continue
		}
		h.fixed[id] = true
		m := h.agents[triage.AgentID(r.Host)]
		if m == nil || r.Host != m.host() {
			continue
		}
		// A finding can come back between the read that confirms the fix and the end of the round. Only one that was there
		// before the round, visible or not, or that the read brought, is a mistake.
		// Neither is one that is only there in a program that nobody could know about, see unseen, nor one that was repaired in
		// this round and came back in it.
		f := r.CVE + " " + r.Host
		if h.unseen(f, h.told[0], h.told[1]) || h.repaired[f] == h.round {
			continue
		}
		if _, already := before[machineOf(f)]; truth[machineOf(f)] > 0 && (already || m.on.Sent(r.CVE+" "+m.ID+"@"+m.Name, m.ID)) {
			h.Fatalf("seed %d, round %d: %s is recorded as fixed on %s but still exists%s", h.seed, h.round, f, r.Day, h.describe())
		}
	}
	for _, p := range h.stored.AllParts() {
		d := p.Inv.Watch.Drift
		if d == nil {
			continue
		}
		h.compared[p.Inv.Watch.Full] = true
		if d.Missing+d.Extra+d.Changed > 0 {
			h.Fatalf("seed %d, round %d: the rounds were wrong: %+v", h.seed, h.round, *d)
		}
	}
}

// machineOf names a finding without the name of its host: "CVE agent".
func machineOf(f string) string {
	at := strings.LastIndexByte(f, ' ')
	return f[:at+1] + triage.AgentID(f[at+1:])
}

// sure tells whether anybody can know that the name of a machine belongs to it: its agent was seen with it, or nothing else had
// its number. Otherwise only the next list of agents tells.
func (h *history) sure(m *machine) bool {
	return h.lived[m.host()] || h.stored == nil || !slices.ContainsFunc(h.stored.Hosts, func(x triage.Host) bool { return triage.AgentID(x.ID) == m.agent() && x.ID != m.host() })
}

// byMachine is the highest severity of each finding of a machine under any name that its host has had. What is shown for
// a machine that had the ID before is not its.
//
// What an earlier name still shows after the fix was recorded under a later one is left over, and no finding that anybody
// knows of: it stays until that host goes. The flaw can be back by then, in a record that Wazuh deleted before it was read.
func (h *history) byMachine(now map[string]int) map[string]int {
	if h.lived == nil {
		h.lived = map[string]bool{}
	}
	for n := range h.stored.Hosts {
		if a := h.stored.Hosts[n].Agent; a != nil && a.Status != "removed" {
			h.lived[h.stored.Hosts[n].ID] = true
		}
	}
	own, later := map[string]bool{}, map[string][]string{}
	for _, m := range h.agents {
		own[m.host()] = true
		for i, host := range m.names { // one that got another name before anybody saw its agent is not known to be this machine
			own[host] = h.lived[host]
			later[host] = append(slices.Clone(m.names[i+1:]), m.host())
		}
	}
	out := map[string]int{}
	for f, code := range now {
		cve, host, _ := strings.Cut(f, " ")
		if !own[host] || slices.ContainsFunc(later[host], func(name string) bool { return h.recorded[cve+" "+name] > 0 }) {
			continue
		}
		k := machineOf(f)
		out[k] = max(out[k], code>>8)
	}
	return out
}

// unseen tells whether a finding is only true because of a program with which Wazuh has never shown it on this host, as it
// deleted the record before anybody could read it. When the program that had it is repaired, the finding goes. But when other
// hosts are reported with that program, in each of these rounds, it had to be looked for. All hosts have the same system here.
func (h *history) unseen(f string, told ...map[string]bool) bool {
	cve, host, _ := strings.Cut(f, " ")
	m := h.agents[triage.AgentID(host)]
	behind := h.behind[machineOf(f)]
	if m == nil || behind == nil {
		return false
	}
	for _, x := range m.records {
		if x.CVE == cve && (behind[x.Package] || !slices.ContainsFunc(told, func(t map[string]bool) bool { return !t[x.CVE+" "+x.Package] })) {
			return false
		}
	}
	return true
}

// fixedAndBack tells whether a finding left the pages as a fix of this round, and its flaw came back before the round ended.
// It waited, its program was repaired, the list of programs proved that, and Wazuh reported the CVE again after the list was
// read. Nobody can know that before the next read. Without a recorded fix nothing may go, and a lower severity is never right.
func (h *history) fixedAndBack(f string) bool {
	return h.repaired[f] == h.round && h.recorded[f] > 0
}

func (h *history) play(rounds int, stops bool, pause func(i int) time.Duration) {
	for i := range rounds {
		h.round++
		if h.log != nil {
			h.log("round %d at %v", h.round, time.Now().UTC())
		}
		for _, x := range h.servers() {
			x.Round = h.round
		}
		for range h.IntN(4) {
			if stops {
				h.step()
			}
		}
		if h.life.moves && h.moved == 0 && h.round == 30+h.seed%20 {
			h.update() // between two reads
		}
		h.goOn(!stops)
		done := h.readOn(h.IntN(2), stops)
		h.lookedAt()
		if done {
			h.good = append(h.good, h.round)
		}
		if h.stored != nil {
			h.check()
		}
		for _, x := range h.servers() {
			x.Refresh()
		}
		time.Sleep(pause(i))
	}
}

// describe tells what the rounds know, for a failed test.
func (h *history) describe() string {
	var out strings.Builder
	inv := h.stored.Inventory
	for n := range inv.Hosts {
		host := &inv.Hosts[n]
		var a *triage.Reading
		if p := inv.Server(triage.ServerOf(host.ID)); p != nil {
			a = p.Inv.Watch.Agents[triage.AgentID(host.ID)]
		}
		if a == nil {
			a = &triage.Reading{}
		}
		fmt.Fprintf(&out, "\n%s %s held %q added %v data %v look %v since %v moved %v at %v tried %v", host.ID, cmp.Or(host.Agent, &triage.Agent{}).Status, host.HeldSince, a.Added, a.Data, a.Look, time.Unix(a.Since, 0).UTC(), a.Moved, time.Unix(a.At, 0).UTC(), time.Unix(a.Tried, 0).UTC())
	}
	return out.String() + fmt.Sprintf("\nnow %v, next %d max %d", time.Now().UTC(), inv.Watch.Next, inv.Watch.Max)
}

// TestRandomHistories plays months of random events with two replicas that stop at any step. At no moment may a finding
// be missing that was there all the time or be recorded as fixed while it exists, and at rest everything is as a full
// read would find it.
func TestRandomHistories(t *testing.T) { randomHistories(t, life{}, *seeds) }

// The same with a server that has Wazuh 5, as the stand-in of it has it.
func TestRandomHistoriesOfWazuh5(t *testing.T) { randomHistories(t, life{five: true}, *seeds/4) }

// The same with the update from Wazuh 4 to Wazuh 5 on the way, between two reads or in the middle of one. The machines keep their
// IDs, and their findings come back over days.
func TestRandomHistoriesWithTheUpdate(t *testing.T) { randomHistories(t, life{moves: true}, *seeds/4) }

// The same with a second server, whose agents have the same numbers. Each server is read alone, and sometimes one stops, is
// slow or is taken over late. Nothing may happen to the hosts of the other one by that.
func TestRandomHistoriesOfTwoServers(t *testing.T) { randomHistories(t, life{two: true}, *seeds/4) }

func randomHistories(t *testing.T, kind life, count int) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(before)
	defer debug.SetGCPercent(debug.SetGCPercent(400))
	var write func(string, ...any)
	if *story != "" {
		f, err := os.Create(*story)
		ok(t, err)
		defer f.Close()
		write = func(format string, args ...any) { fmt.Fprintf(f, format+"\n", args...) }
	}
	var mu sync.Mutex
	total := map[string]int{}
	t.Run("seeds", func(t *testing.T) {
		const lanes = 4
		for lane := range lanes {
			t.Run(fmt.Sprint(lane), func(t *testing.T) {
				t.Parallel()
				list := []int{}
				for seed := *firstSeed + lane; seed < *firstSeed+count; seed += lanes {
					list = append(list, seed)
				}
				if lane == 0 && len(list) > 0 && kind == (life{}) {
					// The index is made again just after a host was read that had lost some. Fixed, back and fixed again on one day. The
					// CVE of a program that was repaired comes back with another one. All is lost, and something new was found.
					list = append(list, 595, 17623, 19207, 6942)
				}
				if lane == 0 && len(list) > 0 && kind == (life{five: true}) {
					// The index is made again, and the only record of a host gets the number that it had when it was read last, with a
					// lower score.
					list = append(list, 13612447)
				}
				for _, seed := range list {
					var log func(string, ...any)
					if seed == *firstSeed {
						log = write
					}
					t.Run(fmt.Sprint(seed), func(t *testing.T) {
						synctest.Test(t, func(t *testing.T) {
							h := playWith(t, seed, kind, log)
							mu.Lock()
							defer mu.Unlock()
							for _, x := range h.servers() {
								for k, n := range x.Asked() {
									total["asked "+k] += n
								}
							}
							total["rounds"] += h.round
							total["compared with a full read"] += len(h.compared)
							total["fixed"] += len(h.fixed)
							total["held"] += len(h.held)
							total["lost programs"] += h.losses
							total["believed early"] += h.early
							if h.moved > 0 {
								total["updated"]++
							}
							if list := h.x.Unmapped(); len(list) > 0 {
								t.Error("asked for fields that Wazuh 5 does not have:", list)
							}
						})
					})
				}
			})
		}
	})
	t.Log(total)
}

// A seed must always play the same, or a failure could not be looked at again.
func TestAHistoryPlaysTheSame(t *testing.T) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(before)
	for _, seed := range []int{9, 84, 249} {
		var first uint64
		for range 2 {
			sum := fnv.New64a()
			synctest.Test(t, func(t *testing.T) {
				playHistory(t, seed, func(format string, args ...any) { fmt.Fprintf(sum, format, args...) })
			})
			if first == 0 {
				first = sum.Sum64()
			}
			if sum.Sum64() != first {
				t.Fatalf("seed %d played differently", seed)
			}
		}
	}
}

func playHistory(t *testing.T, seed int, log func(string, ...any)) *history {
	return playWith(t, seed, life{}, log)
}

func playWith(t *testing.T, seed int, kind life, log func(string, ...any)) *history {
	two := kind.two
	time.Sleep(26 * 365 * 24 * time.Hour) // the clock of a bubble begins in 2000
	h := &history{life: kind, removed: map[string]bool{}, T: t, Rand: rand.New(rand.NewPCG(uint64(seed), 7)), seed: seed, small: seed%2 == 1, lists: seed%4 > 1, shards: 1, agents: map[string]*machine{}, fixed: map[string]bool{}, held: map[string]bool{}, gone: map[string]bool{}, compared: map[int64]bool{}, holding: map[string]holding{}, back: map[string]int{}, unstored: map[string]bool{}, listed: map[string]int{}, looked: map[string]time.Time{}, still: map[string]time.Time{}, nodes: []string{"node1", "node2"}, log: log}
	if seed%4 == 0 {
		h.nodes = h.nodes[:1]
	}
	if seed%5 == 4 {
		h.shards = 3
	}
	h.x = wazuhtest.New(h.shards)
	if kind.five {
		h.x.Become5()
	}
	h.x.Page, h.x.Log = 3+seed*7%48, log // so small that most hosts take several pages
	h.pace = scan.Pace{Full: 24 * time.Hour, Confirm: 24 * time.Hour}
	if seed%3 > 0 {
		h.pace.Full = 100000 * time.Hour // the rounds alone have to get everything right
	}
	var problems []string
	h.cfg, problems = config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
		"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	var err error
	h.db, err = store.OpenSQLite(t.Context(), ":memory:")
	ok(t, err)
	defer h.db.Close()
	if two {
		h.y = wazuhtest.New(1)
		h.y.Page, h.y.Log = 3+seed*11%48, log
	}
	h.on = [2]*Server{h.replica(), h.replica()}
	hosts := 6
	if h.small {
		hosts = 14
	}
	for range hosts {
		h.join(fmt.Sprintf("%03d", h.next), h.nodes[h.next%len(h.nodes)])
	}
	if two { // the same numbers
		for n := range 3 + h.IntN(4) {
			h.joinTo(h.y, secondKey, fmt.Sprintf("%03d", n), "far")
		}
		h.y.Refresh()
	}
	h.x.Refresh()
	h.play(60+h.IntN(140), true, func(int) time.Duration { return 15 * time.Minute })

	// Rest: everything is written, and after a while everything is known.
	for _, m := range h.agents {
		if m.Status != "active" {
			m.Status = "active"
			m.on.SetAgent(m.Agent)
		}
	}
	rest := 60
	if two {
		rest = 150 // each of them gets half
	}
	h.play(rest, false, func(i int) time.Duration {
		if i < 6 {
			return 15 * time.Minute
		}
		return 5 * time.Hour // a list that lost many programs is believed after a week
	})
	w := h.on[0].scanner
	fresh, err := w.Read(t.Context(), nil)
	if _, empty := errors.AsType[*scan.Empty](err); empty && h.y != nil && len(h.x.Findings()) == 0 {
		fresh, err = h.stored.Server("").Inv, nil // as with the second one, below
		for _, id := range slices.Collect(maps.Keys(h.agents)) {
			if triage.ServerOf(id) == "" {
				delete(h.agents, id)
			}
		}
	}
	ok(t, err)
	if h.y != nil {
		second, err := h.on[0].links.all[0].wazuh.Read(t.Context(), nil)
		if _, empty := errors.AsType[*scan.Empty](err); empty && len(h.y.Findings()) == 0 {
			// Everything there was repaired or removed. An index without findings is believed only with a proof for each of the
			// last ones, so they can stay for good, as with one server. What the first one has is compared all the same.
			second, err = h.stored.Server(secondKey).Inv, nil
			for _, id := range slices.Collect(maps.Keys(h.agents)) {
				if triage.ServerOf(id) != "" {
					delete(h.agents, id)
				}
			}
		}
		ok(t, err)
		fresh = triage.Combine([]triage.Part{{Inv: fresh}, {Key: secondKey, Inv: second}})
	}
	got, want := findings(h.stored.Inventory), findings(fresh)
	for f := range got {
		if _, there := want[f]; !there && h.stays(f) {
			delete(got, f) // on a host that is held
		}
	}
	if !maps.Equal(got, want) {
		t.Log(h.describe())
		for f, v := range want {
			if got[f] != v {
				t.Errorf("%s: %x, expected %x", f, got[f], v)
			}
		}
		for f := range got {
			if _, ok := want[f]; !ok {
				t.Errorf("%s should be gone", f)
			}
		}
		t.Fatalf("seed %d: not the same as a full read", seed)
	}
	for i, c := range fresh.CVEs {
		if at := h.stored.CVE(c.ID); at < 0 || h.stored.CVEs[at].Evaluating != fresh.CVEs[i].Evaluating {
			t.Errorf("seed %d: %s is under evaluation %d times", seed, c.ID, c.Evaluating)
		}
	}
	if n := h.x.Asked()["new"]; h.shards > 1 && n > 0 {
		t.Errorf("seed %d: asked for new records %d times, although each part of the index has numbers of its own", seed, n)
	}
	waiting, err := h.db.Pending(t.Context())
	ok(t, err)
	// One that came back only in a read whose inventory nobody stored, and went again, waits for good: the inventory that had
	// it is lost, so nobody knows from which programs it came then, and no list proves its repair. See lostUnseen in app.
	unseen := map[string]bool{}
	for _, p := range waiting {
		if n := len(p.Programs); n > 0 && p.Programs[n-1].More && h.unstored[p.CVE+" "+p.Host] {
			unseen[p.CVE+" "+p.Host] = true
		}
	}
	// Whatever went is recorded as fixed, once, although the replicas stopped in between.
	for f := range h.gone {
		_, host, _ := strings.Cut(f, " ")
		if m := h.agents[triage.AgentID(host)]; m == nil || host != m.host() || want[f] > 0 {
			continue
		}
		cve, _, _ := strings.Cut(f, " ")
		_, removed := h.agents[triage.AgentID(host)].removed[cve]
		if proof := h.provable(cve) && !removed && !unseen[f]; proof && h.recorded[f] != 1 || !proof && h.recorded[f] != 0 {
			rows, _ := h.db.ChangesOfCVE(t.Context(), cve, 1000)
			t.Errorf("seed %d: %s is gone and recorded as fixed %d times: %+v", seed, f, h.recorded[f], slices.DeleteFunc(rows, func(c store.Change) bool { return c.Host != host }))
		}
	}
	// One that came back after its fix was recorded as reopened.
	for f := range want {
		if n := h.recorded[f]; n != 0 {
			t.Errorf("seed %d: %s exists but counts as fixed %d times", seed, f, n)
		}
	}
	// Nothing waits any more that a host at rest could confirm.
	for _, p := range waiting {
		m := h.agents[triage.AgentID(p.Host)]
		if m == nil || p.Host != m.host() || !h.provable(p.CVE) || h.asSevere(p) || h.stays(p.CVE+" "+p.Host) || unseen[p.CVE+" "+p.Host] {
			continue
		}
		_, removed := m.removed[p.CVE]
		// What a list of Wazuh 5 does not have says nothing for good, see stays.
		missing := p.Why == triage.WhySignedIn || p.Why == triage.WhyWazuh5 && (h.life.five || h.moved > 0)
		if !removed && missing {
			// The host had another name when it lost the program, and with that name other programs. The list decides. One
			// of several programs with the flaw that is missing is enough: an update of the others repairs nothing in it.
			removed = slices.ContainsFunc(p.Programs, func(x triage.Program) bool { return !m.on.HasProgram(m.ID, x.Name) })
		}
		if !removed {
			t.Errorf("seed %d: %s on %s still waits since %v", seed, p.CVE, p.Host, p.Since)
		} else if !missing && !(p.Why == triage.WhyPart && h.stoodStill(p.Host)) {
			t.Errorf("seed %d: the program of %s on %s was removed, and it says %q", seed, p.CVE, p.Host, p.Why)
		}
	}
	return h
}
