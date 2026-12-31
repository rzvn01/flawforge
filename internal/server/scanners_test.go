package server

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

var mixes = flag.Int("mixes", 100, "how many random histories TestSeveralScanners plays")

// mix is a random life of some hosts and images that Wazuh and two more scanners see, with two replicas. Next to the
// app, a model keeps everything in the most obvious way.
type mix struct {
	*testing.T
	*rand.Rand
	seed   uint64
	cfg    *config.Config
	db     *store.Store
	on     [2]*Server
	stored *store.Snapshot
	data   []byte
	round  int
	story  strings.Builder

	fleet  map[string]*agent               // what Wazuh would answer, by host name
	rated  map[string]int                  // the code that Wazuh has for each CVE, which is the same on all hosts
	rates  *rand.Rand                      // of its own, so that a seed plays the same history as before
	next   int                             // agent ID
	wazuh  map[string]map[string]int       // code by CVE, by host ID, as read last
	files  map[[2]string]map[string]int    // the same of the reports, by scanner and name
	times  map[[2]string]time.Time         // of the reports
	deep   map[[2]string]map[string]bool   // what a scan with sign-in saw last
	listed map[[2]string]map[string]bool   // whether the last report with a finding listed where its package was
	ids    map[string]string               // of the hosts and images that are there, by name
	seen   map[string]map[string]int       // the first day of each finding, by host ID
	past   map[string][]gone1              // of agents that left, by name
	inUse  map[string]map[string]int       // by name, the days in the inventory that is still in use after a read that nobody stored
	net    map[string]map[string]int       // fixed minus reopened, by host ID
	waits  map[string]map[string]time.Time // gone from Wazuh, but not certain, by host ID
	kept   map[string]map[string]int       // the code of those that wait for a proof, so they are shown as before
	last   map[string]map[string]int       // the code in Wazuh, when it had them last
	back   map[string]map[string]bool      // returned to Wazuh in the last read, so that their first day is known a little longer
	ruled  map[string]map[string]bool      // decisions, by host ID
	dirty  bool                            // a replica stopped between recording and storing
	count  map[string]int
}

type agent struct {
	id    string
	found map[string]int
	lost  map[string]bool // Wazuh does not report them any more, but their programs are still there
}

func (a *agent) add(found map[string]int) {
	maps.Copy(a.found, found)
	maps.DeleteFunc(a.lost, func(cve string, _ bool) bool { _, ok := a.found[cve]; return ok })
}

// programOf is the name of the program behind a CVE, with its version in it. Names that differ only in numbers are versions of
// one program.
func programOf(cve string) string {
	return "program " + strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r - '0' + 'a'
		}
		return r
	}, cve) + " 1.0.0"
}

// Installed implements scan.Lister. Every CVE has a program of its own.
func (f fleetScanner) Installed(_ context.Context, agents, names []string) (map[string]map[string][]string, error) {
	if f.chance(0.1) {
		f.count["while Wazuh is asked"]++
		f.hand() // nothing keeps a report out while Wazuh is asked
	}
	if f.seed%4 == 3 {
		return nil, nil
	}
	out := map[string]map[string][]string{}
	for _, a := range f.fleet {
		if !slices.Contains(agents, a.id) {
			continue
		}
		out[a.id] = map[string][]string{}
		for _, name := range names {
			is := func(cve string) bool { return programOf(cve) == name }
			if slices.ContainsFunc(slices.Collect(maps.Keys(a.found)), is) || slices.ContainsFunc(slices.Collect(maps.Keys(a.lost)), func(cve string) bool { return a.lost[cve] && is(cve) }) {
				out[a.id][name] = []string{"1." + a.id} // another one on each host, so that Wazuh has not taken it back everywhere
			} else {
				out[a.id][strings.Replace(name, "1.0.0", "9.0.0", 1)] = []string{"9.0"} // the next one took its place
			}
		}
	}
	return out, nil
}

// gone tells whether Wazuh is right that a finding is not there any more.
// Without lists of programs nothing shows it.
func (m *mix) goneFrom(a *agent, cve string) bool { return m.seed%4 != 3 && !a.lost[cve] }

const confirmTime = 60 * time.Hour

var mixNames = []string{"h0", "h1", "h2", "h3", "h4", "img/a:1", "img/b:1"}

func isImage(name string) bool { return strings.HasPrefix(name, "img/") }

type fleetScanner struct{ *mix }

func (f fleetScanner) Detail(context.Context, string) (*scan.Detail, error) { return nil, nil }

func (f fleetScanner) Read(context.Context, *triage.Inventory) (*triage.Inventory, error) {
	b := triage.NewBuilder()
	for _, name := range slices.Sorted(maps.Keys(f.fleet)) {
		a := f.fleet[name]
		h := &triage.Host{ID: a.id + "@" + name, Name: name, OS: "Ubuntu 22.04", Group: "Linux", Agent: &triage.Agent{Status: "active", LastSeen: time.Now().Format(time.RFC3339)}}
		for _, cve := range slices.Sorted(maps.Keys(a.found)) {
			score := float64(a.found[cve]&127-1) / 10
			if err := b.Add(h, &triage.Record{CVE: cve, Severity: triage.Levels[a.found[cve]>>7], Score: &score, Package: programOf(cve), Condition: "Package less than 9", Seen: time.Now()}); err != nil {
				return nil, err
			}
		}
	}
	inv := b.Finish(time.Now())
	count := len(inv.Hosts)
	inv.Agents = &count
	return inv, nil
}

func (m *mix) tell(format string, args ...any) {
	fmt.Fprintf(&m.story, "%s "+format+"\n", append([]any{time.Now().UTC().Format("01-02 15h")}, args...)...)
}

func (m *mix) die(format string, args ...any) {
	m.Helper()
	text := m.story.String()
	m.Fatalf("seed %d: "+format+"\n%s", append(append([]any{m.seed}, args...), text)...)
}

func (m *mix) chance(p float64) bool { return m.Float64() < p }

func (m *mix) replica() *Server {
	s, err := prepare(m.cfg)
	ok(m.T, err)
	s.db, s.scanner, s.auth = m.db, fleetScanner{m}, auth.Demo(accounts{m.db}, true)
	ok(m.T, s.syncReports(m.Context()))
	return s
}

// ready returns a replica that knows the latest inventory of Wazuh.
func (m *mix) ready() (n int, s *Server) {
	n = m.IntN(2)
	if s = m.on[n]; m.chance(0.1) {
		s = m.replica()
		m.on[n] = s
	}
	if m.stored != nil && (s.inventory == nil || s.inventory.Version != m.stored.Version) {
		inv, err := triage.Decode(m.data)
		ok(m.T, err)
		ok(m.T, s.take(m.Context(), &store.Snapshot{Inventory: inv, Version: m.stored.Version}, time.Now()))
	}
	return n, s
}

func (m *mix) some(most int) map[string]int {
	out := map[string]int{}
	for range m.IntN(most + 1) {
		level := 1 + m.IntN(4)
		out[fmt.Sprint("CVE-2026-", m.IntN(9))] = level<<7 + 20*level + m.IntN(10) + 1
	}
	return out
}

// rate gives findings of Wazuh the code that it has for their CVE. Sometimes it rates one anew, up or down, on all hosts.
func (m *mix) rate(found map[string]int) map[string]int {
	for _, cve := range slices.Sorted(maps.Keys(found)) {
		if code, ok := m.rated[cve]; ok && m.rates.Float64() >= 0.15 {
			found[cve] = code
			continue
		}
		m.rated[cve] = found[cve]
		for _, a := range m.fleet {
			if _, has := a.found[cve]; has {
				a.found[cve] = found[cve]
			}
		}
	}
	return found
}

func today1() int { return int(time.Now().Unix() / 86400) }

func in[V any](all map[string]map[string]V, id string) map[string]V {
	if all[id] == nil {
		all[id] = map[string]V{}
	}
	return all[id]
}

// open is what is found on a host by anybody, with the highest code.
func (m *mix) open(name string) map[string]int {
	out := maps.Clone(m.wazuh[m.ids[name]])
	if out == nil {
		out = map[string]int{}
	}
	maps.Copy(out, m.kept[m.ids[name]])
	for key, found := range m.files {
		if key[1] == name {
			for cve, code := range found {
				out[cve] = max(out[cve], code)
			}
		}
	}
	return out
}

// settle works out what a step means for the findings of a host. A finding that is gone counts as fixed when fixes is true.
func (m *mix) settle(name string, before map[string]int, fixes bool) {
	id, after := m.ids[name], m.open(name)
	for cve := range after {
		if _, was := before[cve]; was {
			continue
		}
		if _, waits := m.waits[id][cve]; !waits && !m.back[id][cve] {
			in(m.seen, id)[cve] = today1()
			// The read that saw the machine as another agent was not stored. Wazuh has the finding in the inventory in use, so
			// a report that names it now has not found anything new, and the first day of Wazuh counts.
			if day, ok := m.inUse[name][cve]; ok && day < today1() {
				m.seen[id][cve] = day
			}
		}
		if m.net[id][cve] > 0 {
			m.net[id][cve]--
			m.count["reopened"]++
		}
	}
	for cve := range before {
		if _, still := after[cve]; still {
			continue
		}
		if fixes && m.wazuh[id] == nil {
			delete(m.waits[id], cve) // Wazuh does not know the host any more
		}
		if _, waits := m.waits[id][cve]; fixes && !waits {
			in(m.net, id)[cve]++
			m.count["fixed by a report"]++
		}
	}
}

// name1 is what a scanner calls a host.
func (m *mix) name1(scanner, name string) string {
	switch {
	case isImage(name):
		return name
	case scanner == "A":
		return strings.ToUpper(name) + ".example.org"
	}
	return name
}

func (m *mix) read() {
	n, s := m.ready()
	var before *triage.Inventory
	if s.inventory != nil {
		before = s.inventory.Inventory.Base()
	}
	next, err := s.scan(m.Context(), before)
	ok(m.T, err)
	s.reading.Store(false)
	if m.chance(0.15) {
		m.tell("replica %d stops before the read is stored", n)
		m.on[n], m.dirty = m.replica(), true
		m.count["stopped"]++
		// What it was certain about is recorded already.
		for name, a := range m.fleet {
			id := a.id + "@" + name
			if old := m.ids[name]; old != "" && old != id && m.reported(name) {
				if m.left(name, old); len(m.wazuh[old]) > 0 { // its days are remembered by the next read, which compares with the same inventory
					m.inUse[name] = m.past[name][len(m.past[name])-1].days
				}
				m.goOn(old, id) // so is that the reports are about this agent
				delete(m.wazuh, old)
				m.ids[name] = id
			}
			if m.ids[name] == id {
				delete(m.back, id)
				for cve := range a.found { // it has read that they are back
					if _, reported := m.open(name)[cve]; !reported && m.net[id][cve] > 0 {
						m.net[id][cve]--
					}
				}
			}
			for cve, since := range m.waits[id] {
				if _, has := a.found[cve]; m.ids[name] != id || has || time.Since(since) < confirmTime || !m.goneFrom(a, cve) {
					continue
				}
				delete(m.waits[id], cve)
				delete(m.kept[id], cve)
				if _, reported := m.open(name)[cve]; !reported {
					in(m.net, id)[cve]++
				}
			}
			for cve := range m.wazuh[id] {
				if _, has := a.found[cve]; !has {
					in(m.waits, id)[cve] = time.Now()
				}
			}
		}
		return
	}
	m.dirty = false
	clear(m.inUse)
	m.stored = &store.Snapshot{Inventory: next, Version: fmt.Sprint(m.round)}
	m.data = packedUp(next)
	ok(m.T, s.take(m.Context(), m.stored, time.Now()))

	shown := map[string]map[string]int{}
	for name, a := range m.fleet {
		shown[a.id+"@"+name] = maps.Clone(a.found)
	}
	for _, name := range mixNames {
		opened := m.open(name)
		a := m.fleet[name]
		if a == nil {
			m.left(name, m.ids[name])
			delete(m.wazuh, m.ids[name])
			delete(m.kept, m.ids[name])
			if !m.reported(name) {
				delete(m.ids, name)
			}
			continue
		}
		id := a.id + "@" + name
		if old := m.ids[name]; old != "" && old != id {
			if m.reported(name) { // the host goes on under a new ID
				m.goOn(old, id)
			}
			m.left(name, old)
			// What only the earlier agent had goes with it, as always when an agent is enrolled again.
			delete(m.wazuh, old)
			delete(m.kept, old)
			opened = m.open(name)
		}
		m.ids[name] = id
		had := m.wazuh[id]
		m.wazuh[id] = shown[id]
		for cve, code := range had {
			if _, still := shown[id][cve]; !still {
				in(m.waits, id)[cve], in(m.last, id)[cve] = time.Now(), code
				in(m.kept, id)[cve] = code // it stays open until something proves that it was repaired
			}
		}
		for cve := range shown[id] {
			delete(m.kept[id], cve)
		}
		m.settle(name, opened, false)
		delete(m.back, id)
		for cve := range shown[id] {
			for _, p := range m.past[name] {
				if day, ok := p.days[cve]; ok && today1()-p.day <= 90 && day < m.seen[id][cve] {
					m.seen[id][cve] = day
					m.count["enrolled again"]++
				}
			}
		}
		for cve, since := range m.waits[id] {
			if _, back := shown[id][cve]; back {
				delete(m.waits[id], cve)
				in(m.back, id)[cve] = true
			} else if time.Since(since) >= confirmTime && !m.goneFrom(a, cve) {
				m.count["still installed"]++
				in(m.kept, id)[cve] = m.last[id][cve]
			} else if time.Since(since) >= confirmTime {
				delete(m.waits[id], cve)
				delete(m.kept[id], cve)
				if _, still := m.open(name)[cve]; !still {
					in(m.net, id)[cve]++
					m.count["fixed in Wazuh"]++
				} else {
					m.count["gone from Wazuh, still in a report"]++
				}
			}
		}
	}
	m.tell("replica %d has read %v", n, shown)
}

// left remembers the days of what Wazuh knew about an agent that has gone. When the machine is there again under another
// ID, they go on.
func (m *mix) left(name, id string) {
	if len(m.wazuh[id]) == 0 {
		return
	}
	days := map[string]int{}
	for cve := range m.wazuh[id] {
		days[cve] = m.seen[id][cve]
	}
	for cve := range m.waits[id] {
		days[cve] = m.seen[id][cve]
	}
	m.past[name] = append(m.past[name], gone1{today1(), days})
}

type gone1 struct {
	day  int
	days map[string]int
}

func (m *mix) goOn(old, id string) {
	m.seen[id], m.net[id], m.ruled[id] = m.seen[old], m.net[old], m.ruled[old]
}

func (m *mix) reported(name string) bool {
	return m.files[[2]string{"A", name}] != nil || m.files[[2]string{"B", name}] != nil
}

func (m *mix) hand() {
	scanner, name := []string{"A", "B"}[m.IntN(2)], mixNames[m.IntN(len(mixNames))]
	key := [2]string{scanner, name}
	n, s := m.ready()
	r := parser.Report{Scanner: scanner, Scanned: time.Now(), Asset: parser.Asset{Kind: "host", Name: m.name1(scanner, name), OS: "os of " + scanner}}
	if isImage(name) {
		r.Asset.Kind = "image"
	}
	found := m.some(8)
	if m.files[key] != nil && m.chance(0.6) { // mostly the same as before
		found = maps.Clone(m.files[key])
		for _, cve := range slices.Sorted(maps.Keys(found)) {
			if m.chance(0.3) {
				delete(found, cve)
			}
		}
		maps.Copy(found, m.some(1))
	}
	late := m.files[key] != nil && m.chance(0.15)
	if late {
		r.Scanned = m.times[key].Add(-time.Hour)
	}
	for _, cve := range slices.Sorted(maps.Keys(found)) {
		score := float64(found[cve]&127-1) / 10
		r.Findings = append(r.Findings, parser.Finding{CVE: cve, Package: "package of " + cve, Installed: "1", Severity: string(triage.Levels[found[cve]>>7]), Score: &score})
	}
	if m.chance(0.15) {
		r.Partial = "it stopped"
	}
	if scanner == "B" && m.chance(0.6) { // A always signs in
		r.NoSignIn = "no sign-in"
	}
	whole := r.Partial == "" && r.NoSignIn == ""
	if whole { // the list shows each package that is gone; without it, nobody shows a repair
		r.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
		for _, f := range r.Findings {
			r.Packages.Put("deb", f.Package, f.Installed)
		}
	}
	got, err := s.takeReports(m.Context(), []parser.Report{r}, handedBy{who: "test"})
	ok(m.T, err)
	m.tell("replica %d takes %s about %s, late %v: %v -> %+v", n, scanner, name, late, found, got[0])
	if !late {
		deep, listed := map[string]bool{}, map[string]bool{}
		for cve := range found {
			deep[cve], listed[cve] = r.NoSignIn == "", whole
		}
		for cve, code := range m.files[key] {
			if _, has := found[cve]; has {
				continue
			}
			// What is missing stays, also when the report that had it did not list where its package was.
			if !whole || !m.listed[key][cve] {
				found[cve], deep[cve], listed[cve] = code, m.deep[key][cve], m.listed[key][cve]
				m.count["kept"]++
			}
		}
		m.deep[key], m.listed[key] = deep, listed
	}
	if (got[0].Refused != "") != late {
		m.die("refused: %q", got[0].Refused)
	}
	if late {
		m.count["late"]++
		return
	}
	news, gone := 0, 0
	for cve := range found {
		if _, had := m.files[key][cve]; !had {
			news++
		}
	}
	for cve := range m.files[key] {
		if _, has := found[cve]; !has {
			gone++
		}
	}
	if got[0].New != news || got[0].Gone != gone {
		m.die("%d new and %d gone, expected %d and %d", got[0].New, got[0].Gone, news, gone)
	}
	if known := m.ids[name]; known != "" && known != got[0].Host && !m.dirty {
		m.die("%s is %s now and was %s", name, got[0].Host, known)
	}
	before := m.open(name)
	if m.ids[name] == "" {
		m.ids[name] = got[0].Host
	}
	m.files[key], m.times[key] = found, r.Scanned
	m.settle(name, before, true)
}

func (m *mix) remove() {
	keys := slices.SortedFunc(maps.Keys(m.files), func(a, b [2]string) int { return strings.Compare(a[0]+a[1], b[0]+b[1]) })
	if len(keys) == 0 {
		return
	}
	key := keys[m.IntN(len(keys))]
	n, s := m.ready()
	ok(m.T, s.syncReports(m.Context()))
	id := ""
	for _, a := range s.reports.Load().All() {
		if a.Scanner == key[0] && a.Name == m.name1(key[0], key[1]) {
			id = a.ID
		}
	}
	(&person{t: m.T}).v1(s, "DELETE /assets/"+segment(id), nil, 204)
	m.tell("replica %d removes %v", n, key)
	before := m.open(key[1])
	delete(m.files, key)
	m.settle(key[1], before, false)
	if m.wazuh[m.ids[key[1]]] == nil && !m.reported(key[1]) {
		delete(m.ids, key[1])
	}
}

func (m *mix) rule() {
	name := mixNames[m.IntN(len(mixNames))]
	id := m.ids[name]
	cves := slices.Sorted(maps.Keys(m.open(name)))
	if id == "" || len(cves) == 0 || m.dirty {
		return
	}
	cve := cves[m.IntN(len(cves))]
	_, s := m.ready()
	ok(m.T, s.db.Append(m.Context(), []triage.Event{{ID: fmt.Sprint("e", m.round), CVE: cve, Scope: "host", Value: id, Hosts: []string{id}, State: "Duplicate", MaxSeverity: "Critical", At: store.Stamp(time.Now())}}, len(s.db.Events()), ""))
	m.tell("a decision about %s on %s", cve, id)
	in(m.ruled, id)[cve] = true
}

type finding1 struct {
	code, seen int
	by         string
	ruled      bool
}

func (m *mix) check() {
	if m.stored == nil || m.dirty { // a host can be there twice until the next read
		return
	}
	want := map[string]finding1{}
	for name, id := range m.ids {
		for cve, code := range m.open(name) {
			f := finding1{code: code, seen: m.seen[id][cve], ruled: m.ruled[id][cve]}
			if _, has := m.wazuh[id][cve]; has || m.kept[id][cve] > 0 {
				f.by = "Wazuh"
			}
			for _, scanner := range []string{"A", "B"} {
				if _, has := m.files[[2]string{scanner, name}][cve]; has {
					f.by += scanner
				}
			}
			want[name+" "+cve] = f
		}
	}
	for _, s := range m.on {
		if s.inventory == nil || s.inventory.Version != m.stored.Version {
			continue
		}
		ok(m.T, s.syncReports(m.Context()))
		now := s.fresh()
		got := map[string]finding1{}
		for i := range now.Inv.CVEs {
			for p := int(now.Inv.First[i]); p < int(now.Inv.First[i+1]); p++ {
				h := &now.Inv.Hosts[now.Inv.On[p]]
				names := now.Inv.Names(now.Inv.Of(p))
				slices.SortFunc(names, func(a, b string) int {
					return strings.Compare(strings.Replace(a, "Wazuh", "", 1), strings.Replace(b, "Wazuh", "", 1))
				})
				f := finding1{code: int(now.Inv.Code[p]), seen: int(now.Inv.Seen[p]), by: strings.Join(names, "")}
				if applied := now.Sum.Applied[i]; applied != nil {
					f.ruled = applied[p-int(now.Inv.First[i])] != nil
				}
				name, _, _ := strings.Cut(strings.ToLower(h.Name), ".")
				if _, twice := got[name+" "+now.Inv.CVEs[i].ID]; twice {
					m.die("%s is there twice", name)
				}
				got[name+" "+now.Inv.CVEs[i].ID] = f
			}
		}
		if !maps.Equal(got, want) {
			for f := range got {
				if got[f] == want[f] {
					delete(got, f)
					delete(want, f)
				}
			}
			m.die("got\n%v\nwant\n%v", got, want)
		}
	}
	for name, id := range m.ids {
		of, _, _ := strings.Cut(id, ":1") // the history has an image without its tag
		rows, err := m.db.HistoryOfHost(m.Context(), id, 100000, of)
		ok(m.T, err)
		net := map[string]int{}
		for _, r := range rows {
			if r.Kind == store.Fixed && r.Proof.String() == "" {
				m.die("%s on %s counts as fixed, and nobody can say what was seen", r.CVE, id)
			}
			if r.Kind == store.Unreported {
				continue
			}
			if r.Kind == store.Fixed {
				net[r.CVE]++
			} else {
				net[r.CVE]--
			}
		}
		for cve := range m.net[id] {
			if m.net[id][cve] != net[cve] {
				m.die("%s on %s (%s) counts as fixed %d times, expected %d", cve, name, id, net[cve], m.net[id][cve])
			}
			delete(net, cve)
		}
		for cve, n := range net {
			if n != 0 {
				m.die("%s on %s (%s) counts as fixed %d times, expected never", cve, name, id, n)
			}
		}
	}
}

func (m *mix) step() {
	switch p := m.Float64(); {
	case p < 0.35 || m.stored == nil:
		m.read()
	case p < 0.75:
		m.hand()
	case p < 0.80:
		m.remove()
	case p < 0.88:
		m.rule()
	case p < 0.94: // what Wazuh knows changes at once
		name := mixNames[m.IntN(5)]
		if m.fleet[name] != nil && len(m.fleet) == 1 {
			return // an empty index is refused
		}
		if m.fleet[name] != nil {
			m.tell("%s leaves Wazuh", name)
			delete(m.fleet, name)
			return
		}
		m.next++
		m.fleet[name] = &agent{fmt.Sprintf("%03d", m.next), map[string]int{"CVE-2020-1": 1<<7 + 21}, map[string]bool{}}
		m.fleet[name].add(m.rate(m.some(8)))
		m.tell("%s joins Wazuh as %s", name, m.fleet[name].id)
	default:
		for _, name := range slices.Sorted(maps.Keys(m.fleet)) {
			a := m.fleet[name]
			for _, cve := range slices.Sorted(maps.Keys(m.some(3))) {
				if _, has := a.found[cve]; has && m.chance(0.4) {
					a.lost[cve] = true
				} else {
					delete(a.lost, cve) // removed or updated
				}
				delete(a.found, cve)
			}
			a.add(m.rate(m.some(2)))
		}
	}
}

// TestSeveralScanners compares the app with the model after every step: which findings are there, how severe and since
// when, who reports them, which decisions apply, and what counts as fixed.
func TestSeveralScanners(t *testing.T) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError})))
	defer slog.SetDefault(before)
	total := map[string]int{}
	// The other replica has recorded a fix just before a report brings the finding back, or has kept one open just before
	// a report loses it. A host has another ID in Wazuh, and the round that found out was not stored. A finding was back in
	// Wazuh when the host left.
	seeds := []int{1001, 4065, 3067, 3610}
	for n := range *mixes {
		seeds = append(seeds, *firstSeed+n)
	}
	for _, seed := range seeds {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(26 * 365 * 24 * time.Hour)
			m := &mix{T: t, Rand: rand.New(rand.NewPCG(uint64(seed), 3)), seed: uint64(seed), fleet: map[string]*agent{}, rated: map[string]int{}, rates: rand.New(rand.NewPCG(uint64(seed), 4)), wazuh: map[string]map[string]int{}, files: map[[2]string]map[string]int{}, times: map[[2]string]time.Time{}, deep: map[[2]string]map[string]bool{}, listed: map[[2]string]map[string]bool{},
				ids: map[string]string{}, seen: map[string]map[string]int{}, past: map[string][]gone1{}, inUse: map[string]map[string]int{}, net: map[string]map[string]int{}, waits: map[string]map[string]time.Time{}, ruled: map[string]map[string]bool{}, kept: map[string]map[string]int{}, last: map[string]map[string]int{}, back: map[string]map[string]bool{}, count: total}
			var problems []string
			m.cfg, problems = config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
				"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off", "LISTEN_MINUTES": "0", "FIX_CONFIRM_HOURS": "60", "QUIET_DAYS": "0"}))
			if len(problems) > 0 {
				t.Fatal(problems)
			}
			var err error
			m.db, err = store.OpenSQLite(t.Context(), ":memory:")
			ok(t, err)
			defer m.db.Close()
			m.on = [2]*Server{m.replica(), m.replica()}
			for _, name := range mixNames[:3] {
				m.next++
				m.fleet[name] = &agent{fmt.Sprintf("%03d", m.next), map[string]int{"CVE-2020-1": 1<<7 + 21}, map[string]bool{}}
			}
			for m.round = range 80 {
				m.step()
				m.check()
				time.Sleep(25*time.Hour + time.Duration(m.IntN(20))*time.Hour)
			}
		})
	}
	t.Log(total)
}

// Two servers of Wazuh with feeds of different days rate the same CVE differently. Each host shows what is said about it.
// When one loses the finding and gets it back with a lower rating, nobody can tell whether that is the same one as long as
// another host is rated as before: nothing gets lower, and nothing counts as fixed. Then the new rating counts.
func TestTwoRatingsOfOneCVE(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := newUpgraded(t)
		defer u.db.Close()
		u.scanner.(*scan.Wazuh).Memory = &programMemory{s: u.Server}
		const cve = "CVE-2027-1234"
		write := func(id, severity string, score float64) wazuhtest.Record {
			r := u.record(id, 0)
			r.CVE, r.Package, r.Version, r.Severity, r.Score = cve, "openssl", "1", severity, score
			u.x.Write(r, false)
			return r
		}
		for _, id := range []string{"001", "002"} {
			u.x.SetProgram(id, "openssl", "1")
			u.x.SetProgram(id, "p", "1")
		}
		mine := write("001", "High", 8.1)
		write("002", "High", 8.1)
		shown := func(what, first, second string) {
			t.Helper()
			for range 4 * 80 { // longer than a fix has to wait for its proof
				ok(t, u.round())
			}
			inv := u.fresh().Inv
			var got []string
			for n := range inv.Hosts {
				if i := inv.CVE(cve); i >= 0 && inv.Finding(i, n) >= 0 {
					got = append(got, string(triage.Levels[inv.Code[inv.Finding(i, n)]>>7]))
				}
			}
			equal(t, what, got, fmt.Sprint([]string{first, second}))
			rows, err := u.db.ChangesOfCVE(t.Context(), cve, 10)
			ok(t, err)
			equal(t, what+", the history", len(rows), 0)
		}
		shown("the same rating", "High", "High")
		u.x.Delete(mine.Key(), false)
		shown("one lost it, and its program is there", "High", "High")
		write("001", "Low", 3.1)
		shown("back with a lower rating, the other one as before", "High", "High")
		write("002", "Low", 3.1)
		shown("rated anew for both", "Low", "Low")
		write("001", "Critical", 9.8)
		shown("each its own", "Critical", "Low")
	})
}
