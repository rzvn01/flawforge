package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/triage"
)

// listener reads the fake with a clock that only pauses and tests move.
type listener struct {
	*Wazuh
	x      *wazuhtest.Server
	clock  time.Time
	pauses []time.Duration
	page   time.Duration // how long a page takes
	kinds  []string
}

func listen(t *testing.T, shards int, pace Pace) *listener {
	t.Helper()
	l := &listener{x: wazuhtest.New(shards), clock: testNow}
	l.x.Before = func(kind string) int {
		l.kinds = append(l.kinds, kind)
		l.clock = l.clock.Add(l.page)
		return 0
	}
	w, err := NewWazuh(WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: pace}, Tools{Client: &http.Client{Transport: l.x}, Now: func() time.Time { return l.clock },
		Sleep: func(_ context.Context, d time.Duration) error {
			l.pauses, l.clock = append(l.pauses, d), l.clock.Add(d)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	l.Wazuh = w
	return l
}

func (l *listener) host(id string, cves int) {
	l.x.SetAgent(wazuhtest.Agent{ID: id, Name: "h" + id, OS: "Ubuntu", Status: "active"})
	for i := range cves {
		l.x.Write(l.record(id, i), false)
	}
}

func (l *listener) record(id string, cve int) wazuhtest.Record {
	return wazuhtest.Record{Agent: id, Name: "h" + id, OS: "Ubuntu", Package: "p", Version: "1", CVE: fmt.Sprint("CVE-", cve), Severity: "High", Score: 7.5, Detected: testNow.AddDate(0, 0, -9)}
}

// round makes a round a quarter of an hour after the one before.
func (l *listener) round(t *testing.T, before *triage.Inventory) *triage.Inventory {
	t.Helper()
	l.clock, l.kinds, l.pauses = l.clock.Add(15*time.Minute), nil, nil
	next, err := l.Round(t.Context(), before, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func (l *listener) read(kind string) (n int) {
	for _, k := range l.kinds {
		if k == kind {
			n++
		}
	}
	return
}

func TestRoundsReadOnlyWhatChanged(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	l.host("002", 5)
	inv := l.round(t, nil)
	if inv.Count() != 10 || l.read("full") != 1 {
		t.Fatalf("%d findings, asked %v", inv.Count(), l.kinds)
	}
	inv = l.round(t, l.round(t, inv))
	if want := []string{"look"}; !slices.Equal(l.kinds, want) {
		t.Errorf("asked %v without news", l.kinds)
	}
	// Found although Wazuh dates it long ago; it adds only, and the severity cannot fall yet.
	old := l.record("001", 77)
	old.Detected = testNow.AddDate(-3, 0, 0)
	l.x.Write(old, false)
	low := l.record("001", 1)
	low.Severity, low.Score = "Low", 1
	l.x.Write(low, false)
	inv = l.round(t, inv)
	at := func(cve string) int { return inv.Finding(inv.CVE(cve), inv.Host("001@h001")) }
	if inv.CVE("CVE-77") < 0 || inv.Code[at("CVE-1")]>>7 != 3 || l.read("hosts") != 0 {
		t.Errorf("after the first look: %v", l.kinds)
	}
	inv = l.round(t, inv)
	if inv.Code[at("CVE-1")]>>7 != 1 || l.read("hosts") != 1 || inv.Watch.AgentsRead != 1 {
		t.Errorf("at rest: severity %d, asked %v", inv.Code[at("CVE-1")]>>7, l.kinds)
	}
	// Changed again, but read less than six hours ago.
	l.x.Write(l.record("001", 2), false)
	for range 4 {
		inv = l.round(t, inv)
	}
	if l.read("hosts") != 0 {
		t.Error("read twice in six hours")
	}
	l.clock = l.clock.Add(6 * time.Hour)
	if inv = l.round(t, inv); l.read("hosts") != 1 {
		t.Error("not read after six hours")
	}
	// A day later everything is compared.
	l.clock = l.clock.Add(25 * time.Hour)
	if inv = l.round(t, inv); l.read("full") != 1 || inv.Watch.Drift == nil || *inv.Watch.Drift != (triage.Drift{Hosts: 2}) {
		t.Errorf("drift %+v, asked %v", inv.Watch.Drift, l.kinds)
	}
	// An error of the rounds would show.
	wrong := *inv
	wrong.Code, wrong.On = slices.Clone(inv.Code), slices.Clone(inv.On)
	wrong.Code[0]++
	l.clock = l.clock.Add(25 * time.Hour)
	if d := l.round(t, &wrong).Watch.Drift; d.Changed != 1 || d.Missing+d.Extra != 0 {
		t.Errorf("drift %+v", d)
	}
}

// Somebody presses Sync: a host that changed is read although that was done a short time ago, but only when it is at rest,
// and the press still counts then. A host that did not change is not read.
func TestAskedFor(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	l.host("002", 5)
	step := func(inv *triage.Inventory, asked bool) *triage.Inventory {
		t.Helper()
		l.clock, l.kinds = l.clock.Add(15*time.Minute), nil
		next, err := l.Round(t.Context(), inv, nil, asked)
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	fix := func(cve int) {
		r := l.record("001", cve)
		l.x.Delete(r.Key(), false)
	}
	inv := step(nil, false)
	fix(0)
	inv = step(step(inv, false), false)
	if l.read("hosts") != 1 || inv.Count() != 9 {
		t.Fatalf("%d findings, asked %v", inv.Count(), l.kinds)
	}
	if inv = step(inv, true); l.read("hosts") != 0 {
		t.Error("read without a change")
	}
	fix(1)
	if inv = step(inv, true); l.read("hosts") != 0 || !inv.Watch.Agents["001"].Asked || inv.Watch.Agents["002"] != nil && inv.Watch.Agents["002"].Asked {
		t.Errorf("not at rest: asked %v", l.kinds)
	}
	if inv = step(inv, false); l.read("hosts") != 1 || inv.Watch.AgentsRead != 1 || inv.Count() != 8 || inv.Watch.Agents["001"].Asked {
		t.Errorf("at rest: %d findings, asked %v", inv.Count(), l.kinds)
	}
	// Without another press it waits, and with one it does not.
	fix(2)
	inv = step(step(step(inv, false), false), false)
	if inv.Count() != 8 {
		t.Errorf("not asked for: %d findings", inv.Count())
	}
	if inv = step(inv, true); l.read("hosts") != 1 || inv.Count() != 7 {
		t.Errorf("asked for: %d findings, asked %v", inv.Count(), l.kinds)
	}
}

// As long as the complete read of a day fails, a host that somebody asked for is read once and not in every round.
func TestAskedForWhileTheFullReadFails(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	inv := l.round(t, nil)
	count := l.x.Before
	l.x.Before = func(kind string) int {
		if count(kind); kind == "full" {
			return http.StatusInternalServerError
		}
		return 0
	}
	l.clock = l.clock.Add(25 * time.Hour)
	gone := l.record("001", 1)
	l.x.Delete(gone.Key(), false)
	hosts := 0
	for n := range 8 {
		l.clock, l.kinds = l.clock.Add(15*time.Minute), nil
		next, err := l.Round(t.Context(), inv, nil, n == 1)
		if next != nil {
			inv = next
		} else if err == nil {
			t.Fatal("neither a result nor an error")
		}
		hosts += l.read("hosts")
	}
	if hosts != 1 || inv.Count() != 5 {
		t.Errorf("read %d times, %d findings", hosts, inv.Count())
	}
}

// The index is made again between the look and the full read of one round. Its numbers begin again, so the records of a
// host can have the numbers that other records had when it was last read. That is no host that did not change: the look
// has seen other numbers, so it is not compared, and it only gains.
func TestAnIndexMadeAgainAfterTheLookIsNotCompared(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 3)
	inv := l.round(t, nil)
	gone := l.record("001", 1)
	l.x.Delete(gone.Key(), false)
	l.x.Write(l.record("001", 9), false)
	l.clock = l.clock.Add(25 * time.Hour)
	count := l.x.Before
	l.x.Before = func(kind string) int {
		if kind == "full" {
			l.x.Recreate("states-2", 1)
			for _, cve := range []int{0, 9, 2} {
				l.x.Write(l.record("001", cve), false)
			}
		}
		return count(kind)
	}
	inv = l.round(t, inv)
	if d := inv.Watch.Drift; l.read("full") != 1 || d == nil || *d != (triage.Drift{Skipped: 1}) {
		t.Errorf("drift %+v, asked %v", d, l.kinds)
	}
	if inv.CVE("CVE-1") < 0 || inv.CVE("CVE-9") < 0 || inv.Count() != 4 {
		t.Errorf("%d findings", inv.Count())
	}
}

// The same, and the new index happens to have as many records with the same numbers as the look has seen. Nothing in the
// numbers tells that. The host is taken as it was read, which is what the index has now. The next look sees the other
// index, and what is missing is left to the proof, see triage.Judge: a list of programs has to show the repair.
func TestAnIndexMadeAgainWithTheSameNumbers(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 3)
	inv := l.round(t, nil)
	l.clock = l.clock.Add(25 * time.Hour)
	count, again := l.x.Before, false
	l.x.Before = func(kind string) int {
		if kind == "full" && !again {
			again = true
			l.x.Recreate("states-2", 1)
			for _, cve := range []int{0, 9, 2} {
				l.x.Write(l.record("001", cve), false)
			}
		}
		return count(kind)
	}
	inv = l.round(t, inv)
	if !again || inv.CVE("CVE-9") < 0 || inv.Count() != 3 {
		t.Errorf("%d findings, not those of the new index, asked %v", inv.Count(), l.kinds)
	}
	// Wazuh finds the last one again, so it is there after the next rounds.
	l.x.Write(l.record("001", 1), false)
	for range 3 {
		l.clock = l.clock.Add(time.Hour)
		inv = l.round(t, inv)
	}
	if inv.CVE("CVE-1") < 0 || inv.Count() != 4 || inv.Watch.Index != "states-2" {
		t.Errorf("%d findings of %s", inv.Count(), inv.Watch.Index)
	}
}

// A host with more records than fit on a page.
func TestAHostIsReadPageByPage(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.x.Page = 4
	l.host("001", 11)
	inv := l.round(t, nil)
	l.x.Write(l.record("001", 77), false)
	inv = l.round(t, l.round(t, inv))
	if l.read("hosts") != 1 || l.read("page") != 2 || inv.Watch.AgentsRead != 1 || inv.Count() != 12 {
		t.Errorf("%d findings, asked %v", inv.Count(), l.kinds)
	}
}

func TestLooksThatProveNothing(t *testing.T) {
	good := `{"timed_out":false,"_shards":{"total":1,"failed":0},"hits":{"hits":[{"_index":"i"}]},"aggregations":{"agents":{"sum_other_doc_count":0,"buckets":[{"key":"001","doc_count":1,"max":{"value":5.0},"sum":{"value":5.0}}]}}}`
	for name, answer := range map[string]string{
		"good": good, "failed": strings.Replace(good, `"failed":0`, `"failed":1`, 1), "slow": strings.Replace(good, `"timed_out":false`, `"timed_out":true`, 1),
		"cut off": strings.Replace(good, `count":0`, `count":7`, 1), "empty": strings.Replace(good, `{"_index":"i"}`, ``, 1), "nothing": `{}`,
	} {
		w := indexer(t, WazuhConfig{}, func(*http.Request, string) (int, any) { return 200, answer })
		if _, err := w.look(t.Context()); (err == nil) != (name == "good") {
			t.Errorf("%s: %v", name, err)
		}
	}
	l := listen(t, 1, Pace{})
	for i := range 10 {
		l.host(fmt.Sprintf("%03d", i), 3)
	}
	inv := l.round(t, nil)
	for i := range 4 {
		for cve := range 3 {
			r := l.record(fmt.Sprintf("%03d", i), cve)
			l.x.Delete(r.Key(), false)
		}
	}
	if next, err := l.Round(t.Context(), inv, nil, false); next != nil || err == nil || !strings.Contains(err.Error(), "drop") {
		t.Errorf("a half-empty index was believed: %v", err)
	}
	// The same is right when somebody removed these agents.
	for i := range 4 {
		l.x.SetAgent(wazuhtest.Agent{ID: fmt.Sprintf("%03d", i)})
	}
	if next, err := l.Round(t.Context(), inv, nil, false); err != nil || next == nil {
		t.Errorf("agents that were removed: %v", err)
	}
}

func TestABusyIndexerIsLeft(t *testing.T) {
	for kind, kept := range map[string]bool{"look": false, "new": true, "hosts": true} {
		l := listen(t, 1, Pace{})
		l.host("001", 5)
		l.host("002", 5)
		inv := l.round(t, l.round(t, l.round(t, nil)))
		l.x.Write(l.record("001", 50), false)
		inv = l.round(t, inv)
		l.x.Write(l.record("002", 60), false)
		l.clock = l.clock.Add(15 * time.Minute)
		l.x.Before = func(k string) int {
			if k == kind {
				return http.StatusTooManyRequests
			}
			return 0
		}
		next, err := l.Round(t.Context(), inv, nil, false)
		if !errors.Is(err, ErrBusy) || (next != nil) != kept {
			t.Errorf("%s: %v, kept %v", kind, err, next != nil)
		}
		if kind == "hosts" && next.CVE("CVE-60") < 0 {
			t.Error("what was read before is lost")
		}
	}
	slow := indexer(t, WazuhConfig{}, func(*http.Request, string) (int, any) { return 200, "" })
	slow.Client = &http.Client{Transport: waits{}}
	if err := slow.send(t.Context(), http.MethodPost, "/", nil, nil, time.Millisecond); !errors.Is(err, ErrBusy) {
		t.Errorf("too slow: %v", err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if err := slow.send(ctx, http.MethodPost, "/", nil, nil, time.Minute); err == nil || errors.Is(err, ErrBusy) {
		t.Errorf("stopped: %v", err)
	}
}

type waits struct{}

func (waits) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

// The hosts that waited longest come first, the pauses are long but not endless, and what does not fit goes on later.
func TestARoundIsShort(t *testing.T) {
	l := listen(t, 1, Pace{})
	for i := range 250 {
		l.host(fmt.Sprintf("%03d", i), 2)
	}
	inv := l.round(t, l.round(t, l.round(t, nil)))
	for i := 249; i >= 0; i-- {
		l.x.Write(l.record(fmt.Sprintf("%03d", i), 0), false)
		if i == 200 {
			inv = l.round(t, inv) // 200 to 249 changed a round earlier than the others
			l.page = 6 * time.Second
			l.x.Page = 40
		}
	}
	l.page = 0
	inv = l.round(t, inv)
	l.page = time.Minute
	inv = l.round(t, inv)
	if slices.Max(l.pauses) != 20*time.Second {
		t.Errorf("pauses %v", l.pauses)
	}
	first := inv.Watch.AgentsRead
	if first == 0 || first == 250 {
		t.Fatalf("%d agents in one round", first)
	}
	for id, a := range inv.Watch.Agents {
		if a.Behind() && id >= "200" {
			t.Errorf("%s waited longer than others that were read", id)
		}
	}
	l.page = 0
	for range 3 {
		inv = l.round(t, inv)
	}
	for id, a := range inv.Watch.Agents {
		if a.Behind() {
			t.Errorf("%s was forgotten", id)
		}
	}
}

// An inventory of an earlier version has no marks. A host that Wazuh is just scanning must not lose its findings.
func TestTheFirstRoundAfterAnUpgrade(t *testing.T) {
	for _, shards := range []int{1, 3} {
		l := listen(t, shards, Pace{})
		l.host("001", 5)
		l.host("002", 40)
		before, err := l.Read(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		// Fixed before the upgrade, and a host whose records go while it runs.
		r := l.record("001", 4)
		l.x.Delete(r.Key(), false)
		l.x.Before = func(kind string) int {
			if kind == "full" {
				for cve := range 40 {
					r := l.record("002", cve)
					l.x.Delete(r.Key(), false)
				}
			}
			return 0
		}
		inv := l.round(t, before)
		l.x.Before = nil
		if n := inv.Count(); n != 44 || inv.Watch == nil || inv.Watch.Drift != nil {
			t.Errorf("%d findings after the upgrade, expected 4 and 40", n)
		}
		for cve := range 40 {
			l.x.Write(l.record("002", cve), false)
		}
		for range 3 {
			inv = l.round(t, inv)
		}
		if n := inv.Count(); n != 44 {
			t.Errorf("%d findings later", n)
		}
	}
}

// Nothing looks like nothing: a host that was empty at two looks may have had its findings in between.
func TestAnEmptyHostNeedsMoreLooks(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 3)
	l.host("002", 5)
	inv := l.round(t, l.round(t, nil))
	empty := func() {
		for cve := range 3 {
			r := l.record("001", cve)
			l.x.Write(r, false)
			l.x.Delete(r.Key(), false)
		}
	}
	for range 4 {
		empty()
		if inv = l.round(t, inv); inv.Count() != 8 {
			t.Fatalf("%d findings while the host is written again", inv.Count())
		}
	}
	for range 5 {
		inv = l.round(t, inv)
	}
	if h := inv.Hosts[inv.Host("001@h001")]; inv.Count() != 8 || h.HeldSince == "" {
		t.Errorf("%d findings, held since %q, after the host stayed empty for an hour", inv.Count(), h.HeldSince)
	}
	for hours := range 60 {
		for range 4 {
			inv = l.round(t, inv)
		}
		if hours < 47 && inv.Count() != 8 {
			t.Fatalf("%d findings after %d hours", inv.Count(), hours)
		}
	}
	if inv.Count() != 5 {
		t.Errorf("%d findings after two days", inv.Count())
	}
}

// Hosts that become clean one after another are held at the same time. That must not look like a half-empty index, or
// nothing would be read any more and the hold would never end.
func TestManyHeldHostsAreNoHalfEmptyIndex(t *testing.T) {
	l := listen(t, 1, Pace{})
	for i := range 10 {
		l.host(fmt.Sprintf("%03d", i), 3)
	}
	inv := l.round(t, l.round(t, nil))
	for i := range 7 {
		l.x.Wipe(fmt.Sprintf("%03d", i))
		for range 8 {
			inv = l.round(t, inv)
		}
		if inv.Count() != 30 {
			t.Fatalf("%d findings with %d empty hosts", inv.Count(), i+1)
		}
	}
	for range 60 * 4 {
		inv = l.round(t, inv)
	}
	if inv.Count() != 9 {
		t.Errorf("%d findings after two days", inv.Count())
	}
}

// The list of agents can be missing just when everything is read. A host whose findings are being written again is then
// in no answer at all, but it must not be gone.
func TestAFullReadWithoutTheListOfAgents(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 80)
	l.host("002", 5)
	l.host("003", 0)
	inv := l.round(t, l.round(t, nil))
	for cve := range 80 {
		r := l.record("001", cve)
		l.x.Delete(r.Key(), false)
	}
	for range 5 {
		inv = l.round(t, inv)
	}
	l.x.Before = func(kind string) int {
		l.kinds = append(l.kinds, kind)
		if kind == "agents" {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	l.clock = l.clock.Add(25 * time.Hour)
	for range 2 {
		inv = l.round(t, inv)
	}
	n := inv.Host("001@h001")
	if inv.Count() != 85 || n < 0 || inv.Hosts[n].HeldSince == "" || inv.Host("003@h003") < 0 || inv.Hosts[n].Agent.Status != "active" || *inv.Agents != 3 {
		t.Errorf("%d findings, hosts %+v, asked %v", inv.Count(), inv.Hosts, l.kinds)
	}
}

// Nothing on the pages changes when the list of agents cannot be read, so the log says it, with the cause. Not in each round.
func TestTheLogSaysThatTheListOfAgentsCannotBeRead(t *testing.T) {
	var log strings.Builder
	before := slog.Default()
	defer slog.SetDefault(before)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	said := func(level string) (out []string) {
		for line := range strings.Lines(log.String()) {
			if strings.Contains(line, "level="+level) && strings.Contains(line, "status of the agents") {
				out = append(out, line)
			}
		}
		log.Reset()
		return out
	}
	for name, c := range map[string]struct {
		status int
		cause  string
	}{"busy": {http.StatusServiceUnavailable, "HTTP 503"}, "forbidden": {http.StatusForbidden, "HTTP 403"}, "no entry": {0, "no agent"}} {
		l := listen(t, 1, Pace{})
		l.host("001", 5)
		inv := l.round(t, nil)
		if got := said("WARN"); len(got) != 0 {
			t.Errorf("%s: %q while all is well", name, got)
		}
		if c.status == 0 {
			l.x.NotedAgo = 24 * time.Hour
		}
		l.x.Before = func(kind string) int {
			if kind == "agents" {
				return c.status
			}
			return 0
		}
		listed := inv.Watch.Listed
		for range 20 {
			inv = l.round(t, inv)
		}
		if inv.Watch.Listed != listed || inv.Hosts[0].Agent.Status != "active" {
			t.Errorf("%s: read at %d, status %s", name, inv.Watch.Listed, inv.Hosts[0].Agent.Status)
		}
		if got := said("WARN"); len(got) != 1 || !strings.Contains(got[0], "wazuh-monitoring-*") || !strings.Contains(got[0], c.cause) {
			t.Errorf("%s: %q after five hours", name, got)
		}
		for range 4 * 24 {
			inv = l.round(t, inv)
		}
		if got := said("WARN"); len(got) != 1 {
			t.Errorf("%s: %q on the next day", name, got)
		}
		l.x.NotedAgo, l.x.Before = 0, nil
		for range 2 {
			inv = l.round(t, inv)
		}
		if got := said("INFO"); len(got) != 1 || inv.Watch.Listed == listed {
			t.Errorf("%s: %q when it can be read again", name, got)
		}
	}
}

// Without rounds, everything is read once a day. When the list of agents was read is known then too.
func TestAReadNotesWhenTheListOfAgentsWasThere(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	read := func(before *triage.Inventory) *triage.Inventory {
		t.Helper()
		l.clock = l.clock.Add(24 * time.Hour)
		inv, err := l.Read(t.Context(), before)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	inv := read(nil)
	first := l.clock.Unix()
	if inv = read(inv); inv.AgentsListed() < first+86400 {
		t.Errorf("read at %d, noted %d", first+86400, inv.AgentsListed())
	}
	noted := inv.AgentsListed()
	l.x.Before = func(kind string) int {
		if kind == "agents" {
			return http.StatusForbidden
		}
		return 0
	}
	if inv = read(read(inv)); inv.AgentsListed() != noted || !inv.StatusAt(&inv.Hosts[0]).Equal(time.Unix(noted, 0)) {
		t.Errorf("noted %d, expected %d", inv.AgentsListed(), noted)
	}
	// The rounds go on from there.
	if inv = l.round(t, inv); inv.AgentsListed() != noted {
		t.Errorf("a round noted %d, expected %d", inv.AgentsListed(), noted)
	}
}

// The Wazuh server has findings too, but it is not in the count of agents. A full read while it is scanned anew must
// not lose it.
func TestTheWazuhServerIsHeldToo(t *testing.T) {
	for _, rounds := range []bool{true, false} {
		l := listen(t, 1, Pace{})
		l.host("000", 80)
		l.host("001", 5)
		inv := l.round(t, nil)
		for cve := range 80 {
			r := l.record("000", cve)
			l.x.Delete(r.Key(), false)
		}
		if rounds {
			for range 5 {
				inv = l.round(t, inv)
			}
			l.clock = l.clock.Add(25 * time.Hour)
			inv = l.round(t, inv)
		} else {
			next, err := l.Read(t.Context(), inv)
			if err != nil {
				t.Fatal(err)
			}
			triage.HoldRescans(inv, next, nil, l.clock)
			inv = next
		}
		if n := inv.Host("000@h000"); inv.Count() != 85 || n < 0 || inv.Hosts[n].HeldSince == "" || *inv.Agents != 1 {
			t.Errorf("rounds %v: %d findings, hosts %+v", rounds, inv.Count(), inv.Hosts)
		}
	}
}

// Nothing is known about the agents when AGENT_STATUS is off, or for a new host while their list is not available.
func TestHostsWithoutAStatusAreHeldToo(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.NoAgents = true
	l.host("001", 80)
	l.host("002", 5)
	inv := l.round(t, l.round(t, nil))
	for cve := range 80 {
		r := l.record("001", cve)
		l.x.Delete(r.Key(), false)
	}
	for i := range 58 * 4 { // 58 hours with two full reads
		inv = l.round(t, inv)
		if hours := i / 4; hours < 47 && inv.Count() != 85 {
			t.Fatalf("%d findings after %d hours", inv.Count(), hours)
		}
	}
	if inv.Count() != 5 {
		t.Errorf("%d findings after two days", inv.Count())
	}
}

// A clock that was a year ahead for one round must not put off for a year what is due.
func TestAClockThatWasAhead(t *testing.T) {
	const year = 365 * 24 * time.Hour
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	l.host("002", 100)
	inv := l.round(t, l.round(t, nil))
	for cve := 1; cve < 100; cve++ {
		r := l.record("002", cve)
		l.x.Delete(r.Key(), false)
	}
	inv = l.round(t, inv)
	l.clock = l.clock.Add(year)
	inv = l.round(t, inv)
	if n := inv.Host("002@h002"); inv.Hosts[n].HeldSince == "" {
		t.Fatal("not held")
	}
	l.clock = l.clock.Add(-year)
	r := l.record("001", 4)
	l.x.Delete(r.Key(), false)
	for range 30 {
		inv = l.round(t, inv)
	}
	if inv.Finding(inv.CVE("CVE-4"), inv.Host("001@h001")) >= 0 {
		t.Error("a fixed finding stays")
	}
	full := 0
	for range 80 * 4 { // more than three days
		inv = l.round(t, inv)
		full += l.read("full")
	}
	if full < 3 || inv.Count() != 5 {
		t.Errorf("%d full reads, %d findings", full, inv.Count())
	}
}

// A host with 400 findings loses 200 of them. What Wazuh knows about the program decides when that is believed.
func TestTheProgramEndsTheDoubt(t *testing.T) {
	for name, c := range map[string]struct {
		change func(l *listener)
		status string
		from   int // hours after which the short list is believed, -1 for never
		system bool
	}{
		"patched":       {func(l *listener) { l.x.SetProgram("001", "p", "9") }, "active", 0, false},
		"not listed":    {func(l *listener) { l.x.SetProgram("001", "p", "") }, "active", 48, false},
		"still there":   {func(l *listener) {}, "active", -1, false},
		"list is empty": {func(l *listener) { l.x.HidePrograms("001", true) }, "active", -1, false},
		"disconnected":  {func(l *listener) { l.x.SetProgram("001", "p", "9") }, "disconnected", -1, false},
		"the system":    {func(l *listener) {}, "active", 48, true},
	} {
		l := listen(t, 1, Pace{})
		l.host("001", 400)
		l.host("002", 5)
		if c.system {
			for cve := range 400 {
				r := l.record("001", cve)
				l.x.Delete(r.Key(), false)
				r.Package = "Ubuntu"
				l.x.Write(r, false)
			}
		}
		for _, id := range []string{"001", "002"} {
			l.x.SetProgram(id, "p", "1")
			l.x.SetProgram(id, "other", "9")
		}
		l.x.SetAgent(wazuhtest.Agent{ID: "001", Name: "h001", OS: "Ubuntu", Status: c.status})
		inv := l.round(t, l.round(t, nil))
		for cve := 200; cve < 400; cve++ {
			r := l.record("001", cve)
			if c.system {
				r.Package = "Ubuntu"
			}
			l.x.Delete(r.Key(), false)
		}
		c.change(l)
		reads, believed := 0, -1
		for i := range 100 * 4 {
			inv = l.round(t, inv)
			reads += l.read("programs")
			if inv.Count() == 205 && believed < 0 {
				believed = i / 4
			} else if inv.Count() != 405 && inv.Count() != 205 {
				t.Fatalf("%s: %d findings", name, inv.Count())
			}
		}
		if believed < c.from || believed > c.from+2 && c.from >= 0 || c.from < 0 && believed >= 0 {
			t.Errorf("%s: believed after %d hours, expected %d", name, believed, c.from)
		}
		if reads > 40 {
			t.Errorf("%s: asked for programs %d times in 100 hours", name, reads)
		}
		if name == "still there" {
			l.x.SetProgram("001", "p", "9")
			for range 7 * 4 {
				inv = l.round(t, inv)
			}
			if inv.Count() != 205 {
				t.Errorf("patched later: %d findings", inv.Count())
			}
		}
	}
}

// Without the list, or when it goes, everything is as before it was used or waits.
func TestTheListOfPrograms(t *testing.T) {
	l := listen(t, 1, Pace{})
	ask := func(agents ...string) string {
		got, err := l.Installed(t.Context(), agents, []string{"p", "q"})
		return fmt.Sprint(got == nil, got, err)
	}
	if got := ask("001"); got != "true map[] <nil>" {
		t.Error("no index:", got)
	}
	status := http.StatusForbidden
	l.x.Before = func(string) int { return status }
	if got := ask("001"); got != "true map[] <nil>" {
		t.Error("not allowed:", got)
	}
	if status = http.StatusTooManyRequests; !strings.Contains(ask("001"), "busy") {
		t.Error("busy:", ask("001"))
	}
	status = 0
	l.x.Page = 1
	l.x.SetProgram("001", "p", "1")
	l.x.SetProgram("001", "q", "2")
	l.x.SetProgram("001", "r", "3")
	l.x.SetProgram("002", "r", "3")
	l.x.SetProgram("003", "p", "1")
	l.x.HidePrograms("003", true)
	if got := ask("001", "002", "003", "004"); got != "false map[001:map[p:[1] q:[2]] 002:map[]] <nil>" {
		t.Error(got)
	}
	for _, id := range []string{"001", "002"} {
		l.x.HidePrograms(id, true)
	}
	if got := ask("001"); !strings.Contains(got, "not there any more") {
		t.Error("the index was emptied:", got)
	}
}

type memory struct {
	at     time.Time
	sizes  map[string]ListSize
	unread error
}

func (m *memory) SetUnread(_ context.Context, why error) error {
	m.unread = why
	return nil
}

func (m *memory) Sizes(context.Context) (map[string]ListSize, error) { return m.sizes, nil }
func (m *memory) SetSizes(_ context.Context, sizes map[string]ListSize) error {
	m.sizes = sizes
	return nil
}

func (m *memory) Listed(context.Context) (time.Time, error) { return m.at, nil }
func (m *memory) SetListed(_ context.Context, at time.Time) error {
	m.at = at
	return nil
}

// After a restart, and on another replica, a list of programs that is gone is still missed.
func TestListOfProgramsAfterARestart(t *testing.T) {
	kept := &memory{}
	first := listen(t, 1, Pace{})
	first.Memory = kept
	first.x.SetProgram("001", "p", "1")
	if got, err := first.Installed(t.Context(), []string{"001"}, []string{"p"}); err != nil || len(got) != 1 || kept.at.IsZero() {
		t.Fatal(got, err, kept.at)
	}
	next := listen(t, 1, Pace{}) // without the index
	next.Memory = kept
	if got, err := next.Installed(t.Context(), []string{"001"}, []string{"p"}); err == nil {
		t.Error("what is lost counts as fixed:", got)
	}
	kept.at = kept.at.AddDate(-2, 0, 0)
	if got, err := next.Installed(t.Context(), []string{"001"}, []string{"p"}); err == nil {
		t.Error("two years later, nothing can prove a fix either:", got)
	}
}

// After an update from a version that did not take the versions of packages, everything is read once.
func TestFullReadAfterAnUpdate(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	inv := l.round(t, l.round(t, nil))
	l.read("full")
	older := *inv
	watch := *inv.Watch
	watch.Notes, older.Watch = 0, &watch
	l.Wazuh.tried = time.Time{} // another start
	next := l.round(t, &older)
	if n := l.read("full"); n != 1 || next.Watch.Notes != notes {
		t.Error(n, next.Watch.Notes)
	}
	l.round(t, next)
	if n := l.read("full"); n != 0 {
		t.Error("again:", n)
	}
}

// A host is new, and within its first hour Wazuh loses its findings and most of its list of programs. The length of the
// whole list has to be known by then, or else the part would be taken for all, and what is missing in it for removed.
func TestTheListOfANewHost(t *testing.T) {
	const day = 24 * 4 // rounds
	for name, c := range map[string]struct {
		restart bool
		id      string // of the new host
		short   bool   // its list has only a part when it is counted first
		whole   int    // after so many rounds the list is whole again
		updated bool   // a good case: nothing is lost, and the program is removed
		from    int    // the round since which the list counts, or -1
	}{
		"most of the list is lost":                 {id: "002", whole: 4 * day, from: 4 * day},
		"with a restart in between":                {id: "002", whole: 4 * day, restart: true, from: 4 * day},
		"enrolled again with another ID":           {id: "009", whole: 4 * day, from: 4 * day},
		"short from the start, whole after 20 h":   {id: "002", short: true, whole: 80, from: 80 + day},
		"short from the start, and with a restart": {id: "002", short: true, whole: 80, restart: true, from: 80 + day},
		"an update on a new host":                  {id: "002", updated: true, from: day},
	} {
		l, kept := listen(t, 1, Pace{Confirm: 24 * time.Hour}), &memory{}
		l.Memory = kept
		programs := func(id string) {
			for i := range 200 {
				l.x.SetProgram(id, fmt.Sprintf("base-%03d", i), "1")
			}
			l.x.SetProgram(id, "p", "1")
		}
		restart := func() {
			if c.restart {
				l.lists, l.counted, l.tried, l.listed = nil, time.Time{}, time.Time{}, time.Time{}
			}
		}
		l.host("001", 20)
		programs("001")
		inv := l.round(t, l.round(t, nil))
		if c.id == "009" { // the same machine as 002, which leaves
			l.host("002", 20)
			programs("002")
			inv = l.round(t, l.round(t, inv))
			l.x.SetAgent(wazuhtest.Agent{ID: "002"})
			l.x.Wipe("002")
		}
		l.host(c.id, 20)
		programs(c.id)
		if c.short {
			l.x.CutPrograms(c.id, 100)
		}
		inv = l.round(t, inv) // less than an hour after the lists were counted
		restart()
		if c.updated {
			l.x.SetProgram(c.id, "p", "")
		} else {
			l.x.Wipe(c.id)
			l.x.CutPrograms(c.id, 100) // p is not among them
		}
		since := -1
		for n := 1; n <= 6*day; n++ {
			if n == c.whole {
				l.x.CutPrograms(c.id, 0)
			}
			if n%50 == 0 {
				restart()
			}
			inv = l.round(t, inv)
			got, err := l.Installed(t.Context(), []string{c.id}, []string{"p"})
			if err != nil {
				t.Fatal(err)
			}
			if list, yes := got[c.id]; yes && !isPart(list) {
				if since < 0 {
					since = n
				}
				if !c.updated && len(list["p"]) == 0 {
					t.Fatalf("%s: a part of the list counts as all in round %d", name, n)
				}
			}
		}
		if since < c.from-5 || since > c.from+5 {
			t.Errorf("%s: the list counts since round %d, want %d", name, since, c.from)
		}
	}
}

func isPart(list map[string][]string) bool {
	_, part := list[triage.PartOfList]
	return part
}

// All lists are counted once an hour, and at once when a host is new.
func TestHowOftenListsAreCounted(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 5)
	l.x.SetProgram("001", "p", "1")
	inv, n := l.round(t, l.round(t, nil)), 0
	for range 8 {
		inv = l.round(t, inv)
		n += l.read("count")
	}
	if n < 1 || n > 3 {
		t.Errorf("%d times in two hours", n)
	}
	l.host("002", 5)
	l.round(t, inv)
	if n = l.read("count"); n < 1 {
		t.Error("not for a new host")
	}
}

// What Wazuh calls a flaw of the system is one, whatever the name of its package. No list of programs has it.
func TestTheCategoryTellsTheSystem(t *testing.T) {
	for _, system := range []bool{true, false} {
		l := listen(t, 1, Pace{})
		l.host("001", 5)
		r := l.record("001", 100)
		r.Package, r.System = "A new kind of name", system
		l.x.Write(r, false)
		inv := l.round(t, l.round(t, nil))
		data, err := triage.Encode(inv)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := triage.Decode(data)
		if err != nil {
			t.Fatal(err)
		}
		for _, inv := range []*triage.Inventory{inv, stored} {
			if got := inv.ProgramsOf("CVE-100", &inv.Hosts[inv.Host("001@h001")]); len(got) != 1 || got[0].System != system {
				t.Errorf("category %v: %+v", system, got)
			}
		}
	}
}

// The first complete read after an update tells how many records have no package. One that breaks off tells nothing.
func TestRecordsWithoutAPackageAreCounted(t *testing.T) {
	for _, bare := range []int{0, 2} {
		l := listen(t, 1, Pace{})
		l.host("001", 20)
		for cve := range bare {
			r := l.record("001", 100+cve)
			r.Package = ""
			l.x.Write(r, false)
		}
		inv := l.round(t, l.round(t, nil))
		older, watch := *inv, *inv.Watch
		watch.Notes, older.Watch, older.Unnamed = 2, &watch, nil // the version before counted nothing
		l.Wazuh.tried = time.Time{}
		answer := l.x.Before
		l.x.Before = func(kind string) int {
			answer(kind)
			if kind == "full" {
				return http.StatusInternalServerError
			}
			return 0
		}
		next, err := l.Round(t.Context(), &older, nil, false)
		if err == nil && next == nil || next != nil && next.Unnamed != nil {
			t.Fatalf("%d without a package, the read broke off: %v, %+v", bare, err, next)
		}
		l.x.Before, l.Wazuh.tried = answer, time.Time{}
		next = l.round(t, &older)
		if next.Unnamed == nil || *next.Unnamed != bare {
			t.Fatalf("%d without a package: %v", bare, next.Unnamed)
		}
		if next = l.round(t, next); next.Unnamed == nil || *next.Unnamed != bare || l.read("full") != 0 {
			t.Errorf("%d without a package, a round later: %v", bare, next.Unnamed)
		}
	}
}

// The rounds see a machine leave and come back under another ID. Its deadlines go on.
func TestAnAgentIsEnrolledAgain(t *testing.T) {
	l := listen(t, 1, Pace{})
	l.host("001", 20)
	l.host("002", 20)
	inv := l.round(t, l.round(t, l.round(t, nil)))
	old := inv.Seen[inv.Finding(inv.CVE("CVE-1"), inv.Host("001@h001"))]
	l.x.SetAgent(wazuhtest.Agent{ID: "001"})
	l.x.Wipe("001")
	l.x.SetAgent(wazuhtest.Agent{ID: "009", Name: "h001", OS: "Ubuntu", Status: "active"})
	for range 12 {
		inv = l.round(t, inv)
	}
	n := inv.Host("009@h001")
	if n < 0 || len(inv.Before()[n]) != 1 || inv.Before()[n][0].Count != 20 {
		t.Fatalf("nobody remembers the earlier one: %d, %+v", n, inv.Past)
	}
	for i := range 20 {
		r := l.record("009", i)
		r.Name, r.Detected = "h001", l.clock
		l.x.Write(r, false)
	}
	inv = l.round(t, l.round(t, inv))
	if day := inv.Seen[inv.Finding(inv.CVE("CVE-1"), inv.Host("009@h001"))]; day != old {
		t.Errorf("the deadline began again, %d days later", day-old)
	}
}

// The last findings of a site are repaired. An index that was only emptied looks the same, except for the programs.
func TestTheLastFindings(t *testing.T) {
	for name, c := range map[string]struct {
		change func(l *listener)
		want   string // what the rounds say
	}{
		"repaired":        {func(l *listener) { l.x.SetProgram("001", "p", "9"); l.x.SetProgram("002", "p", "") }, ""}, // the second one stays open, see World.confirm
		"only emptied":    {func(l *listener) {}, "Wazuh has no findings at all any more. Of the last 6, the installed programs do not show that 6 were repaired, so all of them stay."},
		"one is repaired": {func(l *listener) { l.x.SetProgram("001", "p", "9") }, "Wazuh has no findings at all any more. Of the last 6, the installed programs do not show that 3 were repaired, so all of them stay."},
		"no list": {func(l *listener) { l.x.HidePrograms("001", true); l.x.HidePrograms("002", true) },
			"Wazuh has no findings at all any more. Of the last 6, the installed programs do not show that 6 were repaired, so all of them stay."},
	} {
		l := listen(t, 1, Pace{})
		for _, id := range []string{"001", "002"} {
			l.host(id, 3)
			l.x.SetProgram(id, "p", "1")
			l.x.SetProgram(id, "other", "1")
		}
		inv := l.round(t, l.round(t, l.round(t, nil)))
		l.x.Wipe("001")
		l.x.Wipe("002")
		c.change(l)
		for range 60 * 4 {
			l.clock = l.clock.Add(15 * time.Minute)
			next, err := l.Round(t.Context(), inv, nil, false)
			if got := fmt.Sprint(err); c.want != "" && (next != nil || got != c.want) || c.want == "" && err != nil {
				t.Fatalf("%s: %v", name, got)
			}
			if next == nil {
				continue
			}
			// It survives the database, also with nothing in it.
			if inv, err = triage.Decode(encoded(next)); err != nil {
				t.Fatal(name, err)
			}
		}
		if want := map[bool]int{true: 0, false: 6}[c.want == ""]; inv.Count() != want {
			t.Errorf("%s: %d findings after 60 hours, expected %d", name, inv.Count(), want)
		}
		if c.want != "" {
			continue
		}
		// The next one is found, and a new index too.
		l.x.Write(l.record("001", 7), false)
		if inv = l.round(t, l.round(t, inv)); inv.CVE("CVE-7") < 0 {
			t.Error("a new finding is not seen")
		}
	}
	l := listen(t, 1, Pace{})
	if _, err := l.Round(t.Context(), nil, nil, false); err == nil {
		t.Error("an empty index at the first start proves nothing")
	}
	if _, err := l.Read(t.Context(), nil); err == nil {
		t.Error("nor for a read without rounds")
	}
	// Without rounds, everything is read each time.
	for _, repaired := range []bool{true, false} {
		l := listen(t, 1, Pace{})
		for _, id := range []string{"001", "002", "003"} {
			l.host(id, 3)
			l.x.SetProgram(id, "p", "1")
			l.x.SetProgram(id, "other", "1")
		}
		inv, err := l.Read(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{"001", "002", "003"} {
			l.x.Wipe(id)
			if repaired {
				l.x.SetProgram(id, "p", "9")
			}
		}
		for range 4 {
			l.clock = l.clock.Add(24 * time.Hour)
			next, err := l.Read(t.Context(), inv)
			if repaired != (err == nil) {
				t.Fatalf("repaired %v: %v", repaired, err)
			}
			if err == nil {
				triage.HoldRescans(inv, next, Asker(t.Context(), l.Wazuh), l.clock)
				if triage.LostMany(inv, next, len(inv.AgentsReporting())) {
					t.Fatal("taken for a half-empty index")
				}
				inv = next
			}
		}
		if want := map[bool]int{true: 0, false: 9}[repaired]; inv.Count() != want {
			t.Errorf("repaired %v: %d findings, expected %d", repaired, inv.Count(), want)
		}
	}
}
