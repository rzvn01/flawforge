package upgrade

import (
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// In a cluster of Wazuh, a manager can delete all findings of hosts that belong to another one, every day anew. They come
// back within hours, found today. Nothing of that is a fix, and nothing of it is new.
func TestDailyLosses(t *testing.T) {
	if !clocked(this) {
		t.Skip("no build whose clock can be set, see run.sh")
	}
	for _, os := range []string{"Ubuntu 22.04", oldWindows} {
		for _, rounds := range []bool{true, false} {
			for _, hours := range []string{"24", "720"} {
				name := map[bool]string{true: "rounds", false: "full reads"}[rounds] + ", " + hours + " hours"
				if os == oldWindows {
					name += ", Windows"
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					dailyLosses(t, os, rounds, hours)
				})
			}
		}
	}
}

// clocked tells whether there is a build of a version whose clock can be set.
func clocked(version string) bool {
	_, err := os.Stat(filepath.Join(os.Getenv("UPGRADE_PROGRAMS"), version+"-clock"))
	return err == nil
}

// setClock moves the clock of the database and of the programs that start from now on, and all hosts are alive then.
func (s *site) setClock(shift time.Duration) {
	s.t.Helper()
	s.clock = true
	s.env["FLAWFORGE_TEST_SHIFT"] = fmt.Sprint(int64(shift / time.Second))
	_, err := s.db.Exec(s.t.Context(), "UPDATE public.test_clock SET shift = $1 * interval '1 second'", int64(shift/time.Second))
	ok(s.t, err)
}

func (s *site) makeClock() {
	s.t.Helper()
	for _, sql := range []string{
		"CREATE TABLE public.test_clock (shift INTERVAL NOT NULL)", "INSERT INTO public.test_clock VALUES (interval '0')",
		"CREATE FUNCTION public.now() RETURNS timestamptz LANGUAGE sql STABLE AS 'SELECT pg_catalog.now() + (SELECT shift FROM public.test_clock)'",
		`DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET search_path = public, pg_catalog', current_database()); END $$`,
	} {
		_, err := s.db.Exec(s.t.Context(), sql)
		ok(s.t, err)
	}
	s.setClock(0)
}

const (
	normalHosts = 30
	findingsOf  = 40
	partial     = normalHosts // the host that loses a part
)

func dailyLosses(t *testing.T, os string, rounds bool, hours string) {
	kind := map[bool]string{true: "win", false: "deb"}[os == oldWindows]
	s := newSite(t)
	s.rounds = rounds
	s.makeClock()
	s.env["FIX_CONFIRM_HOURS"], s.env["REFRESH_MINUTES"] = hours, "120"
	if rounds {
		s.env["LISTEN_MINUTES"] = "15"
		delete(s.env, "REFRESH_MINUTES")
	}

	// The messages go to a channel that writes them down.
	var mu sync.Mutex
	messages := []string{}
	channel := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		text, _ := io.ReadAll(r.Body)
		mu.Lock()
		messages = append(messages, string(text))
		mu.Unlock()
	}))
	t.Cleanup(channel.Close)
	s.env["NOTIFY_WEBHOOK_URL"] = channel.URL

	began := time.Now()
	name := func(h int) string { return fmt.Sprintf("host-%02d", h) }
	id := func(h int) string { return fmt.Sprint(100 + h) }
	record := func(h, n int) wazuhtest.Record {
		levels := []string{"Critical", "High", "Medium", "Low"}
		c := fmt.Sprint("CVE-2026-", 1001+n)
		if h == partial {
			c = fmt.Sprint("CVE-2026-", 5001+n)
		}
		return wazuhtest.Record{Agent: id(h), Name: name(h), OS: os, Package: fmt.Sprintf("program-%03d", n), CVE: c, Severity: levels[n%4], Score: []float64{9.8, 8.1, 5.5, 2.5}[n%4], Type: kind, Detected: began.AddDate(0, 0, -n%60-1)}
	}
	has := func(h int) int {
		if h == partial {
			return 300
		}
		return findingsOf
	}
	repaired := map[string]bool{} // host and number of what is really repaired
	gone := map[string]bool{}     // and of what Wazuh does not report any more, although nothing is repaired yet
	alive := func(shift time.Duration) {
		for h := range normalHosts + 1 {
			s.agent(wazuhtest.Agent{ID: id(h), Name: name(h), OS: os, Status: "active", Seen: time.Now().Add(shift)})
		}
	}
	lose := func(h, from int) {
		for n := from; n < has(h); n++ {
			r := record(h, n)
			s.wazuh.Delete(r.Key(), false)
		}
	}
	back := func(h, from int, shift time.Duration) {
		for n := from; n < has(h); n++ {
			if r := record(h, n); !repaired[fmt.Sprint(h, " ", n)] && !gone[fmt.Sprint(h, " ", n)] {
				r.Detected = time.Now().Add(shift)
				s.wazuh.Write(r, false)
			}
		}
	}
	for h := range normalHosts + 1 {
		for n := range has(h) {
			r := record(h, n)
			s.wazuh.SetProgram(r.Agent, r.Package, "1")
			s.wazuh.Write(r, false)
		}
	}

	// look has the program look at Wazuh at a time, as if it had run all along.
	looks := 0
	look := func(at time.Duration, more func(p *program)) {
		s.setClock(at)
		alive(at)
		p := s.start(this)
		for range 1500 {
			var new bool
			err := s.db.QueryRow(t.Context(), "SELECT GREATEST((to_jsonb(c)->>'checked')::timestamptz, created) > pg_catalog.now() + $1 * interval '1 second' - interval '90 seconds' FROM triage_cache c", int64(at/time.Second)).Scan(&new)
			if err == nil && new {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		time.Sleep(400 * time.Millisecond)
		if hour := time.Now().Add(at).UTC().Hour(); hour == 6 || hour == 7 {
			time.Sleep(2500 * time.Millisecond) // the messages of the day
		}
		if more != nil {
			more(p)
		}
		if looks++; looks%20 == 1 {
			errors, _ := p.complaints()
			says(t, true, fmt.Sprint(this, " reports errors after ", at), errors)
		}
		p.stop()
	}

	var ada, bob *person
	var first *picture
	look(0, nil)
	look(time.Hour, func(p *program) {
		ada = &person{t: t, name: "ada"}
		bob = ada
		ada.signIn(p, firstPassword)
		ada.call(p, "PUT", "/api/v1/me/password", object{"current": firstPassword, "next": laterPassword})
		ada.cookie = ""
		ada.signIn(p, laterPassword)
		(&staff{ada: ada, bob: ada, rita: ada}).settings(p, object{"notify": object{"enabled": true, "hour": 6, "weekday": 1, "dueDays": 3, "recipients": []object{}}})
		bob.decide(p, object{"cve": "CVE-2026-1004", "scope": "all", "value": "*", "state": "risk-accepted", "expires": inDays(80), "reason": "For all hosts"})
		bob.decide(p, object{"cve": "CVE-2026-1005", "scope": "host", "value": id(4) + "@" + name(4), "state": "remediation-required", "reason": "For one host"})
		first = ada.look(p)
		t.Logf("%v", first.numbers)
	})
	total := len(first.findings)
	t.Logf("%d findings, %v open", total, first.numbers["open findings"])

	const day = 24 * time.Hour
	random := rand.New(rand.NewPCG(7, 7))
	long, forGood := []int{20, 21, 22}, 25
	reallyRepaired := []struct {
		day, host, n int
		version      string // that is installed then; empty when the program is removed
	}{{4, 1, 9, "9"}, {4, 23, 10, "9"}, {9, 2, 11, ""}, {15, 26, 12, "9"}, {20, 3, 13, "9"}, {20, 29, 14, ""}, {5, 5, 15, "9"}, {6, 6, 16, ""}}
	// The last two are lost first, while the program is as it was, and repaired four days later.
	lostBefore := []struct{ day, host, n int }{{1, 5, 15}, {2, 6, 16}}
	recorded := map[string]int{}
	type dip struct {
		from, to time.Duration
		host     int
		part     int // how many findings stay
	}
	var dips []dip
	for d := 1; d <= 30; d++ {
		start := time.Duration(d) * day
		busy := []int{forGood}
		if d >= 8 && d <= 13 {
			busy = append(busy, long...)
		}
		var free []int
		for h := range normalHosts {
			if !slices.Contains(busy, h) {
				free = append(free, h)
			}
		}
		random.Shuffle(len(free), func(i, j int) { free[i], free[j] = free[j], free[i] })
		for _, h := range free[:normalHosts/3] {
			from := start + time.Duration(1+random.IntN(8))*time.Hour + time.Duration(random.IntN(60))*time.Minute
			to := from + time.Hour + time.Duration(random.IntN(240))*time.Minute
			dips = append(dips, dip{from, to, h, 0})
			if d%5 == 0 { // twice
				dips = append(dips, dip{to + 2*time.Hour, to + 5*time.Hour, h, 0})
			}
		}
		if d%7 == 3 {
			dips = append(dips, dip{start + 5*time.Hour, start + 9*time.Hour, partial, 100})
		}
	}
	for _, h := range long {
		dips = append(dips, dip{8*day + 3*time.Hour, 12*day + 5*time.Hour, h, 0})
	}
	dips = append(dips, dip{14*day + 4*time.Hour, 1000 * day, forGood, 0})

	at := 2 * time.Hour
	since := at
	for d := 1; d <= 31; d++ {
		for _, r := range reallyRepaired {
			if r.day == d {
				rec := record(r.host, r.n)
				s.wazuh.SetProgram(rec.Agent, rec.Package, r.version)
				s.wazuh.Delete(rec.Key(), false)
				repaired[fmt.Sprint(r.host, " ", r.n)] = true
			}
		}
		for _, r := range lostBefore {
			if r.day == d {
				rec := record(r.host, r.n)
				s.wazuh.Delete(rec.Key(), false)
				gone[fmt.Sprint(r.host, " ", r.n)] = true
			}
		}
		for at < time.Duration(d+1)*day {
			for _, x := range dips { // what happened since the last look, in order: first it goes, then it is back
				if x.from > since && x.from <= at {
					lose(x.host, x.part)
				}
				if x.to > since && x.to <= at {
					back(x.host, x.part, x.to)
				}
			}
			since = at
			last := at+2*time.Hour >= time.Duration(d+1)*day
			look(at, func(p *program) {
				if !last {
					return
				}
				ada.cookie = ""
				ada.signIn(p, laterPassword)
				// What is updated is not shown as open again: the newer version is in the list.
				for _, r := range reallyRepaired {
					if r.version == "" || r.day >= d {
						continue
					}
					about, host := fmt.Sprint("CVE-2026-", 1001+r.n), id(r.host)+"@"+name(r.host)
					_, data := ada.do(p, "GET", "/api/v1/vulnerabilities/"+about, "", nil)
					var page struct {
						Hosts []struct {
							ID string
							finding
						}
					}
					json.Unmarshal(data, &page)
					for _, h := range page.Hosts {
						if h.ID == host {
							t.Errorf("day %d: %s on %s is shown as %v, and its program was updated on day %d", d, about, host, h.finding, r.day)
						}
					}
				}
				sum := ada.call(p, "GET", "/api/v1/summary", nil)
				if n := sum["total"].(float64); int(n) != total && int(n) < total-len(repaired) || int(n) > total {
					t.Errorf("day %d: %v findings are shown, at the beginning there were %d, and %d are repaired", d, n, total, len(repaired))
				}
			})
			at += 2 * time.Hour
		}
		// Nothing but what is really repaired may be in the history.
		for _, c := range s.stored()["triage_changes"] {
			var h, n int
			fmt.Sscanf(fmt.Sprint(c["host"]), "%d@", &h)
			fmt.Sscanf(fmt.Sprint(c["cve"]), "CVE-2026-%d", &n)
			if c["kind"] != "fixed" || !repaired[fmt.Sprint(h-100, " ", n-1001)] {
				t.Errorf("day %d: the history has %v %v on %v of %v", d, c["cve"], c["kind"], c["host"], c["day"])
			}
		}
		for _, c := range s.stored()["triage_changes"] {
			if key := fmt.Sprintf("%v %v", c["cve"], c["host"]); recorded[key] == 0 {
				recorded[key] = d
			}
		}
		if d%5 == 0 {
			t.Logf("day %d is over", d)
		}
		if t.Failed() {
			t.Fatalf("stopped after day %d", d)
		}
	}

	var end *picture
	var sentence string
	look(at, func(p *program) {
		ada.cookie = ""
		ada.signIn(p, laterPassword)
		end = ada.look(p)
		_, page := ada.do(p, "GET", "/api/v1/hosts/"+id(forGood)+"%40"+name(forGood), "", nil)
		if i := strings.Index(string(page), "Wazuh lists no findings"); i >= 0 {
			sentence = string(page[max(0, i-60):min(len(page), i+320)])
		}
	})
	var expected []string
	for _, r := range reallyRepaired {
		if r.version != "" { // what is only removed stays open
			expected = append(expected, fmt.Sprintf("CVE-2026-%d %s@%s", 1001+r.n, id(r.host), name(r.host)))
		}
	}
	closed, other := first.against(end, expected...)
	for _, r := range reallyRepaired {
		key := fmt.Sprintf("CVE-2026-%d %s@%s", 1001+r.n, id(r.host), name(r.host))
		t.Logf("%s: repaired on day %d (version %q), recorded as fixed on day %d", key, r.day, r.version, recorded[key])
		if wait := recorded[key] - r.day; r.version == "" {
			if f := end.findings[key]; recorded[key] != 0 || !slices.Contains(open, f.State) {
				t.Errorf("%s: its program is only missing, and it is %v, recorded as fixed on day %d", key, f, recorded[key])
			}
		} else if hours == "24" && (recorded[key] == 0 || wait > 5) {
			t.Errorf("%s closed too late or not at all", key)
		}
	}
	if hours == "720" { // a real repair can wait for 30 days, and closes earlier when somebody saw the update
		closed = slices.DeleteFunc(closed, func(line string) bool {
			return slices.ContainsFunc(expected, func(f string) bool { return strings.HasPrefix(line, f+" ") })
		})
		for _, f := range expected {
			t.Logf("really repaired, %s: %v", f, end.findings[f])
		}
	}
	says(t, true, "closed, or later since, or repaired and still open", closed)
	says(t, false, "different after 30 days", other)
	for f, was := range first.findings {
		if is, there := end.findings[f]; there && (is.Seen != was.Seen || is.Due != was.Due || is.State != was.State) {
			t.Errorf("%s was %v and is %v", f, was, is)
		}
	}
	if sentence == "" {
		t.Errorf("the page of the host that lost its findings for good does not say so")
	}
	t.Logf("the host that lost them for good: %s", sentence)
	for _, row := range sorted(s.stored()["triage_trend"]) {
		t.Logf("figures: %s", mustJSON(s.stored()["triage_trend"][row]))
	}
	heads := map[string]int{}
	for _, m := range messages {
		var x struct {
			Title    string
			Sections []struct {
				Head  string
				Lines []string
			}
		}
		ok(t, json.Unmarshal([]byte(m), &x))
		for _, part := range x.Sections {
			heads[x.Title+": "+part.Head]++
			if low := strings.ToLower(part.Head); strings.Contains(low, "new") || strings.Contains(low, "again") || strings.Contains(low, "back") {
				t.Errorf("a message says %q: %.200v", part.Head, part.Lines)
			}
		}
	}
	for _, h := range sorted(heads) {
		t.Logf("%d messages: %s", heads[h], h)
	}
	t.Logf("%d looks", looks)
}
