package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	counters "runtime/metrics"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// paced answers like an indexer that needs time: the clock of the scanner goes on by as much, without anybody waiting.
type paced struct {
	*largeIndex
	ahead atomic.Int64
	// The questions about programs, with the hosts, names and patterns in them.
	questions, hosts, names, patterns atomic.Int64
	perRecord                         time.Duration
	look                              time.Duration
}

func (x *paced) RoundTrip(r *http.Request) (*http.Response, error) {
	var asked []byte
	if r.Body != nil {
		asked, _ = io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(asked)))
	}
	if strings.Contains(r.URL.Path, "wazuh-states-inventory-packages") {
		text := x.programs(asked)
		x.ahead.Add(int64(strings.Count(text, `"fields"`)) * int64(x.perRecord))
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
	}
	res, err := x.largeIndex.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	text, _ := io.ReadAll(res.Body)
	res.Body = io.NopCloser(strings.NewReader(string(text)))
	if strings.Contains(string(asked), `"aggs"`) {
		x.ahead.Add(int64(x.look))
	} else {
		x.ahead.Add(int64(strings.Count(string(text), `"fields"`)) * int64(x.perRecord))
	}
	return res, nil
}

func need[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		ok(t, err)
		return v
	}
}

// programs answers about the installed programs: two hundred on each host, of which those that a CVE is about are named.
func (x *paced) programs(asked []byte) string {
	var q struct {
		Aggs  map[string]any
		Query struct {
			Terms map[string][]string
			Bool  struct {
				Filter []struct {
					Terms map[string][]string
					Bool  struct {
						Should []struct{ Terms map[string][]string }
					}
				}
			}
		}
	}
	json.Unmarshal(asked, &q)
	ids, names, named := q.Query.Terms["agent.id"], map[string]bool{}, 0
	for _, f := range q.Query.Bool.Filter {
		ids = append(ids, f.Terms["agent.id"]...)
		for _, name := range f.Terms["package.name"] {
			names[name] = true
		}
		named += len(f.Terms["package.name"])
		for _, any := range f.Bool.Should {
			named += len(any.Terms["package.name"])
		}
	}
	if ids == nil {
		for h := range x.records {
			ids = append(ids, fmt.Sprintf("%03d", h))
		}
	}
	if q.Aggs == nil {
		x.questions.Add(1)
		x.hosts.Add(int64(len(ids)))
		x.names.Add(int64(named))
		x.patterns.Add(int64(strings.Count(string(asked), `"wildcard"`)))
	}
	buckets, hits := []object{}, []object{}
	for _, id := range ids {
		if q.Aggs != nil {
			buckets = append(buckets, object{"key": id, "doc_count": 200, "name": object{"buckets": []object{{"key": "host-" + strings.TrimLeft(id[:len(id)-1], "0") + id[len(id)-1:]}}}})
			continue
		}
		h, _ := strconv.Atoi(id)
		add := func(name, version string) {
			if len(names) > 0 && !names[name] { // with patterns, all of them fit
				return
			}
			hits = append(hits, object{"fields": object{"agent.id": []string{id}, "package.name": []string{name}, "package.version": []string{version}}})
		}
		for product := range products {
			// With SITE_LOST, Wazuh lost the findings and nobody updated anything.
			gone := product < x.updated && h%x.every == 0
			if gone && os.Getenv("SITE_MIX") != "" { // one program is updated, one removed, and one is still there
				if product%3 == 1 {
					continue
				}
				gone = product%3 == 0
			}
			if gone && os.Getenv("SITE_LOST") == "" {
				add(runtimeName(product, fmt.Sprintf("14.%d.40000", product)), fmt.Sprintf("14.%d.40000.0", product))
				continue
			}
			for k := range 3 {
				_, name, version, _ := site(h, product, k)
				add(name, version)
			}
		}
	}
	agents := object{"sum_other_doc_count": 0, "buckets": buckets}
	text, _ := json.Marshal(object{"timed_out": false, "_shards": object{"total": 1, "successful": 1, "failed": 0}, "hits": object{"total": object{"value": len(hits), "relation": "eq"}, "hits": hits},
		"aggregations": object{"all": object{"doc_count": 200 * len(x.records), "nobody": object{"doc_count": 0}}, "nobody": object{"doc_count": 0}, "agents": agents, "system": object{"agents": agents}, "programs": object{"agents": agents}}})
	return string(text)
}

func number(name string, usual int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return usual
}

// worked is how long the processors have worked for this process. Unlike the time that passes, it is nearly the same on a
// machine that others use too.
func worked(t *testing.T) time.Duration {
	text, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Skip("needs Linux")
	}
	_, rest, _ := strings.Cut(string(text), ") ")
	fields := strings.Fields(rest) // from the third one on
	user, _ := strconv.Atoi(fields[11])
	system, _ := strconv.Atoi(fields[12])
	return time.Duration(user+system) * 10 * time.Millisecond
}

// crowded tells whether the container is about to reach its limit, with everything else that runs in it.
func crowded() bool {
	limit, _ := os.ReadFile("/sys/fs/cgroup/memory.max")
	most, err := strconv.ParseFloat(strings.TrimSpace(string(limit)), 64)
	stat, _ := os.ReadFile("/sys/fs/cgroup/memory.stat")
	_, rest, _ := strings.Cut(string(stat), "anon ")
	used, _, _ := strings.Cut(rest, "\n")
	now, _ := strconv.ParseFloat(used, 64)
	return err == nil && now > most*0.9
}

// processor names it and how fast it may run, because times mean nothing without that.
func processor() string {
	info, _ := os.ReadFile("/proc/cpuinfo")
	_, name, _ := strings.Cut(string(info), "model name\t: ")
	name, _, _ = strings.Cut(name, "\n")
	const at = "/sys/devices/system/cpu/cpu0/cpufreq/"
	governor, _ := os.ReadFile(at + "scaling_governor")
	profile, _ := os.ReadFile(at + "energy_performance_preference")
	return fmt.Sprintf("%s, %s, %s, GOMAXPROCS %d", name, strings.TrimSpace(string(governor)), strings.TrimSpace(string(profile)), runtime.GOMAXPROCS(0))
}

// memoryOf adds up what the processes of PostgreSQL have for themselves, in MB, and returns that of the largest one too.
func memoryOf(name string) (all, largest float64) {
	stats, _ := filepath.Glob("/proc/[0-9]*/status")
	for _, file := range stats {
		text, _ := os.ReadFile(file)
		if !strings.HasPrefix(string(text), "Name:\t"+name+"\n") {
			continue
		}
		for line := range strings.Lines(string(text)) {
			if rest, ok := strings.CutPrefix(line, "RssAnon:"); ok {
				kb, _ := strconv.Atoi(strings.Fields(rest)[0])
				all, largest = all+float64(kb)/1e3, max(largest, float64(kb)/1e3)
			}
		}
	}
	return
}

// TestSizeOfASite measures a whole replica with PostgreSQL on a site with SITE_HOSTS hosts, which have 5,700 records and
// 2,240 findings each: reads, rounds, a day on which everybody installs updates, the start of another replica, the pages
// and the exports. INDEX_US is how long the indexer takes for a record, in millionths of a second; only the clock of the
// scanner waits for it. PROFILES is a folder for the memory at the highest point of each step. SITE_MOST is the memory in MB at which it gives up, so that nobody else on the machine suffers.
func TestSizeOfASite(t *testing.T) {
	hosts := number("SITE_HOSTS", 0)
	if hosts == 0 {
		t.Skip("SITE_HOSTS is not set")
	}
	defer func(away, fresh time.Duration) { triage.AwayFor, scan.NewFor = away, fresh }(triage.AwayFor, scan.NewFor)
	triage.AwayFor, scan.NewFor = 24*time.Hour, 6*time.Hour // most tests here do without
	before := slog.Default()
	defer slog.SetDefault(before)
	var log strings.Builder
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo})))
	x := &paced{largeIndex: newLargeIndexOf(hosts), perRecord: time.Duration(number("INDEX_US", 35)) * time.Microsecond}
	x.real = true
	x.look = time.Duration(float64(1500*time.Millisecond) * float64(x.next) / 6.6e6)
	address := schema(t)
	db := need(pgx.Connect(t.Context(), address))(t)
	defer db.Close(context.Background())
	ctx := t.Context()
	settings := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": address, "INDEXER_URL": "https://indexer.example", "INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p",
		"AUTH": "local", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password", "FEEDS": "off", "OWNER_GROUPS": `{"a":"Team A","b":"Team B"}`, "HOST_OWNERS": `[{"match":"host-1*","team":"a"},{"match":"*","team":"b"}]`}
	replica := func() *Server {
		c, problems := config.Load(environment(settings))
		if len(problems) > 0 {
			t.Fatal(problems)
		}
		s, err := New(ctx, c)
		ok(t, err)
		s.auth = auth.Demo(accounts{s.db}, true)
		s.scanner, err = scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", Pace: scan.Pace{Full: c.Refresh, Confirm: c.FixConfirm}}, scan.Tools{Client: &http.Client{Transport: x},
			Now:   func() time.Time { return time.Now().Add(time.Duration(x.ahead.Load())) },
			Sleep: func(_ context.Context, d time.Duration) error { x.ahead.Add(int64(d)); return nil }})
		ok(t, err)
		return s
	}
	say := func(format string, args ...any) { fmt.Printf(format+"\n", args...) }
	large := func(query string, args []any, into ...any) {
		// A connection keeps the memory of its last value, so this one does not stay.
		c := need(pgx.Connect(ctx, address))(t)
		defer c.Close(context.Background())
		if len(into) > 0 {
			ok(t, c.QueryRow(ctx, query, args...).Scan(into...))
			return
		}
		need(c.Exec(ctx, query, args...))(t)
	}
	// How long a transaction is open, and how long nothing happens in one: after a minute of that the database ends it.
	var opened, idle atomic.Int64
	watching, stopWatching := context.WithCancel(ctx)
	defer stopWatching()
	go func() {
		c, err := pgx.Connect(watching, address)
		if err != nil {
			return
		}
		defer c.Close(context.Background())
		for watching.Err() == nil {
			var a, b float64
			if c.QueryRow(watching, "SELECT COALESCE(MAX(EXTRACT(EPOCH FROM clock_timestamp()-xact_start)),0)::float8, COALESCE(MAX(EXTRACT(EPOCH FROM clock_timestamp()-state_change)) FILTER (WHERE state LIKE 'idle in%'),0)::float8 FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid() AND xact_start IS NOT NULL").Scan(&a, &b) == nil {
				opened.Store(max(opened.Load(), int64(a*1000)))
				idle.Store(max(idle.Load(), int64(b*1000)))
			}
			time.Sleep(200 * time.Millisecond)
		}
	}()
	say("%d hosts, %d records; %s", hosts, x.next, processor())
	live := []counters.Sample{{Name: "/gc/heap/live:bytes"}}
	giveUp := float64(number("SITE_MOST", 3000))
	var s *Server
	state := func(string) {} // see SITE_MIX
	measure := func(what string, work func()) {
		t.Helper()
		defer func() { state(what) }()
		if s != nil {
			ok(t, s.db.Ping(ctx)) // the server asks every ten seconds, which frees the last answer
		}
		runtime.GC()
		opened.Store(0)
		idle.Store(0)
		x.questions.Store(0)
		x.hosts.Store(0)
		x.names.Store(0)
		x.patterns.Store(0)
		stop, done := make(chan struct{}), make(chan [4]float64)
		go func() {
			var top [4]float64
			shown := 0.0
			for n := 0; ; n++ {
				select {
				case <-stop:
					done <- top
					return
				case <-time.After(20 * time.Millisecond):
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					counters.Read(live)
					top[0], top[1] = max(top[0], float64(m.Sys-m.HeapReleased)/1e6), max(top[1], float64(live[0].Value.Uint64())/1e6)
					if dir := os.Getenv("PROFILES"); dir != "" && top[1] > shown*1.1 {
						shown = top[1]
						if f, err := os.Create(filepath.Join(dir, strings.Map(func(r rune) rune {
							if r == '/' || r == ' ' || r == '?' {
								return '-'
							}
							return r
						}, what)+".pprof")); err == nil {
							pprof.WriteHeapProfile(f)
							f.Close()
						}
					}
					if n%5 == 0 {
						all, one := memoryOf("postgres")
						top[2], top[3] = max(top[2], all), max(top[3], one)
					}
					if float64(m.Sys-m.HeapReleased)/1e6 > giveUp || n%5 == 0 && crowded() {
						say("GIVEN UP in %s: %.0f MB", what, float64(m.Sys-m.HeapReleased)/1e6)
						os.Exit(3)
					}
				}
			}
		}()
		began, ahead, busy := time.Now(), x.ahead.Load(), worked(t)
		work()
		took := time.Since(began)
		busy = worked(t) - busy
		waited := time.Duration(x.ahead.Load() - ahead)
		close(stop)
		peak := <-done
		if s != nil {
			ok(t, s.db.Ping(ctx))
		}
		for range 3 {
			runtime.GC()
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		say("%-36.60s %7.2f s, %7.2f s of processor, with the indexer %6.1f min; most %5.0f MB, live %5.0f, after %5.0f; database %5.0f, one session %5.0f", what, took.Seconds(), busy.Seconds(), (took + waited).Minutes(), peak[0], peak[1], float64(m.HeapAlloc)/1e6, peak[2], peak[3])
		if n := x.questions.Load(); n > 0 {
			say("      %d questions about programs, with %d hosts, %d names and %d patterns", n, x.hosts.Load(), x.names.Load(), x.patterns.Load())
		}
		if opened.Load() > 2000 {
			say("      a transaction was open for %.1f s, and for %.1f s nothing happened in it", float64(opened.Load())/1000, float64(idle.Load())/1000)
		}
		for line := range strings.Lines(log.String()) {
			if strings.Contains(line, "Changes recorded") || strings.Contains(line, "Wazuh looked at") || strings.Contains(line, "level=WARN") || strings.Contains(line, "level=ERROR") {
				_, line, _ = strings.Cut(line, "level=")
				say("      %.330s", strings.TrimSpace(line))
			}
		}
		log.Reset()
	}
	size := func(what, query string) {
		var n int64
		ok(t, db.QueryRow(ctx, query).Scan(&n))
		say("      %s: %.1f MB", what, float64(n)/1e6)
	}
	s = replica()
	read := func() { s.read(ctx, 0) }
	measure("first full read", read)
	if s.now.Load() == nil {
		t.Fatal("nothing was read")
	}
	inv := s.now.Load().Inv
	conditions := 0
	for i := range inv.CVEs {
		conditions += len(inv.CVEs[i].Conditions)
	}
	say("      %d pairs, %d CVEs, %d conditions", inv.Count(), len(inv.CVEs), conditions)
	size("stored inventory, one value", "SELECT octet_length(data) FROM triage_cache")
	var data []byte
	measure("encode", func() { data = need(triage.Encode(inv))(t) })
	measure("save alone", func() { large("UPDATE triage_cache SET data=$1", []any{data}) })
	measure("fetch alone", func() { large("SELECT data FROM triage_cache", nil, &data) })
	measure("decode", func() { need(triage.DecodeAfter(data, inv))(t) })
	data, inv = nil, nil
	s.Close()
	s = nil
	s = replica()
	measure("start with a stored inventory", func() { s.read(ctx, time.Hour) })
	measure("round without news", read)

	if os.Getenv("SITE_ONLY") == "read" {
		return
	}
	version := func() {
		need(db.Exec(ctx, "UPDATE triage_cache SET version=gen_random_uuid()"))(t)
		need(db.Exec(ctx, "DELETE FROM triage_refresh"))(t)
	}
	version()
	measure("another replica has read", func() { s.read(ctx, time.Hour) })

	me := &person{t: t}
	pages := func(when string) {
		for _, p := range strings.Fields(`/ /api/v1/summary /api/v1/summary /api/v1/vulnerabilities /api/v1/vulnerabilities?state=needs-review&sort=hosts /api/v1/vulnerabilities?group=Windows /api/v1/vulnerabilities?team=a
			/api/v1/hosts /api/v1/hosts?sort=os /api/v1/hosts/000@host-0 /api/v1/vulnerabilities/CVE-2026-7 /api/v1/vulnerabilities/CVE-2026-7/hosts /api/v1/packages /api/v1/packages?q=5 /api/v1/plan /api/v1/plan /api/v1/plan?group=Windows /api/v1/plan?take=90%25 /api/v1/teams
			/api/v1/remediation?days=30 /api/v1/remediation?days=365 /api/v1/comparison /api/v1/comparison?period=quarter /api/v1/comparison?team=a /api/v1/exports/vulnerabilities.csv /api/v1/exports/hosts.csv /api/v1/exports/packages.csv /api/v1/exports/plan.csv
			/api/v1/exports/remediation.csv /api/v1/exports/comparison.csv /api/v1/exports/openvex.json /api/v1/decisions /api/v1/exports/audit-trail.csv`) {
			got, status := 0, 0
			measure(when+" "+strings.TrimPrefix(p, "/api/v1"), func() {
				w := me.send(s, http.MethodGet, p, "", nil)
				got, status = w.Body.Len(), w.Code
				if status != 200 {
					say("      %.200s", w.Body.String())
				}
			})
			say("      %d, %.2f MB", status, float64(got)/1e6)
		}
	}
	pages("page")

	hour := func(n float64) { x.ahead.Add(int64(n * float64(time.Hour))) }
	// Time in which nobody looks at the lists of programs does not count, so a day has rounds in it as on a real site.
	wait := func(n float64) {
		for ; n > 5; n -= 5 {
			hour(5)
			if os.Getenv("SITE_JUMP") == "" {
				clear(s.programs) // it goes by the clock of the server
				s.read(ctx, 0)
				state("after five hours")
			}
		}
		hour(n)
	}
	// With SITE_MIX, two versions of this program can be compared: which findings wait after each look, and which have gone.
	if os.Getenv("SITE_MIX") != "" {
		state = func(when string) {
			var waits, closed int
			var which string
			ok(t, db.QueryRow(ctx, `SELECT (SELECT COUNT(*) FROM triage_pending), (SELECT COUNT(*) FROM triage_changes),
			md5(COALESCE((SELECT string_agg(cve||host, ',' ORDER BY cve, host) FROM triage_pending),'')||COALESCE((SELECT string_agg(kind||cve||host, ',' ORDER BY kind, cve, host) FROM triage_changes),'')||COALESCE((SELECT string_agg(why||cve||host, ',' ORDER BY why, cve, host) FROM triage_left),''))`).Scan(&waits, &closed, &which))
			say("STATE %s: %d wait, %d changes, %s", when, waits, closed, which)
		}
	}
	reasons := func() {
		all, err := s.db.Pending(ctx)
		ok(t, err)
		count := map[string]int{}
		for i := range all {
			count[fmt.Sprintf("why %q, version %t, sure %t, open again %t", all[i].Why, all[i].Version != "", all[i].Sure, !all[i].Kept.IsZero())]++
		}
		for what, n := range count {
			say("      %d wait: %s", n, what)
		}
	}
	hour(1)
	for h := range hosts * 50 / 1160 {
		x.rewrite(h)
	}
	measure("round: 4% of hosts written anew", read)
	hour(0.25)
	measure("round: reads these", read)
	wait(24)
	measure("daily full read", read)

	// Everybody installs new versions of some products: with two of the forty, that removes about 110 findings of each host.
	if some := number("SITE_UPDATES", 2); some > 0 {
		x.update(some, number("SITE_EVERY", 1))
		hour(1)
		behind := func() (n int) {
			var later watched
			if _, err := s.db.LoadBlob(ctx, watchBlob, &later); err != nil {
				t.Error(err)
			}
			w := s.inventory.Watch
			if later.Watch != nil && later.Version == s.inventory.Version {
				w = later.Watch
			}
			for _, a := range w.Agents {
				if a.Behind() {
					n++
				}
			}
			return
		}
		for k := range number("SITE_ROUNDS", 4) {
			measure(fmt.Sprintf("updates everywhere, round %d", k+1), read)
			say("      hosts that are not read yet: %d", behind())
			hour(0.25)
			if behind() == 0 {
				break
			}
		}
		wait(23)
		measure("full read after the updates", read)
		var waiting int
		ok(t, db.QueryRow(ctx, "SELECT COUNT(*) FROM triage_pending").Scan(&waiting))
		say("      %d fixes wait", waiting)
		size("the table of these", "SELECT pg_total_relation_size('triage_pending')")
		hour(0.25)
		measure("round without news while they wait", read)
		reasons()
		wait(25)
		measure("full read that confirms them", read)
		reasons()
		for k := range number("SITE_AFTER", 0) {
			ok(t, db.QueryRow(ctx, "SELECT COUNT(*) FROM triage_pending").Scan(&waiting))
			var fixed int
			ok(t, db.QueryRow(ctx, "SELECT COUNT(*) FROM triage_changes").Scan(&fixed))
			say("      %d fixes wait, %d changes recorded, version %s, failed %v", waiting, fixed, s.inventory.Version[:8], s.failed.Load())
			need(db.Exec(ctx, "DELETE FROM triage_refresh"))(t)
			hour([]float64{0.25, 0.25, 7, 0.25}[k%4])
			if k%4 == 2 {
				clear(s.programs) // it goes by the clock of the server
			}
			measure(fmt.Sprint("read ", k+1, " after that"), read)
		}
		ok(t, db.QueryRow(ctx, "SELECT COUNT(*) FROM triage_changes").Scan(&waiting))
		say("      %d changes recorded", waiting)
		size("the table of these", "SELECT pg_total_relation_size('triage_changes')")
	}

	// Decisions about CVEs that every host has: each names all of them.
	if n := number("SITE_DECISIONS", 1000); n > 0 {
		now := s.fresh()
		var made []triage.Event
		for k := range n {
			i := k * 37 % len(now.Inv.CVEs)
			e := triage.Event{ID: fmt.Sprint("d", k), CVE: now.Inv.CVEs[i].ID, Scope: "all", Value: "*", Severity: "High", MaxSeverity: "High", State: "Risk accepted", Reason: "Behind a proxy", Owner: "a", Actor: "somebody", At: store.Stamp(time.Now()), Expires: "2030-01-01"}
			for h := range now.Inv.Hosts {
				e.Hosts = append(e.Hosts, now.Inv.Hosts[h].ID)
			}
			made = append(made, e)
		}
		measure(fmt.Sprint("save ", n, " decisions"), func() { ok(t, s.db.Append(ctx, made, len(s.db.Events()), "")) })
		made, now = nil, nil
		size("the table of these", "SELECT pg_total_relation_size('triage_events')")
		measure("the next answer after them", func() { s.fresh() })
	}

	// The history of two years.
	if rows := number("SITE_HISTORY", 0); rows > 0 {
		var ids []byte
		type host struct{ ID, Name, Group string }
		var list []host
		for _, h := range s.now.Load().Inv.Hosts {
			list = append(list, host{h.ID, h.Name, h.Group})
		}
		ids, _ = json.Marshal(list)
		measure(fmt.Sprint("make ", rows, " changes"), func() {
			need(db.Exec(ctx, `CREATE TEMP TABLE h AS SELECT row_number() OVER ()-1 AS n, x->>'ID' AS id, x->>'Name' AS name, x->>'Group' AS grp FROM jsonb_array_elements($1::text::jsonb) x`, string(ids)))(t)
			need(db.Exec(ctx, `CREATE INDEX ON h(n)`))(t)
			need(db.Exec(ctx, fmt.Sprintf(`INSERT INTO triage_changes(day,cve,host,kind,severity,days,ontime,name,grp)
				SELECT to_char(now() - ((i/500)*500*730.0/%d) * interval '1 day','YYYY-MM-DD'), 'CVE-2025-'||((i*37::bigint+i/%d*911)%%60000), h.id, CASE WHEN i%%50=0 THEN 'reopened' ELSE 'fixed' END, 1+i%%4, i%%60, i%%2, h.name, h.grp
				FROM generate_series(0,%d) i JOIN h ON h.n=i%%%d ON CONFLICT DO NOTHING`, rows, hosts, rows-1, hosts)))(t)
			need(db.Exec(ctx, "ANALYZE triage_changes"))(t)
		})
		var n int
		ok(t, db.QueryRow(ctx, "SELECT COUNT(*) FROM triage_changes").Scan(&n))
		say("      %d changes", n)
		size("their table with its indexes", "SELECT pg_total_relation_size('triage_changes')")
		s.changes.clear()
	}
	version()
	measure("another replica has read, after all", func() { s.read(ctx, time.Hour) })
	pages("later")
	size("the whole database", "SELECT SUM(pg_total_relation_size(c.oid))::bigint FROM pg_class c WHERE c.relkind='r' AND c.relnamespace=current_schema()::regnamespace")
}
