package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// largeIndex plays an indexer with 1,160 hosts, 2.6 million findings and 6.6 million records. It works them out while it
// answers, because they would not fit in memory.
type largeIndex struct {
	first, records []int // of each host: the number of its first record, and how many it has
	next           int
	left           []span // of the open scroll
	// What the software of a large site looks like, see site; otherwise there are 60 packages with short names.
	real bool
	// How many products have a new version on every host, so that nothing of them is found any more.
	updated int
	every   int   // only every so many hosts are updated
	before  []int // the records of each host before that
	last    struct {
		of, n int
		at    func(int) int
	}
}

// update gives every host, or every so many of them, new versions of some products.
func (x *largeIndex) update(some, every int) {
	x.before, x.updated, x.every = slices.Clone(x.records), some, every
	for h, n := range x.before {
		if h%every > 0 {
			continue
		}
		all := n * 100 / 254
		left, _ := x.found(h, all)
		x.records[h] = n * left / all
		x.rewrite(h)
	}
}

// found returns the number of findings of a host, and which one the finding j is among those from before the updates.
func (x *largeIndex) found(h, all int) (n int, at func(j int) int) {
	if x.updated == 0 || h%x.every > 0 {
		return all, func(j int) int { return j }
	}
	var left []int // of each products findings in a row, those of the others
	for i := range products {
		if x.number(h, i)%products >= x.updated {
			left = append(left, i)
		}
	}
	n = all / products * len(left)
	for i := all / products * products; i < all; i++ {
		if x.number(h, i)%products >= x.updated {
			n++
		}
	}
	return n, func(j int) int { return j/len(left)*products + left[j%len(left)] }
}

func (x *largeIndex) number(h, i int) int { return (h*7919 + i*12347) % 38000 }

type span struct{ host, from, to int }

func newLargeIndex() *largeIndex { return newLargeIndexOf(1160) }

// newLargeIndexOf has the same shape with another number of hosts.
func newLargeIndexOf(hosts int) *largeIndex {
	x := &largeIndex{}
	for h := range hosts {
		n := 2720
		if h < hosts*275/1160 {
			n = 15280 // those that change in six hours hold most of the records
		}
		x.first, x.records = append(x.first, x.next), append(x.records, n)
		x.next += n
	}
	return x
}

// rewrite gives all records of a host new numbers.
func (x *largeIndex) rewrite(h int) { x.first[h], x.next = x.next, x.next+x.records[h] }

func (x *largeIndex) row(out []byte, h, j int) []byte {
	cve, findings := x.cve(h, j)
	if x.real {
		os, pkg, version, text := site(h, cve, j/findings)
		return fmt.Appendf(out, `{"fields":{"agent.id":["%03d"],"agent.name":["host-%d"],"host.os.full":["%s"],"package.name":["%s"],"package.version":["%s"],"vulnerability.id":["CVE-2026-%d"],"vulnerability.severity":["High"],`+
			`"vulnerability.score.base":[%d.5],"vulnerability.detected_at":["2026-0%d-11T10:00:00.123Z"],"vulnerability.scanner.condition":["%s"],"vulnerability.under_evaluation":[false],"_seq_no":[%d]}}`,
			h, h, os, pkg, version, cve, cve%10, 1+j%9, text, x.first[h]+j)
	}
	return fmt.Appendf(out, `{"fields":{"agent.id":["%03d"],"agent.name":["host-%d"],"host.os.full":["Microsoft Windows 10 Pro 10.0.19045"],"package.name":["package-%d"],"vulnerability.id":["CVE-2026-%d"],"vulnerability.severity":["High"],`+
		`"vulnerability.score.base":[%d.5],"vulnerability.detected_at":["2026-0%d-11T10:00:00.123Z"],"vulnerability.scanner.condition":["Package less than %d.%d"],"vulnerability.under_evaluation":[false],"_seq_no":[%d]}}`,
		h, h, (cve+j/findings)%60, cve, cve%10, 1+j%9, cve%300, cve%7, x.first[h]+j)
}

// inventory is what a full read would return, without the time it takes.
func (x *largeIndex) inventory(now time.Time) *triage.Inventory {
	b := triage.NewBuilder()
	watch := &triage.Watch{Index: "states", Shards: 1, Max: int64(x.next - 1), Next: int64(x.next - 1), Full: now.Unix(), Listed: now.Unix(), Agents: map[string]*triage.Reading{}}
	score := 5.5
	for h, n := range x.records {
		id, first := fmt.Sprintf("%03d", h), x.first[h]
		host := &triage.Host{ID: fmt.Sprintf("%s@host-%d", id, h), Name: fmt.Sprint("host-", h), OS: "Microsoft Windows 10 Pro 10.0.19045", Group: "Windows", Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		for j := range n {
			cve, findings := x.cve(h, j)
			score = float64(cve%10) + 0.5
			if x.real {
				os, pkg, version, text := site(h, cve, j/findings)
				host.OS = os
				b.Add(host, &triage.Record{CVE: fmt.Sprint("CVE-2026-", cve), Severity: "High", Score: &score, Package: pkg, Version: version, Condition: text, Seen: now})
				continue
			}
			b.Add(host, &triage.Record{CVE: fmt.Sprint("CVE-2026-", cve), Severity: "High", Score: &score, Package: fmt.Sprint("package-", (cve+j/findings)%60), Condition: fmt.Sprintf("Package less than %d.%d", cve%300, cve%7), Seen: now})
		}
		m := triage.Mark{N: n, Max: int64(first + n - 1), Sum: int64(n*first + n*(n-1)/2)}
		watch.Agents[id] = &triage.Reading{Data: m, Look: m, Since: now.Unix() - 3600, At: now.Unix()}
	}
	inv := b.Finish(now)
	inv.Watch = watch
	return inv
}

func (x *largeIndex) cve(h, j int) (cve, findings int) {
	if x.updated == 0 || h%x.every > 0 {
		findings = x.records[h] * 100 / 254
		return x.number(h, j%findings), findings
	}
	if x.last.of != h+1 { // the records of a host come one after the other
		x.last.of = h + 1
		x.last.n, x.last.at = x.found(h, x.before[h]*100/254)
	}
	return x.number(h, x.last.at(j%x.last.n)), x.last.n
}

func (x *largeIndex) RoundTrip(r *http.Request) (*http.Response, error) {
	var q struct {
		Aggs  object
		Query struct {
			Terms map[string][]string
			Range map[string]struct{ GT, LTE int }
		}
	}
	if r.Method == http.MethodPost && !strings.HasPrefix(r.URL.Path, "/wazuh-monitoring") {
		json.NewDecoder(r.Body).Decode(&q)
	}
	total, size := 0, 5000
	var out []byte
	switch rows := q.Query.Range["_seq_no"]; {
	case r.Method == http.MethodDelete:
		out = []byte("{}")
	case strings.HasPrefix(r.URL.Path, "/wazuh-monitoring"):
		out = []byte(`{"hits":{"hits":[`)
		for h := range x.first {
			if h > 0 {
				out = append(out, ',')
			}
			out = fmt.Appendf(out, `{"_source":{"id":"%03d","name":"host-%d","status":"active","lastKeepAlive":"2026-12-22T10:00:00Z","group":["default"]}}`, h, h)
		}
		out = append(out, "]}}"...)
	case q.Aggs != nil:
		out = []byte(`{"timed_out":false,"_shards":{"total":1,"failed":0},"hits":{"hits":[{"_index":"states"}]},"aggregations":{"agents":{"sum_other_doc_count":0,"buckets":[`)
		for h, n := range x.records {
			if h > 0 {
				out = append(out, ',')
			}
			first := x.first[h]
			out = fmt.Appendf(out, `{"key":"%03d","doc_count":%d,"max":{"value":%d},"sum":{"value":%d}}`, h, n, first+n-1, n*first+n*(n-1)/2)
		}
		out = append(out, "]}}}"...)
	default:
		if r.URL.Path != "/_search/scroll" {
			x.left, size = nil, 5000
			for h, n := range x.records {
				s := span{h, 0, n}
				if rows.LTE > 0 {
					size = 10000
					s.from, s.to = max(0, rows.GT+1-x.first[h]), min(n, rows.LTE+1-x.first[h])
				}
				x.left = append(x.left, s)
			}
			if ids := q.Query.Terms["agent.id"]; ids != nil {
				all := x.left
				x.left = nil
				for _, id := range ids {
					h, _ := strconv.Atoi(id)
					x.left = append(x.left, all[h])
				}
			}
			for _, s := range x.left {
				total += max(0, s.to-s.from)
			}
		}
		out = fmt.Appendf(make([]byte, 0, 4<<20), `{"_scroll_id":"s","timed_out":false,"_shards":{"total":1,"failed":0},"hits":{"total":{"value":%d,"relation":"eq"},"hits":[`, total)
		for n := 0; len(x.left) > 0 && n < size; {
			s := &x.left[0]
			if s.from >= s.to {
				x.left = x.left[1:]
				continue
			}
			if n > 0 {
				out = append(out, ',')
			}
			out = x.row(out, s.host, s.from)
			s.from++
			n++
		}
		out = append(out, "]}}"...)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(out))), Request: r}, nil
}

// BenchmarkLargeFleet measures a round without news, one with 50 hosts written anew, the one that reads these hosts,
// and a full read: the time without that of the indexer and without the pauses, the pauses, and the largest memory of
// the process with an inventory in use. Run it with -benchtime 1x and GOMEMLIMIT=761MiB, which is what a container with
// 896 MiB gets.
func BenchmarkLargeFleet(b *testing.B) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(before)
	x := newLargeIndex()
	c, problems := config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
		"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off"}))
	if len(problems) > 0 {
		b.Fatal(problems)
	}
	s, err := prepare(c)
	if err != nil {
		b.Fatal(err)
	}
	if s.db, err = store.OpenSQLite(b.Context(), ":memory:"); err != nil {
		b.Fatal(err)
	}
	defer s.db.Close()
	ahead, paused := time.Duration(0), time.Duration(0)
	if s.scanner, err = scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p"}, scan.Tools{Client: &http.Client{Transport: x},
		Now:   func() time.Time { return time.Now().Add(ahead) },
		Sleep: func(_ context.Context, d time.Duration) error { ahead, paused = ahead+d, paused+d; return nil }}); err != nil {
		b.Fatal(err)
	}
	inv := x.inventory(time.Now())
	if err := s.take(b.Context(), &store.Snapshot{Inventory: inv, Version: "first"}, time.Now()); err != nil {
		b.Fatal(err)
	}
	runtime.GC()
	for b.Loop() {
		for i, name := range []string{"no news", "50 hosts written anew", "50 hosts read", "full read"} {
			if name == "50 hosts written anew" {
				for h := range 50 {
					x.rewrite(h)
				}
			}
			if ahead += 16 * time.Minute; name == "full read" {
				ahead += 24 * time.Hour
			}
			stop, peak := make(chan struct{}), make(chan float64)
			go func() {
				most := 0.0
				for {
					select {
					case <-stop:
						peak <- most
						return
					case <-time.After(20 * time.Millisecond):
						var m runtime.MemStats
						runtime.ReadMemStats(&m)
						most = max(most, float64(m.Sys-m.HeapReleased)/1e6)
					}
				}
			}()
			paused = 0
			began := time.Now()
			next, err := s.scan(b.Context(), s.inventory.Inventory)
			if err != nil {
				b.Fatal(err)
			}
			size := 0
			if next != nil {
				size = len(packedUp(next))
				if err := s.take(b.Context(), &store.Snapshot{Inventory: next, Version: fmt.Sprint(i)}, began); err != nil {
					b.Fatal(err)
				}
			}
			took := time.Since(began)
			close(stop)
			b.Logf("%-22s %6.1f s of work, %6.1f s of pauses, at most %4.0f MB, stored %5.1f MB, %d findings", name, took.Seconds(), paused.Seconds(), <-peak, float64(size)/1e6, s.inventory.Count())
			if w := s.inventory.Watch; name == "full read" && (w.Drift == nil || w.Drift.Missing+w.Drift.Extra+w.Drift.Changed > 0 || w.Drift.Hosts != 1160) {
				b.Errorf("drift %+v", w.Drift)
			}
		}
	}
}
