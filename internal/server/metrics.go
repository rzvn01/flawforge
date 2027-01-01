package server

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/triage"
)

// metrics are counted since the start.
type metrics struct {
	reads, readFailures, feedFailures, decisions, limited atomic.Int64
	waiting                                               atomic.Int64 // fixes that are not confirmed because of the programs
	behind                                                atomic.Int64 // agents that changed and were not read completely since
	signIns                                               auth.Counts

	mu       sync.Mutex
	requests map[served]int
}

type served struct {
	route  string
	status int
}

func (m *metrics) request(route string, status int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.requests == nil {
		m.requests = map[served]int{}
	}
	m.requests[served{route, status}]++
}

// serveMetrics answers Prometheus. It has a port of its own, because the service in front only shows the app.
func (s *Server) serveMetrics(w http.ResponseWriter, r *http.Request) {
	if r.RequestURI != "/metrics" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	s.writeMetrics(w)
}

func (s *Server) writeMetrics(w io.Writer) {
	demo := s.public
	s = s.shown()
	head := func(name, kind, help string) { fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind) }
	put := func(name, kind, help string, value float64) {
		head(name, kind, help)
		fmt.Fprintf(w, "%s %s\n", name, strconv.FormatFloat(value, 'f', -1, 64))
	}
	var updated, checked, full, hosts, pairs, cves, overdue, stale, old float64
	reports := s.reports.Load().All()
	watch := &triage.Watch{}
	if now := s.fresh(); now != nil {
		checked = float64(s.checked(now.Inv).Unix())
		if s.scanner == nil && s.cfg.Live {
			full = checked
		} else if now.Inv.Watch != nil {
			watch = now.Inv.Watch
			full = float64(watch.Full)
		} else if at := now.Inv.WazuhRead(); !at.IsZero() {
			full = float64(at.Unix()) // without rounds, every read is a complete one
		}
		updated, hosts, pairs, cves = float64(now.Inv.Updated.Unix()), float64(len(now.Inv.Hosts)), float64(now.Inv.Count()), float64(len(now.Inv.CVEs))
		for _, n := range now.Sum.OverdueBy {
			overdue += float64(n)
		}
		for _, a := range reports {
			if now.IsOld(a.Scanned) {
				old++
			}
		}
	}
	if s.stale.Load() {
		stale = 1
	}
	s.status.mu.Lock()
	seconds := s.status.readSeconds
	s.status.mu.Unlock()
	lists := s.currentFeeds()
	m := s.metrics

	head("flawforge_info", "gauge", "Build information")
	fmt.Fprintf(w, "flawforge_info{version=%q} 1\n", strings.Map(func(r rune) rune {
		if strings.ContainsRune("\"\\\n", r) {
			return -1
		}
		return r
	}, s.version))
	put("flawforge_inventory_updated_timestamp_seconds", "gauge", "Unix time of the loaded inventory (0 before the first load)", updated)
	put("flawforge_inventory_checked_timestamp_seconds", "gauge", "Unix time of the last look at the scanner, with or without news", checked)
	if s.reads() {
		put("flawforge_inventory_full_read_timestamp_seconds", "gauge", "Unix time when the last complete read of Wazuh began (0 before the first)", full)
	}
	put("flawforge_inventory_hosts", "gauge", "Hosts in the loaded inventory", hosts)
	put("flawforge_inventory_pairs", "gauge", "Distinct host and CVE pairs", pairs)
	put("flawforge_inventory_cves", "gauge", "Distinct CVEs", cves)
	put("flawforge_inventory_stale", "gauge", "1 when the inventory is older than expected and decisions are paused", stale)
	put("flawforge_refresh_total", "counter", "Inventory loads", float64(m.reads.Load()))
	put("flawforge_refresh_failures_total", "counter", "Failed inventory loads", float64(m.readFailures.Load()))
	put("flawforge_refresh_seconds", "gauge", "Duration of the last inventory load", seconds)
	put("flawforge_look_seconds", "gauge", "Duration of the look that found the loaded inventory", watch.Took.Seconds())
	drift := cmp.Or(watch.Drift, &triage.Drift{})
	head("flawforge_drift_findings", "gauge", "Findings that the last full read found different from the rounds before it, on hosts that did not change: should be 0")
	fmt.Fprintf(w, "flawforge_drift_findings{kind=\"missing\"} %d\nflawforge_drift_findings{kind=\"extra\"} %d\nflawforge_drift_findings{kind=\"changed\"} %d\n", drift.Missing, drift.Extra, drift.Changed)
	put("flawforge_drift_hosts", "gauge", "Hosts compared for flawforge_drift_findings", float64(drift.Hosts))
	put("flawforge_fixes_waiting_for_programs", "gauge", "Findings that Wazuh does not report any more and that nothing proves to be repaired: their program is still installed, or no one can tell. Without those on hosts that are held. When this pod last read Wazuh", float64(m.waiting.Load()))
	put("flawforge_agents_behind", "gauge", "Agents of Wazuh that changed and were not read completely since, when this pod last read Wazuh. When it only grows from round to round, they do not keep up", float64(m.behind.Load()))
	put("flawforge_report_assets", "gauge", "Assets that other scanners have reported", float64(len(reports)))
	put("flawforge_report_assets_old", "gauge", "Those without a new report for REPORT_DAYS", old)
	s.linkMetrics(w, head)
	put("flawforge_overdue_findings", "gauge", "Open findings past their remediation date", overdue)
	put("flawforge_kev_entries", "gauge", "CVEs in the loaded KEV catalog", float64(len(lists.Exploited)))
	put("flawforge_epss_entries", "gauge", "CVEs in the loaded EPSS file", float64(len(lists.Chance)))
	put("flawforge_feed_failures_total", "counter", "Failed exploit feed loads", float64(m.feedFailures.Load()))
	put("flawforge_decision_events", "gauge", "Decision history length", float64(len(s.db.Events())))
	put("flawforge_decisions_saved_total", "counter", "Decisions and revocations saved by this pod", float64(m.decisions.Load()))
	put("flawforge_rate_limited_total", "counter", "Changes refused by the rate limit", float64(m.limited.Load()))
	head("flawforge_sign_ins_refused_total", "counter", "Sign-ins to FlawForge accounts and changes of their passwords that this pod refused, by reason")
	for i, reason := range auth.Reasons {
		fmt.Fprintf(w, "flawforge_sign_ins_refused_total{reason=%q} %d\n", reason, m.signIns.Refused[i].Load())
	}
	put("flawforge_account_locks_total", "counter", "Accounts that were locked for strangers after wrong passwords", float64(m.signIns.Locks.Load()))
	if demo != nil {
		put("flawforge_demo_copies", "gauge", "Copies of visitors of the public demo", float64(demo.size()))
		put("flawforge_demo_copies_made_total", "counter", "Copies made", float64(demo.made.Load()))
		put("flawforge_demo_copies_pushed_out_total", "counter", "Unused copies that made room for others", float64(demo.pushedOut.Load()))
		put("flawforge_demo_refused_total", "counter", "Requests refused because the demo was full or busy", float64(demo.refused.Load()))
	}
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	put("flawforge_process_resident_bytes", "gauge", "Resident memory", resident(&memory))
	put("flawforge_process_heap_used_bytes", "gauge", "Used heap", float64(memory.HeapAlloc))

	head("flawforge_http_requests_total", "counter", "HTTP requests by route and status")
	m.mu.Lock()
	requests := maps.Clone(m.requests)
	m.mu.Unlock()
	for _, k := range slices.SortedFunc(maps.Keys(requests), func(a, b served) int {
		return strings.Compare(a.route+strconv.Itoa(a.status), b.route+strconv.Itoa(b.status))
	}) {
		fmt.Fprintf(w, "flawforge_http_requests_total{route=%q,status=\"%d\"} %d\n", k.route, k.status, requests[k])
	}
}

// resident is the memory the system counts for this process. Without /proc it is what the program got and did not
// give back.
func resident(m *runtime.MemStats) float64 {
	if text, err := os.ReadFile("/proc/self/statm"); err == nil {
		if fields := strings.Fields(string(text)); len(fields) > 1 {
			if pages, err := strconv.Atoi(fields[1]); err == nil {
				return float64(pages * os.Getpagesize())
			}
		}
	}
	return float64(m.Sys - m.HeapReleased)
}
