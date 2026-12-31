package upgrade

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// On hosts with few programs, one that goes makes the list much shorter, and a shorter list is not believed at once. When
// one or two come and go every day, updates have to close all the same. What is removed stays open for a person. What is still
// there may never be closed.
func TestFewProgramsThatComeAndGo(t *testing.T) {
	if !clocked(this) {
		t.Skip("no build whose clock can be set, see run.sh")
	}
	for _, x := range []struct {
		name, hours, listen string
		every               time.Duration
		days                int
	}{
		// Every 15 minutes for the hours after each change, and then every two hours: every look takes the test a second.
		{"every 15 minutes after a change, 24 hours", "24", "15", 0, 30},
		{"one look a day, 24 hours", "24", "1440", 24 * time.Hour, 60},
		{"one full read a day, 24 hours", "24", "0", 24 * time.Hour, 60},
		{"one look a day, 720 hours", "720", "1440", 24 * time.Hour, 90},
		{"one full read a day, 720 hours", "720", "0", 24 * time.Hour, 90},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			comeAndGo(t, x.hours, x.listen, x.every, x.days)
		})
	}
}

func comeAndGo(t *testing.T, hours, listen string, every time.Duration, days int) {
	const day, each = 24 * time.Hour, 5 // hosts of each size
	s := newSite(t)
	s.makeClock()
	s.rounds = listen != "0"
	s.env["LISTEN_MINUTES"], s.env["REFRESH_MINUTES"], s.env["FIX_CONFIRM_HOURS"] = listen, "1440", hours

	type program struct {
		record  wazuhtest.Record
		removed time.Duration // 0 while it is there
		fixed   time.Duration // when the history had it
	}
	type host struct {
		id, name string
		kind     string
		size     int
		once     int // so many go on the third day, and nothing else changes; 0 when some come and go every day
		all      []*program
	}
	var hosts []*host
	count := 0
	install := func(h *host, at time.Duration) {
		count++
		p := &program{record: wazuhtest.Record{Agent: h.id, Name: h.name, OS: "Ubuntu 22.04", Package: fmt.Sprintf("program-%04d", count), CVE: fmt.Sprint("CVE-2026-", 10000+count), Severity: "High", Score: 7.5, Type: "deb", Detected: time.Now().Add(at)}}
		s.wazuh.SetProgram(h.id, p.record.Package, "1")
		s.wazuh.Write(p.record, false)
		h.all = append(h.all, p)
	}
	there := func(h *host) (out []*program) {
		for _, p := range h.all {
			if p.removed == 0 {
				out = append(out, p)
			}
		}
		return out
	}
	var kinds []string
	for _, k := range []struct{ size, once int }{{5, 0}, {12, 0}, {30, 0}, {300, 0}, {5, 1}, {12, 1}, {30, 1}, {12, 3}, {30, 5}, {30, 12}} {
		kind := fmt.Sprintf("%d programs, some come and go every day", k.size)
		if k.once > 0 {
			kind = fmt.Sprintf("%d programs, %d of them go once", k.size, k.once)
		}
		kinds = append(kinds, kind)
		for range each {
			h := &host{id: fmt.Sprint(100 + len(hosts)), name: fmt.Sprint("host-", len(hosts)), kind: kind, size: k.size, once: k.once}
			hosts = append(hosts, h)
			for range k.size {
				install(h, 0)
			}
		}
	}
	random := rand.New(rand.NewPCG(11, 11))
	change := func(at time.Duration) {
		for _, h := range hosts {
			has := there(h)
			goes, comes := random.IntN(3), random.IntN(3)
			if goes+comes == 0 {
				goes = 1
			}
			if h.once > 0 {
				if goes, comes = 0, 0; at/day == 3 {
					goes = h.once
				}
			} else if len(has) > h.size+2 { // it stays about as large as it was
				comes = 0
			} else if len(has) < h.size-1 {
				goes, comes = 0, max(comes, 1)
			}
			random.Shuffle(len(has), func(i, j int) { has[i], has[j] = has[j], has[i] })
			for _, p := range has[:goes] {
				s.wazuh.SetProgram(h.id, p.record.Package, "")
				s.wazuh.Delete(p.record.Key(), false)
				p.removed = at
			}
			for range comes {
				install(h, at)
			}
		}
	}
	look := func(at time.Duration) {
		s.setClock(at)
		for _, h := range hosts {
			s.agent(wazuhtest.Agent{ID: h.id, Name: h.name, OS: "Ubuntu 22.04", Status: "active", Seen: time.Now().Add(at)})
		}
		p := s.start(this)
		read := false
		for range 1500 {
			if err := s.db.QueryRow(t.Context(), "SELECT GREATEST((to_jsonb(c)->>'checked')::timestamptz, created) > pg_catalog.now() + $1 * interval '1 second' - interval '90 seconds' FROM triage_cache c", int64(at/time.Second)).Scan(&read); err == nil && read {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if !read {
			t.Fatalf("%s does not look at Wazuh after %v:\n%s", this, at, p.said())
		}
		time.Sleep(400 * time.Millisecond)
		complains(p)
		p.stop()
		fixed := map[string]bool{}
		rows, err := s.db.Query(t.Context(), "SELECT cve FROM triage_changes WHERE kind='fixed'")
		ok(t, err)
		for rows.Next() {
			var cve string
			ok(t, rows.Scan(&cve))
			fixed[cve] = true
		}
		ok(t, rows.Err())
		for _, h := range hosts {
			for _, p := range h.all {
				if !fixed[p.record.CVE] || p.fixed != 0 {
					continue
				}
				if p.fixed = at; p.removed == 0 {
					t.Errorf("after %v, %s of %s is recorded as fixed, and it is still there", at, p.record.Package, h.name)
				}
			}
		}
	}

	look(0)
	next := day + 3*time.Hour // of the next change, between two looks
	end := time.Duration(days) * day
	pause := func(at time.Duration) time.Duration {
		if since := at - (next - day); every > 0 {
			return every
		} else if since < 9*time.Hour {
			return 15 * time.Minute
		}
		return min(2*time.Hour, next-at+15*time.Minute)
	}
	for at := pause(0); at <= end; at += pause(at) {
		for next <= at {
			change(next)
			next += day
		}
		look(at)
		if t.Failed() {
			t.Fatalf("stopped after %v", at)
		}
	}

	waits := s.stored()["triage_pending"]
	inDays := func(d time.Duration) float64 { return d.Hours() / 24 }
	for _, kind := range kinds {
		var still []float64
		var lost, texts []string
		removed := 0
		for _, h := range hosts {
			if h.kind != kind {
				continue
			}
			for _, p := range h.all {
				if p.removed == 0 {
					continue
				}
				removed++
				if p.fixed != 0 {
					t.Errorf("%s counts as fixed, and its program is only missing", p.record.CVE)
					continue
				}
				still = append(still, inDays(end-p.removed))
				row, waiting := waits[p.record.CVE+" "+h.id+"@"+h.name]
				if !waiting {
					lost = append(lost, p.record.CVE)
				} else {
					texts = append(texts, fmt.Sprintf("%05.1f days: %s", inDays(end-p.removed), mustJSON(row["payload"])))
				}
			}
		}
		slices.Sort(still)
		slices.Sort(texts)
		t.Logf("%s: %d removed, %d still open; %d neither open nor fixed %v", kind, removed, len(still), len(lost), lost)
		t.Logf("%s: open for days: %.1f", kind, still)
		if len(texts) > 0 {
			t.Logf("%s, the oldest: %s", kind, strings.Join(texts[max(0, len(texts)-2):], "\n"))
		}
	}
	t.Logf("lengths at the end: %.3000s", mustJSON(s.lengths()))
}
