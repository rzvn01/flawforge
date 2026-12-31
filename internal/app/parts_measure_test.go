package app

import (
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// What each set of teams costs in memory and time on a site with 1,500 hosts, 20 teams and 2.9 million findings. Run with
// PARTS=1, or with PARTS=worst, where every team has nearly every CVE.
func TestMeasureParts(t *testing.T) {
	if os.Getenv("PARTS") == "" {
		t.Skip("PARTS is not set")
	}
	const cves = 45000
	b, now, r := triage.NewBuilder(), time.Now(), rand.New(rand.NewPCG(1, 2))
	systems := []string{"Microsoft Windows 10 Enterprise 10.0.19045.5608", "Microsoft Windows 11 Enterprise 10.0.22631.4890", "Microsoft Windows Server 2019 Standard 10.0.17763.7009", "Microsoft Windows Server 2022 Standard 10.0.20348.3207", "Ubuntu 22.04.5 LTS"}
	settings := config.Standard()
	settings.Owners = map[string]string{}
	for k := range 20 {
		id := fmt.Sprint("team-", k)
		settings.Owners[id], settings.HostOwners = id, append(settings.HostOwners, triage.TeamRule{Match: id, Team: id})
	}
	for h := range 1500 {
		s := h % len(systems)
		host := &triage.Host{ID: fmt.Sprintf("%04d@host-%d", h, h), Name: fmt.Sprint("host-", h), OS: systems[s], Group: fmt.Sprint("team-", h%20), Agent: &triage.Agent{Status: "active", LastSeen: now.Format(time.RFC3339)}}
		for k := range 1960 {
			cve := (s*cves/8 + k*2 + r.IntN(2) + r.IntN(20)/19*r.IntN(cves)) % cves
			if os.Getenv("PARTS") == "worst" {
				cve = r.IntN(cves)
			}
			score := float64(cve%10) + 0.5
			if err := b.Add(host, &triage.Record{CVE: fmt.Sprint("CVE-2026-", cve), Severity: triage.Levels[1+cve%4], Score: &score, Package: fmt.Sprintf("Example Runtime %d - 14.%d", cve%40, (h/5+cve)%6), Version: "14.1", Condition: fmt.Sprintf("Package less than 14.%d", cve%25), Seen: now.AddDate(0, 0, -(cve+h)%200)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	inv := b.Finish(now)
	var events []triage.Event
	for i := range 3000 {
		hosts, c := []string{}, i*13%len(inv.CVEs)
		for p := inv.First[c]; p < inv.First[c+1]; p++ {
			hosts = append(hosts, inv.Hosts[inv.On[p]].ID)
		}
		n := len(hosts)
		events = append(events, triage.Event{ID: fmt.Sprint("e", i), CVE: inv.CVEs[c].ID, Scope: "all", Value: "*", MaxSeverity: "Critical", State: "Risk accepted", Expires: "2099-01-01", Actor: "a", At: "2026-12-01T10:00:00.000Z", Count: &n, Hosts: hosts})
	}
	all := NewWorld(inv, events, &settings, map[string]Exploit{}, map[string]Probability{}, 7, 7, time.Now)
	all.packs()
	all.holes()
	heap := func() float64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc) / 1e6
	}
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	before := heap()
	t.Logf("%d CVEs, %d findings, %.0f MB for everybody", len(inv.CVEs), inv.Count(), before)
	var parts []*World
	var cut, count, slowest time.Duration
	for k := range 20 {
		teams, began := []string{fmt.Sprint("team-", k)}, time.Now()
		part, from := inv.Part(all.HostsOf(teams))
		at := time.Now()
		w, err := all.Part(teams, part, from)
		if err != nil {
			t.Fatal(err)
		}
		cut, count, slowest = cut+at.Sub(began), count+time.Since(at), max(slowest, time.Since(began))
		parts = append(parts, w)
	}
	t.Logf("20 parts: %.0f ms to cut and %.0f ms to count for each, the slowest %.0f ms; %.1f MB for each when it is new", ms(cut/20), ms(count/20), ms(slowest), (heap()-before)/20)
	u := &User{Actor: "x"}
	for _, q := range []string{"", "q=runtime", "severity=critical", "kind=packages", "kind=assets", "kind=events", "kind=plan"} {
		asked, _ := url.ParseQuery(q)
		ask := func(w *World) (first, next time.Duration) {
			runtime.GC()
			for _, took := range []*time.Duration{&first, &next} {
				began := time.Now()
				var err error
				if q == "kind=plan" {
					_, err = w.Plan(asked)
				} else {
					_, err = w.List(asked, u, false)
				}
				if *took = time.Since(began); err != nil {
					t.Fatal(err)
				}
			}
			return
		}
		a, b := ask(all)
		c, d := ask(parts[0])
		t.Logf("%-18s for everybody %6.1f ms and then %6.1f ms, for a team %6.1f ms and then %6.1f ms", q, ms(a), ms(b), ms(c), ms(d))
	}
	for _, w := range parts {
		w.packs()
		w.Figures(u)
		w.Plan(url.Values{})
	}
	t.Logf("%.1f MB for each after its pages were opened", (heap()-before)/20)
	runtime.KeepAlive(parts)
	runtime.KeepAlive(all)
}
