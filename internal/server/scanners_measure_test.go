package server

import (
	"cmp"
	"fmt"
	"log/slog"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// BenchmarkSeveralScanners puts reports next to 2.6 million findings of Wazuh: 200 of its hosts seen by a second scanner
// and 1,000 images. Run it with -bench SeveralScanners -benchtime 1x -run ^$.
func BenchmarkSeveralScanners(b *testing.B) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	defer slog.SetDefault(before)
	c, problems := config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": "https://indexer.example",
		"INDEXER_USERNAME": "u", "INDEXER_PASSWORD": "p", "AUTH": "local", "FEEDS": "off"}))
	if len(problems) > 0 {
		b.Fatal(problems)
	}
	s, err := prepare(c)
	if err == nil {
		s.db, err = store.OpenSQLite(b.Context(), ":memory:")
	}
	if err != nil {
		b.Fatal(err)
	}
	defer s.db.Close()
	heap := func() float64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return float64(m.HeapAlloc) / 1e6
	}
	var lines []string // a benchmark shows only ten
	defer func() { fmt.Println("\n" + strings.Join(lines, "\n")) }()
	measure := func(what string, work func()) {
		var from, to runtime.MemStats
		runtime.ReadMemStats(&from)
		began := time.Now()
		work()
		took := time.Since(began)
		runtime.ReadMemStats(&to)
		lines = append(lines, fmt.Sprintf("%-34s %7.0f ms, %5.0f MB allocated, %5.0f MB in use", what, float64(took.Microseconds())/1000, float64(to.TotalAlloc-from.TotalAlloc)/1e6, heap()))
	}
	x := newLargeIndex()
	inv := x.inventory(time.Now())
	measure("Wazuh alone", func() {
		if err := s.take(b.Context(), &store.Snapshot{Inventory: inv, Version: "one"}, time.Now()); err != nil {
			b.Fatal(err)
		}
	})
	inv = nil
	report := func(kind, name string, from, count int) parser.Report {
		r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: kind, Name: name, OS: "Debian 12"}}
		for i := range count {
			score := float64(1+i%9) + 0.5
			r.Findings = append(r.Findings, parser.Finding{CVE: fmt.Sprint("CVE-2026-", (from+i*7)%45000), Package: fmt.Sprint("package-", i%60), Installed: "1.0", Fixed: fmt.Sprint("1.", i%20), Severity: "High", Score: &score, Description: "A flaw."})
		}
		return r
	}
	take := func(list ...parser.Report) {
		if _, err := s.takeReports(b.Context(), list, handedBy{}); err != nil {
			b.Fatal(err)
		}
	}
	measure("200 hosts with 1,000 findings", func() {
		var list []parser.Report
		for h := range 200 {
			list = append(list, report("host", fmt.Sprint("host-", h), h, 1000))
		}
		take(list...)
	})
	measure("the state after it", func() { s.fresh() })
	measure("1,000 images with 400 findings", func() {
		for i := range 1000 {
			take(report("image", fmt.Sprint("image-", i), i%40, 400))
		}
	})
	measure("the state after it", func() { s.fresh() })
	measure("one more report", func() { take(report("image", "image-5", 5, 390)) })
	measure("the state after it", func() { s.fresh() })
	measure("the part of Wazuh for a round", func() { s.inventory.Inventory.Base() })
	measure("the meeting after a round", func() {
		base := s.inventory.Inventory.Base()
		s.reports.Load().Meet(base, base)
	})
	world := s.now.Load().World
	for _, q := range []url.Values{{}, {"asset": {"image"}}} {
		measure("the first patch plan, "+cmp.Or(q.Get("asset"), "host"), func() {
			if _, err := world.Plan(q); err != nil {
				b.Fatal(err)
			}
		})
	}
	measure("another patch plan", func() {
		if _, err := world.Plan(url.Values{"take": {"100%"}}); err != nil {
			b.Fatal(err)
		}
	})
	measure("the figures of a day", func() {
		if err := world.RecordDay(b.Context(), s.db, today()); err != nil {
			b.Fatal(err)
		}
	})
	p, err := world.PeriodOf(nil)
	if err != nil {
		b.Fatal(err)
	}
	measure("the report", func() {
		if _, err := world.Management(b.Context(), s.db, p, "", "", 730); err != nil {
			b.Fatal(err)
		}
	})
	now := s.now.Load().Inv
	b.Logf("%d findings, %d of them from reports only", now.Count(), now.Count()-int(now.Base().First[len(now.Bare().CVEs)]))
}
