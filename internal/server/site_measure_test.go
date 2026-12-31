package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	counters "runtime/metrics"
	"runtime/pprof"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
)

// site is the software of a large site: five systems, and long names with the version in them. A CVE is about ten
// packages, so it has up to fifty conditions.
func site(h, cve, k int) (os, pkg, version, text string) {
	os = []string{"Microsoft Windows 10 Enterprise 10.0.19045.5608", "Microsoft Windows 11 Enterprise 10.0.22631.4890", "Microsoft Windows Server 2019 Standard 10.0.17763.7009", "Microsoft Windows Server 2022 Standard 10.0.20348.3207", "Ubuntu 22.04.5 LTS"}[h%5]
	product, variant, build := cve%products, (h/5+3*k)%10, h/50%4
	version = fmt.Sprintf("14.%d.%d.%d", product, 33000+variant*13, build)
	return os, runtimeName(product, fmt.Sprintf("14.%d.%d", product, 33000+variant*13)), version, fmt.Sprintf("Package less than 14.%d.%d", product, 34000+cve%siteTexts)
}

// products is how many programs the CVEs of a site are spread over. Their names differ by more than numbers, because a
// name with another number is the same program in another version.
const products = 40

func runtimeName(product int, version string) string {
	if os.Getenv("SITE_PLAIN") != "" { // as on Linux, where the name stays and only the version changes
		return fmt.Sprintf("example-visual-runtime-%c%c", 'a'+product/8, 'a'+product%8)
	}
	return fmt.Sprintf("Example Visual Runtime %c%c Redistributable (x64) - %s", 'A'+product/8, 'a'+product%8, version)
}

// siteTexts is how many different updates there are for a product. With SITE_TEXTS=1000000, every CVE has texts of its own.
var siteTexts = func() int {
	n, err := strconv.Atoi(os.Getenv("SITE_TEXTS"))
	if err != nil {
		return 25
	}
	return n
}()

// BenchmarkSite measures the memory of a large site: 1,160 hosts with 2.6 million findings from 6.6 million records,
// and 400 images with 165,000. Live is what a collection could not free, and the rest up to the highest use of the
// process is what nobody has cleaned up yet. Run it with GOMEMLIMIT=761MiB -benchtime 1x, and with PROFILES=<folder>
// for a heap profile after each step.
func BenchmarkSite(b *testing.B) {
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
		s.db, err = store.OpenSQLite(b.Context(), filepath.Join(b.TempDir(), "a.db"))
	}
	if err != nil {
		b.Fatal(err)
	}
	defer s.db.Close()
	x := newLargeIndex()
	x.real = true
	ahead := time.Duration(0)
	if s.scanner, err = scan.NewWazuh(scan.WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p"}, scan.Tools{Client: &http.Client{Transport: x},
		Now:   func() time.Time { return time.Now().Add(ahead) },
		Sleep: func(_ context.Context, d time.Duration) error { ahead += d; return nil }}); err != nil {
		b.Fatal(err)
	}
	// The stored inventory is in a file, as it is in the database.
	file := filepath.Join(b.TempDir(), "stored")
	conditions := 0
	func() {
		inv := x.inventory(time.Now())
		for i := range inv.CVEs {
			conditions += len(inv.CVEs[i].Conditions)
		}
		if err := os.WriteFile(file, packedUp(inv), 0o600); err != nil {
			b.Fatal(err)
		}
	}()
	debug.FreeOSMemory()
	info, _ := os.Stat(file)
	var lines []string
	defer func() { fmt.Println("\n" + strings.Join(lines, "\n")) }()
	lines = append(lines, fmt.Sprintf("%d conditions, stored inventory %.0f MB", conditions, float64(info.Size())/1e6))
	live := []counters.Sample{{Name: "/gc/heap/live:bytes"}}
	measure := func(what string, work func()) {
		runtime.GC()
		s.looping = true
		stop, done := make(chan struct{}), make(chan [2]float64)
		go func() {
			var most, held float64
			for {
				select {
				case <-stop:
					done <- [2]float64{most, held}
					return
				case <-time.After(10 * time.Millisecond):
					var m runtime.MemStats
					runtime.ReadMemStats(&m)
					counters.Read(live)
					most, held = max(most, float64(m.Sys-m.HeapReleased)/1e6), max(held, float64(live[0].Value.Uint64())/1e6)
				}
			}
		}()
		began := time.Now()
		work()
		took := time.Since(began)
		s.endLean()
		close(stop)
		peak := <-done
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		lines = append(lines, fmt.Sprintf("%-32s %6.1f s, at most %4.0f MB, of that live %4.0f MB; %4.0f MB live after it", what, took.Seconds(), peak[0], peak[1], float64(m.HeapAlloc)/1e6))
		if dir := os.Getenv("PROFILES"); dir != "" {
			f, err := os.Create(filepath.Join(dir, strings.ReplaceAll(what, " ", "-")+".pprof"))
			if err != nil {
				b.Fatal(err)
			}
			defer f.Close()
			pprof.WriteHeapProfile(f)
		}
	}
	version := 0
	load := func() {
		data, err := os.ReadFile(file)
		if err != nil {
			b.Fatal(err)
		}
		next, err := s.source().Decode(data)
		if err != nil {
			b.Fatal(err)
		}
		version++
		if err := s.take(b.Context(), &store.Snapshot{Inventory: next, Version: fmt.Sprint(version)}, time.Now()); err != nil {
			b.Fatal(err)
		}
		s.fresh()
	}
	measure("start", load)
	measure("another state without reports", load)
	measure("400 images arrive", func() {
		for i := range 400 {
			r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: fmt.Sprint("registry.example.org/team/image-", i), OS: "Debian 12"}}
			for k := range 412 {
				score := float64(1+k%9) + 0.5
				r.Findings = append(r.Findings, parser.Finding{CVE: fmt.Sprint("CVE-2026-", (i%40+k*7)%45000), Package: fmt.Sprint("libexample-long-name-", k%60), Installed: fmt.Sprintf("1.%d.0-2+deb12u%d", k%20, i%3), Fixed: fmt.Sprintf("1.%d.0-2+deb12u9", k%20), Severity: "High", Score: &score, Description: strings.Repeat("A flaw in a library. ", 15)})
			}
			if _, err := s.takeReports(b.Context(), []parser.Report{r}, handedBy{}); err != nil {
				b.Fatal(err)
			}
			if i%20 == 0 {
				s.fresh() // somebody looks at the pages meanwhile
			}
		}
		s.fresh()
	})
	measure("another state with reports", load)
	measure("complete read", func() {
		ahead += 25 * time.Hour
		next, err := s.scan(b.Context(), s.inventory.Inventory.Base())
		if err != nil || next == nil {
			b.Fatal("nothing was read", err)
		}
		if err := os.WriteFile(file, packedUp(next), 0o600); err != nil {
			b.Fatal(err)
		}
		version++
		if err := s.take(b.Context(), &store.Snapshot{Inventory: next, Version: fmt.Sprint(version)}, time.Now()); err != nil {
			b.Fatal(err)
		}
		s.fresh()
	})
	measure("a page after it", func() { s.fresh() })
	for b.Loop() {
	}
}
