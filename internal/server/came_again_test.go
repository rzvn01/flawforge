package server

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/assets"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// recorded is the history of some CVEs: what was fixed and what came back, and where.
func recorded(t *testing.T, s *Server, cves ...string) (out []string) {
	t.Helper()
	for _, cve := range cves {
		rows, err := s.db.HistoryOfCVE(t.Context(), cve, 1000)
		ok(t, err)
		for _, x := range rows {
			out = append(out, fmt.Sprint(x.Day, " ", x.CVE, " ", x.Host, " ", x.Kind, " ", x.Severity, " ", x.Name))
		}
	}
	slices.Sort(out)
	return out
}

// The history is the same as when every new finding of an image is compared with what was fixed: with images that are new,
// that were there, that are removed and come again, with several versions, builds and scanners.
func TestTheSameComesBack(t *testing.T) {
	cves := []string{"CVE-2026-1", "CVE-2026-2", "CVE-2026-3", "CVE-2026-4", "CVE-2026-5"}
	back := 0
	for seed := range uint64(25) {
		var want []string
		for _, every := range []bool{true, false} {
			var got []string
			atNoon(t, func(t *testing.T) {
				s, r := withoutWazuh(t, nil), rand.New(rand.NewPCG(seed, 7))
				for day := range 14 {
					time.Sleep(24 * time.Hour)
					var list []parser.Report
					for range 1 + r.IntN(4) {
						some := slices.DeleteFunc(slices.Clone(cves), func(string) bool { return r.IntN(2) == 0 })
						one := imageReport(fmt.Sprintf("shop/%c:%d", 'a'+r.IntN(4), r.IntN(3)), fmt.Sprint("sha256:", day, r.IntN(2)), time.Now(), some...)
						one.Scanner = []string{"trivy", "grype"}[r.IntN(2)]
						one.Asset.Built = time.Now().Add(-time.Duration(r.IntN(72)) * time.Hour)
						list = append(list, one)
					}
					settle := func(c *assets.Change) {
						if every {
							ok(t, c.Settle())
							all := map[string]bool{}
							for _, image := range c.Arrived() {
								all[image] = true
							}
							c.Back(all)
						}
					}
					ok(t, s.changeReports(t.Context(), handedBy{who: "x"}, func(c *assets.Change, h *assets.Handed) error {
						for _, one := range assets.Pool(list) {
							if _, err := c.Take(one, h); err != nil && !errors.As(err, new(*assets.OlderError)) {
								return err
							}
						}
						settle(c)
						return nil
					}))
					if all := s.reports.Load().All(); r.IntN(4) == 0 && len(all) > 0 {
						a := all[r.IntN(len(all))]
						ok(t, s.changeReports(t.Context(), handedBy{who: "x"}, func(c *assets.Change, h *assets.Handed) error {
							defer settle(c)
							return removing(all, a.Scanner, a.Name)(c, h)
						}))
					}
				}
				got = recorded(t, s, cves...)
			})
			if want == nil {
				want = got
				back += strings.Count(strings.Join(got, "\n"), " "+store.Reopened+" ")
			} else if !slices.Equal(got, want) {
				t.Fatalf("seed %d: %s\nexpected %s", seed, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		}
	}
	if back < 50 {
		t.Error("only", back, "came back")
	}
}

// fixedMeanwhile records a fix of an image as another replica would, between the comparison and the saving of a report.
// The lock for reports keeps the two apart, as long as its session lives.
func fixedMeanwhile(t *testing.T, s *Server, image, cve string) {
	s.meanwhile = func() {
		s.meanwhile = nil
		yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
		ok(t, s.db.AddChanges(t.Context(), store.Fixed, yesterday, []triage.Change{{CVE: cve, Host: "image:" + image, Name: image, Severity: 3}}))
	}
}

// Another replica records a fix after a report was compared and before it is saved. The report is stored at the first try,
// and that the finding came back is noted once.
func TestAFixBeforeTheReportIsSaved(t *testing.T) {
	s := withoutWazuh(t, nil)
	fixedMeanwhile(t, s, "web", "CVE-1")
	for range 2 {
		_, err := s.takeReports(t.Context(), []parser.Report{imageReport("web:1", "d", time.Now(), "CVE-1", "CVE-2")}, handedBy{who: "script"})
		ok(t, err)
		equal(t, "open", s.openOn("web:1"), "[CVE-1 CVE-2]")
		equal(t, "CVE-1", strings.Count(fmt.Sprint(recorded(t, s, "CVE-1")), store.Reopened), 1)
		equal(t, "CVE-2", len(recorded(t, s, "CVE-2")), 0)
	}
}

// The same when a connection fetches.
func TestAFixBeforeAFetchedReportIsSaved(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s, east := on[0], of["East"]
	at := time.Now().Add(-time.Hour)
	east.units["old"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("old:1", "d1", at, "CVE-9")}}
	fetchNow(t, s, "East")
	east.units["web"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("web:1", "d2", at, "CVE-1", "CVE-2")}}
	fixedMeanwhile(t, s, "web", "CVE-1")
	for range 2 {
		if got := fetchNow(t, s, "East"); got.Failures != 0 || got.Problem != "" {
			t.Errorf("%+v", got)
		}
		equal(t, "open", fmt.Sprint(s.openOn("old:1"), s.openOn("web:1")), "[CVE-9] [CVE-1 CVE-2]")
		equal(t, "came back", strings.Count(fmt.Sprint(recorded(t, s, "CVE-1")), store.Reopened), 1)
	}
}

// twoOn starts two replicas on PostgreSQL.
func twoOn(t *testing.T, address string) [2]*Server {
	t.Helper()
	c := withoutWazuh(t, map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": address, "AUTH": "local", "FEEDS": "off", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"}).cfg
	on := [2]*Server{start(t, c), start(t, c)}
	t.Cleanup(on[0].Close)
	t.Cleanup(on[1].Close)
	return on
}

// Two replicas take the same report at the same moment, and an older and a newer one of an image. Each fix and each
// return is in the history once, and what the newest report has is open.
func TestTheSameReportOnTwoReplicas(t *testing.T) {
	theSameReportTwice(t, twoOn(t, schema(t)), true)
}

// One after the other on one replica, which shows that this is what should come out.
func TestTheSameReportTwice(t *testing.T) {
	s := withoutWazuh(t, nil)
	theSameReportTwice(t, [2]*Server{s, s}, false)
}

func theSameReportTwice(t *testing.T, on [2]*Server, together bool) {
	both := func(a, b parser.Report) {
		t.Helper()
		errs := make([]error, 2)
		var all sync.WaitGroup
		for i, r := range []parser.Report{a, b} {
			take := func() { _, errs[i] = on[i].takeReports(t.Context(), []parser.Report{r}, handedBy{who: fmt.Sprint(i)}) }
			if together {
				all.Go(take)
			} else {
				take()
			}
		}
		all.Wait()
		for _, err := range errs {
			if older := new(assets.OlderError); err != nil && !errors.As(err, &older) {
				t.Fatal(err)
			}
		}
	}
	kinds := func(cve string) string {
		out := map[string]int{}
		for _, x := range recorded(t, on[0], cve) {
			out[strings.Fields(x)[3]]++
		}
		return fmt.Sprint(out)
	}
	began := time.Now().Add(-10 * time.Hour)
	for n := range 25 {
		image, cve := fmt.Sprintf("web%d:1", n), fmt.Sprint("CVE-2026-", n)
		// Each hour has a build of its own: what is missing in the same build was not repaired.
		report := func(hour int, cves ...string) parser.Report {
			return imageReport(image, fmt.Sprint("build ", hour), began.Add(time.Duration(hour)*time.Hour), cves...)
		}
		both(report(1, cve, "CVE-1"), report(1, cve, "CVE-1"))
		equal(t, "new", kinds(cve), "map[]")
		both(report(2, "CVE-1"), report(2, "CVE-1"))
		equal(t, "fixed once", kinds(cve), "map[fixed:1]")
		both(report(3, cve, "CVE-1"), report(3, cve, "CVE-1"))
		equal(t, "came back once", kinds(cve), "map[fixed:1 reopened:1]")
		// Without the finding, and a later one that has it, in both orders.
		older, newer := report(4, "CVE-1"), report(5, cve, "CVE-1")
		if n%2 == 0 {
			both(older, newer)
		} else {
			both(newer, older)
		}
		for _, s := range on {
			ok(t, s.syncReports(t.Context()))
			equal(t, "open", s.openOn(image), fmt.Sprintf("[CVE-1 %s]", cve))
		}
		// Whether the older one came first or not, the last word is that it is there.
		rows, err := on[0].db.ChangesOfCVE(t.Context(), cve, 100)
		ok(t, err)
		if len(rows) == 0 || rows[0].Kind != store.Reopened {
			t.Fatalf("the last word about %s is not that it came back: %+v", cve, rows)
		}
	}
}

// The session with the lock ends while a report is worked out, and the other replica is faster. Nothing of it is stored,
// and it can be handed in again.
func TestTheLockEndsBeforeTheReportIsSaved(t *testing.T) {
	address := schema(t)
	on := twoOn(t, address)
	admin, err := pgx.Connect(t.Context(), address)
	ok(t, err)
	defer admin.Close(context.Background())
	at := time.Now().Add(-time.Hour)
	take := func(s *Server, minute int, image string, cves ...string) error {
		_, err := s.takeReports(t.Context(), []parser.Report{imageReport(image, fmt.Sprint("build ", minute), at.Add(time.Duration(minute)*time.Minute), cves...)}, handedBy{who: "x"})
		return err
	}
	ok(t, take(on[0], 1, "web:1", "CVE-1"))
	on[0].meanwhile = func() {
		on[0].meanwhile = nil
		_, err := admin.Exec(t.Context(), "SELECT pg_terminate_backend(pid) FROM pg_locks WHERE locktype='advisory' AND objid=712804 AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
		ok(t, err)
		ok(t, take(on[1], 2, "web:1"))
	}
	if err := take(on[0], 3, "web:1", "CVE-1"); err == nil {
		t.Fatal("it was saved without the lock")
	}
	equal(t, "only the other one", len(recorded(t, on[1], "CVE-1")), 1)
	ok(t, take(on[0], 3, "web:1", "CVE-1"))
	equal(t, "came back", len(recorded(t, on[1], "CVE-1")), 2)
}
