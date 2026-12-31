package server

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
)

// otherFlaws are findings that no round before has named, each with a repair that the next round shows.
func otherFlaws(round, n int) (found []parser.Finding) {
	for k := range n {
		found = append(found, finding(fmt.Sprintf("CVE-%d-%05d", 2000+round, 10000+k), "High", fmt.Sprint("1.", round), fmt.Sprint("1.", round+1)))
	}
	return found
}

// handIn hands a report about a host in like a script does, and returns what the script is told.
func handIn(t *testing.T, s *Server, name string, found ...parser.Finding) ([]assets.Result, error) {
	t.Helper()
	r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: name, OS: "Ubuntu 22.04", Builds: []string{fmt.Sprint("sha256:", builtSoFar.Add(1))}}, Findings: found}
	r.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
	for _, f := range found {
		r.Packages.Put("deb", f.Package, f.Installed)
	}
	return s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "pipeline", actor: "token:pipeline", script: true})
}

// reportsOn starts FlawForge without Wazuh on a file.
func reportsOn(t *testing.T, file string, most int) *Server {
	t.Helper()
	c, problems := config.Load(environment(map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "AUTH": "local", "FEEDS": "off"}))
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	c.HistoryLines = most
	s := onFile(t, c, file, "a")
	ok(t, s.startReports(t.Context()))
	return s
}

// historyLines counts the lines of history of an asset, today and on the day before in case midnight has just passed. Those
// of an image are under the ID of the image, whatever its tag.
func historyLines(t *testing.T, s *Server, name string) (n int) {
	t.Helper()
	a := s.asset(name)
	if a == nil {
		t.Fatal("no asset " + name)
	}
	for _, ago := range []int{0, 1} {
		repository, _ := parser.Repository(name)
		on, err := s.db.HistoryOn(t.Context(), time.Now().UTC().AddDate(0, 0, -ago).Format(time.DateOnly), []string{a.Host, assets.ImageID(repository)})
		ok(t, err)
		for _, lines := range on {
			n += lines
		}
	}
	return n
}

func onDisk(file string) (bytes int64) {
	for _, name := range []string{file, file + "-wal"} {
		if info, err := os.Stat(name); err == nil {
			bytes += info.Size()
		}
	}
	return bytes
}

// Reports about one asset that name other vulnerabilities each time fill the history without an end, and with the limit
// they stop where it is.
func TestReportsCannotFillTheHistory(t *testing.T) {
	const rounds, each, most = 12, 500, 1800
	file := filepath.Join(t.TempDir(), "free.db")
	free := reportsOn(t, file, 0)
	held := reportsOn(t, filepath.Join(t.TempDir(), "held.db"), most)
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)

	_, err := handIn(t, free, "build-agent", otherFlaws(0, each)...)
	ok(t, err)
	began := onDisk(file)
	for i := 1; i < rounds; i++ {
		_, err := handIn(t, free, "build-agent", otherFlaws(i, each)...)
		ok(t, err)
	}
	grown := historyLines(t, free, "build-agent")
	if grown < (rounds-1)*each {
		t.Fatalf("without a limit %d reports with %d other findings each make %d lines of history, expected at least %d", rounds, each, grown, (rounds-1)*each)
	}
	t.Logf("without a limit: %d hostile reports with %d findings each make %d lines of history, %d bytes on disk for each line", rounds-1, each, grown, (onDisk(file)-began)/int64(grown))

	refused, last := 0, error(nil)
	for i := range rounds {
		if _, err := handIn(t, held, "build-agent", otherFlaws(i, each)...); err != nil {
			refused++
			last = err
		}
	}
	lines := historyLines(t, held, "build-agent")
	if lines > most || lines < each || refused == 0 || refused >= rounds-1 {
		t.Fatalf("with at most %d lines a day: %d lines, %d of %d reports refused", most, lines, refused, rounds)
	}
	t.Logf("with at most %d lines a day: %d lines, %d of %d reports refused", most, lines, refused, rounds)
	told, is := errors.AsType[*app.Error](last)
	if !is || told.Status != conflict {
		t.Fatalf("a refused report answers %v", last)
	}
	until := time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly) + " 00:00 UTC"
	for _, part := range []string{"Refused", "build-agent", fmt.Sprint(most), "Nothing of this report was stored", "imported again from " + until} {
		if !strings.Contains(told.Text, part) {
			t.Errorf("the answer does not say %q: %s", part, told.Text)
		}
	}
	// The page Scanners and the log say it, with the asset.
	admin := &person{t: t}
	list, _ := admin.v1(held, "GET /scanners", nil, 200)["refused"].([]any)
	if len(list) != 1 || fmt.Sprint(list[0].(map[string]any)["asset"]) != "build-agent" || fmt.Sprint(list[0].(map[string]any)["times"]) != fmt.Sprint(refused) {
		t.Errorf("the page Scanners says %v after %d refused reports", list, refused)
	}
	if strings.Count(log.String(), "Reports are refused") != 1 || !strings.Contains(log.String(), "asset=build-agent") {
		t.Errorf("the log says: %s", log.String())
	}
	if list, shown := admin.v1(free, "GET /scanners", nil, 200)["refused"]; shown {
		t.Errorf("without a refused report the page says %v", list)
	}
}

// openOn counts the open findings of an asset as the pages show them.
func openOn(t *testing.T, s *Server, name string) int {
	t.Helper()
	now := s.fresh()
	for _, h := range now.Sum.Hosts {
		if now.Inv.Hosts[h.N].Name == name {
			return h.Open
		}
	}
	t.Fatal("no host " + name)
	return 0
}

// A refused report changes nothing: what it does not name any more stays open and is not in the history, and the asset
// is as the last accepted report left it. The same report is taken over when there is room again.
func TestARefusedReportFixesNothing(t *testing.T) {
	const each = 200
	s := reportsOn(t, ":memory:", 300)
	_, err := handIn(t, s, "build-agent", otherFlaws(0, each)...)
	ok(t, err)
	_, err = handIn(t, s, "build-agent", otherFlaws(1, each)...) // the first change of the day always fits
	ok(t, err)
	last := otherFlaws(1, each)
	state := func() string {
		a := s.asset("build-agent")
		return fmt.Sprint(s.reports.Load().Mark, " findings ", a.Findings, " open ", openOn(t, s, "build-agent"), " lines ", historyLines(t, s, "build-agent"), " history ", recorded(t, s, last[0].CVE, last[each-1].CVE))
	}
	before := state()
	equal(t, "open after the last accepted report", openOn(t, s, "build-agent"), each)
	equal(t, "nothing of it is fixed yet", len(recorded(t, s, last[0].CVE, last[each-1].CVE)), 0)

	// Other findings, and a report that says that every package was repaired and nothing is left.
	for what, found := range map[string][]parser.Finding{"other findings": otherFlaws(2, each), "nothing left": {finding("CVE-1999-1", "Low", "1.9", "1.1")}} {
		got, err := handIn(t, s, "build-agent", found...)
		if err == nil {
			t.Fatalf("%s: taken over, %+v", what, got)
		}
		equal(t, what+": everything is as before", state(), before)
	}

	s.cfg.HistoryLines = 3 * each
	_, err = handIn(t, s, "build-agent", otherFlaws(2, each)...)
	ok(t, err)
	equal(t, "open once there is room", openOn(t, s, "build-agent"), each)
	if fixed := recorded(t, s, last[0].CVE); len(fixed) != 1 || !strings.Contains(fixed[0], " fixed ") {
		t.Errorf("after the accepted report: %v", fixed)
	}
}

// A day begins with room for one report of any size, so a report that was refused is not refused for ever, and a host
// that was repaired completely is never kept open by the limit.
func TestTheFirstChangeOfADayAlwaysFits(t *testing.T) {
	s := reportsOn(t, ":memory:", 100)
	_, err := handIn(t, s, "old-server", otherFlaws(0, 1500)...)
	ok(t, err)
	_, err = handIn(t, s, "old-server", finding("CVE-1999-1", "Low", "1.9", "1.1"))
	ok(t, err)
	equal(t, "open after the repair", openOn(t, s, "old-server"), 1)
	equal(t, "lines of history", historyLines(t, s, "old-server"), 1500)
	// The same findings again and again add no line: there is one for each finding, kind and day.
	for range 3 {
		_, err = handIn(t, s, "old-server", finding("CVE-1999-1", "Low", "1.9", "1.1"))
		ok(t, err)
	}
	// Another asset has its own room.
	_, err = handIn(t, s, "new-server", otherFlaws(0, 50)...)
	ok(t, err)
	_, err = handIn(t, s, "new-server", otherFlaws(1, 50)...)
	ok(t, err)
	_, err = handIn(t, s, "new-server", otherFlaws(2, 50)...)
	ok(t, err)
	if _, err = handIn(t, s, "new-server", otherFlaws(3, 50)...); err == nil {
		t.Error("the third change of new-server is taken over")
	}
}

// An honest scanner stays far below the default: a host that is scanned every five minutes, with findings that go and
// come all day, a repair of everything and a step back; and an image that is built and scanned every hour.
func TestHonestScannersStayFarBelowTheLimit(t *testing.T) {
	s := reportsOn(t, ":memory:", 0)
	s.cfg.HistoryLines = 100_000 // the default
	const size = 300
	host := func(open func(k int) bool) {
		t.Helper()
		r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: "every-five-minutes", OS: "Ubuntu 22.04"}, Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
		for k := range size {
			f := finding(fmt.Sprintf("CVE-2026-%05d", k), "High", "1", "2")
			if f.Package = fmt.Sprint("lib", k); open(k) {
				r.Findings = append(r.Findings, f)
				r.Packages.Put("deb", f.Package, "1")
			} else {
				r.Packages.Put("deb", f.Package, "2")
			}
		}
		_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "pipeline", actor: "token:pipeline", script: true})
		ok(t, err)
	}
	for i := range 288 {
		switch {
		case i >= 100 && i < 200:
			host(func(int) bool { return false }) // everything is repaired, and it comes back with report 200
		default:
			host(func(k int) bool { return k >= 10 || i%2 == 0 }) // ten findings go and come with every report
		}
	}
	lines := historyLines(t, s, "every-five-minutes")
	t.Logf("a host with %d findings, 288 reports in a day: %d lines of history", size, lines)
	if lines > 3*size {
		t.Errorf("%d lines for a host with %d findings", lines, size)
	}

	began := time.Now().Add(-25 * time.Hour)
	for hour := range 24 {
		var cves []string
		for k := range 200 { // each build repairs five findings and has five new ones
			cves = append(cves, fmt.Sprintf("CVE-2026-%05d", 5*hour+k))
		}
		_, err := s.takeReports(t.Context(), []parser.Report{imageReport("shop/web:latest", fmt.Sprint("sha256:", hour), began.Add(time.Duration(hour)*time.Hour), cves...)}, handedBy{who: "pipeline", actor: "token:pipeline", script: true})
		ok(t, err)
	}
	lines = historyLines(t, s, "shop/web:latest")
	t.Logf("an image with 200 findings, built and scanned every hour: %d lines of history in a day", lines)
	if lines > 1000 {
		t.Errorf("%d lines for an image with 200 findings", lines)
	}
}

// New builds of one image that name other vulnerabilities each time are held by the same limit: their lines are those of
// the image.
func TestBuildsOfAnImageCannotFillTheHistory(t *testing.T) {
	const each, most = 300, 700
	s := reportsOn(t, ":memory:", most)
	began, refused := time.Now().Add(-25*time.Hour), 0
	for build := range 10 {
		var cves []string
		for k := range each {
			cves = append(cves, fmt.Sprintf("CVE-%d-%05d", 2000+build, k))
		}
		if _, err := s.takeReports(t.Context(), []parser.Report{imageReport("shop/web:latest", fmt.Sprint("sha256:", build), began.Add(time.Duration(build)*time.Hour), cves...)}, handedBy{who: "pipeline", actor: "token:pipeline", script: true}); err != nil {
			refused++
		}
	}
	lines := historyLines(t, s, "shop/web:latest")
	t.Logf("10 builds with %d other findings each, at most %d lines: %d lines, %d refused", each, most, lines, refused)
	if lines > most || lines < each || refused == 0 || refused > 8 {
		t.Errorf("%d lines of at most %d, %d of 10 builds refused", lines, most, refused)
	}
}
