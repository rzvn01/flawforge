package assets

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Texts that do not fit are left out in words, and the findings stay.
func TestRoomForTexts(t *testing.T) {
	b := newBench(t)
	r := image("trivy", "shop:1")
	for i := range 20_000 {
		r.Findings = append(r.Findings, report.Finding{CVE: fmt.Sprintf("CVE-2026-%05d", i), Package: "p", Severity: "High", Description: strings.Repeat("<&", 1000), Links: []string{"https://example.org/a?b&c"}, Where: "lib"})
	}
	if got := b.take(r); got.Findings != 20_000 || got.Partial != "" {
		t.Fatal(got)
	}
	texts := b.last.texts[b.set.all[0].ID]
	detail := func(cve string) string {
		d, err := b.set.Detail(cve, func(string) ([]byte, error) { return texts, nil })
		if err != nil || d == nil || len(d.Reports["image:shop:1"]) != 1 {
			t.Fatal(cve, d, err)
		}
		return d.Description + fmt.Sprint(d.Links)
	}
	if got := detail("CVE-2026-00001"); !strings.HasPrefix(got, "<&<&") || strings.Contains(got, "left out") || !strings.HasSuffix(got, "[https://example.org/a?b&c]") {
		t.Error(got)
	}
	if got := detail("CVE-2026-19999"); got != leftOut+"[]" {
		t.Error(got)
	}
	if d, err := b.set.Detail("CVE-2026-99999", nil); d != nil || err != nil {
		t.Error(d, err)
	}
	all := map[string]*Text{}
	if err := unpack(texts, &all); err != nil || len(all) != 20_000 {
		t.Fatal(len(all), err)
	}
	size := 0
	for _, x := range all {
		size += x.size()
	}
	if size > mostTexts+20_000*110 || size < mostTexts {
		t.Error("the texts take", size)
	}
	// What a report that is not complete keeps of the one before has the same room.
	h := b.handed()
	h.Texts = func(string) ([]byte, error) { return texts, nil }
	for i := range r.Findings {
		r.Findings[i].CVE = fmt.Sprintf("CVE-2025-%05d", i)
	}
	r.Partial = "it stopped"
	if got, err := b.try(r, h); err != nil || got.Kept != 20_000 {
		t.Fatal(got, err)
	}
	clear(all)
	if err := unpack(b.last.texts[b.set.all[0].ID], &all); err != nil || len(all) != 40_000 || !all["CVE-2026-00001"].Cut || !all["CVE-2025-19999"].Cut {
		t.Error(len(all), err)
	}
}

func TestLimitsOfOneReport(t *testing.T) {
	b := newBench(t)
	many := func(cve string, n int) report.Report {
		r := image("trivy", "shop:1")
		for i := range n {
			r.Findings = append(r.Findings, report.Finding{CVE: fmt.Sprintf(cve, i), Package: fmt.Sprint("p", i), Severity: "Low"})
		}
		return r
	}
	b.take(image("trivy", "shop:1", report.Finding{CVE: "CVE-2026-2", Package: "p", Severity: "High"}))
	r := many("CVE-2026-1%06d", mostPackages+5)
	for i := range r.Findings {
		r.Findings[i].CVE = "CVE-2026-1"
	}
	r.Findings[mostPackages+4].Severity = "Critical"
	got := b.take(r)
	if got.Findings != 2 || got.Gone != 0 || !strings.Contains(got.Partial, "more than 1000 packages for CVE-2026-1") || len(b.set.all[0].hits) != mostPackages+1 {
		t.Error(got, len(b.set.all[0].hits))
	}
	if m := marks(b.set.flaws, b.set.all[0]); m["CVE-2026-1"].code>>7 != 4 {
		t.Error("the highest severity counts, also of a package that is left out")
	}
	// Reports that are not complete do not add up without an end.
	r = many("CVE-2025-%06d", mostFindings-1)
	r.Partial = "it stopped"
	if got, err := b.try(r, b.handed()); err == nil || !strings.Contains(err.Error(), "kept of the report before") {
		t.Error(got, err)
	}
	r = many("CVE-2025-%06d", mostFindings-1)
	for i := range r.Findings {
		r.Findings[i].Installed, r.Findings[i].Fixed = strings.Repeat("1", 120), strings.Repeat("2", 200)+","
	}
	if got, err := b.try(r, b.handed()); err == nil || !strings.Contains(err.Error(), "names and versions of") {
		t.Error(got, err)
	}
}

// The name inside an archive does not close what another scan of this image has seen.
func TestNameFromInside(t *testing.T) {
	flaw := func(n int) report.Finding {
		return report.Finding{CVE: fmt.Sprint("CVE-2026-", n), Package: "p", Severity: "High"}
	}
	b := newBench(t)
	first := image("trivy", "shop:1", flaw(1), flaw(2))
	first.Asset.ID = "sha256:1"
	b.take(first)
	r := image("trivy", "shop:1", flaw(1), flaw(2), flaw(3))
	r.Asset.ID = "sha256:1"
	r.Inside = "image.tar"
	if got := b.take(r); got.Partial != "" || got.New != 1 {
		t.Error("nothing is missing:", got)
	}
	r.Findings = nil
	if got := b.take(r); got.Gone != 0 || got.Kept != 3 || !strings.Contains(got.Partial, "image.tar") || !strings.Contains(got.Partial, "?name=") {
		t.Error(got)
	}
	h := b.handed()
	h.Name, h.Complete, r.Asset.ID = "shop:1", true, "sha256:2"
	if got, err := b.try(r, h); err != nil || got.Gone != 3 || got.Partial != "" {
		t.Error("somebody said which image it is:", got, err)
	}
}

// What Wazuh says about a host goes before what a report says: a rule for a group cannot be claimed.
func TestClaimsOfAReport(t *testing.T) {
	b := newBench(t, agent("001", "web01", "10.0.0.1", "active"))
	r := host("nessus", "web01", "10.0.0.1", "", "CVE-2026-7")
	r.Asset.OS = "Lab OS"
	h := b.handed()
	h.Group = "Lab"
	if _, err := b.try(r, h); err != nil {
		t.Fatal(err)
	}
	inv := b.set.Inventory(b.wazuh, groupOf)
	web := &inv.Hosts[inv.Host("001@web01")]
	if web.Group != "Linux" || triage.Matches(web, "group", "Lab") || triage.Matches(web, "os", "Lab OS") || !triage.Matches(web, "group", "Linux") || !triage.Matches(web, "os", "Ubuntu 22.04") {
		t.Errorf("%+v %+v", web, web.Also)
	}
	rule := func(future bool) []triage.Event {
		e := triage.Event{ID: "a", CVE: "CVE-2026-7", Scope: "group", Value: "Lab", MaxSeverity: "Critical", State: "Risk accepted", Future: future, At: "2026-12-01T00:00:00Z", Hosts: []string{}}
		if !future {
			e.Hosts = []string{web.ID}
		}
		return []triage.Event{e}
	}
	open := func(events []triage.Event) int {
		s := triage.Summarize(inv, triage.HistoryOf(events), triage.Options{Now: start})
		return s.Hosts[0].Pending
	}
	if open(nil) != open(rule(true)) || open(rule(false)) != open(nil)-1 {
		t.Error("a rule must not cover it, but a decision that somebody made for this host stays")
	}
	// Without Wazuh, the group given with the report is the only one there is.
	b = newBench(t)
	if _, err := b.try(host("nessus", "new", "", "", "CVE-2026-7"), h); err != nil {
		t.Fatal(err)
	}
	if got := b.set.Inventory(nil, groupOf).Hosts[0]; got.Group != "Lab" {
		t.Error(got)
	}
}

// Many packages under one CVE made every join take minutes, while everybody waited.
func TestJoinOfManyPackages(t *testing.T) {
	b := newBench(t)
	c := b.set.Change()
	h := b.handed()
	for i := range 100 {
		r := image("trivy", fmt.Sprint("shop:", i))
		r.Asset.OS = fmt.Sprint("System", i)
		for k := range mostPackages {
			r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-1", Package: fmt.Sprintf("p%d-%d", i, k), Fixed: "2", Severity: "High"})
		}
		if _, err := c.Take(&r, h); err != nil {
			t.Fatal(err)
		}
	}
	b.save(c)
	began := time.Now()
	inv := b.set.Inventory(nil, groupOf)
	if took := time.Since(began); took > testrace.Time(5*time.Second) || len(inv.CVEs[0].Conditions) != 100*mostPackages {
		t.Error(took, len(inv.CVEs[0].Conditions))
	}
}

func TestStoredReportTooLarge(t *testing.T) {
	big, err := pack(strings.Repeat("x", mostUnpacked))
	if err != nil {
		t.Fatal(err)
	}
	if err := unpack(big, new(string)); err == nil {
		t.Error("it was read")
	}
	if next := Empty().Load(&store.Reports{Changed: []store.Report{{ID: "a", Payload: []byte("{}"), Findings: big}}}); len(next.All()) > 0 || len(next.Unreadable()) != 1 {
		t.Error("it was loaded")
	}
}

// What earlier reports said is forgotten, also by the replica that took all of them.
func TestReplacedReportsAreForgotten(t *testing.T) {
	b := newBench(t)
	for day := range 10 {
		r := image("trivy", "shop:1")
		for i := range 5000 {
			r.Findings = append(r.Findings, report.Finding{CVE: fmt.Sprint("CVE-2026-", i), Package: fmt.Sprint("p", day), Severity: "High"})
		}
		b.take(r)
	}
	if n := len(b.set.flaws); n > 25_000 || b.set.Hits() != 5000 || has(b, "image:shop:1") == "" {
		t.Error(n, b.set.Hits())
	}
}

// Two connections of one scanner can look into networks with the same names and addresses.
func TestHostsOfTwoConnections(t *testing.T) {
	b := newBench(t)
	from := func(id string, cves ...string) Result {
		h := b.handed()
		if id != "" {
			h.From = []string{id}
		}
		got, err := b.try(host("greenbone", "web", "10.0.0.1", "", cves...), h)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	one := from("a", "CVE-2026-1")
	two := from("b")
	if !two.First || two.ID == one.ID || two.Gone != 0 {
		t.Error("one connection closes what the other has seen:", two)
	}
	if got := from("a"); got.ID != one.ID || got.Gone != 1 {
		t.Error(got)
	}
}

func TestGroupGoesWithItsAsset(t *testing.T) {
	b := newBench(t)
	b.take(image("trivy", "shop:1", report.Finding{CVE: "CVE-2026-1", Severity: "High"}))
	h := b.handed()
	h.Group = "Lab"
	wrong, err := b.try(image("grype", "shop:1"), h)
	if err != nil {
		t.Fatal(err)
	}
	c := b.set.Change()
	c.Remove(c.Get(wrong.ID), b.handed())
	b.save(c)
	if got := b.set.Inventory(nil, groupOf).Hosts[0]; got.Group != "Images" || triage.Matches(&got, "group", "Lab") {
		t.Errorf("%+v %+v", got, got.Also)
	}
}

// Many hosts with one name took minutes, while nobody could hand in anything.
func TestHostsWithOneName(t *testing.T) {
	b := newBench(t)
	c, h := b.set.Change(), b.handed()
	began := time.Now()
	for i := range 3000 {
		r := host("nessus", "web", "", fmt.Sprint("uuid-", i))
		if _, err := c.Take(&r, h); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(began); took > testrace.Time(15*time.Second) {
		t.Error(took)
	} else {
		t.Log(took)
	}
}

func TestDetailOfManyHosts(t *testing.T) {
	b := newBench(t)
	c, h := b.set.Change(), b.handed()
	for i := range 300 {
		r := image("trivy", fmt.Sprint("shop:", i))
		for k := range 400 {
			r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-1", Package: fmt.Sprint("p", k), Installed: "1", Fixed: "2", Severity: "High"})
		}
		if _, err := c.Take(&r, h); err != nil {
			t.Fatal(err)
		}
	}
	b.save(c)
	d, err := b.set.Detail("CVE-2026-1", func(string) ([]byte, error) { return nil, nil })
	if err != nil || !d.Truncated || len(d.Reports) != mostRows/400 {
		t.Error(d.Truncated, len(d.Reports), err)
	}
}

func TestIDOfAnotherHost(t *testing.T) {
	b := newBench(t)
	b.take(host("nessus", "db", "10.0.0.1", "uuid", "CVE-2026-1"))
	// Also the second and the third time, and also when it shows the same name.
	for _, name := range []string{"evil", "evil", "db", "db"} {
		if got := b.take(host("nessus", name, "10.0.0.66", "uuid", "CVE-2026-9")); got.Gone != 0 || got.Kept != 1 || !strings.Contains(got.Partial, "was db at 10.0.0.1 before") {
			t.Error(got)
		}
	}
	if h := describe(nil, b.set.all, scanners(b.set.all), groupOf); h.Name != "db" {
		t.Error(h.Name)
	}
	// The real one is back. What only the other one had was not fixed here, but what is missing now was.
	b.take(host("nessus", "db", "10.0.0.1", "uuid", "CVE-2026-1", "CVE-2026-2"))
	if len(b.last.Fixed) != 0 || b.set.all[0].Earlier != nil || b.set.all[0].Findings != 2 {
		t.Error(b.last.Fixed, b.set.all[0])
	}
	b.take(host("nessus", "db", "10.0.0.1", "uuid", "CVE-2026-1"))
	if len(b.last.Fixed) != 1 {
		t.Error(b.last.Fixed)
	}

	// A host that has really moved: what it had leaves, but nobody has seen a repair, when another one is at its address, after some time, or at once
	// when somebody says so.
	moved := func() *bench {
		b := newBench(t)
		b.take(host("nessus", "pc", "10.0.0.1", "uuid", "CVE-2026-1"))
		if got := b.take(host("nessus", "pc", "10.0.0.2", "uuid", "CVE-2026-3")); got.Kept != 1 || got.Gone != 0 {
			t.Error(got)
		}
		return b
	}
	b = moved()
	if got := b.take(host("nessus", "pc", "10.0.0.2", "uuid")); got.Kept != 1 || got.Gone != 1 || len(b.last.Fixed) != 1 || b.last.Fixed[0].CVE != "CVE-2026-3" {
		t.Error("its own findings are fixed as always:", got)
	}
	b.take(host("nessus", "other", "10.0.0.1", "uuid-2"))
	if got := b.take(host("nessus", "pc", "10.0.0.2", "uuid")); got.Gone != 1 || got.Partial != "" || len(b.last.Fixed) != 0 || len(b.last.Left) != 1 || b.last.Left[0].Why != triage.WhyMachine {
		t.Error("another one is there:", got)
	}
	b = moved()
	b.now = b.now.Add(31 * 24 * time.Hour)
	if got := b.take(host("nessus", "pc", "10.0.0.2", "uuid")); got.Gone != 2 || len(b.last.Fixed) != 1 || b.last.Fixed[0].CVE != "CVE-2026-3" || len(b.last.Left) != 1 || b.set.all[0].Earlier != nil {
		t.Error("after some time:", got)
	}
	b = moved()
	h := b.handed()
	h.Complete = true
	if got, err := b.try(host("nessus", "pc", "10.0.0.2", "uuid"), h); err != nil || got.Gone != 2 || len(b.last.Fixed) != 1 || len(b.last.Left) != 1 {
		t.Error("somebody says so:", got, err)
	}
}

// What a host with a stolen ID and name reports never closes what is true on the real one.
func TestRandomStolenIDs(t *testing.T) {
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 8))
		b, truth := newBench(t), map[string]bool{}
		for step := range 25 {
			if step == 0 || r.IntN(3) == 0 { // the real one
				truth = map[string]bool{}
				var cves []string
				for i := range 6 {
					if cve := fmt.Sprint("CVE-2026-", i); r.IntN(2) == 0 {
						cves = append(cves, cve)
						truth[cve] = true
					}
				}
				b.take(host("nessus", "db", "10.0.0.1", "uuid", cves...))
				continue
			}
			var cves []string
			for i := range 6 {
				if r.IntN(3) == 0 {
					cves = append(cves, fmt.Sprint("CVE-2026-", i))
				}
			}
			b.take(host("nessus", []string{"db", "evil"}[r.IntN(2)], fmt.Sprint("10.0.0.6", r.IntN(2)), "uuid", cves...))
			for _, x := range b.last.Fixed {
				if truth[x.CVE] {
					t.Fatalf("seed %d, step %d: %s counts as fixed", seed, step, x.CVE)
				}
			}
			has := marks(b.set.book.all(), b.set.all...)
			for cve := range truth {
				if _, ok := has[cve]; !ok {
					t.Fatalf("seed %d, step %d: %s is not there", seed, step, cve)
				}
			}
		}
	}
}

// A connection says nothing about a build that it does not have, although the image has the same name.
func TestAHandedInImageMeetsAConnection(t *testing.T) {
	of := func(digest string, cves ...string) report.Report {
		r := image("trivy", "web:1")
		r.Asset.ID = digest
		for _, cve := range cves {
			r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High"})
		}
		return r
	}
	fetched := func(b *bench, r report.Report) Result {
		h := b.handed()
		h.From, h.Sure = []string{"cluster"}, report.Severities|report.WithoutFix
		got, err := b.try(r, h)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	b := newBench(t)
	b.take(of("d1", "CVE-2026-1", "CVE-2026-2"))
	for range 3 {
		if got := fetched(b, of("d2", "CVE-2026-3")); got.Kept != 2 || len(b.last.Fixed) != 0 || !strings.Contains(got.Partial, "another build") {
			t.Error(got, b.last.Fixed)
		}
	}
	if got := fetched(b, of("d1", "CVE-2026-1")); got.Kept != 1 || len(b.last.Fixed) != 0 || len(b.last.Left) != 1 || b.last.Left[0].CVE != "CVE-2026-3" || b.set.all[0].Lost["CVE-2026-2"].Why != triage.WhySameBuild {
		t.Error("the same build:", got, b.last.Fixed)
	}
	b = newBench(t)
	b.take(of("d1", "CVE-2026-1"))
	fetched(b, of("d2"))
	b.now = b.now.Add(31 * 24 * time.Hour)
	if got := fetched(b, of("d2")); got.Gone != 1 || len(b.last.Fixed) != 0 {
		t.Error("nobody knows what became of the other build:", got, b.last.Fixed)
	}
	// A cluster that runs several builds, also this one, knows about it.
	b = newBench(t)
	b.take(of("d1", "CVE-2026-1", "CVE-2026-2"))
	h := b.handed()
	h.From, h.Sure, h.Builds = []string{"cluster"}, report.Severities|report.WithoutFix, []string{"d1", "d2"}
	both := of("d2", "CVE-2026-1")
	both.Asset.Builds = []string{"@d1", "@d2"}
	if got, err := b.try(both, h); err != nil || len(b.last.Fixed) != 0 || got.Kept != 1 || got.Partial != "" {
		t.Error("two builds:", got, err)
	}
	b = newBench(t)
	b.take(of("d1", "CVE-2026-1", "CVE-2026-2"))
	if got := fetched(b, of("d1", "CVE-2026-1")); len(b.last.Fixed) != 0 || got.Kept != 1 || got.Partial != "" {
		t.Error("the same build at once:", got, b.last.Fixed)
	}
}

// A host that has another name since gets its own ID back, and its decisions leave the host it was joined with.
func TestSeparateRenamedHost(t *testing.T) {
	b := newBench(t)
	b.take(host("nessus", "web01", "10.0.0.1", "uuid", "CVE-2026-1"))
	b.take(host("nessus", "db1", "10.0.0.1", "uuid", "CVE-2026-1"))
	b.wazuh = triage.Make([]triage.Host{agent("001", "db1", "10.0.0.1", "active")}, map[string][]triage.Finding{"CVE-2026-1": {{Host: 0, Level: 3, Score: 75, Day: 20000}}})
	b.save(b.set.Meet(nil, b.wazuh))
	if got := b.set.all[0].Host; got != "001@db1" {
		t.Fatal(got)
	}
	c := b.set.Change()
	if err := c.Separate(c.now[0], b.handed()); err != nil {
		t.Fatal(err)
	}
	b.save(c)
	if got := b.set.all[0]; got.Host != "host:web01" || len(b.set.Former) != 0 {
		t.Error(got.Host, b.set.Former)
	}
}

// So much is missing that a filter could be the reason. That must not hide the other question, which image it is, and
// "nothing was left out" is no answer to it.
func TestNameFromInsideAndMuchGone(t *testing.T) {
	first := image("trivy", "shop:1")
	first.Asset.ID = "sha256:1"
	for i := range 30 {
		first.Findings = append(first.Findings, report.Finding{CVE: fmt.Sprint("CVE-2026-", 1000+i), Package: "p", Installed: "1", Severity: "Low"})
	}
	r := image("trivy", "shop:1")
	r.Asset.ID, r.Inside = "sha256:2", "image.tar"
	for _, complete := range []bool{false, true} {
		b := newBench(t)
		b.take(first)
		h := b.handed()
		h.Complete = complete
		got, err := b.try(r, h)
		if err != nil || got.Kept != 30 || len(b.last.Fixed)+len(b.last.Left) > 0 || !strings.Contains(got.Partial, "?name=") || strings.Contains(got.Partial, "complete") {
			t.Errorf("complete %v: %+v, %v", complete, got, err)
		}
	}
}
