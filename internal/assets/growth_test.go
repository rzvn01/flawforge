package assets

import (
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Reports are taken over while everybody else waits for the lock, so the work must grow with their size and not with its
// square. Each of these took minutes and more. They are far below the limit now, on a slow machine too.
const mostGrowth = 20 * time.Second

func flaws(pkg string, n int) (out []report.Finding) {
	for i := range n {
		out = append(out, report.Finding{CVE: fmt.Sprintf("CVE-2026-%06d", i), Package: fmt.Sprint(pkg, i%50), Installed: "1.0", Fixed: "2.0", Severity: "High"})
	}
	return
}

func build(tag, n int, findings []report.Finding, built time.Time) *report.Report {
	r := image("trivy", fmt.Sprint("shop:", tag), findings...)
	id := fmt.Sprint("sha256:", n)
	r.Asset.ID, r.Asset.Builds, r.Asset.Built = id, []string{id}, built
	return &r
}

func inTime(t *testing.T, what string, work func() error) {
	t.Helper()
	began := cpuTime()
	if err := work(); err != nil {
		t.Fatal(what, err)
	}
	if took := cpuTime() - began; took > testrace.Time(mostGrowth) {
		t.Errorf("%s takes %v", what, took)
	}
}

func TestSmallReportAfterALargeOne(t *testing.T) {
	b := newBench(t)
	large := host("trivy", "h", "", "")
	large.Findings = flaws("p", mostFindings-1)
	b.take(large)
	small := host("trivy", "h", "", "")
	small.Findings = flaws("p", 1)
	inTime(t, "a small report after a large one", func() error {
		_, err := b.set.Change().Take(&small, b.handed())
		return err
	})
	// Nobody waits for the answer any more.
	h, gone := b.handed(), errors.New("hung up")
	h.Ended = func() error { return gone }
	small.Findings = flaws("p", 1)
	if _, err := b.set.Change().Take(&small, h); err != gone {
		t.Error(err)
	}
}

func TestVersionAfterALargeOne(t *testing.T) {
	b := newBench(t)
	b.take(*build(1, 1, flaws("p", 50_000), start.AddDate(0, 0, -90)))
	b.now = b.now.AddDate(0, 0, 30)
	c := b.set.Change()
	if _, err := c.Take(build(2, 2, flaws("q", 3), b.now.AddDate(0, 0, -3)), b.handed()); err != nil {
		t.Fatal(err)
	}
	inTime(t, "a version after a large one", c.Settle)
	stays := 0
	for _, a := range c.now {
		stays += len(a.Stays)
	}
	if stays != 50_000-3 {
		t.Error(stays, "findings stay in the version before")
	}

	c = b.set.Change()
	h, gone := b.handed(), errors.New("hung up")
	if _, err := c.Take(build(2, 2, flaws("q", 3), b.now.AddDate(0, 0, -3)), h); err != nil {
		t.Fatal(err)
	}
	if h.Ended = func() error { return gone }; c.Settle() != gone {
		t.Error("it goes on although nobody waits")
	}
}

func TestManyTagsOfABuild(t *testing.T) {
	for _, partial := range []string{"", "it stopped"} {
		b := newBench(t)
		c, h := b.set.Change(), b.handed()
		for k := range 3000 {
			r := build(k, k/1500, flaws("p", 100), start.AddDate(0, 0, -100+50*(k/1500)))
			if r.Partial = partial; k%7 == 0 {
				r.Scanned = start.AddDate(0, 0, -k%30)
			}
			if _, err := c.Take(r, h); err != nil {
				t.Fatal(err)
			}
		}
		inTime(t, "many tags of two builds", c.Settle)
		for _, a := range c.now {
			if a.hits[0].Seen != uint16(start.AddDate(0, 0, -29).Unix()/86400) {
				t.Fatalf("%s: first seen on day %d", a.Name, a.hits[0].Seen)
			}
		}
	}
}

// One package can have another version in each finding.
func TestManyVersionsOfAPackage(t *testing.T) {
	b := newBench(t)
	b.take(*build(1, 1, []report.Finding{{CVE: "CVE-2025-1", Package: "p", Installed: "1", Fixed: "2", Severity: "High"}}, start.AddDate(0, 0, -90)))
	b.now = b.now.AddDate(0, 0, 30)
	var many []report.Finding
	for i := range mostFindings - 1 {
		many = append(many, report.Finding{CVE: fmt.Sprintf("CVE-2026-%06d", i), Package: "one", Installed: fmt.Sprint("1.", i), Fixed: "9", Severity: "High"})
	}
	c := b.set.Change()
	inTime(t, "many versions of a package", func() error {
		if _, err := c.Take(build(2, 2, many, b.now.AddDate(0, 0, -3)), b.handed()); err != nil {
			return err
		}
		clear(c.given) // as when the report was stored before
		return c.Settle()
	})
}

// Thousands of tags of a build, none of which says which one it follows.
func TestManyLinesOfABuild(t *testing.T) {
	var list []*Asset
	for k := range MostAssets - 1 {
		tag := string([]byte{'x', byte('a' + k/676%26), byte('a' + k/26%26), byte('a' + k%26)})
		a := &Asset{ID: tag, Host: "image:shop:" + tag, Kind: Image, Name: "shop:" + tag, Scanner: "trivy", Build: "b", Scanned: start.Add(time.Duration(k) * time.Second), Created: start}
		if k == 0 {
			a.Build, a.Scanned = "a", start.AddDate(0, 0, -5)
		}
		list = append(list, a)
	}
	inTime(t, "many tags of one build", func() error {
		for _, v := range lineUp(list)[1:] {
			if v.before == nil || v.before.id != "image:shop:xaaa" {
				return errors.New(v.id + " follows another one")
			}
		}
		return nil
	})
}

// onPorts is a report of Nessus with the ports of each CVE, on a host where some ports answer.
func onPorts(of [][]int, answered []int) report.Report {
	r := host("nessus", "h", "192.0.2.1", "")
	port := func(n int) string { return fmt.Sprint(n, "/tcp") }
	for i, ports := range of {
		for _, p := range ports {
			r.Findings = append(r.Findings, report.Finding{CVE: fmt.Sprintf("CVE-2026-%06d", i), Package: fmt.Sprint("p", p), Severity: "High", Check: "1", Where: port(p)})
		}
	}
	for _, p := range answered {
		r.Look.Ports = append(r.Look.Ports, port(p))
	}
	return r
}

// For each finding that is gone, only its own ports are looked at, however many others were found on the same ones.
func TestManyFindingsOnThePortsOfAHost(t *testing.T) {
	const cves, ports = 3000, 20
	var all []int
	of := make([][]int, cves)
	for p := range ports {
		all = append(all, p+1)
	}
	for i := range of {
		of[i] = all
	}
	b := newBench(t)
	b.take(onPorts(of, all))
	last := onPorts(nil, all)
	out, err := b.try(last, b.handed())
	if err != nil || out.Gone+out.Kept != cves {
		t.Fatalf("%+v %v", out, err)
	}
	if b.last.looks != cves*ports {
		t.Errorf("%d looks at the ports of %d findings on %d ports", b.last.looks, cves, ports)
	}
}

// A finding stays open when one of its ports does not answer any more, and only then.
func TestPortsOfAFindingThatIsGone(t *testing.T) {
	random := rand.New(rand.NewSource(7))
	for range 300 {
		of, answered, want := make([][]int, 1+random.Intn(9)), random.Perm(8)[:random.Intn(9)], map[string]bool{}
		for i := range of {
			of[i] = random.Perm(8)[:1+random.Intn(4)]
			for _, p := range of[i] {
				if !slices.Contains(answered, p) {
					want[fmt.Sprintf("CVE-2026-%06d", i)] = true
				}
			}
		}
		b := newBench(t)
		b.take(onPorts(of, []int{0, 1, 2, 3, 4, 5, 6, 7}))
		b.take(onPorts(nil, answered))
		lost := b.set.all[0].Lost
		for i := range of {
			cve := fmt.Sprintf("CVE-2026-%06d", i)
			if silent := lost[cve] != nil && lost[cve].Why == triage.WhyPort; silent != want[cve] {
				t.Fatalf("%s was on %v, and %v answer: %+v", cve, of[i], answered, lost[cve])
			}
		}
	}
}
