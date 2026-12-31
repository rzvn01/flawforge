package assets

import (
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// A report whose reading began earlier does not replace one whose reading began later, whoever holds the claim.
func TestAnOvertakenRound(t *testing.T) {
	b := newBench(t)
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	take := func(begun, clock time.Time, cves ...string) error {
		h := b.handed()
		h.From, h.Begun, h.Clock = []string{"A"}, begun, clock
		r := image("trivy", "web:1")
		for _, cve := range cves {
			r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p", Severity: "High"})
		}
		_, err := b.try(r, h)
		return err
	}
	if err := take(at, at, "CVE-2026-1", "CVE-2026-2"); err != nil {
		t.Fatal(err)
	}
	if err := take(at.Add(-time.Minute), at.Add(time.Minute), "CVE-2026-1"); !errors.Is(err, store.ErrLost) || len(b.set.all[0].hits) != 2 {
		t.Error("imported:", err)
	}
	// The clock of the database was wrong once. That must not stop everything until then.
	if err := take(at.AddDate(1, 0, 0), at.AddDate(1, 0, 0), "CVE-2026-1"); err != nil {
		t.Fatal(err)
	}
	if err := take(at.Add(time.Hour), at.Add(time.Hour), "CVE-2026-1"); err != nil {
		t.Error("after a wrong clock:", err)
	}
}

// Files of a megabyte with nothing but different findings must not take the memory of the whole process. How many fit
// follows the memory that there is.
func TestDifferentFindingsFollowTheMemory(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(435 << 20)) // a container with 512 MB
	b := newBench(t)
	file := func(name string, k, n int) report.Report {
		r := image("trivy", name)
		for i := range n {
			own := fmt.Sprint(k, "-", i)
			r.Findings = append(r.Findings, report.Finding{CVE: "CVE-2026-" + own, Package: "package-" + own, Installed: "1." + own, Fixed: "2." + own, Severity: "High"})
		}
		return r
	}
	try := func(r report.Report) string {
		if _, err := b.try(r, b.handed()); err != nil {
			return err.Error()
		}
		return ""
	}
	if err := try(file("web:0", 0, 99_000)); !strings.Contains(err, "of all findings together can take 108 MB") {
		t.Error("the largest file:", err)
	}
	if err := try(file("web:1", 1, 40_000)); err != "" {
		t.Error("a usual one:", err)
	}
	if err := try(file("web:2", 2, 40_000)); !strings.Contains(err, "or give it more") {
		t.Error("another one:", err)
	}
	if err := try(file("web:3", 1, 40_000)); err != "" {
		t.Error("the same findings on something else take no more:", err)
	}
	debug.SetMemoryLimit(870 << 20)
	if err := try(file("web:2", 2, 40_000)); err != "" {
		t.Error("with twice the memory:", err)
	}
}
