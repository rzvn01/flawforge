package assets

import (
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// A flaw that gets its CVE later is the same flaw: it keeps its first day, nothing is fixed, nothing is new, and the
// entry under the other name does not stay behind.
func TestAFlawGetsItsCVE(t *testing.T) {
	const name = "GHSA-aaaa-bbbb-cccc"
	flaw := func(cve string, also ...string) report.Finding {
		return report.Finding{CVE: cve, Also: also, Package: "left", Installed: "1.0", Severity: "High"}
	}
	day := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	for _, kind := range []string{"image", "app", "host"} {
		b := newBench(t)
		scan := func(after int, findings ...report.Finding) Result {
			r := image("trivy", "shop:1", findings...)
			if r.Asset.Kind = kind; kind != "image" {
				r.Asset.Name = "shop"
			}
			r.Scanned = day.AddDate(0, 0, after)
			return b.take(r)
		}
		names := func() (out string) {
			for _, a := range b.set.All() {
				for cve, m := range marks(b.set.book.all(), a) {
					out += cve + time.Unix(int64(m.seen)*86400, 0).UTC().Format(" 2006-01-02 ")
				}
			}
			return out
		}
		scan(0, flaw(name))
		if got := names(); got != name+" 2026-03-01 " {
			t.Error(kind, "at first:", got)
		}
		got := scan(5, flaw("CVE-2026-0001", name))
		if names() != "CVE-2026-0001 2026-03-01 " || got.New != 0 || got.Gone != 0 || got.Left != 0 || got.Kept != 0 || got.Findings != 1 {
			t.Errorf("%s: %q, %+v", kind, names(), got)
		}
		// It stays so, and a third scan knows nothing of the name any more.
		if got = scan(6, flaw("CVE-2026-0001", name)); names() != "CVE-2026-0001 2026-03-01 " || got.New+got.Gone+got.Kept != 0 {
			t.Errorf("%s again: %q, %+v", kind, names(), got)
		}

		// Both at once are two entries, as the scanner says. And one that is gone without a CVE is not fixed by that.
		b = newBench(t)
		scan(0, flaw(name), flaw("CVE-2026-0002"))
		if got = scan(1, flaw(name), flaw("CVE-2026-0001", name), flaw("CVE-2026-0002")); got.New != 1 || got.Findings != 3 {
			t.Errorf("%s, both: %q, %+v", kind, names(), got)
		}
		b = newBench(t)
		scan(0, flaw(name), flaw("CVE-2026-0002"))
		if got = scan(1, flaw("CVE-2026-0002")); got.Kept != 1 || got.Findings != 2 {
			t.Errorf("%s, gone: %q, %+v", kind, names(), got)
		}
		// It was not reported for a while, and then it is back with its number.
		if got = scan(2, flaw("CVE-2026-0002"), flaw("CVE-2026-0001", name)); got.New != 0 || got.Kept != 0 || got.Findings != 2 {
			t.Errorf("%s, back: %q, %+v", kind, names(), got)
		}
	}
}
