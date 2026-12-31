package assets

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/report"
)

func TestOSVMissing(t *testing.T) {
	read := func(n int) report.Report {
		var packages []string
		for i := range n {
			packages = append(packages, fmt.Sprintf(`{"package":{"name":"p%d","version":"1","ecosystem":"npm"},"groups":[{"ids":["CVE-2026-%04d"],"max_severity":"7.5"}],"vulnerabilities":[{"id":"CVE-2026-%04d"}]}`, i, i, i))
		}
		results := ""
		if n > 0 {
			results = `{"source":{"path":"/a/package-lock.json","type":"lockfile"},"packages":[` + strings.Join(packages, ",") + `]}`
		}
		list, err := report.Parse(strings.NewReader(`{"results":[`+results+`],"experimental_config":{}}`), 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return list[0]
	}
	for _, left := range []int{0, 2} {
		b := newBench(t)
		h := b.handed()
		h.Name = "shop"
		if got, err := b.try(read(3), h); err != nil || got.Scanner != "OSV-Scanner" || got.New != 3 || got.Partial != "" {
			t.Fatal(got, err)
		}
		for range 2 {
			got, err := b.try(read(left), h)
			if err != nil || got.Gone != 0 || got.Kept != 3-left || len(b.last.Fixed) != 0 || !strings.Contains(got.Partial, fmt.Sprintf("%d findings of the report before are missing", 3-left)) {
				t.Errorf("%d left: %+v %v", left, got, err)
			}
		}
		if got, err := b.try(read(3), h); err != nil || got.Kept != 0 || got.Partial != "" {
			t.Errorf("%d left, then all again: %+v %v", left, got, err)
		}
		// It names only packages with a flaw, so also a complete report does not show what became of the others.
		h.Complete = true
		if got, err := b.try(read(left), h); err != nil || got.Gone != 0 || got.Kept != 3-left || got.Partial != "" || len(b.last.Fixed) != 0 {
			t.Errorf("%d left, complete: %+v %v", left, got, err)
		}
	}
}
