package server

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"
	"time"

	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Reports about versions of an image in any order: with approval nothing leaves because of an ignore list, and never more than
// the number says when a report is sent again as complete.
func TestAnyOrderOfReports(t *testing.T) {
	differ, more, total, bad := 0, 0, 0, 0
	for seed := range uint64(300) {
		r := rand.New(rand.NewPCG(seed, 7))
		approval := []string{"off", "analyst"}[r.IntN(2)]
		w := newWays(t, approval, "Critical", false)
		admin, conn := handedBy{who: "Root"}, handedBy{who: "FlawForge", from: []string{"one"}}
		day, log := 20, []string{}
		make := func(tag, build int, has, ignored []string, list bool) parser.Report {
			x := w.image(fmt.Sprintf("shop/web:1.4.%d", tag), fmt.Sprintf("sha256:%d-%d", tag, build), w.without())
			for _, cve := range has {
				f := finding(cve, []string{"Critical", "Low"}[r.IntN(2)*r.IntN(2)*min(1, len(log))], "3.0.1", "3.0.9")
				f.Package = "p-" + cve
				x.Findings = append(x.Findings, f)
			}
			x.Ignored = ignored
			if list {
				x.Packages = &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
				for _, f := range x.Findings {
					x.Packages.Put("deb", f.Package, f.Installed)
				}
				for _, cve := range ignored {
					x.Packages.Put("deb", "p-"+cve, "3.0.1")
				}
			}
			x.Asset.Built = time.Now().AddDate(0, 0, tag-60)
			return x
		}
		all := []string{"CVE-X", "CVE-Y", "CVE-Z"}
		some := func() (a, b []string) {
			for _, cve := range all {
				switch r.IntN(4) {
				case 0:
					a = append(a, cve)
				case 1:
					b = append(b, cve)
				}
			}
			return
		}
		by := []handedBy{admin, conn}[r.IntN(2)]
		send := func(by handedBy, x parser.Report) int {
			day--
			x.Scanned = time.Now().Add(-time.Duration(day) * time.Hour)
			got, err := w.takeReports(t.Context(), []parser.Report{x}, by)
			ok(t, err)
			log = append(log, fmt.Sprintf("%s %s has %d ignored %v complete %v refused %q", x.Asset.Name, x.Asset.Builds, len(x.Findings)-3, x.Ignored, by.complete, got[0].Refused))
			return got[0].Critical
		}
		left := func() (out []string) {
			for _, cve := range all {
				rows, err := w.db.HistoryOfCVE(t.Context(), cve, 50)
				ok(t, err)
				for _, h := range rows {
					if h.Kind == "unreported" {
						out = append(out, cve+" "+h.Why)
					}
				}
			}
			return
		}
		send(by, make(1, 0, all, nil, r.IntN(2) == 0))
		for range r.IntN(3) {
			a, b := some()
			send(by, make(1+r.IntN(3), r.IntN(3), a, b, r.IntN(3) == 0))
		}
		if approval != "off" {
			for _, x := range left() {
				if strings.HasSuffix(x, triage.WhyIgnored) {
					bad++
					t.Errorf("seed %d: %s left; %s", seed, x, strings.Join(log, " | "))
				}
			}
		}
		if by.from != nil {
			continue
		}
		a, b := some()
		x, before := make(1+r.IntN(3), 5, a, b, r.IntN(3) == 0), 0
		again := x
		n := send(admin, x)
		before = len(left())
		again.Findings = append([]parser.Finding(nil), x.Findings...)
		yes := admin
		yes.complete = true
		send(yes, again)
		gone := len(left()) - before
		total++
		if gone > n {
			more++
			if more < 6 {
				t.Errorf("seed %d, approval %s: the number was %d and %d left; %v; %s", seed, approval, n, gone, left(), strings.Join(log, " | "))
			}
		} else if gone < n {
			differ++
			if differ < 9 {
				t.Logf("seed %d %s: the number was %d and only %d left %v; %s", seed, approval, n, gone, left(), strings.Join(log, " | "))
			}
		}
	}
	t.Logf("%d sequences: %d times more left than the number said, %d times fewer; %d ignored ones left with approval on", total, more, differ, bad)
}
