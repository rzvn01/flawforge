package server

import (
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	parser "github.com/rzvn01/flawforge/internal/report"
)

// Somebody changes a connection so that it reads less. A critical finding that it does not look for any more stays open,
// however many scans come after that, also with new builds and new versions: that none of them has it is no repair. It
// leaves without a proof only when the connection is removed with its findings.
func TestLessIsReadAndItIsCritical(t *testing.T) {
	for _, kind := range []string{"toy-hosts", "toy-images"} {
		for _, ends := range []string{"read again", "removed with its findings", "removed, and its findings are kept"} {
			t.Run(kind+", "+ends, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s, me, ids := replicas(t, nil)[0], &person{t: t}, map[string]string{}
					s.feeds.Exploited["CVE-0000-0001"] = app.Exploit{}
					address := func(from string) string { return strings.ToLower(fmt.Sprint("less-", kind, "-", len(ends), "-", from)) }
					name := map[string]string{"toy-hosts": "h10.0.0.1", "toy-images": "web:1"}[kind]
					scan := func(from string, cves ...string) {
						r := hostReport("10.0.0.1", time.Now(), cves...)
						if kind == "toy-images" {
							r = imageReport("web:1", fmt.Sprint("build ", time.Now().Unix()), time.Now(), cves...)
						}
						for i := range r.Findings {
							r.Findings[i].Severity = "Critical"
						}
						toyAt(address(from)).units["a"] = &toyUnit{version: int(time.Now().Unix()), list: []parser.Report{r}}
					}
					is := func(what, open string) {
						t.Helper()
						time.Sleep(time.Hour)
						for _, from := range []string{"Office", "Branch"} {
							if ids[from] != "" {
								fetchNow(t, s, ids[from])
							}
						}
						equal(t, what, []any{s.openOn(name), s.fixes(t, "CVE-9")}, "["+open+" 0]")
					}
					scan("Branch", "CVE-1")
					scan("Office", "CVE-1", "CVE-9")
					for _, from := range []string{"Office", "Branch"} {
						ids[from] = me.use(s, "add", "", object{"kind": kind, "values": object{"name": from, "address": address(from) + ".example.org"}}, 200)["id"].(string)
					}
					is("the first read", "[CVE-1 CVE-9]")
					me.use(s, "change", ids["Office"], object{"mark": markOf(me, s, ids["Office"]), "values": object{"certain": true}}, 200)
					is("less is read", "[CVE-1 CVE-9]")
					for n := range 12 {
						time.Sleep(4 * 24 * time.Hour)
						scan("Office", "CVE-1", "CVE-9")
						scan("Branch", "CVE-1")
						is(fmt.Sprint("scan ", n+1, " after it"), "[CVE-1 CVE-9]")
					}
					switch ends {
					case "read again":
						me.use(s, "change", ids["Office"], object{"mark": markOf(me, s, ids["Office"]), "values": object{"certain": false}}, 200)
						is(ends, "[CVE-1 CVE-9]")
					default:
						what := map[bool]string{true: "forget", false: "keep"}[ends == "removed with its findings"]
						me.use(s, "remove", ids["Office"], object{"mark": markOf(me, s, ids["Office"]), "findings": what}, 200)
						s.finishAll(t)
						delete(ids, "Office")
						scan("Branch", "CVE-1")
						is(ends, map[string]string{"forget": "[CVE-1]", "keep": "[CVE-1 CVE-9]"}[what])
						time.Sleep(24 * time.Hour)
						scan("Branch", "CVE-1")
						is("later", map[string]string{"forget": "[CVE-1]", "keep": "[CVE-1 CVE-9]"}[what])
					}
				})
			})
		}
	}
}

// An image that the settings leave out leaves after its days, and the history says that less is read. When something of it is
// critical, only that stays, until the image is read again.
func TestAnImageThatIsLeftOut(t *testing.T) {
	for _, severity := range []string{"High", "Critical"} {
		synctest.Test(t, func(t *testing.T) {
			on, of := withToys(t, "toy-images", 1, "Office")
			s, me := on[0], &person{t: t}
			web := imageReport("web:1", "d", time.Now(), "CVE-1", "CVE-2")
			web.Findings[0].Severity = severity
			of["Office"].units["web"] = &toyUnit{version: 1, place: "web", list: []parser.Report{web}}
			of["Office"].units["other"] = &toyUnit{version: 1, place: "other", list: []parser.Report{imageReport("other:1", "d", time.Now(), "CVE-3")}}
			fetchNow(t, s, "Office")
			me.use(s, "change", "Office", object{"mark": markOf(me, s, "Office"), "values": object{"only": []string{"other"}}}, 200)
			for range 8 {
				time.Sleep(24 * time.Hour)
				fetchNow(t, s, "Office")
			}
			why := func(cve string) (out []string) {
				rows, err := s.db.HistoryOfCVE(t.Context(), cve, 9)
				ok(t, err)
				for _, x := range rows {
					out = append(out, x.Kind+" "+x.Why)
				}
				return out
			}
			want := "[[] [unreported settings] [unreported settings] true]"
			if severity == "Critical" {
				want = "[[CVE-1] [] [unreported settings] false]"
			}
			equal(t, severity, []any{s.openOn("web:1"), why("CVE-1"), why("CVE-2"), s.asset("web:1") == nil}, want)
			me.use(s, "change", "Office", object{"mark": markOf(me, s, "Office"), "values": object{"only": []string{}}}, 200)
			time.Sleep(time.Hour)
			fetchNow(t, s, "Office")
			equal(t, severity+", read again", s.openOn("web:1"), "[CVE-1 CVE-2]")
		})
	}
}
