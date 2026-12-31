package server

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// Two scans find different flaws of a host or an image. Somebody changes what the connection reads again and again: only one
// of the scans, no uncertain results, or another server, which knows less. Meanwhile some flaws are repaired. What is there never
// counts as fixed, and when it is critical it stays open all the time. When everything is read as at the beginning, what was really
// repaired closes, and the rest is open.
func TestWhateverAConnectionReads(t *testing.T) {
	kept, closed, gone := 0, 0, 0
	for seed := range uint64(60) {
		for _, kind := range []string{"toy-hosts", "toy-images"} {
			synctest.Test(t, func(t *testing.T) {
				r := rand.New(rand.NewPCG(seed, 12))
				s, me := replicas(t, nil)[0], &person{t: t}
				s.feeds.Exploited["CVE-0000-0001"] = app.Exploit{}
				full, poor := strings.ToLower(fmt.Sprint("full-", kind, "-", seed)), strings.ToLower(fmt.Sprint("poor-", kind, "-", seed))
				name := map[string]string{"toy-hosts": "h10.0.0.1", "toy-images": "web:1"}[kind]
				finds := map[string][]string{"a": {"CVE-1", "CVE-2", "CVE-3", "CVE-8", "CVE-9"}, "b": {"CVE-4", "CVE-5", "CVE-6"}}
				if kind == "toy-images" { // the other one is another image
					finds = map[string][]string{"a": {"CVE-1", "CVE-2", "CVE-3", "CVE-8", "CVE-9"}, "b": nil}
				}
				important := func(cve string) bool { return strings.ContainsAny(cve[4:], "1359") }
				there, found := map[string]bool{}, map[string]bool{}
				for _, list := range finds {
					for _, cve := range list {
						there[cve] = true
					}
				}
				version, story := 0, []string{}
				scan := func() {
					version++
					for at, less := range map[string]bool{full: false, poor: true} {
						for _, unit := range []string{"a", "b"} {
							var cves []string
							for i, cve := range finds[unit] {
								if there[cve] && (!less || i%2 == 0) {
									cves = append(cves, cve)
								}
							}
							x := hostReport("10.0.0.1", time.Now(), cves...)
							if kind == "toy-images" {
								x = imageReport(map[string]string{"a": "web:1", "b": "other:1"}[unit], fmt.Sprint("build ", version), time.Now(), cves...)
							}
							for i := range x.Findings {
								x.Findings[i].Severity = map[bool]string{true: "Critical", false: "Low"}[important(x.Findings[i].CVE)]
							}
							toyAt(at).units[unit] = &toyUnit{version: version, place: unit, list: []parser.Report{x}}
						}
					}
				}
				scan()
				id := me.use(s, "add", "", object{"kind": kind, "values": object{"name": "Office", "address": full + ".example.org"}}, 200)["id"].(string)
				fetch := func() {
					t.Helper()
					if f := fetchNow(t, s, id); f.Problem != "" {
						t.Fatal(seed, f.Problem)
					}
					open := s.openOn(name)
					for _, cve := range open {
						found[cve] = true
					}
					for cve := range found {
						if !there[cve] {
							continue
						}
						rows, err := s.db.ChangesOfCVE(t.Context(), cve, 100)
						ok(t, err)
						left := !slices.Contains(open, cve)
						if left && important(cve) || slices.ContainsFunc(rows, func(x store.Change) bool { return x.Kind == "fixed" }) {
							t.Fatalf("seed %d, %s: %s is there, and only %v is open\n%s", seed, kind, cve, open, strings.Join(story, "\n"))
						}
						if left {
							gone++
						}
					}
					for cve := range found {
						if !there[cve] && slices.Contains(open, cve) {
							kept++
						}
					}
				}
				set := func(values object) {
					me.use(s, "change", id, object{"mark": markOf(me, s, id), "values": values}, 200)
					story = append(story, fmt.Sprint("set ", values))
				}
				fetch()
				for range 12 {
					switch r.IntN(6) {
					case 0:
						set(object{"certain": r.IntN(2) == 0})
					case 1:
						set(object{"only": [][]string{{}, {"a"}, {"b"}}[r.IntN(3)]})
					case 2:
						set(object{"address": []string{full, poor}[r.IntN(2)] + ".example.org"})
					case 3:
						cves := slices.Sorted(maps.Keys(there))
						cve := cves[r.IntN(len(cves))]
						there[cve] = false
						story = append(story, cve+" is repaired")
					}
					if r.IntN(3) > 0 {
						scan()
						story = append(story, "scan")
					}
					time.Sleep(time.Duration(1+r.IntN(200)) * time.Hour)
					fetch()
				}
				set(object{"certain": false, "only": []string{}, "address": full + ".example.org"})
				for range 4 {
					time.Sleep(20 * time.Hour)
					scan()
					fetch()
				}
				for cve, is := range there {
					// What the other server has found last can only be closed there, or by a person.
					open := slices.Contains(s.openOn(name), cve)
					if is && !open || open && !is && !strings.Contains(fmt.Sprint(story[:len(story)-1]), "address:"+poor) && !strings.Contains(fmt.Sprint(story[:len(story)-1]), "certain:true") {
						t.Fatalf("seed %d, %s: everything is read again, and %s is there: %v, open: %v\n%s", seed, kind, cve, is, open, strings.Join(story, "\n"))
					} else if !is {
						closed++
					}
				}
			})
			if t.Failed() {
				return
			}
		}
	}
	if kept == 0 || closed == 0 || gone == 0 {
		t.Error("not everything happened:", kept, closed, gone)
	}
}
