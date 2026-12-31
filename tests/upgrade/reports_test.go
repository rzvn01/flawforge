package upgrade

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// During an update, one report can reach the version before and this one at the same moment, for example when a pipeline
// tries again. It counts once: nothing is fixed twice, nothing is fixed that is still there, and nobody gets an error for good.
func TestOneReportAtBothVersions(t *testing.T) {
	each(t, func(t *testing.T, version string) {
		s := newSite(t)
		all := madeBy(s, version)
		old := s.start(version)
		new := s.start(this)

		// report is that of an image. Without tells which CVE its newer build does not have any more.
		began := time.Now().Add(-48 * time.Hour)
		report := func(image string, build int, without string) []byte {
			var r object
			ok(t, json.Unmarshal(file(s, "trivy-image.json"), &r))
			digest := func(n int) string { return fmt.Sprintf("sha256:%064x", 1000*build+n+len(image)) }
			r["ArtifactName"], r["ArtifactID"], r["ReportID"] = image+":1", digest(1), fmt.Sprintf("0190f7a0-0000-7000-8000-%012d", build)
			r["CreatedAt"] = began.Add(time.Duration(build) * time.Hour).UTC().Format(time.RFC3339Nano)
			about := r["Metadata"].(object)
			about["ImageID"], about["RepoTags"], about["RepoDigests"] = digest(1), []string{image + ":1"}, []string{image + "@" + digest(2)}
			about["ImageConfig"].(object)["created"] = began.Add(time.Duration(build)*time.Hour - time.Minute).UTC().Format(time.RFC3339Nano)
			for _, part := range r["Results"].([]any) {
				part := part.(object)
				list, _ := part["Vulnerabilities"].([]any)
				part["Vulnerabilities"] = slices.DeleteFunc(list, func(v any) bool {
					if v.(object)["VulnerabilityID"] != without {
						return false
					}
					// Its package is there in the version that repairs it.
					for _, p := range part["Packages"].([]any) {
						if p := p.(object); p["Name"] == v.(object)["PkgName"] {
							p["Version"] = v.(object)["FixedVersion"]
							p["ID"] = fmt.Sprint(p["Name"], "@", p["Version"])
						}
					}
					return true
				})
			}
			return mustJSON(r)
		}
		var mu sync.Mutex
		answers := map[string][]string{}
		about := func(data []byte) string {
			var r object
			json.Unmarshal(data, &r)
			return strings.TrimSuffix(fmt.Sprint(r["ArtifactName"]), ":1")
		}
		hand := func(p *program, data []byte) string {
			u, last := &person{t: t, name: "bob", cookie: all.bob.cookie}, ""
			for range 60 {
				n, got := u.do(p, "POST", "/api/v1/reports", "application/octet-stream", data)
				mu.Lock()
				answers[about(data)] = append(answers[about(data)], fmt.Sprintf("%s %s: %d %.260s", time.Now().Format("05.000"), p.version, n, got))
				mu.Unlock()
				if n/100 == 2 {
					return ""
				}
				if n == 409 && strings.Contains(string(got), "is newer") {
					return "" // it is older than what the other version has taken, and says so
				}
				if last = fmt.Sprintf("%s: %d %.300s", p.version, n, got); n != 409 && n != 503 && n != 429 {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			return last
		}
		both := func(first, second []byte) {
			t.Helper()
			var wait sync.WaitGroup
			failed := make([]string, 2)
			for i, p := range []*program{old, new} {
				wait.Add(1)
				go func() { defer wait.Done(); failed[i] = hand(p, [][]byte{first, second}[i]) }()
			}
			wait.Wait()
			says(t, true, "not taken", slices.DeleteFunc(failed, func(x string) bool { return x == "" }))
		}
		const repaired = "CVE-2022-0001"
		images := []string{}
		for n := range 6 {
			images = append(images, fmt.Sprintf("registry.example.org/at-once-%d", n))
		}
		for _, image := range images {
			both(report(image, 1, ""), report(image, 1, "")) // a new image, at both
		}
		count := func(when string, fixes int) {
			t.Helper()
			fixed, others, left := map[string]int{}, 0, 0
			for _, c := range s.stored()["triage_changes"] {
				host := fmt.Sprint(c["host"])
				if !strings.Contains(host, "at-once") {
					continue
				}
				if c["kind"] == "fixed" && c["cve"] == repaired {
					fixed[host]++
				} else {
					others++
					t.Errorf("%s: the history has %v %v on %s", when, c["kind"], c["cve"], host)
				}
			}
			// A version can also say that the build is a newer one and that nothing shows the repair. That ends the finding, too.
			for _, c := range s.stored()["triage_left"] {
				if host := fmt.Sprint(c["host"]); strings.Contains(host, "at-once") && c["cve"] == repaired {
					fixed[host]++
					left++
				}
			}
			for host, n := range fixed {
				if n > 1 {
					t.Errorf("%s: ended %d times on %s", when, n, host)
				}
			}
			for i, image := range images {
				if short := image[strings.LastIndex(image, "/")+1:]; fixes > 0 && !slices.ContainsFunc(sorted(fixed), func(h string) bool { return strings.Contains(h, short) }) {
					rows := []string{}
					for table, all := range s.stored() {
						for _, row := range all {
							if text := string(mustJSON(row)); strings.Contains(text, short) && table != "triage_reports" && table != "triage_events" {
								rows = append(rows, table+": "+text[:min(len(text), 700)])
							}
						}
					}
					t.Logf("%s: number %d, %s, is not fixed: %s; answers %v", when, i, short, strings.Join(rows, "\n  "), answers[image])
				}
			}
			if len(fixed) != fixes {
				t.Errorf("%s: fixed on %d images, and it was repaired on %d", when, len(fixed), fixes)
			}
			t.Logf("%s: %s has ended on %d of %d images, %d of them without a proof; other changes: %d", when, repaired, len(fixed), len(images), left, others)
		}
		count("new images", 0)
		for i, image := range images {
			newer := report(image, 2, repaired)
			if i%2 == 0 {
				both(newer, newer) // the repaired build at both
			} else if both(report(image, 1, ""), newer); hand(old, newer) != "" { // the older report at the one, the newer at the other
				t.Errorf("the newer report is not taken after both")
			}
		}
		count("repaired builds", len(images))
		both(report(images[0], 1, ""), report(images[0], 1, "")) // an older report comes late and says nothing new
		count("an older report again", len(images))
		for _, p := range []*program{old, new} {
			errors, _ := p.complaints()
			says(t, true, p.version+" reports errors", errors)
		}
		a, b := all.ada.look(old).findings, all.ada.look(new).findings
		for _, on := range []map[string]finding{a, b} {
			for key, f := range on {
				if strings.Contains(key, "at-once") && strings.HasPrefix(key, repaired+" ") && slices.Contains(open, f.State) {
					t.Errorf("%s is open, and it is repaired", key)
				}
			}
		}
		old.stop()
		new.stop()
	})
}
