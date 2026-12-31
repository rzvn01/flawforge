package server

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
)

// changed gives what a stand-in answers to somebody who changes it on the way.
type changed struct {
	to     http.RoundTripper
	change func(path string, status int, body []byte) (int, []byte)
}

func (c changed) RoundTrip(r *http.Request) (*http.Response, error) {
	path := r.URL.Path // the stand-in changes it
	res, err := c.to.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	res.StatusCode, body = c.change(path, res.StatusCode, body)
	res.Body, res.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	return res, nil
}

// two flaws on each host of fill, both in a program that is installed in a version that has them.
func flawsOfSecond(d *duo) {
	for n := 101; n < 106; n++ {
		id, name := strconv.Itoa(n), "other-machine-"+strconv.Itoa(n)
		r := flaw(id, name, "CVE-2026-900", "common")
		r.Condition = "Package less than 9"
		d.y.Write(r, false)
		d.y.SetProgram(id, "tool", "1")
		r = flaw(id, name, "CVE-2026-910", "tool")
		r.Condition = "Package less than 9"
		d.y.Write(r, false)
	}
}

// lose has the second server report nothing more about a host, although nothing was repaired there: one program is still
// installed, and the other one is only missing in the list, which proves nothing with Wazuh 5.
func lose(d *duo, id string) {
	d.y.Delete((&wazuhtest.Record{Agent: id, Package: "common", CVE: "CVE-2026-900"}).Key(), false)
	d.y.Delete((&wazuhtest.Record{Agent: id, Package: "tool", CVE: "CVE-2026-910"}).Key(), false)
	d.y.SetProgram(id, "tool", "")
}

// staysOpen reads both for some days. The second one may fail. Nothing may leave the list, and nothing may count as fixed.
func staysOpen(d *duo, when string, rounds int, before map[string]int) {
	d.Helper()
	for range rounds {
		ok(d.T, d.readX())
		_ = d.readY()
		time.Sleep(6 * time.Hour)
		now := d.open()
		for f := range before {
			if _, there := now[f]; !there {
				d.Fatalf("%s: %s is not open any more", when, f)
			}
		}
		if got := d.fixes(); len(got) > 0 {
			d.Fatalf("%s: fixed %v", when, got)
		}
	}
}

// A further server with Wazuh 5 is connected beside one with Wazuh 4, and then answers badly.
func TestAFurtherWazuh5ThatAnswersBadly(t *testing.T) {
	quietly(t)
	const findingsOf, programsOf, agentsOf = "vulnerabilities", "inventory-packages", "metrics-agents"
	status := func(code int) func(int, []byte) (int, []byte) {
		return func(int, []byte) (int, []byte) { return code, nil }
	}
	says := func(text string) func(int, []byte) (int, []byte) {
		return func(int, []byte) (int, []byte) { return http.StatusOK, []byte(text) }
	}
	instead := func(from, to string) func(int, []byte) (int, []byte) {
		return func(code int, body []byte) (int, []byte) {
			return code, bytes.ReplaceAll(body, []byte(from), []byte(to))
		}
	}
	ways := map[string]func(int, []byte) (int, []byte){
		"nothing":             says(""),
		"an empty object":     says("{}"),
		"null":                says("null"),
		"no index":            says(`{"timed_out":false,"_shards":{"total":0,"successful":0,"skipped":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`),
		"nothing found":       says(`{"timed_out":false,"_shards":{"total":1,"successful":1,"skipped":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"hits":[]},"aggregations":{"agents":{"sum_other_doc_count":0,"buckets":[]}}}`),
		"half of the text":    func(code int, body []byte) (int, []byte) { return code, body[:len(body)/2] },
		"a shard is missing":  instead(`"failed":0`, `"failed":1`),
		"timed out":           instead(`"timed_out":false`, `"timed_out":true`),
		"no hits":             instead(`"hits":[{`, `"hits":[],"was":[{`),
		"an error":            status(http.StatusInternalServerError),
		"busy":                status(http.StatusTooManyRequests),
		"refused":             status(http.StatusUnauthorized),
		"forbidden":           status(http.StatusForbidden),
		"gone":                status(http.StatusNotFound),
		"fields of its own":   instead(`"_source":{`, `"_source":{"new_of_later":{"a":[1]},`),
		"other names":         instead(`"wazuh":{`, `"manager":{`),
		"another word for it": instead("Fixed in ", "Repaired in "),
	}
	names := []string{}
	for name := range ways {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, about := range []string{"", findingsOf, programsOf, agentsOf} {
		for _, name := range names {
			t.Run(strings.TrimSpace(about+" "+name), func(t *testing.T) {
				t.Parallel()
				synctest.Test(t, func(t *testing.T) {
					d := newDuo(t, 24*time.Hour)
					defer d.db.Close()
					d.y.Become5()
					fill(d.x, "pc-")
					fill(d.y, "other-machine-")
					flawsOfSecond(d)
					d.rounds(8)
					before := d.open()
					equal(t, "open at the start", len(before), 15)
					lose(d, "101")
					lose(d, "102")
					way := ways[name]
					answered := 0
					d.links.all[0].wazuh.Client = &http.Client{Transport: changed{d.y, func(path string, code int, body []byte) (int, []byte) {
						if !strings.Contains(path, about) {
							return code, body
						}
						answered++
						return way(code, body)
					}}}
					staysOpen(d, "badly", 32, before) // eight days
					if answered == 0 {
						t.Fatal("nothing was asked that this is about")
					}
					d.links.all[0].wazuh.Client = &http.Client{Transport: d.y}
					staysOpen(d, "well again", 12, before)
				})
			})
		}
	}
}

// The same server is moved from Wazuh 4 to 5 while it is connected: empty, half full, full without what it lost, and then with
// a field that is missing or words that nobody knows. A repair that its list proves still counts afterwards.
func TestAFurtherWazuhBecomes5(t *testing.T) {
	quietly(t)
	synctest.Test(t, func(t *testing.T) {
		d := newDuo(t, 24*time.Hour)
		defer d.db.Close()
		fill(d.x, "pc-")
		fill(d.y, "other-machine-")
		flawsOfSecond(d)
		d.rounds(8)
		before := d.open()
		equal(t, "open at the start", len(before), 15)
		d.y.Become5()
		staysOpen(d, "empty", 40, before)
		if why := d.servers()[secondKey]; why.Trouble == "" {
			t.Error("nobody says that the new one is empty")
		}
		// Half of the hosts have moved, one with no program at all.
		for n := 101; n < 104; n++ {
			id := strconv.Itoa(n)
			d.y.SetProgram(id, "common", "1")
			for i := range 30 {
				d.y.SetProgram(id, "base-"+strconv.Itoa(i), "1")
			}
		}
		staysOpen(d, "half", 40, before)
		d.y.Without = []string{"vulnerability.scanner.condition"}
		staysOpen(d, "a field is missing", 40, before)
		if said := connect.ExplainWazuh(d.readY(), "second.example"); said == nil || !strings.Contains(said.Error(), "not supported yet") {
			t.Error("said", said)
		}
		d.y.Without = nil
		fill(d.y, "other-machine-")
		flawsOfSecond(d)
		lose(d, "101")
		staysOpen(d, "full, without what it lost", 40, before)
		// The list shows a repaired version: that is proof with Wazuh 5 too.
		d.y.Delete((&wazuhtest.Record{Agent: "103", Package: "tool", CVE: "CVE-2026-910"}).Key(), false)
		d.y.SetProgram("103", "tool", "9")
		for range 40 {
			d.rounds(1)
			time.Sleep(6 * time.Hour)
		}
		equal(t, "fixed", d.fixes(), []string{"CVE-2026-910 " + secondKey + ".103@other-machine-103"})
	})
}
