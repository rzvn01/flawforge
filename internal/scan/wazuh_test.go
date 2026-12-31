package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// answer plays a server: it gets the request with its body and returns a status and the JSON to send.
type answer func(r *http.Request, body string) (int, any)

var testNow = time.Date(2026, 12, 21, 15, 4, 5, 678e6, time.UTC)

func (a answer) RoundTrip(r *http.Request) (*http.Response, error) {
	body := ""
	if r.Body != nil {
		data, _ := io.ReadAll(r.Body)
		body = string(data)
	}
	if strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-") { // no lists of programs
		return &http.Response{StatusCode: 404, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
	}
	status, v := a(r, body)
	text, ok := v.(string)
	if !ok {
		data, _ := json.Marshal(v)
		text = string(data)
	}
	if strings.Contains(body, "docvalue_fields") || strings.HasPrefix(r.URL.Path, "/_search/scroll") {
		text = columns(text)
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), Request: r}, nil
}

// columns turns the findings of an answer into the form that the indexer uses for docvalue_fields: flat names, every
// value in a list, numbers with the inaccuracy of a 32-bit float, and nothing for a value that is missing.
func columns(text string) string {
	var answer map[string]any
	if json.Unmarshal([]byte(text), &answer) != nil {
		return text
	}
	found, _ := answer["hits"].(map[string]any)
	list, _ := found["hits"].([]any)
	for _, h := range list {
		hit, _ := h.(map[string]any)
		source, _ := hit["_source"].(map[string]any)
		if source["agent"] == nil && source["vulnerability"] == nil {
			continue
		}
		fields := map[string]any{}
		var walk func(at string, v any)
		walk = func(at string, v any) {
			switch v := v.(type) {
			case map[string]any:
				for k, inner := range v {
					walk(strings.TrimPrefix(at+"."+k, "."), inner)
				}
			case nil:
			case float64:
				fields[at] = []any{float64(float32(v))}
			default:
				fields[at] = []any{v}
			}
		}
		walk("", source)
		delete(hit, "_source")
		hit["fields"] = fields
	}
	out, _ := json.Marshal(answer)
	return string(out)
}

func indexer(t *testing.T, c WazuhConfig, a answer) *Wazuh {
	t.Helper()
	c.URL, c.User, c.Password = "https://indexer.example", "u", "p"
	w, err := NewWazuh(c, Tools{Client: &http.Client{Transport: a}, Now: func() time.Time { return testNow }})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func finding(id, name, extra string) string {
	return `{"_source":{"agent":{"id":"` + id + `","name":"` + name + `"},"host":{"os":{"name":"Windows"}},"vulnerability":{"id":"CVE-1","severity":"High"` + extra + `}}}`
}

func hits(total string, list ...string) string {
	return `{"_scroll_id":"s","timed_out":false,"_shards":{"failed":0},"hits":{"total":{"value":` + total + `,"relation":"eq"},"hits":[` + strings.Join(list, ",") + `]}}`
}

func monitoring(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/wazuh-monitoring") }

func TestReadMergesPackagesAndRejectsPartialResults(t *testing.T) {
	first := hits("2", finding("001", "vm", `,"detected_at":"2026-03-02T08:00:00Z"`))
	good := hits("2", finding("001", "vm", `,"severity":"Critical","detected_at":"2026-01-15T10:00:00.123Z"`))
	for name, second := range map[string]string{
		"good":         good,
		"shards":       strings.Replace(good, `"failed":0`, `"failed":1`, 1),
		"no shards":    strings.Replace(good, `"_shards":{"failed":0},`, ``, 1),
		"truncated":    hits("2"),
		"timed out":    strings.Replace(good, `"timed_out":false`, `"timed_out":true`, 1),
		"too many":     hits("2", finding("001", "vm", ""), finding("002", "pc", "")),
		"no agent":     hits("2", finding("", "", "")),
		"not JSON":     "<html>",
		"server error": "",
	} {
		cleaned := 0
		pages := []string{first, second}
		w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
			if user, password, _ := r.BasicAuth(); user != "u" || password != "p" {
				t.Error("no sign-in")
			}
			switch {
			case monitoring(r):
				return 200, `{"hits":{"hits":[]}}`
			case r.Method == http.MethodDelete:
				if r.URL.Path != "/_search/scroll" || body != `{"scroll_id":["s"]}` {
					t.Errorf("deleted %s %s", r.URL.Path, body)
				}
				cleaned++
				return 200, "{}"
			case strings.Contains(body, "must_not"):
				return 200, hits("1") // which records have no agent
			case r.Method != http.MethodPost:
				t.Errorf("unexpected %s", r.Method)
			}
			if len(pages) == 2 && (r.URL.String() != "https://indexer.example/wazuh-states-vulnerabilities-*,-*-backup/_search?scroll=2m" || !strings.Contains(body, "vulnerability.detected_at")) {
				t.Errorf("asked %s %s", r.URL, body)
			}
			page := pages[0]
			pages = pages[1:]
			if page == "" {
				return 503, ""
			}
			return 200, page
		})
		inv, err := w.Read(context.Background(), nil)
		if cleaned != 1 {
			t.Errorf("%s: the search was closed %d times", name, cleaned)
		}
		if name != "good" {
			if err == nil || inv != nil {
				t.Errorf("%s: accepted", name)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		want := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC).Unix() / 86400
		if inv.Count() != 1 || inv.Records != 2 || inv.Code[0]>>7 != 4 || int64(inv.Seen[0]) != want {
			t.Errorf("%d findings from %d records, code %d, day %d", inv.Count(), inv.Records, inv.Code[0], inv.Seen[0])
		}
	}
}

func TestTotalMustBeExact(t *testing.T) {
	for _, page := range []string{hits("0"), strings.Replace(hits("1", finding("1", "a", "")), `"eq"`, `"gte"`, 1)} {
		w := indexer(t, WazuhConfig{NoAgents: true}, func(*http.Request, string) (int, any) { return 200, page })
		if _, err := w.Read(context.Background(), nil); err == nil {
			t.Errorf("accepted %s", page)
		}
	}
}

func hostNamed(inv *triage.Inventory, name string) *triage.Host {
	i := slices.IndexFunc(inv.Hosts, func(h triage.Host) bool { return h.Name == name })
	if i < 0 {
		return nil
	}
	return &inv.Hosts[i]
}

func TestAgents(t *testing.T) {
	// The newest note comes first and counts.
	notes := `{"_scroll_id":"m","hits":{"hits":[
		{"_source":{"id":"001","name":"ws-001","group":["workstations"],"status":"active","lastKeepAlive":"2026-12-21T18:00:00Z","os":{"name":"Microsoft Windows 10"}}},
		{"_source":{"id":"001","name":"ws-001","group":["old"],"status":"disconnected"}},
		{"_source":{"id":"002","name":"srv-db-1","group":["default"],"status":"disconnected","lastKeepAlive":"2026-12-10T08:00:00Z"}},
		{"_source":{"id":"000","name":"manager","group":["default"],"status":"active","lastKeepAlive":"9999-12-31T23:59:59+00:00"}},
		{"_source":{"id":"003","name":"quiet-pc","group":"kiosks","status":"active"}}]}}`
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		switch {
		case r.Method == http.MethodDelete:
			return 200, "{}"
		case monitoring(r):
			if !strings.Contains(body, `"now-90m"`) {
				t.Errorf("asked %s", body)
			}
			return 200, notes
		case r.URL.Path == "/_search/scroll":
			return 200, `{"hits":{"hits":[]}}`
		}
		return 200, hits("3", finding("001", "ws-001", ""), finding("002", "srv-db-1", ""), finding("009", "gone-pc", ""))
	})
	inv, err := w.Read(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][2]string{
		"ws-001":   {"workstations", "active"},
		"srv-db-1": {"Windows", "disconnected"}, // only "default": the kind of system
		"gone-pc":  {"Windows", "removed"},
		"quiet-pc": {"kiosks", "active"},
	} {
		if h := hostNamed(inv, name); h == nil || h.Group != want[0] || string(h.Agent.Status) != want[1] {
			t.Errorf("%s is %+v, expected %v", name, h, want)
		}
	}
	if hostNamed(inv, "manager") != nil {
		t.Error("the Wazuh server is not a host")
	}
	if inv.Agents == nil || *inv.Agents != 3 || inv.Count() != 3 || len(inv.Hosts) != 4 {
		t.Errorf("%d findings on %d hosts", inv.Count(), len(inv.Hosts))
	}
}

func TestPartialAndRenamedAgents(t *testing.T) {
	read := func(notes string) *triage.Inventory {
		w := indexer(t, WazuhConfig{}, func(r *http.Request, _ string) (int, any) {
			if monitoring(r) {
				return 200, notes
			}
			return 200, hits("2", finding("001", "old-name", ""), finding("002", "pc-2", ""))
		})
		inv, err := w.Read(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return inv
	}
	partial := read(`{"_shards":{"failed":1},"hits":{"hits":[{"_source":{"id":"001","name":"new-name","status":"active"}}]}}`)
	if partial.Agents != nil || hostNamed(partial, "pc-2").Agent != nil {
		t.Error("a part of the agents must not make the others look removed")
	}
	renamed := read(`{"_shards":{"failed":0},"timed_out":false,"hits":{"hits":[{"_source":{"id":"001","name":"new-name","group":["line"],"status":"active"}},{"_source":{"id":"002","name":"pc-2","group":["line"],"status":"active"}}]}}`)
	if h := hostNamed(renamed, "old-name"); h.Agent.Status != "removed" || h.Group != "Windows" {
		t.Errorf("the old name is %+v", h)
	}
	for _, name := range []string{"new-name", "pc-2"} {
		if h := hostNamed(renamed, name); h.Agent.Status != "active" || h.Group != "line" {
			t.Errorf("%s is %+v", name, h)
		}
	}
}

func TestGentleReadRests(t *testing.T) {
	for _, gentle := range []bool{true, false} {
		clock := testNow
		var rests []time.Duration
		took := []time.Duration{3 * time.Second, time.Minute, time.Second / 2}
		names := []string{"a", "b", "c"}
		w, err := NewWazuh(WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p", NoAgents: true}, Tools{
			Client: &http.Client{Transport: answer(func(r *http.Request, body string) (int, any) {
				if r.Method == http.MethodDelete {
					return 200, "{}"
				}
				if strings.Contains(body, `"aggs"`) { // about the systems, after the last page
					return 403, "{}"
				}
				page := hits("3", finding(names[0], names[0], ""))
				clock = clock.Add(took[0])
				took, names = took[1:], names[1:]
				return 200, page
			})},
			Now: func() time.Time { return clock },
			Sleep: func(_ context.Context, d time.Duration) error {
				rests, clock = append(rests, d), clock.Add(d)
				return nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		var before *triage.Inventory
		if gentle {
			before = &triage.Inventory{}
		}
		if inv, err := w.Read(context.Background(), before); err != nil || inv.Count() != 3 {
			t.Fatal(inv, err)
		}
		if want := []time.Duration{time.Second, 5 * time.Second}; gentle && !slices.Equal(rests, want) || !gentle && rests != nil {
			t.Errorf("gentle %v: rests %v", gentle, rests)
		}
	}
}

func TestDetail(t *testing.T) {
	doc := func(agent, version string) object {
		return object{"_source": object{"agent": object{"id": agent, "name": "pc-" + agent}, "package": object{"name": "Edge", "version": version}, "vulnerability": object{
			"description": "Remote code execution", "reference": "https://vendor.example/advisory, https://nvd.example/x http://plain.example", "published_at": "2024-10-17T00:00:00Z",
			"score": object{"base": 9.8, "version": "3.1"}, "under_evaluation": agent == "001",
			"scanner": object{"source": "NVD", "reference": "https://cti.example/CVE-1", "condition": "Package less than 130.0"}}}}
	}
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		if !strings.Contains(body, `"term":{"vulnerability.id":"CVE-2024-1"}`) {
			t.Errorf("asked %s", body)
		}
		return 200, object{"hits": object{"total": object{"value": 3}, "hits": []object{doc("001", "127.0"), doc("002", "129.1")}}}
	})
	got, err := w.Detail(context.Background(), "CVE-2024-1")
	if err != nil {
		t.Fatal(err)
	}
	want := &Detail{Description: "Remote code execution", Published: "2024-10-17T00:00:00Z", CVSS: &CVSS{9.8, "3.1"}, Source: "NVD",
		Links: []string{"https://vendor.example/advisory", "https://nvd.example/x", "https://cti.example/CVE-1"}, Evaluating: 1, Truncated: true,
		Hosts: map[string][]Installed{"001@pc-001": {{"Edge", "127.0", "Package less than 130.0"}}, "002@pc-002": {{"Edge", "129.1", "Package less than 130.0"}}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, expected %+v", got, want)
	}
	if _, err := w.Detail(context.Background(), `CVE-1" OR 1`); err == nil {
		t.Error("accepted a strange CVE")
	}
}

func TestInsecureIndexerIsRefused(t *testing.T) {
	good := WazuhConfig{URL: "https://indexer.example", User: "u", Password: "p"}
	for name, change := range map[string]func(*WazuhConfig){
		"http":        func(c *WazuhConfig) { c.URL = "http://indexer.example" },
		"in the URL":  func(c *WazuhConfig) { c.URL = "https://a:b@indexer.example" },
		"no password": func(c *WazuhConfig) { c.Password = "" },
		"index":       func(c *WazuhConfig) { c.Index = "a/_delete" },
		"agent index": func(c *WazuhConfig) { c.AgentIndex = "a?b" },
	} {
		c := good
		change(&c)
		if _, err := NewWazuh(c, Tools{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGroups(t *testing.T) {
	g := NewGroups(map[string]string{"special": "Named"}, []GroupRule{{"APP-*-db*", "Databases"}, {"kiosk", "Kiosks"}, {"", "Nothing"}, {"a.c", "Dots"}})
	for _, x := range [][4]string{
		{"special", "", "own", "Named"}, {"app-01-DB2", "", "own", "Databases"}, {"app-db", "", "own", "own"}, {"Kiosk", "", "", "Kiosks"}, {"kiosk-1", "Ubuntu 22.04", "", "Linux"},
		{"abc", "Microsoft Windows 11", "", "Windows"}, {"a.c", "", "", "Dots"}, {"m", "Mac OS 14", "", "macOS"}, {"x", "", "", "Other"},
	} {
		if got := g.Of(x[0], x[1], x[2]); got != x[3] {
			t.Errorf("%v: got %s", x, got)
		}
	}
}

// The texts of a CVE are the same in all records, so they are asked for once. The rest has a limit.
func TestDetailsHaveALimit(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	send := answer(func(r *http.Request, body string) (int, any) {
		source := object{"agent": object{"id": "001", "name": "web"}, "package": object{"name": long}, "vulnerability": object{"scanner": object{"condition": "Package less than 2"}}}
		n := 100
		if strings.Contains(body, "vulnerability.description") {
			source, n = object{"agent": object{"id": "001", "name": "web"}, "vulnerability": object{"description": "A flaw."}}, 1
			if !strings.Contains(body, `"size":1,`) {
				t.Error("the texts are read many times:", body)
			}
		}
		hits := make([]object, n)
		for i := range hits {
			hits[i] = object{"_source": source}
		}
		return 200, object{"hits": object{"total": object{"value": 100}, "hits": hits}}
	})
	w, err := NewWazuh(WazuhConfig{URL: "https://indexer.example:9200", User: "u", Password: "p", Index: "x"}, Tools{Client: &http.Client{Transport: send}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := w.Detail(context.Background(), "CVE-2026-1")
	if err != nil || d.Description != "A flaw." || !d.Truncated || len(d.Hosts) != 0 {
		t.Errorf("%+v %v", d, err)
	}
}

// A package that is there twice comes twice, with what Wazuh says about each.
func TestBehindOneFinding(t *testing.T) {
	doc := func(name, cve, version, path string) object {
		return object{"_source": object{"agent": object{"id": "001", "name": name}, "package": object{"name": "requests", "version": version, "path": path},
			"vulnerability": object{"id": cve, "scanner": object{"condition": "Package less than 2.32.0", "source": "National Vulnerability Database"}}}}
	}
	failed, total := 0, 4
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		if !strings.Contains(body, `{"term":{"agent.id":"001"}}`) || !strings.Contains(body, `{"term":{"vulnerability.id":"CVE-2026-1"}}`) {
			t.Errorf("asked %s", body)
		}
		return 200, object{"_shards": object{"failed": failed}, "hits": object{"total": object{"value": total}, "hits": []object{doc("pc", "CVE-2026-1", "2.28.0", "/usr/lib/python3"), doc("pc", "CVE-2026-1", "2.31.0", "/opt/app"), doc("another", "CVE-2026-1", "1.0", ""), doc("pc", "CVE-2026-2", "1.0", "")}}}
	})
	got, err := w.Behind(t.Context(), "CVE-2026-1", "001@pc")
	if err != nil {
		t.Fatal(err)
	}
	const condition, source = "Package less than 2.32.0", "National Vulnerability Database"
	if want := []Evidence{{Installed{"requests", "2.28.0", condition}, "/usr/lib/python3", source}, {Installed{"requests", "2.31.0", condition}, "/opt/app", source}}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, expected %+v", got, want)
	}
	failed = 1
	if got, err := w.Behind(t.Context(), "CVE-2026-1", "001@pc"); err == nil {
		t.Errorf("a part was taken for the whole: %+v", got)
	}
	failed, total = 0, 5
	if got, err := w.Behind(t.Context(), "CVE-2026-1", "001@pc"); err == nil {
		t.Errorf("one of five is missing without a word: %+v", got)
	}
}

// A host can have more records than the indexer sends at once: they come in several answers, and all of them or none count.
func TestAllPackagesOfAHost(t *testing.T) {
	const all = 12000
	size := regexp.MustCompile(`"size":(\d+)`)
	page, sent, total, failed, closed := 0, 0, all, 0, 0
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		if r.Method == http.MethodDelete {
			closed++
			return 200, object{}
		}
		if m := size.FindStringSubmatch(body); m != nil { // a new search
			page, _ = strconv.Atoi(m[1])
			sent = 0
		}
		hits := []object{}
		for ; sent < all && len(hits) < page; sent++ {
			hits = append(hits, object{"_source": object{"agent": object{"id": "001", "name": "pc"}, "package": object{"name": "kernel-core", "version": "1"}, "vulnerability": object{"id": fmt.Sprint("CVE-2026-", sent)}}})
		}
		return 200, object{"_scroll_id": "s", "timed_out": false, "_shards": object{"failed": failed}, "hits": object{"total": object{"value": total, "relation": "eq"}, "hits": hits}}
	})
	got, err := w.PackagesOf(t.Context(), "001@pc")
	if err != nil || len(got) != all {
		t.Errorf("%d CVEs of %d: %v", len(got), all, err)
	}
	failed = 1
	if got, err := w.PackagesOf(t.Context(), "001@pc"); err == nil {
		t.Errorf("a part of the index was taken for the whole: %d CVEs", len(got))
	}
	failed, total = 0, all+1
	if got, err := w.PackagesOf(t.Context(), "001@pc"); err == nil {
		t.Errorf("a record is missing without a word: %d CVEs", len(got))
	}
	total = mostFound + 1
	if got, err := w.PackagesOf(t.Context(), "001@pc"); !errors.Is(err, errTooLarge) {
		t.Errorf("more than FlawForge reads: %d CVEs, %v", len(got), err)
	}
	if closed != 4 {
		t.Errorf("%d of 4 searches were closed", closed)
	}
}

func TestPackagesOfAHost(t *testing.T) {
	doc := func(name, cve, version string) object {
		return object{"_source": object{"agent": object{"id": "001", "name": name}, "package": object{"name": "Edge", "version": version}, "vulnerability": object{"id": cve, "scanner": object{"condition": "Package less than 130.0"}}}}
	}
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		if !strings.Contains(body, `"term":{"agent.id":"001"}`) {
			t.Errorf("asked %s", body)
		}
		return 200, object{"timed_out": false, "_shards": object{"failed": 0}, "hits": object{"total": object{"value": 3, "relation": "eq"}, "hits": []object{doc("pc", "CVE-1", "127.0"), doc("pc", "CVE-2", "127.0"), doc("another", "CVE-3", "1.0")}}}
	})
	got, err := w.PackagesOf(context.Background(), "001@pc")
	if err != nil {
		t.Fatal(err)
	}
	// The third is of a machine that had this ID before.
	if want := (map[string][]Installed{"CVE-1": {{"Edge", "127.0", "Package less than 130.0"}}, "CVE-2": {{"Edge", "127.0", "Package less than 130.0"}}}); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, expected %+v", got, want)
	}
}
