package scan

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The pages show the links of a CVE, so a record cannot fill them with one.
func TestLongLinksAreLeftOut(t *testing.T) {
	w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
		return 200, object{"hits": object{"total": object{"value": 1}, "hits": []object{{"_source": object{"agent": object{"id": "001", "name": "a"},
			"vulnerability": object{"reference": "https://long.example/" + strings.Repeat("x", 100_000) + ", https://good.example/x"}}}}}}
	})
	if d, err := w.Detail(t.Context(), "CVE-2024-1"); err != nil || !slices.Equal(d.Links, []string{"https://good.example/x"}) {
		t.Error(d, err)
	}
}

// An indexer that never stops sending agents does not keep the reading for ever, and does not fill the memory.
func TestAListOfAgentsWithoutAnEnd(t *testing.T) {
	for what, fresh := range map[string]bool{"always the same": false, "always others": true} {
		pages := 0
		w := indexer(t, WazuhConfig{}, func(r *http.Request, body string) (int, any) {
			if r.Method == http.MethodDelete {
				return 200, object{}
			}
			pages++
			hits := make([]object, map[bool]int{false: 20, true: 5000}[fresh])
			for i := range hits {
				id := i + 1
				if fresh {
					id += pages * 5000
				}
				hits[i] = object{"_source": object{"id": fmt.Sprintf("%03d", id), "name": "pc", "status": "active"}}
			}
			return 200, object{"_scroll_id": "s", "_shards": object{"failed": 0}, "timed_out": false, "hits": object{"hits": hits}}
		})
		got := w.agents(t.Context())
		if want := map[bool]int{false: 20, true: 0}[fresh]; len(got) != want || pages > 1100 {
			t.Errorf("%s: %d agents after %d pages, expected %d", what, len(got), pages, want)
		}
	}
}

// endless is an indexer whose pages take a while and never end.
type endless struct{ pages int }

func (s *endless) RoundTrip(r *http.Request) (*http.Response, error) {
	s.pages++
	select {
	case <-r.Context().Done():
		return nil, r.Context().Err()
	case <-time.After(30 * time.Second):
	}
	return answer(func(*http.Request, string) (int, any) {
		return 200, object{"_scroll_id": "s", "hits": object{"hits": []object{{}}}}
	}).RoundTrip(r)
}

func TestARecordListWithoutAnEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w, s := indexer(t, WazuhConfig{}, nil), &endless{}
		w.Client = &http.Client{Transport: s}
		w.Now = time.Now
		began := time.Now()
		err := scroll(t.Context(), w, "x", "2m", "", object{}, func(*page[wazuhRow]) (bool, error) { return true, nil })
		if took := time.Since(began); !errors.Is(err, errScroll) || took > scrollTime+2*time.Minute {
			t.Error(err, took, s.pages)
		}
	})
}

// sca is a Wazuh API with one policy for each host; checks says what fails on it.
func sca(t *testing.T, policy func(id string) object, checks func(id string) []object) *WazuhAPI {
	send := answer(func(r *http.Request, _ string) (int, any) {
		path := r.URL.Path
		id, _, _ := strings.Cut(strings.TrimPrefix(path, "/sca/"), "/")
		var items []object
		switch {
		case strings.HasSuffix(path, "/authenticate"):
			return 200, "token"
		case strings.HasSuffix(path, "/policies"):
			return 200, `{"data":` + readOnly + `}`
		case strings.Contains(path, "/checks/"):
			items = checks(id)
		default:
			items = []object{policy(id)}
		}
		return 200, object{"data": object{"affected_items": items, "total_affected_items": len(items)}}
	})
	w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// The ID of a policy is part of the key of each of its checks, so a long one would be kept thousands of times.
func TestLongNamesOfPolicies(t *testing.T) {
	long := strings.Repeat("p", mostOfName+1)
	for _, field := range []string{"policy_id", "name", "end_scan"} {
		w := sca(t, func(id string) object {
			p := object{"policy_id": "cis", "name": "CIS", "end_scan": "x"}
			if id == "2" {
				p[field] = long
			}
			return p
		}, func(string) []object { return []object{{"id": 1, "title": "Firewall on"}} })
		got, err := w.Assess(t.Context(), fleet(3), nil)
		if err != nil || !slices.Equal(got.Failed, []string{"2"}) || len(got.Agents) != 2 {
			t.Errorf("%s: %v %+v", field, err, got)
		}
	}
	c := Check{Policy: strings.Repeat("p", 1000), ID: 1}
	if c.size() < len(c.Policy)+len(c.key()) {
		t.Error("the size of a check is without its key")
	}
}

// When all hosts together say too much, those that say most are left out, and not those that are read last.
func TestThoseWhoSayMostMakeRoom(t *testing.T) {
	const loud = 30
	w := sca(t, func(string) object { return object{"policy_id": "cis", "name": "CIS", "end_scan": "x"} }, func(id string) []object {
		n, _ := strconv.Atoi(id)
		size := 1000
		if n <= loud {
			size = 3 << 20
		}
		return []object{{"id": 1, "title": id + strings.Repeat("x", size)}, {"id": 2, "title": "The same everywhere"}}
	})
	got, err := w.Assess(t.Context(), fleet(100), nil)
	if err != nil {
		t.Fatal(err)
	}
	for n := loud + 1; n <= 100; n++ {
		if got.Agents[strconv.Itoa(n)] == nil {
			t.Error("a host with short texts was left out:", n)
		}
	}
	size := 0
	for _, c := range got.Checks {
		size += c.size()
	}
	if size > mostCheckTexts || len(got.Failed) == 0 || len(got.Failed)+len(got.Agents) != 100 {
		t.Errorf("%d MB, %d left out, %d read", size>>20, len(got.Failed), len(got.Agents))
	}
	for id, policies := range got.Agents {
		if slices.ContainsFunc(policies, func(p Policy) bool { return !got.has(&p) }) {
			t.Error("texts are missing for", id)
		}
	}
}
