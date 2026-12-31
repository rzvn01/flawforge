package server

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// indexer plays the Wazuh indexer. Every host has an active agent and a list of programs. Openssl is in it with the
// version that has no flaw, so what is not found any more was updated.
type indexer struct {
	*httptest.Server
	mu    sync.Mutex
	found map[string][]string // CVEs by host name
	reads int
	hold  chan struct{} // while set, a read waits for it or for the client to hang up
}

func newIndexer(t *testing.T, found map[string][]string) *indexer {
	x := &indexer{found: found}
	x.Server = httptest.NewTLSServer(x)
	t.Cleanup(x.Close)
	return x
}

func (x *indexer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	asked, _ := io.ReadAll(r.Body)
	x.mu.Lock()
	defer x.mu.Unlock()
	if user, password, _ := r.BasicAuth(); user != "reader" || password != "secret-of-the-indexer" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var hits []object
	switch {
	case r.Method == http.MethodDelete:
		io.WriteString(w, "{}")
		return
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-"):
		var q struct {
			Query struct {
				Terms map[string][]string
				Bool  struct {
					Filter []struct{ Terms map[string][]string }
				}
			}
			Aggs struct {
				Reported struct {
					Filters struct {
						Filters map[string]struct {
							Bool struct {
								Filter []struct{ Terms map[string][]string }
							}
						}
					}
				}
			}
		}
		json.Unmarshal(asked, &q)
		if all := q.Aggs.Reported.Filters.Filters; all != nil { // what is reported is in the lists, until it is not found any more
			has := object{}
			for id, f := range all {
				n := 0
				for _, x := range f.Bool.Filter {
					n += len(x.Terms["package.name"])
				}
				has[id] = object{"doc_count": n, "names": object{"value": n}}
			}
			json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"failed": 0}, "hits": object{"total": object{"value": 0, "relation": "eq"}, "hits": []object{}}, "aggregations": object{"reported": object{"buckets": has}}})
			return
		}
		if bytes.Contains(asked, []byte("docvalue_fields")) {
			for _, f := range q.Query.Bool.Filter {
				for _, id := range f.Terms["agent.id"] {
					hits = append(hits, object{"fields": object{"agent.id": []string{id}, "package.name": []string{"openssl"}, "package.version": []string{"3.0.9"}, "package.type": []string{"deb"}}})
				}
			}
			break
		}
		names, buckets := q.Query.Terms["agent.id"], []object{}
		if names == nil {
			names = slices.Collect(maps.Keys(x.found))
		}
		for _, name := range names {
			buckets = append(buckets, object{"key": name, "doc_count": 10})
		}
		json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"failed": 0}, "hits": object{"total": object{"value": 0, "relation": "eq"}, "hits": []object{}},
			"aggregations": object{"all": object{"doc_count": 10 * len(names)}, "agents": object{"buckets": buckets}}})
		return
	case strings.HasPrefix(r.URL.Path, "/wazuh-monitoring-"):
		for _, name := range slices.Sorted(maps.Keys(x.found)) { // the order of the hosts is that of the answer
			hits = append(hits, object{"_source": object{"id": name, "name": name, "status": "active", "lastKeepAlive": time.Now().UTC().Format(time.RFC3339), "group": []string{"default"}, "os": object{"name": "Ubuntu", "version": "22.04"}}})
		}
	case bytes.Contains(asked, []byte(`"system":{`)): // on which hosts a flaw of the system itself was found: a question beside the read
		buckets := []object{}
		for name := range x.found {
			buckets = append(buckets, object{"key": name, "doc_count": 1, "name": object{"buckets": []object{{"key": name}}}})
		}
		of := object{"doc_count": len(buckets), "agents": object{"sum_other_doc_count": 0, "buckets": buckets}}
		json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"total": 1, "successful": 1, "failed": 0}, "hits": object{"total": object{"value": 0, "relation": "eq"}, "hits": []object{}},
			"aggregations": object{"system": of, "programs": of}})
		return
	case bytes.Contains(asked, []byte(`"composite":{`)): // which versions have findings on each host: another question beside the read
		buckets := []object{}
		for _, name := range slices.Sorted(maps.Keys(x.found)) {
			if len(x.found[name]) > 0 {
				buckets = append(buckets, object{"key": object{"agent": name, "name": "openssl", "version": "3.0.1"}, "doc_count": len(x.found[name])})
			}
		}
		json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"total": 1, "successful": 1, "failed": 0}, "hits": object{"total": object{"value": 0, "relation": "eq"}, "hits": []object{}},
			"aggregations": object{"versions": object{"buckets": buckets}}})
		return
	default:
		x.reads++
		if hold := x.hold; hold != nil {
			x.mu.Unlock()
			select {
			case <-hold:
			case <-r.Context().Done():
			}
			x.mu.Lock()
		}
		for _, name := range slices.Sorted(maps.Keys(x.found)) {
			for _, cve := range x.found[name] {
				if bytes.Contains(asked, []byte("docvalue_fields")) {
					hits = append(hits, object{"fields": object{"agent.id": []string{name}, "agent.name": []string{name}, "host.os.full": []string{"Ubuntu 22.04"}, "package.name": []string{"openssl"}, "package.version": []string{"3.0.1"},
						"vulnerability.id": []string{cve}, "vulnerability.severity": []string{"High"}, "vulnerability.score.base": []float64{7.5},
						"vulnerability.detected_at": []string{time.Now().AddDate(0, 0, -40).UTC().Format(time.RFC3339)}, "vulnerability.scanner.condition": []string{"Package less than 3.0.9"}}})
					continue
				}
				hits = append(hits, object{"_source": object{"agent": object{"id": name, "name": name}, "host": object{"os": object{"full": "Ubuntu 22.04"}}, "package": object{"name": "openssl", "version": "3.0.1"},
					"vulnerability": object{"id": cve, "severity": "High", "score": object{"base": 7.5}, "detected_at": time.Now().AddDate(0, 0, -40).UTC().Format(time.RFC3339), "description": "A flaw.",
						"scanner": object{"condition": "Package less than 3.0.9"}}}})
			}
		}
	}
	json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"failed": 0}, "hits": object{"total": object{"value": len(hits), "relation": "eq"}, "hits": hits}})
}

func (x *indexer) set(found map[string][]string, hold chan struct{}) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.found, x.hold = found, hold
}

func (x *indexer) count() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.reads
}

const publicOrigin = "https://flawforge.example.org"

// liveSettings is an environment for live mode that reads the indexer. The database address leads nowhere.
func liveSettings(t *testing.T, x *indexer, extra map[string]string) *config.Config {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	ok(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.Certificate().Raw}), 0o600))
	env := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": "postgres://nobody:nothing@127.0.0.1:1/none", "INDEXER_URL": x.URL, "INDEXER_USERNAME": "reader",
		"INDEXER_PASSWORD": "secret-of-the-indexer", "EXTRA_CA_CERTS": ca, "AUTH": "local", "FEEDS": "off", "LISTEN_MINUTES": "0", "OWNER_GROUPS": `{"g-ot":"OT engineering"}`, "HOST_OWNERS": `[{"match":"*","team":"g-ot"}]`}
	maps.Copy(env, extra)
	c, problems := config.Load(func(name string) string { return env[name] })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return c
}

// onFile starts a server in live mode on an SQLite file. That has no shared inventories and no sessions, so the test
// reads the scanner itself and everybody is the same administrator. Two servers can share a file like two replicas.
func onFile(t *testing.T, c *config.Config, file, name string) *Server {
	t.Helper()
	s, err := prepare(c)
	ok(t, err)
	s.db, err = store.OpenSQLite(t.Context(), file)
	ok(t, err)
	s.auth = auth.Demo(accounts{s.db}, true)
	t.Cleanup(s.Close)
	return s
}

// readNow reads the scanner and switches to the result.
func readNow(t *testing.T, s *Server, version string) {
	t.Helper()
	var before *triage.Inventory
	if s.inventory != nil {
		before = s.inventory.Inventory.Base()
	}
	inv, err := s.scan(t.Context(), before)
	ok(t, err)
	s.reading.Store(false)
	ok(t, s.take(t.Context(), &store.Snapshot{Inventory: inv, Version: version}, time.Now()))
}

// person sends requests with the cookie of a sign-in, or with an API token.
type person struct {
	t      *testing.T
	cookie string
	bearer string
}

func (p *person) send(s *Server, method, path, kind string, body []byte) *httptest.ResponseRecorder {
	return p.do(s, p.request(method, path, kind, body))
}

func (p *person) request(method, path, kind string, body []byte) *http.Request {
	r := httptest.NewRequest(method, path, bytes.NewReader(body))
	r.Host = strings.TrimPrefix(publicOrigin, "https://")
	if method != http.MethodGet {
		r.Header.Set("Origin", publicOrigin)
		r.Header.Set("Content-Type", kind)
	}
	if p.cookie != "" {
		r.Header.Set("Cookie", p.cookie)
	}
	if p.bearer != "" {
		r.Header.Set("Authorization", "Bearer "+p.bearer)
	}
	return r
}

func (p *person) do(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name != "__Host-flawforge" {
			continue
		}
		p.cookie = c.Name + "=" + c.Value
	}
	return w
}

// v1 sends a request to the API, such as "DELETE /tokens/1", and expects a status.
func (p *person) v1(s *Server, what string, body any, status int) map[string]any {
	p.t.Helper()
	method, path, _ := strings.Cut(what, " ")
	return p.expect(s, method, v1+path, body, status)
}

func (p *person) expect(s *Server, method, path string, body any, status int) map[string]any {
	p.t.Helper()
	data := []byte(nil)
	if body != nil {
		data, _ = json.Marshal(body)
	}
	w := p.send(s, method, path, "application/json", data)
	if w.Code != status {
		p.t.Fatalf("%s %s: status %d, expected %d: %s", method, path, w.Code, status, w.Body)
	}
	asDescribed(p.t, method, path, data, w)
	out := map[string]any{}
	if w.Code != http.StatusNoContent {
		ok(p.t, json.Unmarshal(w.Body.Bytes(), &out))
	}
	return out
}

// decide saves a decision on all hosts of a CVE and returns the IDs in the answer.
func (p *person) decide(s *Server, cve, state string) any {
	p.t.Helper()
	in := object{"cve": cve, "scope": "all", "value": "*", "severity": "all", "state": triage.Word(state), "owner": "g-ot"}
	in["fingerprint"] = p.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
	return []any{p.v1(s, "POST /decisions", in, 201)["id"]}
}

// stateOf is the state of a CVE on its first host.
func (p *person) stateOf(s *Server, cve string) any {
	p.t.Helper()
	return stateIn(p.v1(s, "GET /vulnerabilities/"+cve, nil, 200)["hosts"].([]any)[0].(map[string]any)["state"])
}

// changes is how many entries the history of a CVE has.
func (p *person) changes(s *Server, cve string) int {
	p.t.Helper()
	return len(p.v1(s, "GET /vulnerabilities/"+cve+"/changes", nil, 200)["items"].([]any))
}

// stateIn is the state that a word of the API stands for.
func stateIn(word any) any {
	state, _ := triage.Named(triage.States, fmt.Sprint(word))
	return string(state)
}

func eventually(t *testing.T, what string, is func() bool) {
	t.Helper()
	tries := 300
	if testrace.On {
		tries *= 5 // the demo alone can need 15 seconds to start
	}
	for range tries {
		if is() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("never happened: " + what)
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%s: got %v, want %v", what, got, want)
	}
}

func pemOf(x *indexer) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: x.Certificate().Raw})
}

// use calls a route of connections the way the page does: action is add, check, fetch, change, reset or remove.
func (p *person) use(s *Server, action, id string, body object, status int) map[string]any {
	p.t.Helper()
	method, path := http.MethodPost, "/connections"
	if id != "" {
		path += "/" + id
	}
	var in any = body
	switch action {
	case "check":
		path += "/check"
	case "fetch":
		path, in = path+"/fetch", nil
	case "reset":
		method, body["reset"] = http.MethodPatch, true
	case "change":
		method = http.MethodPatch
	case "remove":
		method = http.MethodDelete
	case "show":
		method, in = http.MethodGet, nil
	}
	s.limits = limiter{}
	if status == 200 {
		status = map[string]int{"add": 201, "fetch": 202, "remove": 204}[action]
		status = cmp.Or(status, 200)
	}
	return p.v1(s, method+" "+path, in, status)
}

// packedUp is triage.Encode for what can always be written.
func packedUp(inv *triage.Inventory) []byte {
	data, err := triage.Encode(inv)
	if err != nil {
		panic(err)
	}
	return data
}
