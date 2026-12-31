package wazuhtest

import (
	"bytes"
	"cmp"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The same server as Wazuh 5: with its indexes, fields and words, and with everything that a test can lose, delay or cut.
//
// It is made from the public source of Wazuh at the tag v5.0.0 (published on 15 December 2026), read on 24 December 2026. No
// real Wazuh 5 was asked. Where each thing is from:
//
//	names of the indexes, "-a" and the aliases   github.com/wazuh/wazuh-indexer-plugins, plugins/setup/src/main/java/com/wazuh/setup/SetupPlugin.java, index/AliasedIndex.java
//	fields                                       the same, plugins/setup/src/main/resources/templates: states/vulnerabilities.json, states/inventory-packages.json, streams/metrics-agents.json
//	the words of a finding                       github.com/wazuh/wazuh, src/wazuh_modules/vulnerability_scanner/src/scanOrchestrator/factory/eventDetailsBuilder.hpp
//	the entries about agents                     the same, framework/wazuh/core/indexer/metrics_snapshot.py
//	the API                                      the same, api/api/spec/spec.yaml

const (
	findings5 = "wazuh-states-vulnerabilities"
	programs5 = "wazuh-states-inventory-packages"
	agents5   = "wazuh-metrics-agents"
	// Release4 is the place of the agent in the records of Wazuh 4, for a record of it among those of Wazuh 5.
	Release4 = "agent"
)

// fields5 are those of the templates that a reader could want, by index.
var fields5 = map[string][]string{
	findings5: strings.Fields(`host.os.full host.os.kernel host.os.name host.os.platform host.os.type host.os.version package.architecture
		package.description package.installed package.name package.path package.size package.type package.version state.document_version
		state.modified_at vulnerability.category vulnerability.classification vulnerability.description vulnerability.detected_at vulnerability.enumeration
		vulnerability.id vulnerability.published_at vulnerability.report_id vulnerability.scanner.condition vulnerability.scanner.reference
		vulnerability.scanner.source vulnerability.scanner.vendor vulnerability.score.base vulnerability.score.version vulnerability.severity
		vulnerability.under_evaluation wazuh.agent.groups wazuh.agent.host.architecture wazuh.agent.host.hostname wazuh.agent.host.ip
		wazuh.agent.host.os.name wazuh.agent.host.os.version wazuh.agent.id wazuh.agent.name wazuh.agent.version wazuh.cluster.name wazuh.schema.version`),
	programs5: strings.Fields(`package.architecture package.category package.description package.installed package.multiarch package.name package.path
		package.priority package.size package.source package.type package.vendor package.version state.document_version state.modified_at
		wazuh.agent.groups wazuh.agent.host.hostname wazuh.agent.host.ip wazuh.agent.host.os.name wazuh.agent.host.os.version wazuh.agent.id
		wazuh.agent.name wazuh.agent.version wazuh.cluster.name wazuh.schema.version`),
	agents5: strings.Fields(`@timestamp wazuh.agent.disconnected_at wazuh.agent.groups wazuh.agent.host.architecture wazuh.agent.host.ip
		wazuh.agent.host.os.name wazuh.agent.host.os.platform wazuh.agent.host.os.version wazuh.agent.id wazuh.agent.last_seen wazuh.agent.name
		wazuh.agent.register.ip wazuh.agent.registered_at wazuh.agent.status wazuh.agent.status_code wazuh.agent.version wazuh.cluster.name
		wazuh.cluster.node wazuh.schema.version`),
}

// Become5 makes the server one with Wazuh 5, as after a move: the agents keep their IDs, names and state, and the indexes are
// new and empty. An agent fills them only when its host has version 5 too.
func (s *Server) Become5() { s.become(true, findings5+"-a") }

// Become4 is the way back, with an empty index.
func (s *Server) Become4(index string) { s.become(false, index) }

func (s *Server) become(five bool, index string) {
	s.Recreate(index, len(s.numbers))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.five = five
	if s.programs != nil {
		s.programs, s.hidden, s.part = map[string]map[string]string{}, map[string]bool{}, nil
	}
	s.scrolls = map[string][]object{} // it is another indexer
}

// Rebuild copies the findings into the other index and points the alias there, as a change of the fields does. Until the end,
// both are there.
func (s *Server) Rebuild() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.index == findings5+"-a" {
		s.index = findings5 + "-b"
	} else {
		s.index = findings5 + "-a"
	}
	for n := range s.numbers {
		s.numbers[n] = int64(n) * 1000003
	}
	for _, key := range slices.Sorted(maps.Keys(s.records)) {
		r := *s.records[key]
		r.shard, r.number = s.number(key)
		s.records[key], s.last[key] = &r, r.number
	}
}

// Unmapped returns the fields of questions that Wazuh 5 does not have, apart from those of Wazuh 4 about the agent.
func (s *Server) Unmapped() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.unmapped))
}

// quoted finds what can be the name of a field in a question.
var quoted = regexp.MustCompile(`"(@timestamp|(?:wazuh|agent|host|package|vulnerability|state)\.[a-z_.]+)"`)

// asked puts a question to Wazuh 5 into the names that ServeHTTP knows, and notes which fields it named. Foreign tells that it is
// one for the other release: its field for the agent is in no record. It returns another answer when the index is not there.
func (s *Server) question(r *http.Request) (foreign bool, status int, none bool) {
	s.mu.Lock()
	five := s.five
	s.mu.Unlock()
	index, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if index != "_search" {
		if !five {
			// No alias has the name alone.
			for one := range strings.SplitSeq(index, ",") {
				if one == findings5 || one == programs5 || strings.HasPrefix(one, agents5) && !strings.Contains(one, "*") {
					return false, http.StatusNotFound, false
				}
			}
			if strings.HasPrefix(index, agents5) {
				return false, 0, true
			}
		} else if status, none = s.resolve(index); status != 0 || none {
			return false, status, none
		}
	}
	data, _ := io.ReadAll(r.Body)
	text := string(data)
	about, _, _ := strings.Cut(text, `"must_not"`)
	if at := strings.Index(text, `"must_not"`); at >= 0 {
		about = text[at:] // those without the field
		if end := strings.Index(about, `}}`); end >= 0 {
			about = about[:end]
		}
	}
	old, now := strings.Contains(about, `"agent.id"`), strings.Contains(about, `"wazuh.agent.id"`)
	foreign = five && old && !now || !five && now && !old
	if five {
		s.mu.Lock()
		for _, m := range quoted.FindAllStringSubmatch(text, -1) {
			known := strings.HasPrefix(m[1], "agent.") || slices.ContainsFunc(slices.Collect(maps.Values(fields5)), func(list []string) bool { return slices.Contains(list, m[1]) })
			if !known {
				if s.unmapped == nil {
					s.unmapped = map[string]bool{}
				}
				s.unmapped[m[1]] = true
			}
		}
		s.mu.Unlock()
	}
	text = strings.NewReplacer(`"wazuh.agent.id"`, `"agent.id"`, `"wazuh.agent.name"`, `"agent.name"`).Replace(text)
	r.Body = io.NopCloser(bytes.NewReader([]byte(text)))
	if five && strings.HasPrefix(index, agents5) {
		r.URL.Path = "/wazuh-monitoring-*/" + rest
	}
	return foreign, 0, false
}

// resolve finds the indexes behind a list of names. One without a star has to be there.
func (s *Server) resolve(index string) (status int, none bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	there := []string{findings5, s.index, programs5, programs5 + "-a", agents5}
	none = true
	for one := range strings.SplitSeq(index, ",") {
		switch {
		case strings.HasPrefix(one, "-"):
		case strings.Contains(one, "*"):
			for _, name := range there {
				if yes, _ := path.Match(one, name); yes {
					none = false
				}
			}
		case !slices.Contains(there, one):
			return http.StatusNotFound, false
		default:
			none = false
		}
	}
	return 0, none
}

// nothing is the answer when a pattern finds no index.
func nothing(w http.ResponseWriter) {
	json.NewEncoder(w).Encode(object{"timed_out": false, "_shards": object{"total": 0, "successful": 0, "skipped": 0, "failed": 0}, "hits": object{"total": object{"value": 0, "relation": "eq"}, "hits": []object{}}})
}

// fields says which of some fields an index has.
func (s *Server) fields(r *http.Request) object {
	have := []string{"agent.id"}
	if s.five {
		index, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		have = fields5[findings5]
		if strings.HasPrefix(index, programs5) {
			have = fields5[programs5]
		}
	}
	out := object{}
	for name := range strings.SplitSeq(r.URL.Query().Get("fields"), ",") {
		if slices.Contains(have, name) && !slices.Contains(s.Without, name) {
			out[name] = object{"keyword": object{}}
		}
	}
	return out
}

// condition5 says in the words of Wazuh 5 what Wazuh 4 says about the versions with a flaw.
func condition5(text string) string {
	for _, c := range [][3]string{
		{"Package less than or equal to ", "Affected up to ", "; no fixed version yet"},
		{"Package less than ", "Fixed in ", ""},
		{"Package equal to ", "Affected version ", " only; no fixed version yet"},
		{"Package default status", "All versions affected; no fixed version yet", ""},
	} {
		if rest, ok := strings.CutPrefix(text, c[0]); ok {
			return c[1] + rest + c[2]
		}
	}
	return text
}

// columns5 are the columns of a finding of Wazuh 5.
func (r *Record) columns5(fields object) object {
	rename := func(old, now string) {
		if v, ok := fields[old]; ok {
			fields[now] = v
			delete(fields, old)
		}
	}
	rename("agent.id", "wazuh.agent.id")
	rename("agent.name", "wazuh.agent.name")
	fields["vulnerability.scanner.condition"] = []string{condition5(cmp.Or(r.Condition, "Package less than 9"))}
	fields["vulnerability.category"] = []string{r.category()}
	if r.System {
		fields["package.name"] = []string{r.nameOfSystem()}
	}
	return fields
}

func (r *Record) category() string {
	if r.System {
		return "OS"
	}
	return "Packages"
}

var number = regexp.MustCompile(` \d+(?:\.\d+){2,}$`)

// nameOfSystem is what Wazuh 5 gives as the package of a flaw of the system: its name without the version.
func (r *Record) nameOfSystem() string { return number.ReplaceAllString(cmp.Or(r.Package, r.OS), "") }

// source5 is a whole record of Wazuh 5. It has no description and no links.
func (r *Record) source5() object {
	name := r.Package
	if r.System {
		name = r.nameOfSystem()
	}
	return object{
		"wazuh":         object{"agent": object{"id": r.Agent, "name": r.Name}},
		"host":          object{"os": object{"full": r.OS}},
		"package":       object{"name": name, "version": cmp.Or(r.Version, "1")},
		"vulnerability": object{"id": r.CVE, "severity": r.Severity, "category": r.category(), "scanner": object{"condition": condition5(cmp.Or(r.Condition, "Package less than 9")), "reference": "https://cti.wazuh.com/vulnerabilities/cves/" + r.CVE}},
	}
}

// agent5 is an entry of wazuh-metrics-agents. Empty fields are left out there.
func agent5(a Agent) object {
	x := object{"id": a.ID, "name": a.Name, "status": a.Status, "groups": []string{"default"}, "version": "v5.0.0", "last_seen": cmp.Or(a.Seen, time.Now()).UTC().Format("2006-01-02T15:04:05Z")}
	host := object{}
	if a.IP != "" {
		host["ip"] = []string{a.IP}
	}
	if a.OS != "" {
		host["os"] = object{"name": a.OS}
	}
	if len(host) > 0 {
		x["host"] = host
	}
	return object{"wazuh": object{"agent": x}}
}

// API plays the API of the Wazuh server as far as FlawForge uses it. Version 5 has no answers about configuration checks: no path
// of its specification begins with /sca.
type API struct {
	Release int // 5, or 4 for anything else
	// Before is called with the path of each request. A status other than 0 is the answer.
	Before func(path string) (status int)
	Asked  []string
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.Asked = append(a.Asked, r.URL.Path)
	if a.Before != nil {
		if status := a.Before(r.URL.Path); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	answer := func(data any) { json.NewEncoder(w).Encode(object{"data": data, "error": 0}) }
	list := func(items ...any) {
		answer(object{"affected_items": items, "total_affected_items": len(items), "failed_items": []any{}, "total_failed_items": 0})
	}
	version := "4.14.12"
	if a.Release == 5 {
		version = "5.0.0"
	}
	switch p := r.URL.Path; {
	case p == "/security/user/authenticate":
		if user, _, ok := r.BasicAuth(); !ok || user == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, "token")
	case r.Header.Get("Authorization") != "Bearer token":
		w.WriteHeader(http.StatusUnauthorized)
	case p == "/":
		answer(object{"title": "Wazuh API REST", "api_version": version, "revision": "rc3", "hostname": "wazuh"})
	case p == "/security/users/me/policies":
		answer(object{"rbac_mode": "white", "agent:read": object{"agent:id:*": "allow"}})
	case a.Release != 5 && strings.HasPrefix(p, "/sca/") && strings.Contains(p, "/checks/"):
		list(object{"id": 1, "title": "A check", "description": "d", "rationale": "r", "remediation": "m"})
	case a.Release != 5 && strings.HasPrefix(p, "/sca/"):
		list(object{"policy_id": "p", "name": "P", "score": 50, "pass": 1, "fail": 1, "end_scan": "2026-12-24T00:00:00Z"})
	default:
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(object{"title": "Not Found", "detail": "404: Not Found"})
	}
}
