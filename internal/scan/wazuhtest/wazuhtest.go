// Package wazuhtest plays a Wazuh indexer for tests. It keeps single records, numbers their writes as OpenSearch does,
// and can show a write later than others that came after it.
package wazuhtest

import (
	"cmp"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Record is what Wazuh writes about one package with a CVE on one host.
// within finds how far back a question about the notes of the agents goes.
var within = regexp.MustCompile(`"now-(\d+)m"`)

type Record struct {
	Condition              string // of the scanner; a usual one when it is empty
	Agent, Name, OS        string
	Package, CVE, Severity string
	Version                string // of the package; "1" when it is empty, and left out when it is "-"
	Score                  float64
	Detected               time.Time
	Evaluating             bool
	// It is about the system itself, as Wazuh says for Windows and macOS. On Linux the kind of its package tells.
	System bool
	Type   string
	// Where the record has its agent, when it is not in agent.*: Release5 or Nowhere.
	Place string

	number int64
	shard  int
}

const (
	// Release5 is where the records of Wazuh 5 have their agent, see release5.go. A whole server becomes one with Become5.
	Release5 = "wazuh.agent"
	Nowhere  = "nowhere"
)

// Key is the identity of a record. Writing the same one again replaces it.
func (r *Record) Key() string { return r.Agent + " " + r.Package + " " + r.CVE }

type write struct {
	key    string
	number int64
	record *Record // nil: deleted
}

// Agent is an entry of the list of agents.
type Agent struct {
	ID, Name, OS, Status, Node string
	IP                         string
	Uname                      string    // as Wazuh writes it, with bars between the parts
	Seen                       time.Time // the last sign of life, now when it is not set
}

type object = map[string]any

// Server answers questions as an http.Handler or, without a network, as an http.RoundTripper.
type Server struct {
	mu      sync.Mutex
	index   string
	numbers []int64 // the next one of each shard
	records map[string]*Record
	last    map[string]int64 // number of the last write to a key that is visible
	late    []write
	agents  map[string]Agent
	// The versions of the installed programs by agent and name. Nil for a Wazuh without these lists.
	programs map[string]map[string]string
	hidden   map[string]bool // agents whose list is empty for a while
	part     map[string]int  // agents whose list has only so many programs for a while
	scrolls  map[string][]object
	opened   int
	shown    map[string]*finding

	questions int
	read      map[string]int // the number of the question that last read an agent

	// Before is called before each question with its kind: look, full, hosts, new, page, agents, programs, count, systems, detail or close. It may
	// change the records. A status other than 0 is the answer.
	Before func(kind string) (status int)
	// NotedAgo is how long ago the agents were noted last. A question about a shorter time finds none of them.
	NotedAgo time.Duration
	asked    map[string]int
	// Uncounted is how many records the numbers of the agents leave out, as when they are written during a look.
	Uncounted int
	five      bool            // it is Wazuh 5, see release5.go
	unmapped  map[string]bool // fields of questions that Wazuh 5 does not have
	// Without are fields that its indexes lack, as in a later version.
	Without []string
	Types   map[string]string // of programs that are not packages of the system
	// Fits tells that every program with a finding was installed with SetProgram, as in Wazuh. Most tests do not do that, so
	// without it the lists are said to have them.
	Fits             bool
	MostClauses      int // of a question about programs, when it is not 0
	ProgramsOfNobody int // how many installed programs have no agent
	// ProgramsForbidden refuses the lists of programs to the user.
	ProgramsForbidden bool
	// Absent says how many shards fail, and how many are on no node, for a kind of question.
	Absent func(kind string) (failed, nowhere int)
	// Largest page, whatever the question allows.
	Page int
	// Counted by the test, see Findings.
	Round int
	// Log gets every write and every question, when it is set.
	Log func(format string, args ...any)
}

func New(shards int) *Server {
	s := &Server{agents: map[string]Agent{}, asked: map[string]int{}, read: map[string]int{}, Page: 10000, scrolls: map[string][]object{}}
	s.Recreate("states-1", shards)
	return s
}

// Recreate replaces the index by an empty one, whose numbers begin again.
func (s *Server) Recreate(name string, shards int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.index, s.numbers, s.records, s.last, s.late, s.shown = name, make([]int64, shards), map[string]*Record{}, map[string]int64{}, nil, map[string]*finding{}
	// In a real index every shard begins with 0. Two changes in different shards can then cancel each other out, so that
	// only the next full read sees them. A small index would do that all the time.
	for n := range s.numbers {
		s.numbers[n] = int64(n) * 1000003
	}
}

func (s *Server) number(key string) (int, int64) {
	shard := 0
	for _, c := range key {
		shard = (shard*31 + int(c)) % len(s.numbers)
	}
	n := s.numbers[shard]
	s.numbers[shard]++
	return shard, n
}

// Write adds or replaces a record. A late one is not visible before Refresh.
func (s *Server) Write(r Record, late bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.shard, r.number = s.number(r.Key())
	s.put(write{r.Key(), r.number, &r}, late)
}

func (s *Server) Delete(key string, late bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, n := s.number(key)
	s.put(write{key, n, nil}, late)
}

// Wipe deletes everything of an agent, as Wazuh does before it scans a host anew.
func (s *Server) Wipe(agent string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range slices.Sorted(maps.Keys(s.records)) {
		if s.records[key].Agent == agent {
			_, n := s.number(key)
			s.put(write{key, n, nil}, false)
		}
	}
	s.late = slices.DeleteFunc(s.late, func(w write) bool { return strings.HasPrefix(w.key, agent+" ") })
}

func (s *Server) put(w write, late bool) {
	if s.Log != nil {
		text := "deleted"
		if w.record != nil {
			text = w.record.Name + " " + w.record.Severity
		}
		s.Log("%s #%d %s, late: %v", w.key, w.number, text, late)
	}
	switch n, ok := s.last[w.key]; {
	case late:
		s.late = append(s.late, w)
	case ok && n > w.number:
	default:
		s.last[w.key] = w.number
		s.show(w.record, 1) // first, so that a finding that is only written again stays
		s.show(s.records[w.key], -1)
		if s.records[w.key] = w.record; w.record == nil {
			delete(s.records, w.key)
		}
	}
}

// Asked returns how many questions of each kind there were.
func (s *Server) Asked() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.asked)
}

// Refresh shows every write.
func (s *Server) Refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, w := range s.late {
		s.put(w, false)
	}
	s.late = nil
}

// SetAgent adds an agent to the list or changes it. An empty status removes it.
func (s *Server) SetAgent(a Agent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agents[a.ID] = a; a.Status == "" {
		delete(s.agents, a.ID)
	}
}

// Scrolls is how many scrolls nobody has closed. An indexer keeps their pages in memory for minutes.
func (s *Server) Scrolls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.scrolls)
}

// SetProgram installs a program or changes its version. An empty version removes it. Several versions that are installed side
// by side, as kernels are, have a line each.
func (s *Server) SetProgram(agent, name, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.programs == nil {
		s.programs, s.hidden = map[string]map[string]string{}, map[string]bool{}
	}
	if s.programs[agent] == nil {
		s.programs[agent] = map[string]string{}
	}
	if s.programs[agent][name] = version; version == "" {
		delete(s.programs[agent], name)
	}
}

// HasProgram tells whether a program is installed on a host, also while its list is hidden or cut.
func (s *Server) HasProgram(agent, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.programs[agent][name]
	return ok
}

// CutPrograms has the list of an agent show only its first programs, until it is called again with 0.
func (s *Server) CutPrograms(agent string, first int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.part == nil {
		s.part = map[string]int{}
	}
	s.part[agent] = first
}

// listed are the names in the list of an agent.
func (s *Server) listed(agent string) []string {
	names := slices.Sorted(maps.Keys(s.programs[agent]))
	if n := s.part[agent]; n > 0 && n < len(names) {
		names = names[:n]
	}
	return names
}

// HidePrograms has the list of an agent empty until it is called again.
func (s *Server) HidePrograms(agent string, yes bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hidden[agent] = yes
}

// Findings returns every finding that a question would find now, as "CVE agent@name", with the value that Round had when
// it appeared. A finding that goes and comes back begins again.
func (s *Server) Findings() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for f, x := range s.shown {
		out[f] = x.since
	}
	return out
}

// Sent tells whether the last read of an agent, alone or with all others, had a finding that is still there.
func (s *Server) Sent(f, agent string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.shown[f]
	return x != nil && x.before < max(s.read[agent], s.read["all"])
}

type finding struct {
	records, since int
	before         int // how many questions there were before it appeared
}

// show counts the records of a finding.
func (s *Server) show(r *Record, more int) {
	if r == nil {
		return
	}
	f := r.CVE + " " + r.Agent + "@" + r.Name
	x := s.shown[f]
	if x == nil {
		x = &finding{since: s.Round, before: s.questions}
		s.shown[f] = x
	}
	if x.records += more; x.records == 0 {
		delete(s.shown, f)
	}
}

func (s *Server) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	return w.Result(), nil
}

// filter chooses programs by their agents or names.
type filter struct {
	Terms map[string][]string
	Bool  struct {
		Should []struct {
			Terms    map[string][]string
			Wildcard map[string]struct {
				Value       string
				AnyCapitals bool `json:"case_insensitive"`
			}
		}
	}
}

// names tells whether a program is chosen. A star is any text, a question mark one character.
func (f *filter) names(name string) bool {
	if slices.Contains(f.Terms["package.name"], name) {
		return true
	}
	for _, s := range f.Bool.Should {
		if slices.Contains(s.Terms["package.name"], name) {
			return true
		}
		if pattern := s.Wildcard["package.name"].Value; pattern != "" {
			name := name
			if s.Wildcard["package.name"].AnyCapitals {
				name, pattern = strings.ToLower(name), strings.ToLower(pattern)
			}
			text := strings.NewReplacer(`\\\\`, `\\\\`, `\\\*`, `\*`, `\\\?`, `\?`, `\*`, `.*`, `\?`, `.`).Replace(regexp.QuoteMeta(pattern))
			if regexp.MustCompile(`(?s)^` + text + `$`).MatchString(name) {
				return true
			}
		}
	}
	return false
}

// TooMuch tells whether an indexer refuses a pattern: it writes down every set of places in it where a text can be at the same
// time, and all of them together may have 100,000.
func TooMuch(pattern string) bool {
	type place struct {
		c   rune
		any bool // of any length
	}
	var all []place
	letters := map[rune]bool{-1: true} // and one that stands for all others
	for rest := []rune(pattern); len(rest) > 0; rest = rest[1:] {
		switch c := rest[0]; {
		case c == '*':
			all = append(all, place{any: true})
		case c == '?':
			all = append(all, place{c: '?'})
		case c == '\\' && len(rest) > 1:
			rest = rest[1:]
			fallthrough
		default:
			all, letters[rest[0]] = append(all, place{c: -rest[0]}), true
		}
	}
	mark := func(set []bool, at int) {
		for set[at] = true; at < len(all) && all[at].any; {
			at++
			set[at] = true
		}
	}
	text := func(set []bool) string {
		out := make([]byte, len(set))
		for i, yes := range set {
			if yes {
				out[i] = 1
			}
		}
		return string(out)
	}
	first := make([]bool, len(all)+1)
	mark(first, 0)
	seen, work := map[string]bool{text(first): true}, 0
	for todo := [][]bool{first}; len(todo) > 0; {
		set := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		for _, yes := range set {
			if yes {
				work++
			}
		}
		if work >= 100_000 {
			return true
		}
		for c := range letters {
			next := make([]bool, len(all)+1)
			for i, yes := range set[:len(all)] {
				if yes && all[i].any {
					mark(next, i)
				} else if yes && (all[i].c == '?' || all[i].c == -c) {
					mark(next, i+1)
				}
			}
			if key := text(next); !seen[key] {
				seen[key], todo = true, append(todo, next)
			}
		}
	}
	return false
}

type query struct {
	Size   int
	Aggs   object
	Scroll string `json:"scroll_id"`
	Keep   string `json:"scroll"`
	Query  struct {
		Terms map[string][]string
		Term  map[string]string
		Range map[string]struct{ GT, LTE int64 }
		Bool  struct {
			Filter  []filter
			MustNot object `json:"must_not"`
			Should  any
		}
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	foreign, status, none := s.question(r)
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	if none {
		nothing(w)
		return
	}
	var q query
	if r.Method == http.MethodPost {
		data, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.URL.Path, "/wazuh-monitoring") {
			if m := within.FindSubmatch(data); m != nil && s.NotedAgo > 0 {
				if n, _ := strconv.Atoi(string(m[1])); time.Duration(n)*time.Minute < s.NotedAgo {
					nothing(w)
					return
				}
			}
			data = nil
		}
		if len(data) > 0 && json.Unmarshal(data, &q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	for name, values := range r.URL.Query() {
		_, err := time.ParseDuration(values[0])
		if !(name == "fields" || name == "scroll" && err == nil || name == "preference" && values[0] == "_primary") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	_, numbered := q.Query.Range["_seq_no"]
	kind := "full"
	switch {
	case q.Aggs["versions"] != nil && q.Query.Bool.Should != nil:
		kind = "dated"
	case q.Aggs["versions"] != nil:
		kind = "fit"
	case q.Aggs["system"] != nil:
		kind = "systems"
	case r.Method == http.MethodDelete:
		kind = "close"
	case strings.HasPrefix(r.URL.Path, "/wazuh-monitoring"):
		kind = "agents"
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages") && q.Query.Bool.MustNot != nil:
		kind = "programs of nobody"
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages") && q.Aggs["reported"] != nil:
		kind = "reported"
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages") && q.Query.Terms["package.name"] != nil:
		kind = "core"
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages") && q.Aggs != nil && q.Query.Terms == nil:
		kind = "count"
	case strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages"):
		kind = "programs"
	case r.URL.Path == "/_search/scroll":
		kind = "page"
		if d, err := time.ParseDuration(q.Keep); err != nil || d <= 0 { // the indexer takes nothing but a time here
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	case strings.HasSuffix(r.URL.Path, "/_field_caps"):
		kind = "fields"
	case q.Query.Bool.MustNot != nil:
		kind = "nobody"
	case q.Aggs != nil:
		kind = "look"
	case numbered:
		kind = "new"
	case q.Query.Terms != nil:
		kind = "hosts"
	case q.Query.Term["agent.id"] != "":
		kind = "host"
	case q.Query.Term != nil:
		kind = "detail"
	}
	if s.Before != nil {
		if status := s.Before(kind); status != 0 {
			w.WriteHeader(status)
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked[kind]++
	s.questions++
	switch kind {
	case "full":
		s.read["all"] = s.questions
	case "hosts":
		for _, id := range q.Query.Terms["agent.id"] {
			s.read[id] = s.questions
		}
	}
	if s.Log != nil {
		s.Log("asked: %s %v %v", kind, q.Query.Range["_seq_no"], q.Query.Terms["agent.id"])
	}
	failed, nowhere := 0, 0
	if s.Absent != nil {
		failed, nowhere = s.Absent(kind)
	}
	answer := object{"timed_out": false, "_shards": object{"total": len(s.numbers), "successful": len(s.numbers) - failed - nowhere, "skipped": 0, "failed": failed}}
	reply := func(hits []object, total int) {
		if hits == nil {
			hits = []object{}
		}
		answer["hits"] = object{"total": object{"value": total, "relation": "eq"}, "hits": hits}
	}
	page := func(id string, hits []object, total int) {
		n := min(len(hits), cmp.Or(q.Size, s.Page), s.Page)
		s.scrolls[id] = hits[n:]
		answer["_scroll_id"] = id
		reply(hits[:n], total)
	}
	switch kind {
	case "close":
		var ids struct {
			All []string `json:"scroll_id"`
		}
		if json.NewDecoder(r.Body).Decode(&ids) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, id := range ids.All {
			delete(s.scrolls, id)
		}
	case "fields":
		answer["fields"] = s.fields(r)
	case "fit", "dated": // for the second one all programs: who asks looks at the names again
		var of struct {
			Versions struct {
				Composite struct {
					Size  int
					After struct{ Agent, Name, Version string }
				}
			}
		}
		text, _ := json.Marshal(q.Aggs)
		_ = json.Unmarshal(text, &of)
		all := map[[3]string]bool{}
		if strings.HasPrefix(r.URL.Path, "/wazuh-states-inventory-packages") {
			if s.ProgramsForbidden {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			for id, list := range s.programs {
				for _, name := range s.listed(id) {
					for version := range strings.SplitSeq(list[name], "\n") {
						all[[3]string{id, name, version}] = true
					}
				}
			}
		} else {
			for _, x := range s.records {
				if x.Place == "" && !x.System && x.Version != "-" {
					all[[3]string{x.Agent, x.Package, cmp.Or(x.Version, "1")}] = true
				}
			}
		}
		c := of.Versions.Composite
		after, buckets := [3]string{c.After.Agent, c.After.Name, c.After.Version}, []object{}
		page := object{}
		for _, k := range slices.SortedFunc(maps.Keys(all), func(a, b [3]string) int { return slices.Compare(a[:], b[:]) }) {
			if slices.Compare(k[:], after[:]) > 0 && len(buckets) < c.Size {
				key := object{"agent": k[0], "name": k[1], "version": k[2]}
				buckets, page["after_key"] = append(buckets, object{"key": key, "doc_count": 1}), key
			}
		}
		page["buckets"] = buckets
		answer["aggregations"] = object{"versions": page}
		reply(nil, 0)
	case "programs of nobody":
		var hits []object
		nobody, ours, source := s.ProgramsOfNobody, len(s.programs), object{}
		if foreign {
			nobody, ours, source = nobody+ours, 0, s.agentIn("001", "")
		}
		if nobody > 0 {
			hits = []object{{"_index": "packages-1", "_id": "1", "_source": source}}
		}
		answer["aggregations"] = object{"all": object{"ours": object{"doc_count": ours}}}
		reply(hits, nobody)
	case "nobody":
		var hits []object
		for _, key := range slices.Sorted(maps.Keys(s.records)) {
			if x := s.records[key]; x.Place != "" || foreign {
				source := s.agentIn(x.Agent, x.Place)
				source["vulnerability"] = object{"id": x.CVE}
				hits = append(hits, object{"_index": s.index, "_id": key, "_source": source})
			}
		}
		answer["aggregations"] = object{"all": object{"ours": object{"doc_count": len(s.records) - len(hits)}}}
		reply(hits[:min(1, len(hits))], len(hits))
	case "systems":
		both := strings.Contains(r.URL.Path, ",wazuh-states-inventory-packages")
		if both && s.ProgramsForbidden {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		own, lists := map[string]bool{}, []object{}
		for _, x := range s.records {
			if x.Place == "" && (x.System || slices.Contains([]string{"deb", "rpm", "apk", "pacman"}, x.Type)) {
				own[x.Agent] = true
			}
		}
		if foreign {
			clear(own)
		}
		of := []object{}
		for _, id := range slices.Sorted(maps.Keys(own)) {
			of = append(of, object{"key": id, "doc_count": 1})
		}
		for _, id := range slices.Sorted(maps.Keys(s.programs)) {
			if len(s.programs[id]) > 0 && !s.hidden[id] && !foreign {
				lists = append(lists, object{"key": id, "doc_count": 1, "name": object{"buckets": []object{{"key": cmp.Or(s.agents[id].Name, "h"+id)}}}})
			}
		}
		answers := object{"system": object{"agents": object{"buckets": of}}}
		if both {
			answers["programs"] = object{"agents": object{"buckets": lists}}
		}
		answer["aggregations"] = answers
		reply(nil, 0)
	case "agents":
		var hits []object
		for _, id := range slices.Sorted(maps.Keys(s.agents)) {
			a := s.agents[id]
			if s.five {
				hits = append(hits, object{"_source": agent5(a)})
				continue
			}
			hits = append(hits, object{"_source": object{"id": id, "name": a.Name, "status": a.Status, "lastKeepAlive": cmp.Or(a.Seen, time.Now()).UTC().Format(time.RFC3339), "group": []string{"default"}, "ip": a.IP, "os": object{"name": a.OS, "uname": a.Uname}}})
		}
		reply(hits, len(hits))
	case "core":
		buckets := []object{}
		for _, agent := range slices.Sorted(maps.Keys(s.programs)) {
			n := 0
			for _, name := range s.listed(agent) {
				if slices.Contains(q.Query.Terms["package.name"], name) {
					n++
				}
			}
			if n > 0 && !s.hidden[agent] && !foreign {
				buckets = append(buckets, object{"key": agent, "doc_count": n, "names": object{"value": n}})
			}
		}
		answer["aggregations"] = object{"agents": object{"sum_other_doc_count": 0, "buckets": buckets}}
		reply(nil, 0)
	case "reported":
		var asked struct {
			Reported struct {
				Filters struct {
					Filters map[string]struct {
						Bool struct {
							Filter []struct {
								Term  map[string]string
								Terms map[string][]string
							}
						}
					}
				}
			}
		}
		text, _ := json.Marshal(q.Aggs)
		if json.Unmarshal(text, &asked) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		buckets := object{}
		for key, f := range asked.Reported.Filters.Filters {
			agent, names, n := f.Bool.Filter[0].Term["agent.id"], f.Bool.Filter[1].Terms["package.name"], 0
			for _, name := range s.listed(agent) {
				if slices.Contains(names, name) && !s.hidden[agent] && !foreign {
					n++
				}
			}
			if !s.Fits && !foreign {
				n = len(names)
			}
			buckets[key] = object{"doc_count": n, "names": object{"value": n}}
		}
		answer["aggregations"] = object{"reported": object{"buckets": buckets}}
		reply(nil, 0)
	case "programs", "count":
		for _, f := range q.Query.Bool.Filter {
			if len(f.Bool.Should) > s.MostClauses && s.MostClauses > 0 { // as an indexer refuses it
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"error":{"type":"search_phase_execution_exception","caused_by":{"type":"too_many_clauses","reason":"maxClauseCount is set to 1024"}},"status":400}`)
				return
			}
			for _, one := range f.Bool.Should {
				if TooMuch(one.Wildcard["package.name"].Value) {
					w.WriteHeader(http.StatusBadRequest)
					io.WriteString(w, `{"error":{"type":"search_phase_execution_exception","reason":"all shards failed","root_cause":[{"type":"query_shard_exception","reason":"failed to create query: Determinizing automaton would require more than 10000 effort."}]},"status":400}`)
					return
				}
			}
		}
		count, buckets := 0, []object{}
		var hits []object
		for _, agent := range slices.Sorted(maps.Keys(s.programs)) {
			if s.hidden[agent] {
				continue
			}
			names := s.listed(agent)
			installed := 0
			for _, name := range names {
				installed += len(strings.Split(s.programs[agent][name], "\n"))
			}
			count += installed
			if foreign {
				continue
			}
			if q.Aggs != nil && len(names) > 0 && (q.Query.Terms == nil || slices.Contains(q.Query.Terms["agent.id"], agent)) {
				buckets = append(buckets, object{"key": agent, "doc_count": installed, "kinds": object{"doc_count": installed}, "agent": object{"doc_count": 1}})
			}
			for _, name := range names {
				if f := q.Query.Bool.Filter; len(f) == 2 && slices.Contains(f[0].Terms["agent.id"], agent) && f[1].names(name) {
					for version := range strings.SplitSeq(s.programs[agent][name], "\n") {
						hits = append(hits, object{"fields": object{"agent.id": []string{agent}, "package.name": []string{name}, "package.version": []string{version}, "package.type": []string{cmp.Or(s.Types[name], "deb")}}})
					}
				}
			}
		}
		if q.Aggs != nil {
			nobody := s.ProgramsOfNobody
			if foreign {
				nobody += count
			}
			answer["aggregations"] = object{"all": object{"doc_count": count + s.ProgramsOfNobody, "nobody": object{"doc_count": nobody}}, "nobody": object{"doc_count": nobody}, "agents": object{"sum_other_doc_count": 0, "buckets": buckets}}
			reply(nil, 0)
		} else {
			s.opened++
			page(strconv.Itoa(s.opened), hits, len(hits))
		}
	case "look":
		answer["aggregations"] = object{"agents": s.count(foreign)}
		some := []object{{"_index": s.index}}
		reply(some[:min(1, len(s.records))], len(s.records)+s.Uncounted)
	case "page":
		page(q.Scroll, s.scrolls[q.Scroll], 0)
	default:
		var hits []object
		// In the order of the writes, like a freshly merged index.
		for _, r := range slices.SortedFunc(maps.Values(s.records), func(a, b *Record) int { return cmp.Or(cmp.Compare(a.shard, b.shard), cmp.Compare(a.number, b.number)) }) {
			span := q.Query.Range["_seq_no"]
			switch {
			case kind == "new" && (r.number <= span.GT || r.number > span.LTE):
			case kind == "hosts" && (foreign || r.Place != "" || !slices.Contains(q.Query.Terms["agent.id"], r.Agent)):
			case kind == "host" && (foreign || r.Place != "" || r.Agent != q.Query.Term["agent.id"]):
			case kind == "detail" && r.CVE != q.Query.Term["vulnerability.id"]:
			case kind == "detail":
				source := object{"agent": object{"id": r.Agent, "name": r.Name}, "package": object{"name": r.Package, "version": "1"}, "vulnerability": object{"id": r.CVE, "severity": r.Severity}}
				if s.five {
					source = r.source5()
				}
				if r.Place != "" || foreign {
					delete(source, "agent")
					delete(source, "wazuh")
				}
				hits = append(hits, object{"_source": source})
			default:
				hits = append(hits, s.columns(r, foreign))
			}
		}
		if kind == "new" || kind == "detail" {
			reply(hits, len(hits))
		} else {
			s.opened++
			page(strconv.Itoa(s.opened), hits, len(hits))
		}
	}
	json.NewEncoder(w).Encode(answer)
}

// agentIn is the part of a record that names its agent.
func (s *Server) agentIn(id, place string) object {
	agent := object{"agent": object{"id": id}}
	switch {
	case place == Release5 || place == "" && s.five:
		return object{"wazuh": agent}
	case place == Release4 || place == "":
		return agent
	}
	return object{}
}

func (s *Server) columns(r *Record, foreign bool) object {
	fields := object{"agent.id": []string{r.Agent}, "agent.name": []string{r.Name}, "host.os.full": []string{r.OS}, "package.name": []string{r.Package},
		"vulnerability.id": []string{r.CVE}, "vulnerability.severity": []string{r.Severity}, "vulnerability.score.base": []float64{float64(float32(r.Score))},
		"vulnerability.detected_at": []string{r.Detected.UTC().Format(time.RFC3339)}, "vulnerability.scanner.condition": []string{cmp.Or(r.Condition, "Package less than 9")},
		"vulnerability.under_evaluation": []bool{r.Evaluating}, "_seq_no": []int64{r.number}}
	if r.Version != "-" {
		fields["package.version"] = []string{cmp.Or(r.Version, "1")}
	}
	if r.System {
		fields["vulnerability.category"] = []string{"OS"}
	}
	if r.Place != "" || foreign {
		delete(fields, "agent.id")
		delete(fields, "agent.name")
	}
	if s.five {
		fields = r.columns5(fields)
	}
	return object{"fields": fields}
}

func (s *Server) count(foreign bool) object {
	type mark struct{ n, max, sum int64 }
	marks := map[string]*mark{}
	for _, r := range s.records {
		if r.Place != "" || foreign {
			continue // the field is not there, so nothing counts them
		}
		m := marks[r.Agent]
		if m == nil {
			m = &mark{}
			marks[r.Agent] = m
		}
		m.n, m.max, m.sum = m.n+1, max(m.max, r.number), m.sum+r.number
	}
	buckets := []object{}
	for id, m := range marks {
		buckets = append(buckets, object{"key": id, "doc_count": m.n, "max": object{"value": float64(m.max)}, "sum": object{"value": float64(m.sum)}})
	}
	return object{"doc_count_error_upper_bound": 0, "sum_other_doc_count": 0, "buckets": buckets}
}
