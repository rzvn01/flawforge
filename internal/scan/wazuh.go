package scan

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Tools are what tests replace: the way to the server and the clock. What is missing is filled with the real thing.
type Tools struct {
	Client *http.Client
	Now    func() time.Time
	Sleep  func(context.Context, time.Duration) error
}

func (t Tools) complete(caFile string) (Tools, error) {
	if t.Client == nil {
		client, err := NewClient(caFile)
		if err != nil {
			return t, err
		}
		t.Client = client
	}
	t.Client = strict(t.Client)
	if t.Now == nil {
		t.Now = time.Now
	}
	if t.Sleep == nil {
		t.Sleep = sleep
	}
	return t, nil
}

// WazuhConfig says how to read the Wazuh indexer. The user needs to read the two indices and, if possible, that of the
// installed programs, and nothing else.
type WazuhConfig struct {
	URL, User, Password string
	CAFile              string        // more trusted certificates, optional
	Index               string        // default wazuh-states-vulnerabilities-*
	AgentIndex          string        // default wazuh-monitoring-*
	NoAgents            bool          // do not read the status of the agents
	AgentWindow         time.Duration // how old their status may be; default 90 minutes, at least 20
	Groups              *Groups       // optional
	Pace                Pace
	// The key of a further server, see triage.Part. It stands before every agent ID that leaves this package, and never in a
	// question. Empty for the first server.
	Server string
	// Turn asks whether everything may be read now, because that takes much memory. The read has to use the context. Done ends
	// it. Nil: always.
	Turn func(context.Context) (reading context.Context, done func(), ok bool)
}

// ErrTurn means that everything has to be read, and that another server is being read at the moment.
var ErrTurn = errors.New("another Wazuh server is being read completely")

// own is the ID of an agent among those of all servers, and bare the one that this server knows.
func (c *WazuhConfig) own(id string) string { return triage.OnServer(c.Server, id) }

func bare(ids ...string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = triage.OwnID(id)
	}
	return out
}

// Pace says how often the rounds of Wazuh.Round read something again. What is missing gets a default, except Confirm.
type Pace struct {
	Full    time.Duration // from one full read to the next, default a day
	Confirm time.Duration // how long a finding must be gone before it counts as fixed
	Rest    time.Duration // from one read of a host to the next, default 6 hours
	Quiet   time.Duration // how long a host must stay as it is before it is read, default 5 minutes
	Work    time.Duration // how long one round may take, default 10 minutes
}

// Memory keeps when the lists of programs were there last, for the time after a restart and for the other replicas.
type Memory interface {
	Listed(ctx context.Context) (time.Time, error)
	SetListed(ctx context.Context, at time.Time) error
	// Sizes is how many programs each agent had.
	Sizes(ctx context.Context) (map[string]ListSize, error)
	SetSizes(ctx context.Context, sizes map[string]ListSize) error
	// SetUnread says why the lists that were there before cannot be read, or nil when they can.
	SetUnread(ctx context.Context, why error) error
}

// Wazuh reads findings from the Wazuh indexer.
type Wazuh struct {
	WazuhConfig
	Tools
	Memory     Memory // or nil
	origin     string
	tried      time.Time // when Round last began a full read
	listed     time.Time // when the lists of programs were there last
	lists      map[string]ListSize
	families   map[string]string // the release of the system of each agent, as in triage.OSFamily
	known      *triage.Inventory // as it was before the read that goes on; nil between two reads
	counted    time.Time         // when the lists of all agents were counted last
	fewer      int               // agents with findings, when an index was refused because there are far fewer than before
	fewerSince time.Time
	unlisted   time.Time // when it was last logged that the list of agents cannot be read; zero while it can
	unable     sync.Once // for the log
	asked      time.Time // when Round last asked about the systems
	alone      bool      // the lists of programs cannot be read
	fitted     time.Time // when it was last tried to compare them with what is reported
	versioned  time.Time // when it was last asked which versions have findings
	dated      time.Time // when it was last asked for the programs with a known end of support
	form       *form     // of the release that is read, see release.go; only for the loop that reads
	recognised bool
	read5      time.Time            // when something was last read from it as Wazuh 5
	shown      atomic.Pointer[form] // the same for everybody else
}

var (
	indexName = regexp.MustCompile(`^[\w.*,-]+$`)
	cveID     = regexp.MustCompile(`^[\w.:-]{1,64}$`)
)

const (
	wazuhIndex = "wazuh-states-vulnerabilities-*"
	// Wazuh leaves a copy with this name when an upgrade changes the form of its records.
	withoutBackup = ",-*-backup"
)

func NewWazuh(c WazuhConfig, t Tools) (*Wazuh, error) {
	origin, err := secureOrigin(c.URL)
	if err != nil || c.User == "" || c.Password == "" {
		return nil, errors.New("missing secure indexer configuration")
	}
	if c.Index == "" || c.Index == wazuhIndex {
		c.Index = wazuhIndex + withoutBackup
	}
	if c.AgentIndex == "" {
		c.AgentIndex = agentsOf4
	}
	for _, index := range []string{c.Index, c.AgentIndex} {
		if !indexName.MatchString(index) {
			return nil, fmt.Errorf("invalid index name %q", index)
		}
	}
	if c.AgentWindow == 0 {
		c.AgentWindow = 90 * time.Minute
	}
	c.AgentWindow = max(c.AgentWindow, 20*time.Minute)
	if c.Groups == nil {
		c.Groups = NewGroups(nil, nil)
	}
	c.Pace.Full, c.Pace.Rest = cmp.Or(c.Pace.Full, 24*time.Hour), cmp.Or(c.Pace.Rest, 6*time.Hour)
	c.Pace.Quiet, c.Pace.Work = cmp.Or(c.Pace.Quiet, 5*time.Minute), cmp.Or(c.Pace.Work, 10*time.Minute)
	if t, err = t.complete(c.CAFile); err != nil {
		return nil, err
	}
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	t.Client = acceptCommonName(t.Client, u.Hostname())
	w := &Wazuh{WazuhConfig: c, Tools: t, origin: origin}
	w.turnTo(4)
	return w, nil
}

func secureOrigin(text string) (string, error) {
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("the address must start with https:// and hold no password")
	}
	return "https://" + u.Host, nil
}

// texts reads one text or a list of them.
type texts []string

func (t *texts) UnmarshalJSON(data []byte) error {
	var one *string
	if json.Unmarshal(data, &one) == nil {
		if *t = nil; one != nil {
			*t = texts{*one}
		}
		return nil
	}
	return json.Unmarshal(data, (*[]string)(t))
}

type wazuhRecord struct {
	Agent struct{ ID, Name string }
	Wazuh struct{ Agent struct{ ID, Name string } } // the same in Wazuh 5
	Host  struct {
		OS struct{ Name, Full string }
	}
	Package       struct{ Name, Version, Path string }
	Vulnerability struct {
		ID, Severity, Description, Category string
		Reference                           texts
		DetectedAt                          string `json:"detected_at"`
		PublishedAt                         string `json:"published_at"`
		UnderEvaluation                     bool   `json:"under_evaluation"`
		Score                               struct {
			Base    *float64
			Version string
		}
		Scanner struct{ Source, Reference, Condition string }
	}
}

// wazuhRow is a finding as the indexer keeps it for sorting and counting. Reading these columns costs it less than half
// of opening the whole record, which holds the long texts too. Every value comes in a list.
type wazuhRow struct {
	AgentID    []string  `json:"agent.id"`
	AgentName  []string  `json:"agent.name"`
	NewID      []string  `json:"wazuh.agent.id"` // in Wazuh 5
	NewName    []string  `json:"wazuh.agent.name"`
	OSFull     []string  `json:"host.os.full"`
	OSName     []string  `json:"host.os.name"`
	Package    []string  `json:"package.name"`
	Version    []string  `json:"package.version"`
	CVE        []string  `json:"vulnerability.id"`
	Severity   []string  `json:"vulnerability.severity"`
	Score      []float64 `json:"vulnerability.score.base"`
	DetectedAt []string  `json:"vulnerability.detected_at"`
	Condition  []string  `json:"vulnerability.scanner.condition"`
	Evaluating []bool    `json:"vulnerability.under_evaluation"`
	Category   []string  `json:"vulnerability.category"`
	Number     []int64   `json:"_seq_no"` // of its last write
}

var wazuhColumns = []string{"agent.id", "agent.name", "host.os.full", "host.os.name", "package.name", "package.version", "vulnerability.id", "vulnerability.severity",
	"vulnerability.score.base", "vulnerability.detected_at", "vulnerability.scanner.condition", "vulnerability.under_evaluation", "vulnerability.category", "_seq_no"}

func first[T any](list []T) (v T) {
	if len(list) > 0 {
		v = list[0]
	}
	return
}

type wazuhAgent struct {
	ID, Name, Status, IP, Version string
	Group                         texts
	LastKeepAlive                 string

	OS struct{ Name, Version, Uname string }
}

// shards are the parts of the indexes that were asked. One that is on no node at the moment is only in the total: it
// neither failed nor answered, and the rest answers with status 200 as if nothing was missing.
type shards struct{ Total, Successful, Failed *int }

// missing tells whether an answer says that it is without some of them. For a scroll, only its first page tells.
func (s *shards) missing() bool {
	return s.Failed != nil && *s.Failed > 0 || s.Total != nil && s.Successful != nil && *s.Successful < *s.Total
}

type page[T any] struct {
	ScrollID string `json:"_scroll_id"`
	TimedOut *bool  `json:"timed_out"`
	Shards   shards `json:"_shards"`
	Hits     struct {
		Total struct {
			Value    int
			Relation string
		}
		Hits []struct {
			Source T `json:"_source"`
			Fields T `json:"fields"`
		}
	}
}

// complete tells whether every part of the index has answered.
func (p *page[T]) complete() bool {
	return p.TimedOut != nil && !*p.TimedOut && p.Shards.Failed != nil && !p.Shards.missing() && p.Hits.Hits != nil
}

func (w *Wazuh) send(ctx context.Context, method, path string, body, into any, timeout time.Duration) error {
	return w.sendUpTo(ctx, mostPage, method, path, body, into, timeout)
}

func (w *Wazuh) sendUpTo(ctx context.Context, most int64, method, path string, body, into any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, w.origin+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.SetBasicAuth(w.User, w.Password)
	req.Header.Set("Content-Type", "application/json")
	res, err := w.Client.Do(req)
	if err != nil {
		return slow(ctx, err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable:
		return fmt.Errorf("%w: %w", &StatusError{res.StatusCode}, ErrBusy)
	case res.StatusCode == http.StatusForbidden || res.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%w%w", &StatusError{res.StatusCode}, errNoIndex)
	case res.StatusCode/100 != 2:
		return &StatusError{res.StatusCode}
	}
	in := &io.LimitedReader{R: res.Body, N: most}
	err = json.NewDecoder(in).Decode(into)
	io.Copy(io.Discard, in) // so that the connection can be used again
	if in.N == 0 {
		return errTooLarge
	}
	return slow(ctx, err)
}

// What one answer can have, in bytes. Usual ones have some megabytes.
const (
	mostPage   = 256 << 20 // of the indexer
	mostDetail = 32 << 20  // about one CVE; several can be asked for at once
	mostAnswer = 8 << 20   // of the Wazuh API, with 500 rows
)

var errTooLarge = errors.New("the answer is larger than FlawForge reads")

// slow marks the error of a question that took too long.
func slow(ctx context.Context, err error) error {
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", err, ErrBusy)
	}
	return err
}

// StatusError is an answer of the indexer that is none.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("indexer HTTP %d", e.Code) }

// errNoIndex means that an index does not exist, or not for our user.
var errNoIndex = errors.New("")

type object = map[string]any

// An indexer that never stops sending pages must not keep the loop of its server busy for ever. A complete read of some
// million records takes an hour or two.
const scrollTime = 12 * time.Hour

var errScroll = errors.New("the indexer did not come to an end of its records in twelve hours")

// mostListed is how many agents the list can have.
const mostListed = 100_000

// scroll reads a search page by page. Only the first request takes options. The indexer keeps the search open until it is
// told that the reading is over.
func scroll[T any](ctx context.Context, w *Wazuh, index, keep, options string, query object, each func(*page[T]) (more bool, err error)) error {
	ctx, cancel := context.WithTimeoutCause(ctx, scrollTime, errScroll)
	defer cancel()
	var id string
	defer func() {
		if id == "" {
			return
		}
		patience := time.Minute
		if ctx.Err() != nil {
			patience = 5 * time.Second // the server is stopping
		}
		w.send(context.WithoutCancel(ctx), http.MethodDelete, "/_search/scroll", object{"scroll_id": []string{id}}, &struct{}{}, patience)
	}()
	path, body := "/"+index+"/_search?scroll="+keep+options, query
	for {
		var p page[T]
		if err := w.send(ctx, http.MethodPost, path, body, &p, time.Minute); err != nil {
			if errors.Is(context.Cause(ctx), errScroll) {
				return errScroll
			}
			return err
		}
		if p.ScrollID != "" {
			id = p.ScrollID
		}
		more, err := each(&p)
		if err != nil || !more {
			return err
		}
		if id == "" {
			return errors.New("incomplete scroll")
		}
		path, body = "/_search/scroll", object{"scroll": keep, "scroll_id": id}
	}
}

// agents returns every agent with its status, from the notes that the Wazuh dashboard takes of them. The order is that
// of the answer. It returns nil when they are not available, which is no reason to give up the findings.
func (w *Wazuh) agents(ctx context.Context) []*wazuhAgent {
	list, err := w.agentsWithin(ctx, w.AgentWindow)
	w.noteStatus(ctx, err)
	return list
}

// noteStatus logs that the list of agents cannot be read, once a day, and when it can be read again.
func (w *Wazuh) noteStatus(ctx context.Context, err error) {
	switch {
	case ctx.Err() != nil: // somebody stopped it
	case err == nil && !w.unlisted.IsZero():
		w.unlisted = time.Time{}
		slog.Info("The status of the agents can be read again", "index", w.form.agents)
	case err != nil && (w.unlisted.IsZero() || w.Now().Sub(w.unlisted) >= 24*time.Hour):
		w.unlisted = w.Now()
		slog.Warn("The status of the agents could not be read. It stays as it was read last until it can.", "index", w.form.agents, "detail", err.Error())
	}
}

// agentsWithin lists the agents that were noted within the last while. Without an error there is at least one, or nobody
// wants to know.
func (w *Wazuh) agentsWithin(ctx context.Context, window time.Duration) (list []*wazuhAgent, err error) {
	if w.NoAgents {
		return nil, nil
	}
	known, scrolls, pages := map[string]bool{}, false, 0
	err = scroll(ctx, w, w.form.agents, "1m", "", w.agentQuery(window), func(p *page[listedAgent]) (bool, error) {
		// With a part of the answer, the agents on the missing shards would look removed.
		if p.TimedOut != nil && *p.TimedOut || p.Shards.missing() {
			return false, errors.New("partial index result")
		}
		had := len(list)
		for i := range p.Hits.Hits {
			// The newest note of an agent comes first.
			a := &p.Hits.Hits[i].Source.wazuhAgent
			if a.ID == "" {
				return false, errNobody // left out, its agent would look removed
			}
			if a.Name != "" && !known[a.ID] {
				known[a.ID] = true
				a.ID = w.own(a.ID)
				list = append(list, a)
			}
		}
		if len(list) > mostListed {
			return false, errors.New("the list of agents is too long")
		}
		// Each agent is noted every few minutes. After many pages without a new one, there is none.
		if pages++; len(list) > had {
			pages = 0
		} else if pages >= 1000 {
			return false, nil
		}
		scrolls = scrolls || p.ScrollID != ""
		return len(p.Hits.Hits) > 0 && scrolls, nil
	})
	if err == nil && len(list) == 0 {
		err = fmt.Errorf("no agent was noted there in the last %d minutes", int(window.Minutes()))
	}
	if err != nil {
		return nil, err
	}
	return list, nil
}

func (a *wazuhAgent) status() *triage.Agent {
	out := &triage.Agent{Status: triage.AgentStatus(a.Status), LastSeen: a.LastKeepAlive, Groups: []string{}, IP: a.IP, Version: a.Version, Kernel: triage.UnameOf(visible(a.OS.Uname))}
	if out.Status == "" {
		out.Status = "unknown"
	}
	// The year 9999 stands for the server.
	if strings.HasPrefix(out.LastSeen, "9999") {
		out.LastSeen = ""
	}
	for _, g := range a.Group {
		if g != "" {
			out.Groups = append(out.Groups, g)
		}
	}
	return out
}

func (w *Wazuh) host(id, name, os string, agent *triage.Agent) *triage.Host {
	own := ""
	if agent != nil {
		// Every agent without a group of its own is in "default".
		if i := slices.IndexFunc(agent.Groups, func(g string) bool { return g != "default" }); i >= 0 {
			own = agent.Groups[i]
		}
	}
	return &triage.Host{ID: HostID(id, name), Name: name, OS: os, Group: w.Groups.Of(name, os, own), Agent: agent}
}

// reader builds an inventory from the records of one read.
type reader struct {
	*Wazuh
	b      *triage.Builder
	list   []*wazuhAgent // nil when it is not known
	agents map[string]*wazuhAgent
	names  map[string]bool   // of the agents in the list, in small letters
	known  *triage.Inventory // whose hosts keep their agent while the list is not known; may be nil
	hosts  map[hostKey]*triage.Host
	// The agents of the Wazuh server itself that had a host. They keep one, also under another name.
	server map[string]bool
	marks  map[string]*triage.Mark // of the records that were read, by agent ID
	rows   int
	asked  time.Time // for the last page
	none   bool      // there may be no records at all
}

type hostKey struct{ id, name, os string }

func (w *Wazuh) reader(list []*wazuhAgent, known *triage.Inventory) *reader {
	r := &reader{Wazuh: w, b: triage.NewBuilder(), list: list, known: known, agents: make(map[string]*wazuhAgent, len(list)), names: make(map[string]bool, len(list)), hosts: map[hostKey]*triage.Host{}, marks: map[string]*triage.Mark{}}
	r.b.After(known)
	if known != nil {
		r.server = map[string]bool{}
		for n := range known.Hosts {
			if id := triage.AgentID(known.Hosts[n].ID); triage.IsManager(id) {
				r.server[id] = true
			}
		}
	}
	for _, a := range list {
		r.agents[a.ID], r.names[strings.ToLower(a.Name)] = a, true
	}
	return r
}

// describe makes a host with what is known about its agent.
func (r *reader) describe(id, name, os string) *triage.Host {
	var agent *triage.Agent
	if a := r.agents[id]; a != nil && a.Name == name {
		agent = a.status()
	} else if r.list != nil {
		// Wazuh has findings of an agent it does not know, or that has another name now: the host is gone.
		if agent = r.unlisted(id, name); agent == nil {
			agent = &triage.Agent{Status: "removed", Groups: []string{}}
		}
	} else if r.known != nil {
		if n := r.known.Host(HostID(id, name)); n >= 0 {
			agent = r.known.Hosts[n].Agent
		}
	}
	return r.host(id, name, os, agent)
}

// missingFor is how long an agent has to be missing in the list before it counts as removed. The list can be incomplete,
// for example when one of two clusters does not write to it, and nobody would see it from the list.
const missingFor = 48 * time.Hour

// unlisted returns what is known about an agent that the list does not have, or nil when it is really gone. The same ID
// with another name is another host.
func (r *reader) unlisted(id, name string) *triage.Agent {
	// A server has each name once. When another agent has it, this machine was enrolled again, and the earlier one is gone.
	if r.known == nil || r.agents[id] != nil || r.names[strings.ToLower(name)] {
		return nil
	}
	n := r.known.Host(HostID(id, name))
	if n < 0 || r.known.Hosts[n].Agent == nil || r.known.Hosts[n].Agent.Status == "removed" {
		return nil
	}
	agent, now := *r.known.Hosts[n].Agent, r.Now()
	since, err := time.Parse(time.RFC3339, agent.Unlisted)
	if err != nil || since.After(now) {
		agent.Unlisted = now.UTC().Format(time.RFC3339)
	} else if now.Sub(since) >= missingFor {
		return nil
	}
	return &agent
}

// visible replaces control characters. A name with a line break would add lines to messages and lists, and the database
// refuses some of the others.
func visible(text string) string {
	if !strings.ContainsFunc(text, unicode.IsControl) {
		return text
	}
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, text))
}

// unreadable stands for a control character in the name of a program. A space would do, but then nobody could ask Wazuh
// for that name again.
const unreadable = '\uFFFD'

func visibleName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return unreadable
		}
		return r
	}, name)
}

func (r *reader) add(row *wazuhRow) error {
	if r.form.release == 5 && first(row.NewID) != "" {
		if err := row.as4(); err != nil {
			return err
		}
	}
	id, name, cve := first(row.AgentID), first(row.AgentName), visible(first(row.CVE))
	if id == "" {
		return errNobody
	}
	id = r.own(id)
	if name == "" || cve == "" {
		return errors.New("missing agent or CVE")
	}
	k := hostKey{id, name, visible(cmp.Or(first(row.OSFull), first(row.OSName), "Unknown"))}
	h := r.hosts[k]
	if h == nil {
		h = r.describe(k.id, k.name, k.os)
		r.hosts[k] = h
	}
	m := r.marks[id]
	if m == nil {
		m = &triage.Mark{}
		r.marks[id] = m
	}
	n := first(row.Number)
	m.N, m.Max, m.Sum = m.N+1, max(m.Max, n), m.Sum+n
	r.rows++

	var score *float64
	if len(row.Score) > 0 {
		score = &row.Score[0]
	}
	return r.b.Add(h, &Record{CVE: cve, Severity: triage.Level(first(row.Severity)), Score: score, Package: visibleName(first(row.Package)), Version: visible(first(row.Version)),
		Condition: visible(first(row.Condition)), Seen: parseTime(first(row.DetectedAt)), Evaluating: first(row.Evaluating), System: strings.EqualFold(first(row.Category), "OS")})
}

// mark returns the mark of the records that were read of an agent.
func (r *reader) mark(id string) (m triage.Mark) {
	if got := r.marks[id]; got != nil {
		m = *got
	}
	return
}

// columnQuery asks for the records that fit a query.
func (f *form) columnQuery(query object, size int) object {
	return object{"size": size, "sort": []string{"_doc"}, "track_total_hits": true,
		"_source": false, "stored_fields": "_none_", "docvalue_fields": f.columns(), "query": query}
}

// all adds the records that fit a query and takes a break after each page.
func (r *reader) all(ctx context.Context, params string, query object, empty bool, rest func(context.Context, time.Duration) error) error {
	total, received := -1, 0
	r.asked = r.Now()
	return scroll(ctx, r.Wazuh, r.form.findings, "2m", params, r.form.columnQuery(query, 5000), func(p *page[wazuhRow]) (bool, error) {
		if total < 0 {
			if total = p.Hits.Total.Value; p.Hits.Total.Relation != "eq" {
				return false, errors.New("missing exact total")
			}
			if total == 0 && !empty && p.complete() {
				return false, &Empty{}
			}
		}
		if !p.complete() {
			return false, errors.New("partial index result")
		}
		for i := range p.Hits.Hits {
			if err := r.add(&p.Hits.Hits[i].Fields); err != nil {
				return false, r.ofNobody(ctx, r.form, r.form.findings, err)
			}
		}
		received += len(p.Hits.Hits)
		if received == total {
			return false, nil
		}
		if len(p.Hits.Hits) == 0 || received > total {
			return false, errors.New("incomplete scroll")
		}
		if err := rest(ctx, r.Now().Sub(r.asked)); err != nil {
			return false, err
		}
		r.asked = r.Now()
		return true, nil
	})
}

// everything reads all records. That keeps one core of the indexer busy, so a gentle read waits after each page for a
// third of the time the page took.
func (r *reader) everything(ctx context.Context, gentle bool) error {
	return r.all(ctx, "", object{"match_all": object{}}, r.none, func(ctx context.Context, took time.Duration) error {
		if !gentle {
			return nil
		}
		return r.Sleep(ctx, min(5*time.Second, (took/3).Round(time.Millisecond)))
	})
}

// finish returns the inventory. With the list of agents, those without findings are in it too, so that nobody takes "no
// findings" for "no problems". The Wazuh server itself is no agent, but it stays once it had findings: they may only be
// away because it is being scanned anew.
func (r *reader) finish() (*triage.Inventory, error) {
	count := 0
	for _, a := range r.list {
		if !triage.IsManager(a.ID) {
			count++
		} else if !r.server[a.ID] {
			continue
		}
		if r.b.Has(HostID(a.ID, a.Name)) {
			continue
		}
		os := strings.TrimSpace(a.OS.Name + " " + a.OS.Version)
		if os == "" {
			os = "Unknown"
		}
		if err := r.b.AddHost(r.describe(a.ID, a.Name, os)); err != nil {
			return nil, err
		}
	}
	if r.list != nil && r.known != nil {
		// Those that are only missing in the list for now, and have no findings at the moment.
		for n := range r.known.Hosts {
			h := &r.known.Hosts[n]
			id := triage.AgentID(h.ID)
			if r.b.Has(h.ID) || r.unlisted(id, h.Name) == nil {
				continue
			}
			if err := r.b.AddHost(r.describe(id, h.Name, h.OS)); err != nil {
				return nil, err
			}
		}
	}
	inv := r.b.Finish(r.Now())
	if r.list != nil {
		inv.Agents = &count
	}
	inv.KeepUnlisted(r.known)
	return inv, nil
}

// Read returns all findings.
func (w *Wazuh) Read(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
	return w.inForm(ctx, before, func() (*triage.Inventory, error) { return w.readAll(ctx, before) })
}

func (w *Wazuh) readAll(ctx context.Context, before *triage.Inventory) (*triage.Inventory, error) {
	began := w.Now()
	r := w.reader(w.agents(ctx), before)
	r.none = before != nil
	err := r.everything(ctx, before != nil)
	if _, empty := errors.AsType[*Empty](err); empty || err == nil && r.rows == 0 {
		err = cmp.Or(w.newFields(ctx), err) // it can be empty because it is the one of another release
	}
	if err != nil {
		return nil, err
	}
	if r.rows == 0 {
		// As in a round, see reallyEmpty. A host that is held was empty before.
		had, open := before.Proven(Asker(ctx, w), func(h *triage.Host) bool { return h.HeldSince == "" })
		if open > 0 {
			return nil, &Empty{had, open}
		}
	}
	w.knowSystems(before)
	defer w.letGo()
	w.countLists(ctx)
	checks, old, err := r.systemsOf(ctx, before)
	if err != nil {
		return nil, err
	}
	inv, err := r.finish()
	if err != nil {
		return nil, err
	}
	if checks != nil {
		if checks.Agents = began.Unix(); r.list == nil {
			checks.Agents = before.AgentsListed()
		}
	}
	if inv.Checks = checks; checks != nil && (old == nil || checks.At != old.At) {
		checks.Note(old, inv)
	}
	return inv, nil
}

// parseTime returns the zero time for a text that is not a time.
func parseTime(text string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04:05", time.DateOnly} {
		if t, err := time.Parse(layout, text); err == nil {
			return t
		}
	}
	return time.Time{}
}

// mostFound is how many records of one host PackagesOf reads. A usual host has some hundred, one with several kernels some
// thousand.
const mostFound = 100_000

// PackagesOf returns the packages behind the findings of one host: all of them, or an error.
func (w *Wazuh) PackagesOf(ctx context.Context, host string) (map[string][]Installed, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute) // somebody waits for the answer
	defer cancel()
	f, out, total, received := w.shown.Load(), map[string][]Installed{}, -1, 0
	err := scroll(ctx, w, f.findings, "1m", "", f.columnQuery(object{"term": object{f.id: triage.OwnID(triage.AgentID(host))}}, 5000), func(p *page[wazuhRow]) (bool, error) {
		if !p.complete() {
			return false, errors.New("partial index result")
		}
		if total < 0 {
			if total = p.Hits.Total.Value; p.Hits.Total.Relation != "eq" {
				return false, errors.New("missing exact total")
			}
			if total > mostFound {
				return false, errTooLarge
			}
		}
		for i := range p.Hits.Hits {
			r := &p.Hits.Hits[i].Fields
			if f.release == 5 {
				if err := r.as4(); err != nil {
					return false, err
				}
			}
			// An ID can be of another machine now: the name has to be the same too.
			if cve := first(r.CVE); HostID(w.own(first(r.AgentID)), first(r.AgentName)) == host {
				out[cve] = append(out[cve], Installed{first(r.Package), first(r.Version), first(r.Condition)})
			}
		}
		received += len(p.Hits.Hits)
		if received < total && len(p.Hits.Hits) > 0 {
			return true, nil
		}
		if received != total {
			return false, errors.New("incomplete scroll")
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Behind implements Witness. It is a small question of its own: the others leave out the paths, of which there can be many.
func (w *Wazuh) Behind(ctx context.Context, cve, host string) (out []Evidence, err error) {
	if !cveID.MatchString(cve) {
		return nil, errors.New("invalid CVE")
	}
	p, f := &page[wazuhRecord]{}, w.shown.Load()
	err = w.sendUpTo(ctx, mostDetail, http.MethodPost, "/"+f.findings+"/_search", object{
		"size": 1000, "track_total_hits": true, "query": object{"bool": object{"filter": []object{{"term": object{"vulnerability.id": cve}}, {"term": object{f.id: triage.OwnID(triage.AgentID(host))}}}}},
		"_source": f.source("package.name", "package.version", "package.path", "vulnerability.id", "vulnerability.scanner.condition", "vulnerability.scanner.source"),
	}, p, 20*time.Second)
	if err == nil && (p.TimedOut != nil && *p.TimedOut || p.Shards.missing() || p.Hits.Total.Value > len(p.Hits.Hits)) {
		err = errors.New("partial index result")
	}
	if err != nil {
		return nil, err
	}
	for i := range p.Hits.Hits {
		r := &p.Hits.Hits[i].Source
		if f.release == 5 {
			if err := r.as4(); err != nil {
				return nil, err
			}
		}
		if r.Vulnerability.ID == cve && HostID(w.own(r.Agent.ID), r.Agent.Name) == host { // the ID can be of another machine now
			out = append(out, Evidence{Installed{r.Package.Name, r.Package.Version, r.Vulnerability.Scanner.Condition}, r.Package.Path, r.Vulnerability.Scanner.Source})
		}
	}
	return out, nil
}

// Detail reads the texts and links of a CVE and which version of the package is on each host.
func (w *Wazuh) Detail(ctx context.Context, cve string) (*Detail, error) {
	if !cveID.MatchString(cve) {
		return nil, errors.New("invalid CVE")
	}
	f := w.shown.Load()
	ask := func(size int, fields ...string) (*page[wazuhRecord], error) {
		p := &page[wazuhRecord]{}
		err := w.sendUpTo(ctx, mostDetail, http.MethodPost, "/"+f.findings+"/_search", object{
			"size": size, "track_total_hits": true, "query": object{"term": object{"vulnerability.id": cve}}, "_source": fields,
		}, p, 20*time.Second)
		if err == nil && (p.TimedOut != nil && *p.TimedOut || p.Shards.missing()) {
			err = errors.New("partial index result")
		}
		return p, err
	}
	// The texts are the same in every record, and long.
	texts := []string{"vulnerability.description", "vulnerability.reference", "vulnerability.scanner.reference", "vulnerability.scanner.source", "vulnerability.published_at",
		"vulnerability.score.base", "vulnerability.score.version"}
	if f.release == 5 {
		texts = texts[2:] // it has neither a description nor links to others
	}
	about, err := ask(1, texts...)
	if err != nil {
		return nil, err
	}
	d := &Detail{Links: []string{}, Hosts: map[string][]Installed{}}
	link := func(text string) {
		if strings.HasPrefix(text, "https://") && len(text) < 500 && len(d.Links) < 8 && !slices.Contains(d.Links, text) {
			d.Links = append(d.Links, text)
		}
	}
	if len(about.Hits.Hits) > 0 {
		v := &about.Hits.Hits[0].Source.Vulnerability
		d.Description, d.Published, d.Source = v.Description, v.PublishedAt, v.Scanner.Source
		if v.Score.Base != nil {
			d.CVSS = &CVSS{*v.Score.Base, v.Score.Version}
		}
		for _, text := range v.Reference {
			for _, one := range strings.FieldsFunc(text, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' || c == '\r' || c == '\t' }) {
				link(one)
			}
		}
		link(v.Scanner.Reference)
	}
	p, err := ask(10000, f.source("package.name", "package.version", "vulnerability.scanner.condition", "vulnerability.under_evaluation")...)
	if errors.Is(err, errTooLarge) {
		d.Truncated = true // the texts are worth showing alone
		return d, nil
	}
	if err != nil {
		return nil, err
	}
	d.Truncated = p.Hits.Total.Value > len(p.Hits.Hits)
	for i := range p.Hits.Hits {
		r := &p.Hits.Hits[i].Source
		if f.release == 5 {
			if err := r.as4(); err != nil {
				return nil, err
			}
		}
		v := &r.Vulnerability
		if v.UnderEvaluation {
			d.Evaluating++
		}
		if r.Agent.ID == "" {
			return nil, w.ofNobody(ctx, f, f.findings, errNobody)
		}
		id := HostID(w.own(r.Agent.ID), r.Agent.Name)
		d.Hosts[id] = append(d.Hosts[id], Installed{r.Package.Name, r.Package.Version, v.Scanner.Condition})
	}
	return d, nil
}

// RunningKernel is what an agent says about its kernel.
type RunningKernel struct {
	ID     string
	Kernel *triage.Uname
}

// Kernels returns the kernels that run, for those agents that say it.
func (w *Wazuh) Kernels(ctx context.Context) (out []RunningKernel) {
	for _, a := range w.agents(ctx) {
		if k := a.status().Kernel; k != nil {
			out = append(out, RunningKernel{a.ID, k})
		}
	}
	return out
}
