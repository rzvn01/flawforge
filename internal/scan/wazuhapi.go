package scan

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

// WazuhAPIConfig says how to read the configuration checks from the Wazuh server API.
type WazuhAPIConfig struct {
	URL, User, Password string
	CAFile              string
	Fingerprint         string // SHA-256 of the only certificate to accept, optional
	Rate                int    // requests a minute, default 100
	AllowWriteUser      bool   // accept a user that could change something; FlawForge still only reads
}

// WazuhAPI reads the results of the configuration checks (SCA).
//
// The API counts the requests of all its clients together, 300 a minute by default, and when they are used up it refuses
// everyone, the Wazuh dashboard included. So there is one request at a time, all at the same distance, with a long pause
// after a refusal, and after five refusals in a row the reading stops.
type WazuhAPI struct {
	WazuhAPIConfig
	Tools
	origin string
	// Progress is set before the first reading.
	Progress Progress

	mu       sync.Mutex // held during a whole reading: all readings share the limit
	next     time.Time  // no request before this moment
	refusals int
	token    string
	tokenAt  time.Time
	trusted  bool
	refused  error // why the user may not be used
}

const (
	defaultRate  = 100
	maxRefusals  = 5
	refusalPause = 65 * time.Second // the API counts by the minute
	maxPause     = 10 * time.Minute
	tokenAge     = 10 * time.Minute // tokens last 15 minutes by default
	pageSize     = 500

	// What one host can say about its configuration, and what is kept of all hosts together. Real ones have a few
	// policies with some hundred checks each.
	mostPolicies   = 50
	mostChecks     = 10_000
	mostOfAgent    = 16 << 20
	mostCheckTexts = 64 << 20
	mostOfItsOwn   = 4 << 20 // texts of one host that no other one has
	keyBytes       = 16
	mostOfName     = 1000 // bytes of the ID or the name of a policy; the ID is part of the key of every check
)

func NewWazuhAPI(c WazuhAPIConfig, t Tools) (*WazuhAPI, error) {
	origin, err := secureOrigin(c.URL)
	if err != nil || c.User == "" || c.Password == "" {
		return nil, errors.New("missing secure Wazuh API configuration")
	}
	if c.Rate <= 0 {
		c.Rate = defaultRate
	}
	if t.Client == nil && c.Fingerprint != "" {
		t.Client = NewPinnedClient(c.Fingerprint)
	}
	if t, err = t.complete(c.CAFile); err != nil {
		return nil, err
	}
	return &WazuhAPI{WazuhAPIConfig: c, Tools: t, origin: origin}, nil
}

// send is the only way to the API, so that every request keeps the distance. It returns the status and the body.
func (w *WazuhAPI) send(ctx context.Context, method, path string, sign func(*http.Request), timeout time.Duration) (int, []byte, error) {
	for {
		if now := w.Now(); now.Before(w.next) {
			if err := w.Sleep(ctx, w.next.Sub(now)); err != nil {
				return 0, nil, err
			}
		}
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		w.next = w.Now().Add(time.Minute / time.Duration(w.Rate))
		status, header, body, err := w.request(ctx, method, path, sign, timeout)
		if err != nil {
			return 0, nil, err
		}
		if status != http.StatusTooManyRequests {
			w.refusals = 0
			return status, body, nil
		}
		pause := refusalPause
		if seconds, err := strconv.Atoi(header.Get("Retry-After")); err == nil && seconds > 0 {
			pause = min(maxPause, time.Duration(min(seconds, 3600))*time.Second)
		}
		w.next = w.Now().Add(pause)
		if w.refusals++; w.refusals >= maxRefusals {
			return 0, nil, fmt.Errorf("%w: the Wazuh API answered HTTP 429; FlawForge stopped asking and tries again later", ErrBusy)
		}
	}
}

func (w *WazuhAPI) request(ctx context.Context, method, path string, sign func(*http.Request), timeout time.Duration) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, w.origin+path, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	sign(req)
	res, err := w.Client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer res.Body.Close()
	in := &io.LimitedReader{R: res.Body, N: mostAnswer}
	body, err := io.ReadAll(in)
	if err == nil && in.N == 0 {
		err = errTooLarge
	}
	return res.StatusCode, res.Header, body, err
}

func (w *WazuhAPI) signIn(ctx context.Context) error {
	status, body, err := w.send(ctx, http.MethodPost, "/security/user/authenticate?raw=true", func(r *http.Request) { r.SetBasicAuth(w.User, w.Password) }, 20*time.Second)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return &apiStatus{"sign-in failed", status}
	}
	w.token, w.tokenAt = strings.TrimSpace(string(body)), w.Now()
	return nil
}

// get returns the size of the answer.
func (w *WazuhAPI) get(ctx context.Context, path string, into any) (int, error) {
	if w.token == "" || w.Now().Sub(w.tokenAt) > tokenAge {
		if err := w.signIn(ctx); err != nil {
			return 0, err
		}
	}
	ask := func() (int, []byte, error) {
		return w.send(ctx, http.MethodGet, path, func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+w.token) }, 30*time.Second)
	}
	status, body, err := ask()
	if err == nil && status == http.StatusUnauthorized {
		if err = w.signIn(ctx); err == nil {
			status, body, err = ask()
		}
	}
	if err != nil {
		return 0, err
	}
	if status/100 != 2 {
		path, _, _ = strings.Cut(path, "?")
		return 0, &apiStatus{path, status}
	}
	answer := struct {
		Data  any
		Error int
	}{Data: into}
	if err := json.Unmarshal(body, &answer); err != nil {
		return 0, err
	}
	if answer.Error != 0 {
		path, _, _ = strings.Cut(path, "?")
		return 0, fmt.Errorf("Wazuh API %s: error %d in an answer with HTTP %d", path, answer.Error, status)
	}
	return len(body), nil
}

// apiStatus is an answer that is none.
type apiStatus struct {
	path string
	code int
}

func (e *apiStatus) Error() string { return fmt.Sprintf("Wazuh API %s: HTTP %d", e.path, e.code) }

// APIStatus returns the HTTP status behind an error of the API, or 0.
func APIStatus(err error) int {
	if e, ok := errors.AsType[*apiStatus](err); ok {
		return e.code
	}
	return 0
}

// Try signs in and looks at what the user may do.
func (w *WazuhAPI) Try(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkUser(ctx)
}

// withoutChecks tells whether the server is one of Wazuh 5: its API has no path that begins with /sca (api/api/spec/spec.yaml
// at the tag v5.0.0, read on 24 December 2026). It is asked only after such a path was not found.
func (w *WazuhAPI) withoutChecks(ctx context.Context, err error) bool {
	if e, ok := errors.AsType[*apiStatus](err); !ok || e.code != http.StatusNotFound {
		return false
	}
	var about struct {
		Version string `json:"api_version"`
	}
	_, err = w.get(ctx, "/", &about)
	return err == nil && strings.HasPrefix(strings.TrimPrefix(about.Version, "v"), "5.")
}

// list reads all pages of a list, with at most so many items. It takes the size of the answers from room.
func list[T any](ctx context.Context, w *WazuhAPI, path string, query url.Values, most int, room *int) (items []T, err error) {
	query.Set("limit", strconv.Itoa(pageSize))
	for {
		query.Set("offset", strconv.Itoa(len(items)))
		var data struct {
			Items []T `json:"affected_items"`
			Total int `json:"total_affected_items"`
			// What it could not give, inside an answer that is a success otherwise.
			Failed      []json.RawMessage `json:"failed_items"`
			TotalFailed int               `json:"total_failed_items"`
		}
		size, err := w.get(ctx, path+"?"+query.Encode(), &data)
		if err != nil {
			return nil, err
		}
		items = append(items, data.Items...)
		if *room -= size; *room < 0 || len(items) > most || data.Total > most {
			return nil, errTooLarge
		}
		switch {
		case len(data.Failed) > 0 || data.TotalFailed > 0:
			return nil, errors.New("Wazuh API: a part of the list could not be read")
		case len(items) >= data.Total:
			return items, nil
		case len(data.Items) == 0:
			return nil, errors.New("Wazuh API: the list ends before its last item")
		}
	}
}

// readActions only read. A user that may do anything else is refused.
var readActions = map[string]bool{
	"agent:read": true, "group:read": true, "sca:read": true, "syscollector:read": true, "syscheck:read": true, "rootcheck:read": true, "ciscat:read": true,
	"cluster:read": true, "cluster:status": true, "cluster:read_api_config": true, "manager:read": true, "manager:read_api_config": true,
	"mitre:read": true, "rules:read": true, "decoders:read": true, "lists:read": true, "task:status": true, "security:read": true, "security:read_config": true,
	"vulnerability:read": true,
}

// writeActions returns what a user may do besides reading. The API states for each action the resources with "allow" or
// "deny".
func writeActions(policies map[string]json.RawMessage) (out []string) {
	var mode string
	if json.Unmarshal(policies["rbac_mode"], &mode) == nil && mode == "black" {
		// Everything that is not denied is allowed, so the list proves nothing.
		return []string{"everything not denied (rbac_mode: black)"}
	}
	for _, action := range slices.Sorted(maps.Keys(policies)) {
		if action == "rbac_mode" || readActions[action] {
			continue
		}
		var resources map[string]string
		if err := json.Unmarshal(policies[action], &resources); err != nil || slices.Contains(slices.Collect(maps.Values(resources)), "allow") {
			out = append(out, action)
		}
	}
	return out
}

// checkUser refuses a user that can change anything, unless that is allowed on purpose. It asks once.
func (w *WazuhAPI) checkUser(ctx context.Context) error {
	if w.trusted || w.refused != nil {
		return w.refused
	}
	var policies map[string]json.RawMessage
	if _, err := w.get(ctx, "/security/users/me/policies", &policies); err != nil {
		return err
	}
	if extra := writeActions(policies); len(extra) > 0 {
		if !w.AllowWriteUser {
			w.refused = fmt.Errorf("%w: the Wazuh API allows it %s; use a user with only agent:read and sca:read", ErrNotReadOnly, strings.Join(extra, ", "))
			return w.refused
		}
		slog.Warn("The Wazuh API user can change Wazuh; this was allowed on purpose. FlawForge only reads.", "actions", len(extra))
	}
	w.trusted = true
	return nil
}

type wazuhPolicy struct {
	ID                string `json:"policy_id"`
	Name              string
	Score, Pass, Fail int
	EndScan           string `json:"end_scan"`
}

type wazuhCheck struct {
	ID                                         int
	Title, Description, Rationale, Remediation string
	Compliance                                 []struct{ Key, Value string }
}

// Assess reads the failed checks of all hosts whose agent has reported once. A policy whose last scan is in the previous
// result already is not read again. Agents that cannot be read are listed as failed and never look like agents without
// policies.
func (w *WazuhAPI) Assess(ctx context.Context, hosts []triage.Host, previous *Assessment) (*Assessment, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.checkUser(ctx); err != nil {
		return nil, err
	}
	var ids []string
	for i := range hosts {
		if a := hosts[i].Agent; a != nil && a.Status != "never_connected" && a.Status != "removed" {
			ids = append(ids, triage.AgentID(hosts[i].ID))
		}
	}
	if len(ids) == 0 && len(hosts) > 0 {
		return nil, errors.New("no agent to assess: the status of the agents is not known")
	}
	if previous == nil {
		previous = &Assessment{}
	}
	out := &Assessment{Checks: map[string]Check{}, Agents: map[string][]Policy{}, Failed: []string{}}
	inRow, unread, kept := 0, 0, 0
	began := w.Now().UTC().Truncate(time.Millisecond)
	if part := w.resumed(began); part != nil {
		began = part.Updated
		out.Checks, out.Agents = maps.Clone(part.Checks), maps.Clone(part.Agents)
		for _, c := range out.Checks {
			kept += c.size()
		}
	}
	saved := len(out.Agents)
	for _, id := range ids {
		if _, done := out.Agents[id]; done {
			continue
		}
		if w.Progress.Save != nil && len(out.Agents) >= saved+saveEvery {
			saved = len(out.Agents)
			w.Progress.Save(&Assessment{Updated: began, Checks: maps.Clone(out.Checks), Agents: maps.Clone(out.Agents), Failed: slices.Clone(out.Failed), Of: len(ids)})
		}
		checks := map[string]Check{}
		policies, err := w.assessAgent(ctx, id, previous, checks)
		if err == nil {
			more := 0
			for key, c := range checks {
				if _, ok := out.Checks[key]; !ok {
					more += c.size()
				}
			}
			if more <= mostOfItsOwn && kept+more > mostCheckTexts {
				// The one who says most makes room, and not the one who comes last.
				kept -= out.makeRoom(more, kept+more-mostCheckTexts)
			}
			if more > mostOfItsOwn || kept+more > mostCheckTexts {
				err = errTooLarge
			} else {
				kept += more
				maps.Copy(out.Checks, checks)
				out.Agents[id], inRow = policies, 0
				continue
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrBusy) {
			return nil, err
		}
		if len(out.Agents)+unread == 0 && w.withoutChecks(ctx, err) {
			return nil, ErrNoChecks
		}
		out.Failed = append(out.Failed, id)
		if errors.Is(err, errTooLarge) {
			slog.Warn("The configuration checks of a host are left out, because they are more than FlawForge reads", "agent", id)
			continue // that says nothing about the API
		}
		slog.Warn("The configuration checks of a host could not be read", "agent", id, "error", err)
		// Now it is the API that fails and not one agent.
		unread++
		if inRow++; inRow >= 20 || unread*5 > max(50, len(ids)) {
			return nil, fmt.Errorf("the Wazuh API failed for %d agents, keeping the previous results: %w", unread, err)
		}
	}
	out.Updated = w.Now().UTC().Truncate(time.Millisecond)
	return out, nil
}

const (
	saveEvery  = 50            // hosts
	resumeTime = 6 * time.Hour // what was read before is too old to go on from
)

// resumed is what an earlier reading had when it was broken off.
func (w *WazuhAPI) resumed(now time.Time) *Assessment {
	if w.Progress.Load == nil {
		return nil
	}
	part := w.Progress.Load()
	if part == nil || part.Agents == nil || part.Checks == nil || now.Sub(part.Updated) > resumeTime || part.Updated.After(now) {
		return nil
	}
	return part
}

func (w *WazuhAPI) assessAgent(ctx context.Context, id string, previous *Assessment, checks map[string]Check) ([]Policy, error) {
	path, room, left := "/sca/"+url.PathEscape(id), mostOfAgent, mostChecks
	policies, err := list[wazuhPolicy](ctx, w, path, url.Values{}, mostPolicies, &room)
	if err != nil {
		return nil, err
	}
	out := []Policy{}
	for _, p := range policies {
		if len(p.ID) > mostOfName || len(p.Name) > mostOfName || len(p.EndScan) > mostOfName {
			return nil, errTooLarge
		}
		now := Policy{Policy: p.ID, Name: p.Name, Score: p.Score, Pass: p.Pass, Fail: p.Fail, EndScan: p.EndScan, Failed: []string{}}
		if before := unchanged(previous, id, p); before != nil {
			now.Failed = before.Failed
			for _, key := range now.Failed {
				checks[key] = previous.Checks[key]
			}
			out = append(out, now)
			continue
		}
		failed, err := list[wazuhCheck](ctx, w, path+"/checks/"+url.PathEscape(p.ID), url.Values{"result": {"failed"}}, left, &room)
		if err != nil {
			return nil, err
		}
		left -= len(failed)
		for _, c := range failed {
			check := Check{Policy: p.ID, PolicyName: p.Name, ID: c.ID, Title: c.Title, Description: c.Description, Rationale: c.Rationale, Remediation: c.Remediation, Compliance: []string{}}
			for _, x := range c.Compliance[:min(20, len(c.Compliance))] {
				check.Compliance = append(check.Compliance, x.Key+": "+x.Value)
			}
			key := check.key()
			now.Failed = append(now.Failed, key)
			if _, ok := checks[key]; !ok {
				checks[key] = check
			}
		}
		out = append(out, now)
	}
	return out, nil
}

// key names a check with its texts. They come from the agent, so what one host says must not be shown for another one that
// says something else.
func (c *Check) key() string {
	sum := sha256.New()
	json.NewEncoder(sum).Encode(c)
	return c.Policy + ":" + strconv.Itoa(c.ID) + ":" + hex.EncodeToString(sum.Sum(nil)[:keyBytes])
}

// size is about what the texts take.
func (c *Check) size() int {
	n := 300 + 2*len(c.Policy) + len(c.PolicyName) + len(c.Title) + len(c.Description) + len(c.Rationale) + len(c.Remediation)
	for _, x := range c.Compliance {
		n += 16 + len(x)
	}
	return n
}

// makeRoom leaves out hosts whose texts nobody else has and that take more than somebody new needs, the largest first,
// until there is enough room. It returns how much that is.
func (a *Assessment) makeRoom(more, need int) (freed int) {
	uses := map[string]int{}
	for _, policies := range a.Agents {
		for i := range policies {
			for _, key := range policies[i].Failed {
				uses[key]++
			}
		}
	}
	own := func(id string) (n int, keys []string) {
		for _, p := range a.Agents[id] {
			for _, key := range p.Failed {
				if c, ok := a.Checks[key]; ok && uses[key] == 1 {
					n, keys = n+c.size(), append(keys, key)
				}
			}
		}
		return
	}
	sizes := map[string]int{}
	for id := range a.Agents {
		if n, _ := own(id); n > more {
			sizes[id] = n
		}
	}
	for _, id := range slices.SortedFunc(maps.Keys(sizes), func(x, y string) int { return cmp.Or(sizes[y]-sizes[x], strings.Compare(x, y)) }) {
		if freed >= need {
			break
		}
		n, keys := own(id)
		for _, key := range keys {
			delete(a.Checks, key)
		}
		delete(a.Agents, id)
		a.Failed = append(a.Failed, id)
		freed += n
		slog.Warn("The configuration checks of a host are left out, because it says more than all others and there is no room for them", "agent", id, "bytes", n)
	}
	return freed
}

// unchanged returns the previous result of a policy when it comes from the same scan and all of its texts are there.
func unchanged(previous *Assessment, agent string, p wazuhPolicy) *Policy {
	for i := range previous.Agents[agent] {
		b := &previous.Agents[agent][i]
		if b.Policy != p.ID || b.EndScan == "" || b.EndScan != p.EndScan || b.Fail != p.Fail {
			continue
		}
		if !previous.has(b) {
			return nil
		}
		return b
	}
	return nil
}
