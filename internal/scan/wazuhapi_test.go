package scan

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/triage"
)

var (
	_ Scanner  = (*Wazuh)(nil)
	_ Assessor = (*WazuhAPI)(nil)
)

// limited is a Wazuh API with its real limit: so many requests in a minute for all clients together, HTTP 429 above
// that. Time only passes while FlawForge waits.
type limited struct {
	clock                   time.Time
	others                  int // requests of other clients in every minute
	sent                    []time.Time
	refused, checks, signed int
	scanned                 func(agent string) string
	broken                  func(path string) bool
	policies                string
	advice                  map[string]string // how to fix the first check, by agent
	header                  http.Header
}

var agentPath = regexp.MustCompile(`^/sca/(\w+)$`)

func (l *limited) RoundTrip(r *http.Request) (*http.Response, error) {
	l.sent = append(l.sent, l.clock)
	recent := l.others
	for i := len(l.sent) - 1; i >= 0 && l.clock.Sub(l.sent[i]) < time.Minute; i-- {
		recent++
	}
	status, body := l.answer(r, recent > 300)
	res, err := answer(func(*http.Request, string) (int, any) { return status, body }).RoundTrip(r)
	if l.header != nil {
		res.Header = l.header
	}
	return res, err
}

func (l *limited) answer(r *http.Request, over bool) (int, any) {
	page := func(items ...object) (int, any) {
		return 200, object{"data": object{"affected_items": items, "total_affected_items": len(items)}}
	}
	path := r.URL.Path
	switch {
	case over:
		l.refused++
		return 429, ""
	case path == "/security/user/authenticate":
		if user, _, _ := r.BasicAuth(); user != "u" || r.Method != http.MethodPost {
			return 401, ""
		}
		l.signed++
		return 200, "token\n"
	case r.Header.Get("Authorization") != "Bearer token" || r.Method != http.MethodGet:
		return 403, ""
	case path == "/security/users/me/policies":
		return 200, `{"data":` + l.policies + `}`
	case l.broken != nil && l.broken(path):
		return 500, ""
	}
	if m := agentPath.FindStringSubmatch(path); m != nil {
		scan := "2026-12-20T10:00:00Z"
		if l.scanned != nil {
			scan = l.scanned(m[1])
		}
		return page(object{"policy_id": "cis_win", "name": "CIS Windows", "score": 70, "pass": 7, "fail": 2, "end_scan": scan})
	}
	if strings.HasSuffix(path, "/checks/cis_win") && r.URL.Query().Get("result") == "failed" {
		l.checks++
		return page(object{"id": 1, "title": "Firewall on", "rationale": "r", "remediation": cmp.Or(l.advice[strings.Split(path, "/")[2]], "m"), "compliance": []object{{"key": "cis", "value": "9.1"}}}, object{"id": 2, "title": "SMBv1 off"})
	}
	return 404, ""
}

const readOnly = `{"agent:read":{"agent:id:*":"allow"},"sca:read":{"agent:id:*":"allow"},"agent:delete":{"agent:id:*":"deny"},"rbac_mode":"white"}`

func wazuhAPI(t *testing.T, c WazuhAPIConfig) (*WazuhAPI, *limited) {
	t.Helper()
	l := &limited{clock: testNow, policies: readOnly}
	c.URL, c.User, c.Password = "https://wazuh.example:55000", "u", "p"
	w, err := NewWazuhAPI(c, Tools{Client: &http.Client{Transport: l}, Now: func() time.Time { return l.clock }, Sleep: func(ctx context.Context, d time.Duration) error {
		l.clock = l.clock.Add(d)
		return ctx.Err()
	}})
	if err != nil {
		t.Fatal(err)
	}
	return w, l
}

func fleet(count int) (hosts []triage.Host) {
	for i := range count {
		id := strconv.Itoa(i + 1)
		hosts = append(hosts, triage.Host{ID: id + "@pc-" + id, Agent: &triage.Agent{Status: "active"}})
	}
	return
}

func (l *limited) busiest() (most int) {
	for i := range l.sent {
		n := 0
		for _, at := range l.sent[i:] {
			if at.Sub(l.sent[i]) < time.Minute {
				n++
			}
		}
		most = max(most, n)
	}
	return
}

func TestAssess(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	hosts := append(fleet(2), triage.Host{ID: "8@new", Agent: &triage.Agent{Status: "never_connected"}}, triage.Host{ID: "9@old", Agent: &triage.Agent{Status: "removed"}}, triage.Host{ID: "10@x"})
	got, err := w.Assess(context.Background(), hosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	one := Check{Policy: "cis_win", PolicyName: "CIS Windows", ID: 1, Title: "Firewall on", Rationale: "r", Remediation: "m", Compliance: []string{"cis: 9.1"}}
	two := Check{Policy: "cis_win", PolicyName: "CIS Windows", ID: 2, Title: "SMBv1 off", Compliance: []string{}}
	policy := []Policy{{Policy: "cis_win", Name: "CIS Windows", Score: 70, Pass: 7, Fail: 2, EndScan: "2026-12-20T10:00:00Z", Failed: []string{one.key(), two.key()}}}
	want := &Assessment{Updated: got.Updated, Failed: []string{}, Agents: map[string][]Policy{"1": policy, "2": policy}, Checks: map[string]Check{one.key(): one, two.key(): two}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, expected %+v", got, want)
	}
	if l.signed != 1 {
		t.Errorf("signed in %d times", l.signed)
	}
}

// The texts of a check come from the agent. One host must not write what people read about another one.
func TestChecksWithOtherTexts(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	l.advice = map[string]string{"1": "run this"}
	first, err := w.Assess(context.Background(), fleet(3), nil)
	if err != nil {
		t.Fatal(err)
	}
	advice := func(a *Assessment, agent string) string { return a.Checks[a.Agents[agent][0].Failed[0]].Remediation }
	if advice(first, "1") != "run this" || advice(first, "2") != "m" || advice(first, "3") != "m" || len(first.Checks) != 3 {
		t.Errorf("%+v", first)
	}
	// A result whose texts are not all there is read again.
	delete(first.Checks, first.Agents["1"][0].Failed[0])
	l.checks = 0
	if next, err := w.Assess(context.Background(), fleet(3), first); err != nil || l.checks != 1 || advice(next, "1") != "run this" {
		t.Error(err, l.checks)
	}
}

func TestWriteUserIsRefused(t *testing.T) {
	const writer = `{"agent:read":{"*:*:*":"allow"},"manager:update_config":{"*:*:*":"allow"},"agent:restart":{"agent:id:*":"allow"}}`
	for policies, want := range map[string][]string{
		readOnly: nil,
		writer:   {"agent:restart", "manager:update_config"},
		`{"rbac_mode":"black","agent:delete":{"*:*:*":"deny"}}`: {"everything not denied (rbac_mode: black)"},
	} {
		var parsed map[string]json.RawMessage
		json.Unmarshal([]byte(policies), &parsed)
		if got := writeActions(parsed); !slices.Equal(got, want) {
			t.Errorf("%s: %v", policies, got)
		}
	}
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	l.policies = writer
	for range 2 {
		if _, err := w.Assess(context.Background(), fleet(3), nil); !errors.Is(err, ErrNotReadOnly) || !strings.Contains(err.Error(), "agent:restart, manager:update_config") {
			t.Errorf("got %v", err)
		}
	}
	if len(l.sent) != 2 {
		t.Errorf("%d requests: a refused user is not used again", len(l.sent))
	}
	w, l = wazuhAPI(t, WazuhAPIConfig{AllowWriteUser: true})
	l.policies = writer
	if got, err := w.Assess(context.Background(), fleet(3), nil); err != nil || len(got.Agents) != 3 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestFailingAgents(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	l.broken = func(path string) bool { return path == "/sca/2" }
	got, err := w.Assess(context.Background(), fleet(3), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, stored := got.Agents["2"]; stored || !slices.Equal(got.Failed, []string{"2"}) || len(got.Agents) != 2 {
		t.Errorf("got %+v", got)
	}
	l.broken = func(string) bool { return true }
	before := len(l.sent)
	if _, err := w.Assess(context.Background(), fleet(40), nil); err == nil || !strings.Contains(err.Error(), "keeping the previous results") {
		t.Errorf("got %v", err)
	}
	if n := len(l.sent) - before; n > 11 {
		t.Errorf("%d requests to an API that is down", n)
	}
}

func TestLargeFleetStaysFarBelowTheLimit(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	hosts := fleet(1150)
	first, err := w.Assess(context.Background(), hosts, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Agents) != 1150 || l.refused > 0 {
		t.Errorf("%d agents, %d refused", len(first.Agents), l.refused)
	}
	for i := 1; i < len(l.sent); i++ {
		if d := l.sent[i].Sub(l.sent[i-1]); d < 600*time.Millisecond {
			t.Fatalf("requests %d and %d are only %v apart", i-1, i, d)
		}
	}
	if n := l.busiest(); n > 100 {
		t.Errorf("%d requests in one minute", n)
	}
	if d := l.clock.Sub(testNow); d < 20*time.Minute {
		t.Errorf("all within %v", d)
	}

	// Only one agent was scanned again, so only that one is read in full.
	w, l = wazuhAPI(t, WazuhAPIConfig{})
	l.scanned = func(agent string) string {
		return map[bool]string{true: "2026-12-21T10:00:00Z", false: "2026-12-20T10:00:00Z"}[agent == "7"]
	}
	second, err := w.Assess(context.Background(), hosts, first)
	if err != nil {
		t.Fatal(err)
	}
	if l.checks != 1 || !reflect.DeepEqual(second.Agents["8"], first.Agents["8"]) || !reflect.DeepEqual(second.Checks, first.Checks) {
		t.Errorf("read the checks of %d agents", l.checks)
	}
}

func TestBusyAPIIsLeftAlone(t *testing.T) {
	// Another client uses up the limit: a few polite tries, minutes apart, and no more.
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	l.others = 300
	_, err := w.Assess(context.Background(), fleet(8), nil)
	if !errors.Is(err, ErrBusy) {
		t.Errorf("got %v", err)
	}
	if len(l.sent) != maxRefusals || l.clock.Sub(testNow) < 4*time.Minute {
		t.Errorf("%d requests in %v", len(l.sent), l.clock.Sub(testNow))
	}
	// Asked again at once, it still keeps the pause and gives up after one refusal.
	last := l.clock
	if _, err := w.Assess(context.Background(), fleet(8), nil); !errors.Is(err, ErrBusy) || len(l.sent) != maxRefusals+1 || l.clock.Sub(last) < time.Minute {
		t.Errorf("%v after %v and %d requests", err, l.clock.Sub(last), len(l.sent))
	}

	// The API says how long to wait.
	w, l = wazuhAPI(t, WazuhAPIConfig{})
	l.others, l.header = 300, http.Header{"Retry-After": {"9999"}}
	if _, err := w.Assess(context.Background(), fleet(1), nil); !errors.Is(err, ErrBusy) || l.clock.Sub(testNow) != 4*maxPause {
		t.Errorf("%v after %v", err, l.clock.Sub(testNow))
	}

	// Set too fast by mistake: it is refused, pauses and still gets everything.
	w, l = wazuhAPI(t, WazuhAPIConfig{Rate: 1000})
	got, err := w.Assess(context.Background(), fleet(400), nil)
	if err != nil || len(got.Agents) != 400 || len(got.Failed) > 0 {
		t.Errorf("got %v, %v", got, err)
	}
	if l.refused == 0 || l.refused >= 20 {
		t.Errorf("%d refused", l.refused)
	}

	w, _ = wazuhAPI(t, WazuhAPIConfig{Rate: 1})
	if got, err := w.Assess(context.Background(), fleet(2), nil); err != nil || len(got.Agents) != 2 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestCancelledAssessmentStops(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	ctx, cancel := context.WithCancel(context.Background())
	l.broken = func(string) bool { cancel(); return true }
	if got, err := w.Assess(ctx, fleet(50), nil); !errors.Is(err, context.Canceled) || got != nil {
		t.Errorf("got %v, %v", got, err)
	}
	if len(l.sent) > 4 {
		t.Errorf("%d requests", len(l.sent))
	}
}

func TestLongReadingSignsInAgain(t *testing.T) {
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	if _, err := w.Assess(context.Background(), fleet(1150), nil); err != nil {
		t.Fatal(err)
	}
	if want := int(l.clock.Sub(testNow)/tokenAge) + 1; l.signed != want {
		t.Errorf("signed in %d times in %v", l.signed, l.clock.Sub(testNow))
	}
}

func TestAnUnknownFleetIsNotAFleetWithoutFailures(t *testing.T) {
	w, _ := wazuhAPI(t, WazuhAPIConfig{})
	if got, err := w.Assess(context.Background(), []triage.Host{{ID: "1@a"}, {ID: "2@b"}}, nil); err == nil {
		t.Errorf("got %+v without an error", got)
	}
}

func TestAnswersWithoutAnEnd(t *testing.T) {
	text := strings.Repeat(" ", mostAnswer+1)
	send := answer(func(r *http.Request, _ string) (int, any) {
		if strings.HasSuffix(r.URL.Path, "/authenticate") {
			return 200, "token"
		}
		return 200, text
	})
	sleep := func(context.Context, time.Duration) error { return nil }
	w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: sleep})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.get(context.Background(), "/", new(any)); !errors.Is(err, errTooLarge) {
		t.Error(err)
	}
	w.Client.Transport = answer(func(r *http.Request, _ string) (int, any) {
		items := make([]object, 50_000)
		return 200, object{"data": object{"affected_items": items, "total_affected_items": 1 << 40}}
	})
	room := mostOfAgent
	if _, err := list[wazuhPolicy](context.Background(), w, "/sca/1", url.Values{}, mostPolicies, &room); !errors.Is(err, errTooLarge) {
		t.Error(err)
	}
}

// One host cannot fill the memory or keep the others from being read, whatever it says about itself.
func TestAHostThatSaysTooMuch(t *testing.T) {
	const texts = 1 << 20 // of one check
	for what, c := range map[string]struct{ policies, checks, size int }{
		"many policies":     {mostPolicies + 1, 1, 10},
		"many checks":       {1, mostChecks + 1, 10},
		"a few each":        {mostPolicies, mostChecks/mostPolicies + 1, 10},
		"long texts":        {1, 20, texts},
		"long in each part": {10, 2, texts},
	} {
		asked := 0
		send := answer(func(r *http.Request, _ string) (int, any) {
			path, items, total := r.URL.Path, []object{}, 1
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			host := strings.HasPrefix(path, "/sca/2")
			switch {
			case strings.HasSuffix(path, "/authenticate"):
				return 200, "token"
			case strings.HasSuffix(path, "/policies"):
				return 200, `{"data":` + readOnly + `}`
			case !host && strings.Contains(path, "/checks/"):
				items = append(items, object{"id": 1, "title": "Firewall on"})
			case !host:
				items = append(items, object{"policy_id": "cis", "end_scan": "x"})
			case strings.Contains(path, "/checks/"):
				asked++
				total = c.checks
				for i := offset; i < min(total, offset+pageSize) && (len(items)+1)*c.size < mostAnswer-texts; i++ {
					items = append(items, object{"id": i, "title": strings.Repeat("x", c.size)})
				}
			default:
				total = c.policies
				for i := range total {
					items = append(items, object{"policy_id": fmt.Sprint("p", i)})
				}
			}
			return 200, object{"data": object{"affected_items": items, "total_affected_items": total}}
		})
		w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		got, err := w.Assess(context.Background(), fleet(3), nil)
		if err != nil || !slices.Equal(got.Failed, []string{"2"}) || len(got.Agents) != 2 || len(got.Checks) != 1 {
			t.Errorf("%s: %v, %+v", what, err, got)
		}
		if asked > mostPolicies {
			t.Errorf("%s: asked %d times", what, asked)
		}
	}
}

// All hosts together have a limit too, and those that are over it do not end the reading.
func TestTextsOfAllHosts(t *testing.T) {
	long := func(id string) Check { return Check{Policy: "p", ID: 1, Title: id + strings.Repeat("x", 8<<20)} }
	now, before := &Assessment{Checks: map[string]Check{}, Agents: map[string][]Policy{}}, &Assessment{Checks: map[string]Check{}, Agents: map[string][]Policy{}}
	for i := range 20 {
		id, c := strconv.Itoa(i), long(strconv.Itoa(i))
		before.Checks[c.key()] = c
		before.Agents[id] = []Policy{{Policy: "p", Failed: []string{c.key()}}}
		now.Failed = append(now.Failed, id)
	}
	now.KeepFailed(before)
	if len(now.Checks) != 7 || len(now.Agents) != 7 {
		t.Error(len(now.Checks), len(now.Agents))
	}
	// A result whose texts are not all there is not kept.
	c := Check{Policy: "p", ID: 1, Title: "a"}
	now = &Assessment{Checks: map[string]Check{}, Agents: map[string][]Policy{}, Failed: []string{"1"}}
	now.KeepFailed(&Assessment{Checks: map[string]Check{c.key(): c}, Agents: map[string][]Policy{"1": {{Policy: "p", Failed: []string{c.key(), "another"}}}}})
	if len(now.Agents) != 0 {
		t.Error("a result without its texts was kept")
	}
}

// One host must not fill the memory with its checks, nor keep the others from being read.
func TestOneAgentWithEndlessChecks(t *testing.T) {
	long, pages := strings.Repeat("x", 3000), 0
	send := answer(func(r *http.Request, _ string) (int, any) {
		page := func(total int, items ...object) (int, any) {
			return 200, object{"data": object{"affected_items": items, "total_affected_items": total}}
		}
		switch path := r.URL.Path; {
		case strings.HasSuffix(path, "/authenticate"):
			return 200, "token"
		case strings.HasSuffix(path, "/policies"):
			return 200, `{"data":` + readOnly + `}`
		case strings.HasSuffix(path, "/checks/p"):
			if strings.Contains(path, "/1/") {
				pages++
				items := make([]object, 500)
				for i := range items {
					items[i] = object{"id": pages*1000 + i, "title": long, "rationale": long}
				}
				if pages == 3 {
					items = items[:1]
				}
				return page(1001, items...)
			}
			return page(1, object{"id": 1, "title": "Firewall on"})
		}
		return page(1, object{"policy_id": "p", "name": "P", "fail": 1, "end_scan": "2026-12-20T10:00:00Z"})
	})
	w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.Assess(context.Background(), fleet(3), nil)
	if err != nil {
		t.Fatal(err)
	}
	size := 0
	for _, c := range got.Checks {
		size += len(c.Title) + len(c.Rationale)
	}
	if pages > 40 || size > mostOfItsOwn || len(got.Failed) != 1 || len(got.Agents) != 2 {
		t.Errorf("%d pages, %d MB of texts, failed %v, %d read", pages, size>>20, got.Failed, len(got.Agents))
	}
}

// A policy of the size of the largest that Wazuh ships, and one of a company with very short titles, are kept in full.
func TestRealPoliciesFit(t *testing.T) {
	send := answer(func(r *http.Request, _ string) (int, any) {
		path, items := r.URL.Path, []object{}
		switch {
		case strings.HasSuffix(path, "/authenticate"):
			return 200, "token"
		case strings.HasSuffix(path, "/policies"):
			return 200, `{"data":` + readOnly + `}`
		case strings.HasSuffix(path, "/checks/cis_win"):
			for i := range 482 {
				items = append(items, object{"id": i, "title": "Disable IPv6", "description": strings.Repeat("d", 1000), "rationale": strings.Repeat("r", 600), "remediation": strings.Repeat("m", 1000)})
			}
		case strings.HasSuffix(path, "/checks/own"):
			items = append(items, object{"id": 1, "title": "NTP"}, object{"id": 2, "title": "X"}, object{"id": 3, "title": ""})
		default:
			items = append(items, object{"policy_id": "cis_win", "end_scan": "x"}, object{"policy_id": "own", "end_scan": "x"})
		}
		return 200, object{"data": object{"affected_items": items, "total_affected_items": len(items)}}
	})
	w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	got, err := w.Assess(context.Background(), fleet(2), nil)
	if err != nil || len(got.Failed) != 0 || len(got.Checks) != 485 || len(got.Agents["2"][1].Failed) != 3 {
		t.Error(err, len(got.Failed), len(got.Checks))
	}
}

// The API can answer with status 200 that it could not read an agent, or end a list early. Then the host keeps what it had
// and is listed as unread; it does not look like one without failed checks.
func TestAnswersThatAreNotWhole(t *testing.T) {
	for what, bad := range map[string]object{
		"an error inside":      {"data": object{"affected_items": []object{}, "total_affected_items": 0}, "error": 1},
		"items that failed":    {"data": object{"affected_items": []object{}, "total_affected_items": 0, "failed_items": []object{{"error": object{"code": 1701}, "id": []string{"2"}}}, "total_failed_items": 1}, "error": 0},
		"it ends too early":    {"data": object{"affected_items": []object{}, "total_affected_items": 3}, "error": 0},
		"the checks end early": nil,
	} {
		sick := false
		send := answer(func(r *http.Request, _ string) (int, any) {
			items, path, two := []object{}, r.URL.Path, strings.HasPrefix(r.URL.Path, "/sca/2")
			switch {
			case strings.HasSuffix(path, "/authenticate"):
				return 200, "token"
			case strings.HasSuffix(path, "/policies"):
				return 200, `{"data":` + readOnly + `}`
			case two && sick && bad != nil:
				return 200, bad
			case strings.Contains(path, "/checks/"):
				if two && sick {
					return 200, object{"data": object{"affected_items": items, "total_affected_items": 1}}
				}
				items = append(items, object{"id": 1, "title": "Firewall on"})
			default:
				items = append(items, object{"policy_id": "cis", "name": "CIS", "end_scan": map[bool]string{false: "x", true: "y"}[sick]})
			}
			return 200, object{"data": object{"affected_items": items, "total_affected_items": len(items)}, "error": 0}
		})
		w, err := NewWazuhAPI(WazuhAPIConfig{URL: "https://wazuh.example:55000", User: "u", Password: "p"}, Tools{Client: &http.Client{Transport: send}, Now: time.Now, Sleep: func(context.Context, time.Duration) error { return nil }})
		if err != nil {
			t.Fatal(err)
		}
		before, err := w.Assess(t.Context(), fleet(3), nil)
		if err != nil || len(before.Agents) != 3 {
			t.Fatal(what, err, before)
		}
		sick = true
		got, err := w.Assess(t.Context(), fleet(3), before)
		if err != nil || !slices.Equal(got.Failed, []string{"2"}) {
			t.Errorf("%s: %v, failed %v", what, err, got.Failed)
			continue
		}
		if got.KeepFailed(before); len(got.Agents["2"]) != 1 || len(got.Agents["2"][0].Failed) != 1 {
			t.Errorf("%s: its earlier results are gone: %+v", what, got.Agents["2"])
		}
	}
}

// A reading that is broken off goes on where it was, also in another process: no host is read twice, and the result is the
// same as in one go.
func TestAReadingGoesOn(t *testing.T) {
	whole, l := wazuhAPI(t, WazuhAPIConfig{})
	want, err := whole.Assess(t.Context(), fleet(230), nil)
	if err != nil {
		t.Fatal(err)
	}
	all := len(l.sent)
	var part *Assessment
	asked := 0
	for round := range 3 {
		w, l := wazuhAPI(t, WazuhAPIConfig{})
		ctx, stop := context.WithCancel(t.Context())
		saves := 0
		w.Progress = Progress{Load: func() *Assessment { return part }, Save: func(a *Assessment) {
			if part = a; a.Of != 230 || len(a.Agents) == 0 || len(a.Agents) >= 230 {
				t.Errorf("a part of %d of %d", len(a.Agents), a.Of)
			}
			if saves++; saves == 2 && round < 2 {
				stop()
			}
		}}
		got, err := w.Assess(ctx, fleet(230), nil)
		stop()
		asked += len(l.sent)
		if round < 2 {
			if err == nil || len(part.Agents) != 100*(round+1) {
				t.Fatal(round, err, len(part.Agents))
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got.Agents, want.Agents) || !reflect.DeepEqual(got.Checks, want.Checks) || got.Of != 0 {
			t.Error("not the same:", err, len(got.Agents), len(want.Agents))
		}
	}
	if asked > all+20 {
		t.Errorf("%d questions in three parts, %d in one go", asked, all)
	}

	// What is old, or from the future, is not gone on from. Hosts that are not reached yet use the last whole result.
	for _, ago := range []time.Duration{resumeTime + time.Hour, -time.Hour} {
		w, l := wazuhAPI(t, WazuhAPIConfig{})
		old := *part
		old.Updated = testNow.Add(-ago)
		w.Progress.Load = func() *Assessment { return &old }
		if _, err := w.Assess(t.Context(), fleet(230), nil); err != nil || len(l.sent) != all {
			t.Error(ago, err, len(l.sent), all)
		}
	}
	w, l := wazuhAPI(t, WazuhAPIConfig{})
	w.Progress.Load = func() *Assessment { return part }
	if got, err := w.Assess(t.Context(), fleet(230), want); err != nil || l.checks != 0 || !reflect.DeepEqual(got.Agents, want.Agents) {
		t.Error("the last result is not used:", err, l.checks)
	}
}
