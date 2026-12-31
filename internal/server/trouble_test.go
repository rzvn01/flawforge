package server

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/config"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/store"
)

// asReader has everybody look with the rights of a reader.
func asReader(s *Server) *Server {
	s.auth = auth.Demo(accounts{s.db}, false)
	return s
}

// The mistakes that everybody makes who connects Wazuh for the first time. The page says what is wrong and names the
// setting, others than administrators learn only that it is, and the pod is ready, or nobody would see the page.
func TestFirstStartWithAMistake(t *testing.T) {
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	for name, c := range map[string]struct {
		settings map[string]string
		answer   func(http.ResponseWriter, *http.Request)
		text, do string
	}{
		"password":      {settings: map[string]string{"INDEXER_PASSWORD": "a wrong one"}, text: "refused the user name or the password (401)", do: "INDEXER_PASSWORD"},
		"nobody there":  {settings: map[string]string{"INDEXER_URL": "https://localhost:1"}, text: "refuses the connection", do: "the container itself"},
		"no such name":  {settings: map[string]string{"INDEXER_URL": "https://wazuh.invalid:9200"}, text: "wazuh.invalid", do: "Check"},
		"certificate":   {settings: map[string]string{"EXTRA_CA_CERTS": ""}, text: "is not trusted", do: "WAZUH_ROOT_CA"},
		"without TLS":   {settings: map[string]string{"INDEXER_URL": strings.Replace(plain.URL, "http:", "https:", 1)}, text: "does not speak TLS", do: "port"},
		"no rights":     {answer: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, text: "may not read the findings", do: "wazuh-states-vulnerabilities-*"},
		"no such index": {answer: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, text: "There is no index wazuh-states-vulnerabilities-*", do: "WAZUH_INDEX"},
		"no index like it": {settings: map[string]string{"LISTEN_MINUTES": "15"}, answer: func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"took":1,"timed_out":false,"_shards":{"total":0,"successful":0,"skipped":0,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"max_score":0.0,"hits":[]}}`))
		}, text: "There is no index wazuh-states-vulnerabilities-*", do: "WAZUH_INDEX"},
		"nothing found yet": {answer: func(w http.ResponseWriter, _ *http.Request) {
			w.Write([]byte(`{"timed_out":false,"_shards":{"total":1,"failed":0},"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}`))
		}, text: "Wazuh has no findings in wazuh-states-vulnerabilities-*", do: "vulnerability detection is on"},
		"the dashboard": {answer: func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("<html>")) }, text: "not like a Wazuh indexer", do: "INDEXER_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
			if c.answer != nil {
				x.Config.Handler = http.HandlerFunc(c.answer)
			}
			s, me := onFile(t, liveSettings(t, x, c.settings), ":memory:", "a"), &person{t: t}
			ok(t, s.prepareFirst(t.Context()))
			equal(t, "before the first attempt", me.send(s, http.MethodGet, "/ready", "", nil).Code, 200)
			equal(t, "nothing is wrong yet", me.v1(s, "GET /sync", nil, 200)["problem"], nil)
			_, err := s.scan(t.Context(), nil)
			if err == nil {
				t.Fatal("it was read")
			}
			s.reading.Store(false)
			s.wentWrong(t.Context(), err)
			equal(t, "ready", me.send(s, http.MethodGet, "/ready", "", nil).Code, 200)
			state := me.v1(s, "GET /summary", nil, 200)["sync"].(map[string]any)
			problem := state["problem"].(map[string]any)
			if !strings.Contains(problem["text"].(string), c.text) || !strings.Contains(problem["do"].(string), c.do) || state["missing"] != true {
				t.Error(state)
			}
			row := me.v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
			equal(t, "on the page of the scanners", row["problem"], problem["text"])
			if strings.Contains(problem["text"].(string)+problem["do"].(string), "secret") {
				t.Error("a password is shown")
			}
			hidden := me.v1(asReader(s), "GET /sync", nil, 200)["problem"].(map[string]any)
			if hidden["do"] != nil || strings.Contains(hidden["text"].(string), x.URL[8:]) || !strings.Contains(hidden["text"].(string), "Ask your administrator") {
				t.Error("for readers:", hidden)
			}
		})
	}
}

// An address where nobody answers takes too long for a test, so only its error is made here.
func TestNobodyAnswersInTime(t *testing.T) {
	text, do := explain(fromWazuh{&url.Error{Op: "Post", URL: "https://10.0.0.1:9200", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}}}, "https://10.0.0.1:9200", "i")
	if !strings.Contains(text, "10.0.0.1:9200 does not answer in time") || !strings.Contains(do, "firewall") {
		t.Error(text, do)
	}
}

// Wazuh answers and the database takes nothing: the page does not send people to Wazuh, and the failures are counted.
func TestReadButNotSaved(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
	s, me := onFile(t, liveSettings(t, x, nil), ":memory:", "a"), &person{t: t}
	ok(t, s.prepareFirst(t.Context()))
	for range 3 {
		_, err := s.scan(t.Context(), nil)
		ok(t, err)
		s.reading.Store(false)
		s.letGo()
		s.wentWrong(t.Context(), errors.New("no space"))
	}
	problem := me.v1(s, "GET /sync", nil, 200)["problem"].(map[string]any)
	if problem["times"] != 3.0 || !strings.Contains(problem["text"].(string), "could not be saved") {
		t.Error(problem)
	}
	readFirst(t, s)
	equal(t, "over", s.troubleWith(t.Context(), looksBlob) == nil, true)
}

// What other scanners report does not wait for Wazuh, and joins it when it comes.
func TestReportsBeforeWazuh(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
	file := t.TempDir() + "/a.sqlite"
	c := liveSettings(t, x, nil)
	s, me := onFile(t, c, file, "a"), &person{t: t}
	ok(t, s.prepareFirst(t.Context()))
	hand(t, s, "trivy", "image", "shop:1", finding("CVE-2026-0005", "High", "1", "2"))
	me.decide(s, "CVE-2026-0005", "Duplicate")
	equal(t, "without Wazuh", me.v1(s, "GET /summary", nil, 200)["total"], 1)

	again := onFile(t, c, file, "b")
	ok(t, again.startReports(t.Context()))
	ok(t, again.prepareFirst(t.Context()))
	state := me.v1(again, "GET /summary", nil, 200)
	equal(t, "at once after a restart", state["total"], 1)
	equal(t, "without a problem before the first attempt", state["sync"].(map[string]any)["problem"], nil)

	readFirst(t, again)
	state = me.v1(again, "GET /summary", nil, 200)
	equal(t, "with Wazuh", state["total"], 2)
	equal(t, "missing", state["sync"].(map[string]any)["missing"], nil)
	equal(t, "decided", me.stateOf(again, "CVE-2026-0005"), "Duplicate")
	equal(t, "stale", again.stale.Load(), false)
}

// readFirst reads Wazuh like the first round of the loop: with nothing to compare with.
func readFirst(t *testing.T, s *Server) {
	t.Helper()
	inv, err := s.scan(t.Context(), nil)
	ok(t, err)
	s.reading.Store(false)
	ok(t, s.take(t.Context(), &store.Snapshot{Inventory: inv, Version: "first"}, time.Now()))
}

// A replica that cannot read Wazuh must not take the place of one that shows its findings: it says why, but is not ready.
func TestUpdateThatCannotReadWazuh(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}})
	file := t.TempDir() + "/a.sqlite"
	s, me := onFile(t, liveSettings(t, x, nil), file, "a"), &person{t: t}
	readFirst(t, s)
	next := onFile(t, liveSettings(t, x, map[string]string{"INDEXER_PASSWORD": "a wrong one"}), file, "b")
	ok(t, next.prepareFirst(t.Context()))
	_, err := next.scan(t.Context(), nil)
	next.reading.Store(false)
	next.wentWrong(t.Context(), err)
	equal(t, "ready", me.send(next, http.MethodGet, "/ready", "", nil).Code, 503)
	before := len(next.db.Trend())
	ok(t, next.saveFigures(t.Context()))
	equal(t, "figures that are too low are not saved", len(next.db.Trend()) == before && next.figured == "", true)
	state := me.v1(next, "GET /summary", nil, 200)["sync"].(map[string]any)
	if why := state["problem"].(map[string]any); !strings.Contains(why["do"].(string), "INDEXER_PASSWORD") {
		t.Error(why)
	}
	// The hosts of Wazuh are not known, so no report can be joined with them.
	_, err = next.takeReports(t.Context(), []parser.Report{{Scanner: "trivy", Asset: parser.Asset{Kind: "host", Name: "web"}}}, handedBy{who: "test"})
	if err == nil || !strings.Contains(err.Error(), "hosts of Wazuh") {
		t.Error("a report was taken:", err)
	}
	// The button works there too.
	done := make(chan struct{})
	go func() { <-next.sync; close(done) }()
	equal(t, "asked", me.v1(next, "POST /sync", nil, 202)["started"], true)
	<-done

	// The working one learns of it, and forgets it with the next read.
	equal(t, "still ready", me.send(s, http.MethodGet, "/ready", "", nil).Code, 200)
	equal(t, "known", s.troubleWith(t.Context(), looksBlob) != nil, true)
	readNow(t, s, "two")
	equal(t, "over", s.troubleWith(t.Context(), looksBlob) == nil, true)
}

// serveMistake is TestServePages for ui/tests/first.js: a first start with a mistake in the settings, which somebody
// corrects at the second attempt after the first. With "update" the database knows findings of Wazuh already.
func serveMistake(t *testing.T, c *config.Config, mistake string) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}, "db": {"CVE-2026-0001", "CVE-2026-0002"}})
	live := liveSettings(t, x, nil)
	live.Origin = c.Origin
	s := onFile(t, live, ":memory:", "a")
	withAccounts(t, s)
	var corrected atomic.Bool
	right := x.Config.Handler
	switch mistake {
	case "reports":
		s.goWithout()
		hand(t, s, "trivy", "image", "registry.example.org/shop/web:1", finding("CVE-2026-0005", "High", "1", "2"))
	case "update":
		ok(t, s.db.RecordHosts(t.Context(), today(), []store.HostDay{{ID: "web@web", Name: "web"}}))
	}
	x.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if corrected.Load() {
			right.ServeHTTP(w, r)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	ok(t, s.prepareFirst(t.Context()))
	s.background(func() {
		for tries := 0; ; tries++ {
			corrected.Store(tries >= 2)
			inv, err := s.scan(s.quit, nil)
			if s.reading.Store(false); err != nil {
				s.wentWrong(s.quit, err)
			} else {
				ok(t, s.take(s.quit, &store.Snapshot{Inventory: inv, Version: "first"}, time.Now()))
			}
			s.asked.Store(false)
			select {
			case <-s.sync:
			case <-s.quit.Done():
				return
			}
		}
	})
	servePages(t, s, s.origin, strings.TrimPrefix(c.Origin, "http://127.0.0.1:"))
}
