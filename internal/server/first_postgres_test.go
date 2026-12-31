package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/scan/wazuhtest"
	"github.com/rzvn01/flawforge/internal/testrace"
)

// The whole start with a wrong password: people get in and learn why, the button reads at once although a pause is on, a
// restart after the correction does not wait for that pause either, and an update that cannot read Wazuh says so soon.
func TestFirstStartOnPostgres(t *testing.T) {
	x := wazuhtest.New(1)
	x.SetAgent(wazuhtest.Agent{ID: "web", Name: "web", OS: "Ubuntu 22.04", Status: "active"})
	x.Write(wazuhtest.Record{Agent: "web", Name: "web", OS: "Ubuntu 22.04", Package: "openssl", CVE: "CVE-1", Severity: "High", Score: 7.5, Detected: time.Now().AddDate(0, 0, -40)}, false)
	var status atomic.Int64
	x.Before = func(string) int { return int(status.Load()) }
	web := httptest.NewTLSServer(x)
	t.Cleanup(web.Close)
	for _, how := range []string{"button", "restart", "at once"} {
		t.Run(how, func(t *testing.T) {
			c := liveSettings(t, &indexer{Server: web}, map[string]string{"DATABASE_URL": schema(t), "LISTEN_MINUTES": "15", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password"})
			run := func() *Server {
				s, err := New(t.Context(), c)
				ok(t, err)
				s.poll = 50 * time.Millisecond
				pace := &s.scanner.(*scan.Wazuh).Pace
				pace.Quiet, pace.Rest = time.Nanosecond, time.Nanosecond
				s.Start()
				return s
			}
			me := &person{t: t}
			ready := func(s *Server) func() bool {
				return func() bool { return me.send(s, http.MethodGet, "/ready", "", nil).Code == http.StatusOK }
			}
			found := func(s *Server) func() bool {
				return func() bool { now := s.now.Load(); return now != nil && now.Inv.Count() == 1 }
			}
			if how == "at once" {
				status.Store(0)
				began, s := time.Now(), run()
				defer s.Close()
				equal(t, "ready", ready(s)(), true)
				eventually(t, "the findings", found(s))
				if took := time.Since(began); took > testrace.Time(5*time.Second) {
					t.Errorf("a start without a mistake took %v", took)
				}
				return
			}
			status.Store(http.StatusUnauthorized)
			s := run()
			closed := false
			defer func() {
				if !closed {
					s.Close()
				}
			}()
			equal(t, "ready with a mistake", ready(s)(), true)
			eventually(t, "the problem is known", func() bool { return s.troubleWith(t.Context(), looksBlob) != nil })
			me.signIn(s, "the first password")
			me.v1(s, "PUT /me/password", object{"current": "the first password", "next": "another password"}, 204)
			me.signIn(s, "another password")
			problem := me.v1(s, "GET /sync", nil, 200)["problem"].(map[string]any)
			next, err := time.Parse(time.RFC3339, problem["next"].(string))
			if err != nil || time.Until(next) < time.Minute || !strings.Contains(problem["do"].(string), "INDEXER_PASSWORD") {
				t.Error(problem)
			}
			status.Store(0)
			if how == "button" {
				// The button ends the pause, and the loop can be faster than the button itself then.
				if got := me.v1(s, "POST /sync", nil, 202); got["started"] != true && got["reading"] != true {
					t.Error("nothing reads:", got)
				}
			} else {
				s.Close()
				s = run()
			}
			eventually(t, "the findings", found(s))
			equal(t, "over", me.v1(s, "GET /sync", nil, 200)["problem"], nil)

			// An update with a mistake, some minutes after the last look at Wazuh: the stored findings are shown, and the
			// problem is known before the next round is due.
			s.Close()
			closed = true
			status.Store(http.StatusUnauthorized)
			db, err := pgx.Connect(t.Context(), c.DatabaseURL)
			ok(t, err)
			defer db.Close(t.Context())
			_, err = db.Exec(t.Context(), "UPDATE triage_cache SET created=now()-interval '5 minutes', checked=now()-interval '5 minutes'")
			ok(t, err)
			later := run()
			defer later.Close()
			eventually(t, "ready with what is stored", ready(later))
			equal(t, "findings", found(later)(), true)
			eventually(t, "the problem is known", func() bool { return later.troubleWith(t.Context(), looksBlob) != nil })
			equal(t, "still ready", ready(later)(), true)
		})
	}
}
