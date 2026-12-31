package server

import (
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
)

// The report tells everybody that the configuration was changed, and administrators how. It is made once for all of them,
// so it does not matter who asks first.
func TestTheConfigurationInTheReport(t *testing.T) {
	for _, order := range [][]string{{"root", "rita", "token", "root"}, {"rita", "root", "token", "rita"}} {
		s, by := withPeople(t, map[string]string{"rita": "reader", "root": "admin"})
		before, after := configuredNow(s.cfg, s.base), configuredNow(s.cfg, s.base)
		before.Others["HOST_GROUPS"], after.Others["HOST_GROUPS"] = []string{"old-* = A"}, []string{"new-* = B"}
		after.At = store.Stamp(time.Now())
		s.configured = []app.Configured{before, after}
		s.mu.Lock()
		s.use(s.build(s.inventory))
		s.mu.Unlock()
		for _, who := range order {
			for _, at := range []string{"/api/v1/comparison", "/api/v1/exports/comparison.csv"} {
				text := by[who].send(s, "GET", at, "", nil).Body.String()
				if !strings.Contains(text, "HOST_GROUPS was changed in the configuration on ") || strings.Contains(text, "new-*") != (who == "root") {
					t.Errorf("%s, %s: %t", who, at, strings.Contains(text, "new-*"))
				}
			}
		}
		last, err := s.fresh().LastDays(t.Context(), s.db, 7, "all", 730)
		ok(t, err)
		if text := strings.Join(last.Rules, "\n"); !strings.Contains(text, "HOST_GROUPS") || strings.Contains(text, "new-*") {
			t.Error("the weekly message:", text)
		}
	}
}
