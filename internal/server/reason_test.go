package server

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Critical findings need a reason when nobody says anything else. An installation that has another default stored keeps it.
func TestReasonsByDefault(t *testing.T) {
	c := liveSettings(t, newIndexer(t, nil), nil)
	file := filepath.Join(t.TempDir(), "a.sqlite")
	settle := func() string {
		t.Helper()
		s := onFile(t, c, file, "a")
		ok(t, s.db.Sync(t.Context()))
		ok(t, s.settleReason(t.Context()))
		return s.base.Reason
	}
	equal(t, "nothing is said", settle(), "critical")
	change := func(work func(*store.Store) error) {
		t.Helper()
		db, err := store.OpenSQLite(t.Context(), file)
		ok(t, err)
		defer db.Close()
		ok(t, work(db))
	}
	change(func(db *store.Store) error {
		return db.Append(t.Context(), []triage.Event{{ID: "a", CVE: "CVE-1", Scope: "all", Value: "*", State: "Risk accepted", Actor: "ann", At: "2027-01-01T00:00:00.000Z"}}, 0, "")
	})
	equal(t, "with a decision", settle(), "critical")
	change(func(db *store.Store) error { return db.SaveBlob(t.Context(), "reason:default", "off") })
	equal(t, "another default is stored", settle(), "off")
	c.Settings.Reason = "always"
	equal(t, "somebody said it", settle(), "always")
}

// Each start notes what is configured in another way than at the last one, once and without a secret.
func TestConfigurationIsNotedAtTheStart(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.sqlite")
	start := func(more map[string]string) *Server {
		t.Helper()
		s := onFile(t, liveSettings(t, newIndexer(t, nil), more), file, "a")
		ok(t, s.db.Sync(t.Context()))
		ok(t, s.settleReason(t.Context()))
		ok(t, s.settleConfiguration(t.Context()))
		return s
	}
	equal(t, "the first start", len(start(nil).configured), 1)
	equal(t, "the same again", len(start(nil).configured), 1)
	connection := `[{"name":"Office","kind":"greenbone","address":"greenbone.example.org","username":"flawforge","passwordEnv":"CONNECTION_OFFICE","group":"Office"}]`
	more := map[string]string{"FIX_VERIFY_DAYS": "14", "SLA": `{"days":{"Critical":90}}`, "CONNECTIONS": connection, "CONNECTION_OFFICE": "secret-of-the-office"}
	s := start(more)
	equal(t, "another configuration", len(s.configured), 2)
	equal(t, "the same after another start", len(start(more).configured), 2)
	changes, err := app.RuleWords(t.Context(), s.configured, s.db)
	ok(t, err)
	equal(t, "one line", len(changes), 1)
	for _, part := range []string{"Remediation deadlines: critical 15 to 90 days", "FIX_VERIFY_DAYS: 7 days to 14 days", "Connection Office: added kind Greenbone; group Office"} {
		if !strings.Contains(changes[0].Text, part) {
			t.Errorf("%q is not in %q", part, changes[0].Text)
		}
	}
	data, err := json.Marshal(s.configured)
	ok(t, err)
	for _, secret := range []string{"secret-of-the-office", "greenbone.example.org", "flawforge", "CONNECTION_OFFICE"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("%s is in the history", secret)
		}
	}
}
