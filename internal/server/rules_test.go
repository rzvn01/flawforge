package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"testing"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
)

// What a replica remembers about the changes of the settings is the same as if it went through all of them again, also after
// another replica has saved and after the database has lost some.
func TestTheLastChangesOfTheSettings(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "shared.sqlite")
	var dbs []*store.Store
	for range 2 {
		db, err := store.OpenSQLite(ctx, file)
		ok(t, err)
		defer db.Close()
		dbs = append(dbs, db)
	}
	outside := mustOpen(t, file)
	defer outside.Close()
	longer := config.Standard()
	longer.SLA.KEV = 40
	conf := []app.Configured{{Settings: config.Standard()}, {At: "2027-01-01T00:00:00.0050Z", Settings: longer}, {At: "2028", Settings: config.Standard()}}
	logs := []*ruleLog{{}, {}}
	saved := 0
	for step := range 400 {
		k := r.IntN(2)
		db, at := dbs[k], fmt.Sprintf("2027-01-01T00:00:00.%04dZ", step)
		ok(t, db.Sync(ctx))
		if n := db.Settings().N; r.IntN(3) > 0 {
			ok(t, db.SaveSettings(ctx, store.SettingsChange{Values: map[string]json.RawMessage{"sla": json.RawMessage(fmt.Sprintf(`{"kev":%d}`, 1+r.IntN(30)))}, Changed: []string{"sla"}, Name: "Root", At: at}, n))
			saved++
		} else if n > 3 && r.IntN(15) == 0 {
			_, err := outside.Exec("DELETE FROM triage_settings WHERE seq>$1", n-1-r.IntN(3))
			ok(t, err)
			ok(t, db.Sync(ctx))
		}
		count, last, err := logs[k].upTo(ctx, conf, db)
		ok(t, err)
		all, err := app.RuleWords(ctx, conf, db)
		ok(t, err)
		equal(t, fmt.Sprint("step ", step), []any{count, last}, []any{len(all), append([]app.RuleChange(nil), all[max(0, len(all)-mostRules):]...)})
	}
	if saved < 200 {
		t.Error(saved)
	}
}

// A page asks for the new saves only.
func TestEarlierSavesAreReadOnce(t *testing.T) {
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "shared.sqlite")
	db, err := store.OpenSQLite(ctx, file)
	ok(t, err)
	defer db.Close()
	outside := mustOpen(t, file)
	defer outside.Close()
	save := func() {
		t.Helper()
		n := db.Settings().N
		ok(t, db.SaveSettings(ctx, store.SettingsChange{Values: map[string]json.RawMessage{"notice": json.RawMessage(fmt.Sprintf(`"%d"`, n))}, Changed: []string{"notice"}, Name: "Root", At: fmt.Sprint("2027-01-01T", n)}, n))
	}
	for range 200 {
		save()
	}
	l := &ruleLog{}
	count, _, err := l.upTo(ctx, nil, db)
	ok(t, err)
	equal(t, "first", count, 200)
	_, err = outside.Exec("UPDATE triage_settings SET payload='not to be read' WHERE seq<200")
	ok(t, err)
	save()
	count, last, err := l.upTo(ctx, nil, db)
	ok(t, err)
	equal(t, "then", []any{count, len(last), last[49].Text, last[0].Text}, []any{201, 50, `Notice: "199" to "200"`, `Notice: "150" to "151"`})
}

func mustOpen(t *testing.T, file string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", file+"?_pragma=busy_timeout(5000)")
	ok(t, err)
	return db
}
