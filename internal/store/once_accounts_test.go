package store

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// earlierRows are accounts and tokens as they were stored before.
func earlierRows(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	ok(t, s.exec(ctx, "CREATE TABLE triage_token_makers (hash TEXT PRIMARY KEY, actor TEXT NOT NULL, at TEXT NOT NULL)"))
	ok(t, s.exec(ctx, "INSERT INTO triage_token_makers VALUES ('','','2026-12-23T14:22:20.000Z')"))
	for name, payload := range map[string]string{
		"works":    `{"username":"works","name":"Works","role":"team-reader","groups":["g"],"hash":"h","mustChange":false,"disabled":true,"created":"2026-12-24T10:00:00.000Z","changed":"c","later":1,"teamReaderEnabled":true}`,
		"off":      `{"username":"off","role":"team-reader","groups":["g"],"disabled":true,"teamReaderEnabled":false}`,
		"strange":  `{"username":"strange","role":"team-reader","groups":["g"],"disabled":true,"teamReaderEnabled":"true"}`,
		"analyst":  `{"username":"analyst","role":"team-analyst","groups":["g"]}`,
		"reader":   `{"username":"reader","role":"reader","groups":[],"disabled":true}`,
		"root":     `{"username":"root","role":"admin","groups":[],"created":"2026-12-22T10:00:00.000Z"}`,
		"eva":      `{"username":"eva","role":"admin","groups":[],"created":"2026-12-24T10:00:00.000Z"}`,
		"chosen":   `{"username":"chosen","role":"reader","groups":[],"mustChange":false,"temporary":true}`,
		"not-yet":  `{"username":"not-yet","role":"reader","groups":[],"mustChange":true,"temporary":true}`,
		"new-form": `{"username":"new-form","role":"team-reader","groups":["g"]}`,
	} {
		ok(t, s.exec(ctx, "INSERT INTO triage_users(username,payload) VALUES ($1,$2)", name, payload))
	}
	const used = `"used":"2026-12-29T10:00:00.000Z"`
	for hash, x := range map[string][3]string{ // the payload, and who made it in the other table, since when
		"both":      {`{"name":"both","by":"Root","actor":"local:root","created":"2026-12-23T10:00:00.000Z","expires":"e",` + used + `,"kind":"reports","later":1}`, "local:root", "2026-12-23T10:00:00.000Z"},
		"beside":    {`{"name":"beside","by":"Kim","created":"2026-12-23T10:00:00.000Z","expires":"e","used":null}`, "oid-kim", "2026-12-23T10:00:00.000Z"},
		"alone":     {`{"name":"alone","by":"Kim","actor":"oid-kim","created":"2026-12-23T10:00:00.000Z","expires":"e","used":null}`, "", ""},
		"older":     {`{"name":"older","by":"Root","actor":"local:root","created":"2026-12-23T10:00:00.000Z","expires":"e","used":null}`, "local:root", "2026-12-25T10:00:00.000Z"},
		"answered":  {`{"name":"answered","by":"Eva","actor":"local:eva","created":"2026-12-23T10:00:00.000Z","expires":"e","used":null}`, "local:eva", "2026-12-25T10:00:00.000Z"},
		"next-eva":  {`{"name":"next-eva","by":"Eva","actor":"local:eva","created":"2026-12-22T10:00:00.000Z","expires":"e","used":null}`, "local:eva", "2026-12-23T10:00:00.000Z"},
		"gone":      {`{"name":"gone","by":"Ana","actor":"local:ana","created":"2026-12-23T10:00:00.000Z","expires":"e","used":null}`, "local:ana", "2026-12-25T10:00:00.000Z"},
		"of-nobody": {`{"name":"of-nobody","by":"Root","created":"2026-12-22T10:00:00.000Z","expires":"e",` + used + `}`, "", ""},
	} {
		ok(t, s.exec(ctx, "INSERT INTO triage_tokens(hash,payload) VALUES ($1,$2)", hash, x[0]))
		if x[1] != "" {
			ok(t, s.exec(ctx, "INSERT INTO triage_token_makers VALUES ($1,$2,$3)", hash, x[1], x[2]))
		}
	}
}

func convert(ctx context.Context, s *Store) error {
	return cmp.Or(s.convertAccounts(ctx), s.convertTokens(ctx))
}

// nowPlain checks what they are now.
func nowPlain(t *testing.T, s *Store) {
	t.Helper()
	ctx := t.Context()
	equal(t, "the accounts", must(texts(ctx, s, "SELECT payload FROM triage_users ORDER BY username"))(t), []string{
		`{"username":"analyst","role":"team-analyst","groups":["g"]}`,
		`{"username":"chosen","name":"","role":"reader","groups":[],"hash":"","mustChange":false,"created":"","changed":""}`,
		`{"username":"eva","role":"admin","groups":[],"created":"2026-12-24T10:00:00.000Z"}`,
		`{"username":"new-form","role":"team-reader","groups":["g"]}`,
		`{"username":"not-yet","role":"reader","groups":[],"mustChange":true,"temporary":true}`,
		`{"username":"off","name":"","role":"team-reader","groups":["g"],"hash":"","mustChange":false,"disabled":true,"created":"","changed":""}`,
		`{"username":"reader","role":"reader","groups":[],"disabled":true}`,
		`{"username":"root","role":"admin","groups":[],"created":"2026-12-22T10:00:00.000Z"}`,
		`{"username":"strange","name":"","role":"team-reader","groups":["g"],"hash":"","mustChange":false,"disabled":true,"created":"","changed":""}`,
		`{"username":"works","name":"Works","role":"team-reader","groups":["g"],"hash":"h","mustChange":false,"created":"2026-12-24T10:00:00.000Z","changed":"c","later":1}`,
	})
	got := map[string][3]string{}
	for _, x := range must(s.Tokens(ctx))(t) {
		got[x.Name] = [3]string{x.Actor, x.By, x.Created}
	}
	equal(t, "the tokens", got, map[string][3]string{
		"both": {"local:root", "Root", "2026-12-23T10:00:00.000Z"}, "beside": {"oid-kim", "Kim", "2026-12-23T10:00:00.000Z"}, "alone": {"oid-kim", "Kim", "2026-12-23T10:00:00.000Z"},
		"older":    {"local:root", "Root", "2026-12-23T10:00:00.000Z"}, // the account is older than the token, so nothing else counts
		"answered": {"local:eva", "Eva", "2026-12-25T10:00:00.000Z"},   // the account is newer, and answered for it later
		"next-eva": {"local:eva", "Eva", "2026-12-22T10:00:00.000Z"},   // another account with the name of the one that answered: it stays ended
		"gone":     {"local:ana", "Ana", "2026-12-23T10:00:00.000Z"},   // and so does one without an account
	})
	both := must(s.Token(ctx, "both"))(t)
	equal(t, "the rest of a token", []any{*both.Used, both.Kind, both.Expires, string(both.Unknown["later"])}, []any{"2026-12-29T10:00:00.000Z", "reports", "e", "1"})
	records := must(s.Records(ctx))(t)
	if len(records) != 1 || records[0].Kind != TokenDeleted || records[0].Subject != "of-nobody" || records[0].Name != "FlawForge" || records[0].Note == "" {
		t.Errorf("the audit trail: %+v", records)
	}
}

func TestAccountsAndTokensAreConvertedOnce(t *testing.T) {
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "db")
	s := must(OpenSQLite(ctx, file))(t)
	earlierRows(t, s)
	for range 3 {
		ok(t, s.Close())
		s = must(OpenSQLite(ctx, file))(t)
		nowPlain(t, s)
	}
	makers := func() int {
		return len(must(texts(ctx, s, "SELECT name FROM sqlite_master WHERE name='triage_token_makers'"))(t))
	}
	equal(t, "the table that the other replica still reads", makers(), 1)

	// That one goes on for a moment: it makes a token and changes an account.
	ok(t, s.exec(ctx, `INSERT INTO triage_tokens(hash,payload) VALUES ('late','{"name":"late","actor":"local:root","created":"2026-12-31T10:00:00.000Z"}')`))
	ok(t, s.exec(ctx, "INSERT INTO triage_token_makers VALUES ('late','local:root','2026-12-31T10:00:00.000Z')"))
	ok(t, s.exec(ctx, `UPDATE triage_users SET payload='{"username":"works","role":"team-reader","groups":["g"],"disabled":true,"teamReaderEnabled":true}' WHERE username='works'`))
	ok(t, convert(ctx, s))
	equal(t, "an account that it changed", must(s.User(ctx, "works"))(t).Disabled, false)
	// It takes a converted account for disabled and can write that back. Whoever is enabled here afterwards stays that way.
	ok(t, s.exec(ctx, `UPDATE triage_users SET payload='{"username":"works","role":"team-reader","groups":["g"],"disabled":true,"teamReaderEnabled":false}' WHERE username='works'`))
	must(s.ChangeUser(ctx, "works", func(u *User) bool { u.Disabled = false; return true }))(t)
	for range 2 {
		ok(t, convert(ctx, s))
		equal(t, "an account that was enabled again", must(s.User(ctx, "works"))(t).Disabled, false)
	}
	// Whoever is disabled in this version stays that way.
	must(s.ChangeUser(ctx, "works", func(u *User) bool { u.Disabled = true; return true }))(t)
	ok(t, s.exec(ctx, "UPDATE triage_token_makers SET at=$1 WHERE hash=''", Stamp(time.Now().Add(-25*time.Hour))))
	ok(t, convert(ctx, s))
	equal(t, "the table a day later", makers(), 0)
	ok(t, convert(ctx, s))
	equal(t, "disabled", must(s.User(ctx, "works"))(t).Disabled, true)
	equal(t, "the tokens", len(must(s.Tokens(ctx))(t)), 8)
	ok(t, s.Close())
}

func TestReplicasConvertTogether(t *testing.T) {
	a, b := two(t)
	earlierRows(t, a)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var errs [2]error
	both(func() { errs[0] = convert(ctx, a) }, func() { errs[1] = convert(ctx, b) })
	ok(t, errors.Join(errs[:]...))
	nowPlain(t, a)
	for range 10 { // which of the two is faster is not the same every time
		ok(t, b.exec(ctx, "UPDATE triage_token_makers SET at=$1 WHERE hash=''", Stamp(time.Now().Add(-25*time.Hour))))
		both(func() { errs[0] = convert(ctx, a) }, func() { errs[1] = convert(ctx, b) })
		ok(t, errors.Join(errs[:]...))
		equal(t, "the table a day later", len(must(texts(ctx, a, "SELECT 'x' WHERE to_regclass('triage_token_makers') IS NOT NULL"))(t)), 0)
		ok(t, a.exec(ctx, "CREATE TABLE triage_token_makers (hash TEXT PRIMARY KEY, actor TEXT NOT NULL, at TEXT NOT NULL)"))
		ok(t, a.exec(ctx, "INSERT INTO triage_token_makers VALUES ('','converted','')"))
	}
	nowPlain(t, b)
}

// A new installation has nothing to convert.
func TestNothingToConvert(t *testing.T) {
	s := demo(t)
	ok(t, convert(t.Context(), s))
	equal(t, "tables", len(must(texts(t.Context(), s, "SELECT name FROM sqlite_master WHERE name='triage_token_makers'"))(t)), 0)
	equal(t, "records", len(must(s.Records(t.Context()))(t)), 0)
}
