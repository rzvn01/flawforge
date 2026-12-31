package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/jackc/pgx/v5"

	"github.com/rzvn01/flawforge/internal/triage"
)

func ptr[T any](v T) *T { return &v }

func demo(t *testing.T) *Store {
	t.Helper()
	s, err := OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// must is for calls with one result: must(s.Users(ctx))(t).
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		ok(t, err)
		return v
	}
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s: got %+v, want %+v", what, got, want)
	}
}

func refused(t *testing.T, err error, status int) {
	t.Helper()
	if e, is := errors.AsType[*Error](err); !is || e.Status != status {
		t.Fatalf("got %v, want an error with status %d", err, status)
	}
}

func ids(events []triage.Event) (out []string) {
	for _, e := range events {
		out = append(out, e.ID)
	}
	return
}

func event(id string) triage.Event { return triage.Event{ID: id} }

func TestDecisionsAreSavedTogetherAndOnlyOnTheLatestRevision(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	refused(t, s.Append(ctx, nil, 0, ""), 400)
	ok(t, s.Append(ctx, []triage.Event{event("a"), event("b")}, 0, ""))
	refused(t, s.Append(ctx, []triage.Event{event("x")}, 1, ""), 409)
	// Somebody else took the number after the next one: neither of the two may stay.
	ok(t, s.exec(ctx, `INSERT INTO triage_events(seq,payload) VALUES (4,'{"id":"d"}')`))
	refused(t, s.Append(ctx, []triage.Event{event("x"), event("y")}, 2, ""), 409)
	refused(t, s.Sync(ctx), 503)
	ok(t, s.exec(ctx, `INSERT INTO triage_events(seq,payload) VALUES (3,'{"id":"c"}')`))
	ok(t, s.Sync(ctx))
	equal(t, "history", ids(s.Events()), []string{"a", "b", "c", "d"})
}

func TestAnEarlierHistoryStaysAsItWas(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.Append(ctx, []triage.Event{event("a")}, 0, ""))
	before := s.Events()
	_ = append(before, event("mine"))
	ok(t, s.Append(ctx, []triage.Event{event("b")}, 1, ""))
	equal(t, "before", ids(before), []string{"a"})
	equal(t, "after", ids(s.Events()), []string{"a", "b"})
}

func TestTheDatabaseIsReadAgainAfterARestart(t *testing.T) {
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "demo.sqlite")
	s := must(OpenSQLite(ctx, file))(t)
	full := triage.Event{ID: "a", CVE: "CVE-1", Scope: "selection", Reason: "a < b & c", Hosts: []string{"h"}, Count: ptr(1), Waiting: true}
	setting := SettingsChange{Values: map[string]json.RawMessage{"sla": json.RawMessage(`{"kev":14,"later":[1]}`)}, Changed: []string{"sla"}, At: Stamp(time.Now())}
	ok(t, s.Append(ctx, []triage.Event{full}, 0, ""))
	ok(t, s.SaveSettings(ctx, setting, 0))
	refused(t, s.SaveSettings(ctx, setting, 0), 409)
	for _, p := range []TrendPoint{{Date: "2026-12-02", Values: []int{1}}, {Date: "2026-12-01", Values: []int{2}}, {Date: "2026-12-02", Values: []int{3}}} {
		ok(t, s.RecordTrend(ctx, p))
	}
	ok(t, s.Close())
	s = must(OpenSQLite(ctx, file))(t)
	defer s.Close()
	equal(t, "events", s.Events(), []triage.Event{full})
	equal(t, "settings", []any{s.Settings().N, s.Settings().Last}, []any{1, setting})
	equal(t, "trend", s.Trend(), []TrendPoint{{Date: "2026-12-01", Values: []int{2}}, {Date: "2026-12-02", Values: []int{3}}})
}

func TestSettingsSavedByAnotherAdministrator(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.exec(ctx, `INSERT INTO triage_settings(seq,payload) VALUES (1,'{"values":{"approval":"admin"}}')`))
	refused(t, s.SaveSettings(ctx, SettingsChange{}, 0), 409)
	ok(t, s.Sync(ctx))
	equal(t, "approval", string(s.Settings().Last.Values["approval"]), `"admin"`)
}

func TestAReopenedFindingCountsOnceUntilItIsFixedAgain(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	row := []triage.Change{{CVE: "CVE-1", Host: "a", Name: "A", Group: "G", Severity: 3, Days: 12, OnTime: 1}}
	pair := []triage.Change{{CVE: "CVE-1", Host: "a"}, {CVE: "CVE-1", Host: "b"}, {CVE: "CVE-2", Host: "a"}}
	for _, step := range []struct {
		kind, day string
		found     []triage.Change
	}{
		{Fixed, "2026-11-01", pair[:1]},
		{Reopened, "2026-11-05", nil},
		{Fixed, "2026-11-20", pair[:1]},
		{Reopened, "2026-11-20", nil},
	} {
		ok(t, s.AddChanges(ctx, step.kind, step.day, row))
		equal(t, step.kind+" "+step.day, must(s.FixedBefore(ctx, pair))(t), step.found)
	}
}

func TestChangesAreKeptOnceAndCounted(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	equal(t, "none yet", must(s.HasChanges(ctx))(t), false)
	proof := &triage.Proof{By: triage.Wazuh, Again: true}
	one := triage.Change{CVE: "CVE-1", Host: "a", Name: "A", Group: "G", Severity: 3, Days: 12, OnTime: 1, Proof: proof}
	two := triage.Change{CVE: "CVE-1", Host: "b", Name: "B", Severity: 3, Days: 4, Proof: proof}
	ok(t, s.AddChanges(ctx, Fixed, "2026-12-01", []triage.Change{one, two}))
	ok(t, s.AddChanges(ctx, Fixed, "2026-12-01", []triage.Change{one}))
	ok(t, s.AddChanges(ctx, Reopened, "2026-12-02", []triage.Change{{CVE: "CVE-2", Host: "a", Name: "A", Group: "G", Severity: 4}}))
	equal(t, "some now", must(s.HasChanges(ctx))(t), true)
	const since = "2026-11-01"
	equal(t, "days", must(s.ChangesByDay(ctx, since, nil))(t), []DayCount{{"2026-12-01", Fixed, 2}, {"2026-12-02", Reopened, 1}})
	var hosts []Repair
	ok(t, s.EachRepair(ctx, Span{First: since, Last: "2026-12-31"}, func(r *Repair) { hosts = append(hosts, *r) }))
	equal(t, "hosts", hosts, []Repair{{"a", Fixed, 3, 12, true, 1}, {"a", Reopened, 4, 0, false, 1}, {"b", Fixed, 3, 4, false, 1}})
	back := Change{"2026-12-02", "CVE-2", "a", Reopened, 4, nil, nil, "A", "G", "", "", "", nil}
	equal(t, "host", must(s.ChangesOfHost(ctx, "a", 200))(t), []Change{back, {"2026-12-01", "CVE-1", "a", Fixed, 3, ptr(12), ptr(1), "A", "G", "", "", "", nil}})
	equal(t, "CVE", must(s.ChangesOfCVE(ctx, "CVE-2", 200))(t), []Change{back})
	equal(t, "recent", must(s.RecentChanges(ctx, since, 1))(t), []Change{back})
	ok(t, s.PruneChanges(ctx, "2026-12-02"))
	equal(t, "after the clean-up", must(s.RecentChanges(ctx, since, 10))(t), []Change{back})
}

func TestPendingFixes(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	row := triage.Change{CVE: "CVE-9", Host: "a", Name: "A", Severity: 2, Days: 4, OnTime: 1, Day: "2026-12-20"}
	first := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	ok(t, s.AddPending(ctx, []triage.Pending{{Change: triage.Change{CVE: "CVE-9", Host: "a", Day: "2026-12-19"}, Since: first.Add(-24 * time.Hour)}}))
	ok(t, s.AddPending(ctx, []triage.Pending{{Change: row, Since: first}}))
	rows := must(s.Pending(ctx))(t)
	equal(t, "the last time counts", rows, []triage.Pending{{Change: row, Since: first}})
	ok(t, s.DropPending(ctx, rows))
	var many []triage.Pending
	for i := range 1203 {
		many = append(many, triage.Pending{Change: triage.Change{CVE: fmt.Sprint("CVE-", i), Host: fmt.Sprint("h", i%7)}, Since: first})
	}
	ok(t, s.AddPending(ctx, many))
	rows = must(s.Pending(ctx))(t)
	equal(t, "saved in batches", len(rows), 1203)
	rows = slices.DeleteFunc(rows, func(p triage.Pending) bool { return p.CVE >= "CVE-1200" && len(p.CVE) == 8 })
	ok(t, s.DropPending(ctx, rows))
	equal(t, "left", len(must(s.Pending(ctx))(t)), 3)
	equal(t, "nothing to tidy", must(s.Tidy(ctx))(t), int64(0))
}

// A finding can end without a row for the history, because its CVE is still open on the host. It does not wait any more.
func TestLeavingWithoutARowEndsTheWait(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	gone := triage.Pending{Change: triage.Change{CVE: "CVE-9", Host: "a", Day: "2026-12-20"}, Since: time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)}
	stays := gone
	stays.Host = "b"
	ok(t, s.AddPending(ctx, []triage.Pending{gone, stays}))
	ok(t, s.LeaveUnproven(ctx, "2026-12-21", nil, nil))
	equal(t, "nothing ended", len(must(s.Pending(ctx))(t)), 2)
	ok(t, s.LeaveUnproven(ctx, "2026-12-21", nil, []triage.Pending{gone}))
	equal(t, "waiting", must(s.Pending(ctx))(t), []triage.Pending{stays})
}

func TestTeamsThatAreGoneDoNotCountTwice(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.RecordTeams(ctx, "2026-12-01", []TeamCount{{"gone", 5, 1}, {"a", 2, 0}}))
	ok(t, s.RecordTeams(ctx, "2026-12-02", []TeamCount{{"none", 7, 1}}))
	ok(t, s.RecordTeams(ctx, "2026-12-02", []TeamCount{{"a", 7, 1}}))
	equal(t, "all", must(s.TeamTrend(ctx, "all", "2026-12-01"))(t), []TeamDay{{"2026-12-01", 7, 1}, {"2026-12-02", 7, 1}})
	equal(t, "one", must(s.TeamTrend(ctx, "a", "2026-12-02"))(t), []TeamDay{{"2026-12-02", 7, 1}})
}

func TestFieldsOfANewerVersionSurvive(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.exec(ctx, `INSERT INTO triage_users(username,payload) VALUES ('ana','{"username":"ana","role":"admin","lockedUntil":null,"later":{"x":[1,2]}}')`))
	ok(t, s.exec(ctx, `INSERT INTO triage_tokens(hash,payload) VALUES ('h','{"name":"grafana","used":null,"later":1}')`))
	ok(t, s.exec(ctx, `INSERT INTO triage_views(owner,name,payload) VALUES ('ana','v','{"name":"v","start":true,"later":"y"}')`))

	u := must(s.ChangeUser(ctx, "ana", func(u *User) bool { u.Failed++; return true }))(t)
	ok(t, s.AddUser(ctx, User{Username: "kim"}, "local:kim", &Record{ID: "k1"}))
	if _, err := s.ChangeUserWith(ctx, "kim", func(u *User) (*Record, bool) { u.Role = "admin"; return &Record{ID: "k1"}, true }); err == nil {
		t.Error("changed without its record")
	}
	equal(t, "the role", must(s.User(ctx, "kim"))(t).Role, "")
	ok(t, s.DeleteUser(ctx, "kim", "local:kim", &Record{ID: "k2"}))
	equal(t, "failed", u.Failed, 1)
	ok(t, s.UseToken(ctx, "h", "2026-12-22T10:00:00.000Z"))
	view := must(s.Views(ctx, "ana"))(t)[0]
	view.Start = false
	ok(t, s.SaveView(ctx, "ana", view))

	equal(t, "user", string(must(s.User(ctx, "ana"))(t).Unknown["later"]), `{"x":[1,2]}`)
	equal(t, "token", string(must(s.Tokens(ctx))(t)[0].Unknown["later"]), `1`)
	equal(t, "view", string(must(s.Views(ctx, "ana"))(t)[0].Unknown["later"]), `"y"`)
}

func TestAccountsChangeFromWhatIsStoredNow(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	ok(t, s.SaveUser(ctx, User{Username: "u"}))
	runs := 0
	u := must(s.ChangeUser(ctx, "u", func(u *User) bool {
		if runs++; runs == 1 {
			ok(t, s.SaveUser(ctx, User{Username: "u", Disabled: true}))
		}
		u.Failed++
		return true
	}))(t)
	equal(t, "ran again on the new record", []any{runs, u.Disabled, u.Failed}, []any{2, true, 1})
	equal(t, "refused", must(s.ChangeUser(ctx, "u", func(*User) bool { return false }))(t), (*User)(nil))
	n := 0
	_, err := s.ChangeUser(ctx, "u", func(*User) bool {
		n++
		ok(t, s.SaveUser(ctx, User{Username: "u", Failed: 100 + n}))
		return true
	})
	refused(t, err, 409)
	ok(t, s.DeleteUser(ctx, "u", "local:u", &Record{ID: "u"}))
	equal(t, "deleted", must(s.ChangeUser(ctx, "u", func(*User) bool { return true }))(t), (*User)(nil))
	equal(t, "list", must(s.Users(ctx))(t), []User{})
}

func TestTokensCommentsTicketsAndViews(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	token := Token{Hash: "h", Name: "grafana"}
	ok(t, s.SaveToken(ctx, token))
	equal(t, "tokens", must(s.Tokens(ctx))(t), []Token{token})
	ok(t, s.DeleteToken(ctx, "h", &Record{ID: "h"}))
	ok(t, s.UseToken(ctx, "h", "2026-12-22T10:00:00.000Z"))
	equal(t, "a deleted token stays away", must(s.Token(ctx, "h"))(t), (*Token)(nil))

	one, two := Comment{ID: "1", CVE: "CVE-1", At: "2026-12-22T10:00:00.000Z", Text: "x"}, Comment{ID: "2", CVE: "CVE-1", At: "2026-12-21T10:00:00.000Z"}
	ok(t, s.AddComment(ctx, one))
	ok(t, s.AddComment(ctx, two))
	equal(t, "comments", must(s.Comments(ctx, "CVE-1"))(t), []Comment{two, one})
	gone := Record{ID: "2", Kind: CommentDeleted, CVE: "CVE-1", At: "2026-12-22T11:00:00.000Z", Actor: "local:root", Of: "local:ana"}
	equal(t, "deleted", must(s.DeleteComment(ctx, "2", &gone))(t), true)
	equal(t, "deleted twice", must(s.DeleteComment(ctx, "2", &gone))(t), false)
	equal(t, "what stays", must(s.RecordsOf(ctx, "CVE-1"))(t), []Record{gone})
	equal(t, "all that was deleted", len(must(s.Records(ctx))(t)), 2)
	// Without its entry, nothing is deleted.
	if _, err := s.DeleteComment(ctx, "1", &gone); err == nil {
		t.Error("an entry replaced another one")
	}
	equal(t, "comments left", must(s.Comments(ctx, "CVE-1"))(t), []Comment{one})

	older, newer := Ticket{ID: "1", CVE: "CVE-1", At: "2026-12-21T10:00:00.000Z", Number: "7", Hosts: []string{"h"}}, Ticket{ID: "2", CVE: "CVE-2", At: "2026-12-22T10:00:00.000Z", URL: ptr("https://tickets.example.org/8")}
	read := func(from func(func(Ticket)) error) (all []Ticket) {
		ok(t, from(func(x Ticket) { all = append(all, x) }))
		return
	}
	ok(t, s.AddTicket(ctx, older))
	ok(t, s.AddTicket(ctx, newer))
	equal(t, "tickets", read(func(each func(Ticket)) error { return s.Tickets(ctx, each) }), []Ticket{newer, older})
	equal(t, "tickets of a CVE", read(func(each func(Ticket)) error { return s.TicketsOf(ctx, "CVE-1", each) }), []Ticket{older})
	equal(t, "one ticket", must(s.Ticket(ctx, "2"))(t), &newer)
	equal(t, "no ticket", must(s.Ticket(ctx, "3"))(t), (*Ticket)(nil))
	step := Ticket{ID: "4", Update: "openssl", At: "2026-12-20T10:00:00.000Z", CVEs: []string{"CVE-1", "CVE-3"}, Hosts: []string{"h", "i"}, On: [][]int{{0, 1}, {1}}, State: TicketOpen}
	ok(t, s.AddTicket(ctx, step))
	equal(t, "a step is in the list of its CVEs", read(func(each func(Ticket)) error { return s.TicketsOf(ctx, "CVE-1", each) }), []Ticket{older, step})
	equal(t, "and in no other", read(func(each func(Ticket)) error { return s.TicketsOf(ctx, "CVE-2", each) }), []Ticket{newer})
	var found []string
	step.Findings(func(n int, cve string) { found = append(found, step.Hosts[n]+" "+cve) })
	equal(t, "findings", found, []string{"h CVE-1", "h CVE-3", "i CVE-3"})
	ok(t, s.ChangeTicket(ctx, "4", func(x *Ticket) bool { x.State = TicketClosed; return true }))
	ok(t, s.ChangeTicket(ctx, "4", func(x *Ticket) bool { x.State = TicketGone; return false }))
	ok(t, s.ChangeTicket(ctx, "none", func(*Ticket) bool { return true }))
	equal(t, "changed", must(s.Ticket(ctx, "4"))(t).State, TicketClosed)

	// Ticket systems are apart from the connections to scanners.
	ok(t, s.ChangeDesk(ctx, "a", "", json.RawMessage("{}"), &ConnectionChange{Connection: "a", At: "2026-12-20T10:00:00.000Z"}))
	equal(t, "ticket systems", []int{len(must(s.Desks(ctx))(t)), len(must(s.DeskChanges(ctx, "a", 9))(t)), len(must(s.Connections(ctx))(t)), len(must(s.ConnectionChanges(ctx, "a", 9))(t))}, []int{1, 1, 0, 0})
	equal(t, "marks", must(s.DesksMark(ctx))(t) != "" && must(s.ConnectionsMark(ctx))(t) == "", true)
	if err := s.ChangeDesk(ctx, "a", "another", nil, nil); err != ErrChanged {
		t.Error(err)
	}

	ok(t, s.SaveView(ctx, "ana", View{Name: "v", Page: "Hosts"}))
	ok(t, s.SaveView(ctx, "ana", View{Name: "v", Page: "Teams"}))
	equal(t, "views", must(s.Views(ctx, "ana"))(t), []View{{Name: "v", Page: "Teams"}})
	ok(t, s.DeleteView(ctx, "ana", "v"))
	equal(t, "no views", must(s.Views(ctx, "ana"))(t), []View{})
}

func TestBlobs(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	slot := time.Date(2026, 12, 22, 6, 0, 0, 0, time.UTC)
	var mine *Claim
	claim := func(after, age time.Duration) bool {
		c := must(s.ClaimBlob(ctx, "digest", age, slot.Add(after)))(t)
		if c != nil {
			mine = c
		}
		return c != nil
	}
	equal(t, "first", claim(time.Minute, time.Minute), true)
	equal(t, "later in the same slot", claim(6*time.Minute, 6*time.Minute), false)
	ok(t, s.ReleaseBlob(ctx, mine))
	equal(t, "given back", claim(11*time.Minute, 11*time.Minute), true)

	var got []string
	equal(t, "nothing stored", must(s.LoadBlob(ctx, "digest", &got))(t).IsZero(), true)
	equal(t, "nor a time of it", must(s.Saved(ctx, "digest"))(t).IsZero(), true)
	ok(t, s.SaveBlob(ctx, "digest", []string{"CVE-1"}))
	if age := time.Since(must(s.LoadBlob(ctx, "digest", &got))(t)); age < -time.Second || age > time.Minute {
		t.Fatal("saved", age, "ago")
	}
	equal(t, "stored", got, []string{"CVE-1"})
	equal(t, "the time alone", must(s.Saved(ctx, "digest"))(t), must(s.LoadBlob(ctx, "digest", &got))(t))

	work := must(s.ClaimBlob(ctx, "sca", time.Hour, time.Time{}))(t)
	ok(t, s.RetryBlob(ctx, work, time.Hour, time.Minute))
	equal(t, "too early", must(s.ClaimBlob(ctx, "sca", time.Hour, time.Now()))(t), (*Claim)(nil))
	equal(t, "after the wait", must(s.ClaimBlob(ctx, "sca", time.Hour, time.Now().Add(61*time.Second)))(t) != nil, true)
}

func TestConcurrentUse(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			for {
				err := s.Append(ctx, []triage.Event{event(fmt.Sprint(i))}, len(s.Events()), "")
				if err == nil {
					return
				}
				if e, is := errors.AsType[*Error](err); !is || e.Status != 409 {
					t.Error(err)
					return
				}
				if err := s.Sync(ctx); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	got := ids(s.Events())
	slices.Sort(got)
	equal(t, "saved once each", len(slices.Compact(got)), 20)
}

func TestSnapshotsNeedPostgreSQL(t *testing.T) {
	s := demo(t)
	if _, err := s.Snapshot(t.Context(), nil, time.Hour, Source{}); err == nil {
		t.Fatal("no error")
	}
	equal(t, "reading", must(s.Reading(context.Background()))(t), (*Reader)(nil))
}

func TestSameTLS(t *testing.T) {
	const base = "postgres://u:p%40ss@db.example.org:5432/x"
	for _, c := range [][2]string{
		{"", ""},
		{"?sslmode=disable", "?sslmode=disable"},
		{"?sslmode=verify-full", "?sslmode=verify-full"},
		{"?sslmode=require", "?sslmode=verify-full"},
		{"?ssl=true", "?sslmode=verify-full"},
		{"?sslrootcert=%2Fca.pem", "?sslmode=verify-full&sslrootcert=%2Fca.pem"},
		{"?sslmode=no-verify", "?sslmode=require"},
		{"?sslmode=require&uselibpqcompat=true", "?sslmode=require"},
	} {
		equal(t, c[0], sameTLS(base+c[0]), base+c[1])
	}
}

func TestTuples(t *testing.T) {
	equal(t, "rows", tuples(2, 3), "($1,$2,$3),($4,$5,$6)")
	equal(t, "one row", tuples(1, 2), "($1,$2)")
	equal(t, "one value", strings.Count(tuples(3, 1), "("), 3)
}

// A database that fails over to a copy can lose the last writes. The replicas still have them in memory and must not
// number new ones after them: the gap would keep every replica from starting.
func TestADatabaseThatLostTheLastWrites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "shared.sqlite")
	a, b := must(OpenSQLite(t.Context(), file))(t), must(OpenSQLite(t.Context(), file))(t)
	defer a.Close()
	defer b.Close()
	loseWrites(t, a, b)
}

func loseWrites(t *testing.T, a, b *Store) {
	ctx, setting := t.Context(), SettingsChange{Values: map[string]json.RawMessage{"notice": json.RawMessage(`"é"`)}}
	ok(t, a.Append(ctx, []triage.Event{event("a"), event("b"), event("lost")}, 0, ""))
	ok(t, a.SaveSettings(ctx, setting, 0))
	ok(t, a.Sync(ctx))
	equal(t, "nothing lost", ids(a.Events()), []string{"a", "b", "lost"})
	ok(t, a.exec(ctx, "DELETE FROM triage_events WHERE seq=3"))
	ok(t, a.exec(ctx, "DELETE FROM triage_settings"))
	ok(t, a.Sync(ctx))
	equal(t, "after the loss", ids(a.Events()), []string{"a", "b"})
	equal(t, "settings", a.Settings().N, 0)
	ok(t, a.Append(ctx, []triage.Event{event("c")}, 2, ""))
	// Another replica was faster and used the number again.
	ok(t, a.exec(ctx, `UPDATE triage_events SET payload='{"id":"d"}' WHERE seq=3`))
	ok(t, a.Sync(ctx))
	equal(t, "used again", ids(a.Events()), []string{"a", "b", "d"})
	ok(t, b.Sync(ctx))
	equal(t, "read from the beginning", ids(b.Events()), []string{"a", "b", "d"})
}

// The findings of a host that was removed before its fixes were confirmed wait for a read that never comes.
func TestPendingFixesOfRemovedHostsDoNotStayForever(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	at := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	ok(t, s.AddPending(ctx, []triage.Pending{{Change: triage.Change{CVE: "old", Host: "removed"}, Since: at.AddDate(-2, 0, -1)}, {Change: triage.Change{CVE: "new", Host: "h"}, Since: at}}))
	ok(t, s.PruneChanges(ctx, at.AddDate(-2, 0, 0).Format(time.DateOnly)))
	if left := must(s.Pending(ctx))(t); len(left) != 1 || left[0].CVE != "new" {
		t.Errorf("left: %+v", left)
	}
}

// Without sslmode the driver takes any certificate, and no TLS at all when the server has none.
func TestWhatIsNotChecked(t *testing.T) {
	t.Setenv("PGSSLMODE", "")
	for address, want := range map[string]bool{
		"postgres://u:p@db.example.org/x":                                     true,
		"postgres://u:p@db.example.org/x?sslmode=allow":                       true,
		"postgres://u:p@db.example.org/x?sslmode=disable":                     true,
		"postgres://u:p@db.example.org/x?sslmode=no-verify":                   true,
		"postgres://u:p@db.example.org/x?sslmode=require&uselibpqcompat=true": true,
		"postgres://u:p@127.0.0.1,db.example.org/x":                           true,
		"postgres://u:p@db.example.org/x?sslmode=require":                     false,
		"postgres://u:p@db.example.org/x?sslmode=prefer":                      false,
		"postgres://u:p@db.example.org/x?sslmode=verify-full":                 false,
		"postgres://u:p@localhost/x":                                          false,
		"postgres://u:p@127.0.0.1/x?sslmode=disable":                          false,
		"postgres://u:p@/x?host=/run/postgresql":                              false,
	} {
		c := must(pgx.ParseConfig(sameTLS(address)))(t)
		equal(t, address, unchecked(c), want)
	}
}

// PostgreSQL has no zero byte in a text. One in the name of a package must not stop every update.
func TestZeroBytesAreReplaced(t *testing.T) {
	s, ctx := demo(t), t.Context()
	ok(t, s.KeepPackages(ctx, map[string]string{"CVE-1": "open\x00ssl"}))
	got := must(texts(ctx, s, "SELECT pkg FROM triage_packages"))(t)
	equal(t, "package", got, []string{"open ssl"})
}

func TestZeroBytesInQuestions(t *testing.T) {
	args := []any{"a\x00b", 1, "c"}
	equal(t, "arguments", withoutZeros(args), []any{"a b", 1, "c"})
}

// Decisions are read in parts, and the IDs of their hosts are there once, however many decisions name them.
func TestManyDecisionsShareTheirHosts(t *testing.T) {
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "shared.sqlite")
	a, err := OpenSQLite(ctx, file)
	ok(t, err)
	defer a.Close()
	b, err := OpenSQLite(ctx, file)
	ok(t, err)
	defer b.Close()
	hosts := make([]string, 300)
	for i := range hosts {
		hosts[i] = fmt.Sprint("host:", i, strings.Repeat("x", 100))
	}
	for i := range 2*onePart + 7 {
		of := hosts
		if i%3 == 0 {
			of = hosts[:100+i]
		}
		ok(t, a.Append(ctx, []triage.Event{{ID: fmt.Sprint(i), CVE: "CVE-2026-1", Hosts: slices.Clone(of)}}, i, ""))
		if i == onePart+3 {
			ok(t, b.Sync(ctx))
		}
	}
	ok(t, b.Sync(ctx))
	got, want := b.Events(), a.Events()
	if !reflect.DeepEqual(got, want) {
		t.Fatal(len(got), len(want))
	}
	seen := map[string]*byte{}
	for i := range got {
		for _, id := range got[i].Hosts {
			if p, known := seen[id]; known && p != unsafe.StringData(id) {
				t.Fatal("an ID is there twice, first in decision", i)
			}
			seen[id] = unsafe.StringData(id)
		}
	}
}

// A fix is recorded and stops waiting at the same time, or neither.
func TestAFixIsSettledAtOnce(t *testing.T) {
	s, err := OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	p := []triage.Pending{{Change: triage.Change{CVE: "X", Host: "h", Name: "h"}, Since: time.Now()}}
	if err := s.AddPending(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(t.Context(), "CREATE TRIGGER stop BEFORE DELETE ON triage_pending BEGIN SELECT RAISE(ABORT, 'down'); END"); err != nil {
		t.Fatal(err)
	}
	fixed := map[string][]triage.Change{"2027-03-01": {p[0].Change}}
	state := func(changes, waiting int) {
		t.Helper()
		rows, _ := s.ChangesOfCVE(t.Context(), "X", 10)
		if all, _ := s.Pending(t.Context()); len(rows) != changes || len(all) != waiting {
			t.Errorf("%d recorded and %d waiting, expected %d and %d", len(rows), len(all), changes, waiting)
		}
	}
	if s.Settle(t.Context(), fixed, p) == nil {
		t.Error("no error")
	}
	state(0, 1)
	if _, err := s.db.ExecContext(t.Context(), "DROP TRIGGER stop"); err != nil {
		t.Fatal(err)
	}
	if err := s.Settle(t.Context(), fixed, p); err != nil {
		t.Fatal(err)
	}
	state(1, 0)
}

// Only the save in force is in memory with its values, after a save, after another replica has saved and after a start. The
// others can all be read, one after the other.
func TestEarlierSettingsAreNotInMemory(t *testing.T) {
	const saves, size = 150, 200_000
	ctx, file := t.Context(), filepath.Join(t.TempDir(), "settings.sqlite")
	kept := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := kept()
	a, b := must(OpenSQLite(ctx, file))(t), must(OpenSQLite(ctx, file))(t)
	defer a.Close()
	defer b.Close()
	for n := range saves {
		text, _ := json.Marshal(strings.Repeat(string(rune('a'+n%26)), size))
		c := SettingsChange{Values: map[string]json.RawMessage{"notice": text}, Changed: []string{[]string{"notice", "sla"}[n%2]}, Actor: "root", At: Stamp(time.UnixMilli(int64(n)))}
		ok(t, a.SaveSettings(ctx, c, n))
		if n%40 == 0 {
			ok(t, b.Sync(ctx))
		}
	}
	ok(t, b.Sync(ctx))
	c := must(OpenSQLite(ctx, file))(t)
	defer c.Close()
	if more := int64(kept()) - int64(before); more > 20*size {
		t.Errorf("%d saves of %d bytes keep %d bytes in three replicas", saves, size, more)
	}
	for _, s := range []*Store{a, b, c} {
		now := s.Settings()
		equal(t, "saves", now.N, saves)
		equal(t, "the last values", string(now.Last.Values["notice"][1:3]), "tt")
		equal(t, "when", []string{now.At("notice"), now.At("sla"), now.At("other")}, []string{Stamp(time.UnixMilli(148)), Stamp(time.UnixMilli(149)), ""})
		for _, after := range []int{0, 1, 148, 149, 150} {
			next := after
			ok(t, s.EachSave(ctx, after, func(n int, c *SettingsChange) error {
				if next++; n != next || c.At != Stamp(time.UnixMilli(int64(n-1))) || c.Values["notice"][1] != byte('a'+(n-1)%26) {
					t.Fatal(n, next, c.At)
				}
				return nil
			}))
			equal(t, fmt.Sprint("after ", after), next, saves)
		}
	}
}

// A copy of the demo goes on with the saves of the one that it is made from.
func TestSettingsOfACopy(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	save := func(s *Store, name string) {
		t.Helper()
		ok(t, s.SaveSettings(ctx, SettingsChange{Name: name, Changed: []string{name}, At: name}, s.Settings().N))
	}
	save(s, "one")
	save(s, "two")
	frozen := must(s.Frozen(ctx))(t)
	defer frozen.Close()
	blank := must(Blank(ctx))(t)
	mine, other := blank.Over(frozen, 1<<20), blank.Over(frozen, 1<<20)
	defer mine.Close()
	defer other.Close()
	save(mine, "three")
	for _, c := range []struct {
		s     *Store
		after int
		want  []string
	}{{mine, 0, []string{"one", "two", "three"}}, {mine, 1, []string{"two", "three"}}, {mine, 2, []string{"three"}}, {mine, 3, nil}, {other, 0, []string{"one", "two"}}, {frozen, 1, []string{"two"}}} {
		var got []string
		ok(t, c.s.EachSave(ctx, c.after, func(_ int, c *SettingsChange) error { got = append(got, c.Name); return nil }))
		equal(t, fmt.Sprint("after ", c.after), got, c.want)
	}
	now := other.Settings()
	equal(t, "another copy knows nothing of it", now.At("three"), "")
}

// The mark of an entry is what the database makes of it with substr(payload,1,60)||length(payload).
func TestTheMarkOfAnEntryCountsCharacters(t *testing.T) {
	ctx, s := t.Context(), demo(t)
	for _, text := range []string{"", "short", strings.Repeat("a", 60), strings.Repeat("ä€", 30), strings.Repeat("ä€𝄞", 100)} {
		var want string
		ok(t, s.db.QueryRowContext(ctx, "SELECT substr($1,1,60)||length($1)", text).Scan(&want))
		equal(t, "mark of "+text, mark(text), want)
	}
}
