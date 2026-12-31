package store

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/triage"
)

// Everybody gets the names of people, and only administrators a mail address. Some names were saved with one, and an entry
// is never changed: so whatever is read has the name without it.
func TestNamesAreReadWithoutMailAddresses(t *testing.T) {
	const name, at = "kim@example.org", "2026-12-24T10:00:00.000Z"
	file, ctx := filepath.Join(t.TempDir(), "f.db"), t.Context()
	s := must(OpenSQLite(ctx, file))(t)
	ok(t, s.Append(ctx, []triage.Event{{ID: "a", CVE: "CVE-1", Actor: "oid-1", Name: name, At: at}}, 0, ""))
	ok(t, s.Append(ctx, []triage.Event{{ID: "b", CVE: "CVE-1", Actor: "token:ci", Name: "API token ci (made by " + name + ")", At: at}}, 1, ""))
	ok(t, s.AppendSets(ctx, []triage.SetEntry{{ID: "s", Kind: triage.SetEnded, Actor: "oid-1", Name: name, At: at}}, 0, 2, ""))
	ok(t, s.AppendRating(ctx, &Rating{ID: "r", CVE: "CVE-1", Actor: "oid-1", Name: name, At: at}, 0, &Record{ID: "1", Kind: RatingWithdrawn, CVE: "CVE-1", Actor: "oid-1", Name: name, At: at, Note: "High of " + name + " is not in force any more"}))
	ok(t, s.AddRecordOnce(ctx, &Record{ID: "2", Kind: CommentDeleted, CVE: "CVE-1", Actor: "oid-1", Name: name, OfName: name, At: at}))
	ok(t, s.AddRecordOnce(ctx, &Record{ID: "3", Kind: ExceptionRefused, CVE: "CVE-1", Actor: "oid-1", Name: name, At: at, Subject: "Request of " + name}))
	ok(t, s.AddRecordOnce(ctx, &Record{ID: "4", Kind: AccountCreated, Actor: "local:root", Name: "root", At: at, Subject: "ann@example.org"}))
	ok(t, s.AddComment(ctx, Comment{ID: "c", CVE: "CVE-1", Actor: "oid-1", Name: name, At: at, Text: "Ask it@example.org"}))
	ok(t, s.AddTicket(ctx, Ticket{ID: "t", CVE: "CVE-1", Actor: "oid-1", Name: name, At: at}))
	_ = must(s.AddAsk(ctx, Ask{ID: "q", CVE: "CVE-1", Actor: "oid-1", Name: name, ByName: name, At: at}, nil))(t)
	_, _, err := s.ChangeHolders(ctx, "CVE-1", "oid-1", at[:10], Holding{Add: []Holder{{Host: "web", Actor: "oid-1", Name: name, At: at}}, Record: func(int, int) *Record {
		return &Record{ID: "5", Kind: FindingTaken, CVE: "CVE-1", Actor: "oid-1", Name: name, At: at, Note: "Reassigned from " + name}
	}})
	ok(t, err)
	taken := func(actor, name string) Taken {
		return Taken{At: at, Actor: actor, Name: name, Scanner: "Trivy", Host: "web"}
	}
	ok(t, s.ChangeReports(ctx, &ReportsChange{Day: at[:10], Taken: []Taken{taken("oid-1", name), taken("connection:x", "trivy@site")}}))
	ok(t, s.SaveSettings(ctx, SettingsChange{Actor: "oid-1", Name: name, At: at}, 0))
	ok(t, s.ChangeConnection(ctx, "x", "", []byte("{}"), &ConnectionChange{Connection: "x", Actor: "oid-1", Name: name, At: at}))
	ok(t, s.SaveToken(ctx, Token{Hash: "h", Name: "ci", By: name, Actor: "oid-1", Created: at}))
	ok(t, s.SaveUser(ctx, User{Username: "ann@example.org", Name: "ann@example.org", Role: "reader"}))
	ok(t, s.Close())

	s = must(OpenSQLite(ctx, file))(t)
	t.Cleanup(func() { s.Close() })
	ok(t, s.SyncSets(ctx))
	ok(t, s.SyncRatings(ctx))
	got := map[string]string{"set": s.Sets()[0].Name, "rating": s.Ratings()[0].Name, "settings": s.Settings().Last.Name, "decision": s.Events()[0].Name, "decision of a script": s.Events()[1].Name}
	for _, r := range must(s.Records(ctx))(t) {
		got["record "+r.ID] = strings.Join([]string{r.Name, r.OfName, r.Subject, r.Note}, "|")
	}
	comment := must(s.Comments(ctx, "CVE-1"))(t)[0]
	got["comment"] = comment.Name + ": " + comment.Text
	ok(t, s.TicketsOf(ctx, "CVE-1", func(x Ticket) { got["ticket"] = x.Name }))
	ask := must(s.Ask(ctx, "q"))(t)
	got["request"] = ask.Name + ", " + ask.ByName
	got["holder"] = must(s.Holders(ctx))(t)[0].Name
	for _, r := range must(s.TakenOf(ctx, "web", 5))(t) {
		got["report of "+r.Actor] = r.Name
	}
	got["connection"] = must(s.ConnectionChanges(ctx, "x", 5))(t)[0].Name
	got["token"] = must(s.Token(ctx, "h"))(t).By
	user := must(s.User(ctx, "ann@example.org"))(t)
	got["account"] = user.Username + " " + user.Name
	equal(t, "the names", got, map[string]string{
		"decision": "kim", "decision of a script": "API token ci (made by kim)", "set": "kim", "rating": "kim", "settings": "kim", "comment": "kim: Ask it@example.org", "ticket": "kim",
		"request": "kim, kim", "holder": "kim", "report of oid-1": "kim", "report of connection:x": "trivy@site", "connection": "kim", "token": "kim", "account": "ann@example.org ann",
		"record 1": "kim|||High of kim is not in force any more", "record 2": "kim|kim||", "record 3": "kim||Request of kim|", "record 4": "root||ann@example.org|", "record 5": "kim|||Reassigned from kim",
	})
}
