package server

import (
	tables "encoding/csv"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// Who decided is on each finding, in the files and in the audit trail, with the username: also of people who decided before
// usernames were kept, and who have not signed in since.
func TestWhoDecidedByUsername(t *testing.T) {
	x := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}})
	s := onFile(t, liveSettings(t, x, map[string]string{"APPROVAL": "analyst"}), ":memory:", "a")
	readNow(t, s, "0")
	db := accounts{s.db}
	ok(t, db.SignedInAs(t.Context(), &auth.User{Actor: "oid-ann", Name: "Ann Analyst", Mail: "ann.analyst@example.org", SignsInAs: "ann1ex@example.org"}, "analyst"))
	ok(t, s.db.AddRecordOnce(t.Context(), &store.Record{ID: "sign-in-1", Kind: store.FirstSignIn, At: stamp(), Actor: "oid-bob", Name: "Bob Boss", Subject: "bob@example.org", Note: "Role: admin"}))
	names := s.usernames(t.Context())
	equal(t, "the usernames", names, map[string]string{"oid-ann": "ann1ex@example.org", "oid-bob": "bob@example.org"})
	equal(t, "an account of FlawForge", s.username("local:kim"), "kim")
	equal(t, "nobody", s.username("oid-nobody"), "")
}

func TestUsernamesAreForPeopleWhoSeeEverything(t *testing.T) {
	s, me := demoServer(t), &person{t: t}
	ok(t, s.db.SavePerson(t.Context(), store.Person{Actor: "oid-1", Username: "one@example.org"}))
	s.persons.Store(nil)
	people, _ := me.v1(s, "GET /summary", nil, 200)["people"].(map[string]any)
	equal(t, "people", []any{people["oid-1"], people["Demo analyst"]}, []any{"one@example.org", "analyst@example.org"})
	// The demo has decisions, and each says on its finding who made it.
	found := 0
	for _, v := range me.v1(s, "GET /vulnerabilities?state=risk-accepted&limit=5", nil, 200)["items"].([]any) {
		detail := me.v1(s, "GET /vulnerabilities/"+v.(map[string]any)["id"].(string), nil, 200)
		for _, h := range detail["hosts"].([]any) {
			h := h.(map[string]any)
			by, _ := h["by"].(map[string]any)
			if h["state"] != "needs-review" && (by == nil || by["actor"] == "" || !strings.HasPrefix(by["at"].(string), "20")) {
				t.Errorf("nobody has decided on %v: %v", h["name"], by)
			} else if h["state"] == "needs-review" && by != nil {
				t.Error("somebody has decided on what awaits review:", by)
			} else if by != nil {
				found++
			}
		}
	}
	if found == 0 {
		t.Error("the demo has no decision")
	}
}

// With single sign-on a username can be the mail address of a person. Everybody who sees all hosts learns who decided,
// and only administrators get the address: on the pages and in the audit trail.
func TestOnlyAdministratorsGetMailAddresses(t *testing.T) {
	s := demoServer(t)
	ok(t, s.db.SavePerson(t.Context(), store.Person{Actor: "oid-1", Username: "one@example.org"}))
	s.persons.Store(nil)
	for _, u := range []*auth.User{{Name: "Ada", Actor: "local:ada", Edit: true, Admin: true}, {Name: "Ann", Actor: "local:ann", Edit: true}, {Name: "Rob", Actor: "local:rob"}} {
		c := asTeam(t, s, u)
		c.q, c.who = url.Values{}, &app.User{Name: u.Name, Actor: u.Actor, Edit: u.Edit, Admin: u.Admin}
		out, err := s.summary(c)
		ok(t, err)
		people := out.(summary).People
		want := map[bool][]string{true: {"one@example.org", "analyst@example.org"}, false: {"one", "analyst"}}[u.Admin]
		equal(t, u.Name+": the people of the pages", []string{people["oid-1"], people["Demo analyst"]}, want)

		rows, err := s.table(c, "audit")
		ok(t, err)
		found := false
		for _, row := range rows[1:] {
			name := row[len(row)-1]
			found = found || name == want[1]
			if strings.Contains(name, "@") != u.Admin && name != "" {
				t.Fatalf("%s: the audit trail has the username %q", u.Name, name)
			}
		}
		if !found {
			t.Errorf("%s: the audit trail does not say %q", u.Name, want[1])
		}
	}
}

// An entry can have been saved with a mail address as the name of a person, and it stays as it is. No page and no file
// shows the address to a reader, and an administrator gets it as the username.
func TestStoredNamesShowNoMailAddresses(t *testing.T) {
	const name, at = "kim@example.org", "2026-12-24T10:00:00.000Z"
	file := filepath.Join(t.TempDir(), "f.db")
	db, err := store.OpenSQLite(t.Context(), file)
	ok(t, err)
	ok(t, db.Append(t.Context(), []triage.Event{{ID: "d", CVE: "CVE-1", Scope: "all", Value: "*", Severity: "High", MaxSeverity: "High", State: "Duplicate", Hosts: []string{"web@web"}, Actor: "oid-kim", Name: name, At: at}}, 0, ""))
	ok(t, db.AddComment(t.Context(), store.Comment{ID: "c", CVE: "CVE-1", Actor: "oid-kim", Name: name, At: at, Text: "x"}))
	ok(t, db.AddTicket(t.Context(), store.Ticket{ID: "t", CVE: "CVE-1", Number: "7", Hosts: []string{"web@web"}, Actor: "oid-kim", Name: name, At: at}))
	ok(t, db.SavePerson(t.Context(), store.Person{Actor: "oid-kim", Username: name, Name: name, At: at}))
	ok(t, db.Close())

	s, by := withPeopleOn(t, file, map[string]string{"rita": "reader", "root": "admin"})
	for _, path := range []string{"/summary", "/decisions", "/decisions/d", "/vulnerabilities/CVE-1", "/vulnerabilities/CVE-1/comments", "/tickets", "/hosts/web@web",
		"/exports/decisions.csv", "/exports/vulnerability-hosts.csv?cve=CVE-1", "/exports/tickets.csv", "/exports/audit-trail.csv"} {
		for who, whole := range map[string]bool{"rita": false, "root": true} {
			w := by[who].send(s, http.MethodGet, v1+path, "", nil)
			text := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(text, "kim") && path != "/summary" {
				t.Errorf("%s does not say to %s who it was: %d %s", path, who, w.Code, text)
			}
			// An administrator finds the username in the files, and the pages get it with the summary.
			inFile := strings.HasPrefix(path, "/exports/") && !strings.Contains(path, "tickets") || path == "/summary"
			if got := strings.Contains(text, "@example.org"); got != (whole && inFile) {
				t.Errorf("%s says to %s: %s", path, who, text)
			}
		}
	}

	// Two accounts of one person are still recognized by the address with which they sign in.
	ok(t, s.db.SavePerson(t.Context(), store.Person{Actor: "oid-1", Username: "Rita", Name: "One"}))
	s.persons.Store(nil)
	same, err := s.samePerson(asTeam(t, s, &auth.User{Name: "One", Mail: "one@example.org", Actor: "oid-1", Edit: true}))
	ok(t, err)
	equal(t, "one person", []bool{same("local:rita", "Rita Reader"), same("local:root", "Root")}, []bool{true, false})
}

// An account of FlawForge can have a mail address as username. Everybody gets the name of who decided, so without a name of
// its own the account is known by the part before the @, also when an administrator repeats the address as the name.
func TestAnAccountIsNotNamedByItsMailAddress(t *testing.T) {
	s, by := withPeople(t, map[string]string{"rita": "reader", "root": "admin"})
	root := by["root"]
	made := root.v1(s, "POST /users", object{"username": "Ann@Example.org", "role": "analyst"}, 201)
	equal(t, "the name of an account without one", made["name"], "ann")
	ann := &person{t: t}
	for _, password := range []string{made["password"].(string), testPassword} {
		form := url.Values{"username": {"ann@example.org"}, "password": {password}}.Encode()
		ann.send(s, http.MethodPost, "/login", "application/x-www-form-urlencoded", []byte(form))
		if password != testPassword {
			ann.v1(s, "PUT /me/password", object{"current": password, "next": testPassword}, 204)
		}
	}
	id := ann.decide(s, "CVE-1", "Duplicate").([]any)[0].(string)
	equal(t, "who decided, for a reader", by["rita"].v1(s, "GET /decisions/"+id, nil, 200)["name"], "ann")
	rows, err := tables.NewReader(strings.NewReader(by["rita"].send(s, "GET", "/api/v1/exports/audit-trail.csv", "", nil).Body.String())).ReadAll()
	ok(t, err)
	at := slices.IndexFunc(rows, func(row []string) bool { return row[3] == "local:ann@example.org" })
	if at < 0 {
		t.Fatal("the audit trail of a reader has no entry of the account")
	}
	equal(t, "who and the username, in the audit trail of a reader", []string{rows[at][2], rows[at][len(rows[at])-1]}, []string{"ann", "ann"})

	// Most people would see two accounts with one name.
	root.v1(s, "POST /users", object{"username": "ann@example.com", "role": "reader"}, 409)
	equal(t, "the address as the name", root.v1(s, "PATCH /users/ann@example.org", object{"name": " Ann@Example.org "}, 200)["name"], "Ann")
	equal(t, "a name of its own", root.v1(s, "PATCH /users/ann@example.org", object{"name": "Ann Analyst"}, 200)["name"], "Ann Analyst")
	equal(t, "no name any more", root.v1(s, "PATCH /users/ann@example.org", object{"name": ""}, 200)["name"], "ann")
}
