package server

import (
	"bytes"
	tables "encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/store"
)

// lab plays the issues of one project on GitLab. Package tickets has the stand-ins that are strict.
type lab struct {
	*httptest.Server
	mu     sync.Mutex
	issues []*labIssue
	calls  []string
	status int // instead of the usual answer, for everything
	after  string
	hangUp bool
	blind  bool   // the project cannot be read, and the list of issues is empty
	stop   func() // called after a ticket was made, before the answer
}

type labIssue struct {
	text   string
	closed bool
	gone   bool
	notes  []string
}

const labToken = "the-token-of-the-lab"

func newLab(t *testing.T) *lab {
	x := &lab{}
	x.Server = httptest.NewServer(x)
	t.Cleanup(x.Close)
	return x
}

func (x *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	in := map[string]any{}
	json.NewDecoder(r.Body).Decode(&in)
	x.mu.Lock()
	defer x.mu.Unlock()
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/v4/projects/a%2Fb")
	x.calls = append(x.calls, r.Method+" "+path)
	if x.after != "" {
		w.Header().Set("Retry-After", x.after)
	}
	if x.status != 0 {
		w.WriteHeader(x.status)
		return
	}
	if r.Header.Get("PRIVATE-TOKEN") != labToken {
		w.WriteHeader(401)
		return
	}
	show := func(n int) object {
		i := x.issues[n-1]
		return object{"iid": n, "state": map[bool]string{false: "opened", true: "closed"}[i.closed], "description": i.text, "web_url": x.URL + "/a/b/-/issues/" + strconv.Itoa(n)}
	}
	answer := func(status int, v any) { w.WriteHeader(status); json.NewEncoder(w).Encode(v) }
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	n := 0
	if len(parts) > 1 {
		n, _ = strconv.Atoi(parts[1])
	}
	switch {
	case x.blind && r.Method == "GET":
		if path == "/issues" {
			answer(200, []object{})
			return
		}
		answer(404, object{})
	case path == "":
		answer(200, object{"id": 1, "issues_access_level": "enabled"})
	case path == "/issues" && r.Method == "GET":
		list := []object{}
		for i, one := range x.issues {
			q := r.URL.Query()
			if q.Get("state") == "opened" && one.closed || one.gone || !strings.Contains(one.text, q.Get("search")) {
				continue
			}
			list = append(list, show(i+1))
		}
		answer(200, list)
	case path == "/issues":
		x.issues = append(x.issues, &labIssue{text: fmt.Sprint(in["title"], "\n", in["description"])})
		if x.stop != nil {
			x.stop()
		}
		if x.hangUp {
			panic(http.ErrAbortHandler)
		}
		answer(201, show(len(x.issues)))
	case n < 1 || n > len(x.issues) || x.issues[n-1].gone:
		answer(404, object{})
	case r.Method == "POST":
		x.issues[n-1].notes = append(x.issues[n-1].notes, fmt.Sprint(in["body"]))
		answer(201, object{"id": 1})
	default:
		answer(200, show(n))
	}
}

// answers ends hangUp, and keeps so many tickets. Nothing came back before, so nothing says that the handler is done.
func (x *lab) answers(keep int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.hangUp, x.issues = false, x.issues[:keep]
}

func (x *lab) count(what string) (n int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, c := range x.calls {
		if strings.HasPrefix(c, what) {
			n++
		}
	}
	x.calls = nil
	return n
}

func labSystem(x *lab, name string, more object) object {
	set := object{"name": name, "kind": "gitlab", "address": x.URL, "allowHTTP": true, "passwordEnv": "TICKET_LAB", "project": "a/b"}
	for k, v := range more {
		set[k] = v
	}
	return set
}

// withDesks starts a server with findings and ticket systems of the configuration.
func withDesks(t *testing.T, found map[string][]string, extra map[string]string, systems ...object) (*Server, *indexer) {
	t.Helper()
	text, _ := json.Marshal(systems)
	env := map[string]string{"TICKET_SYSTEMS": string(text), "TICKET_LAB": labToken, "FIX_CONFIRM_HOURS": "0", "CONNECTIONS_KEY": randomKey()}
	for k, v := range extra {
		env[k] = v
	}
	x := newIndexer(t, found)
	s := onFile(t, liveSettings(t, x, env), ":memory:", "a")
	ok(t, s.loadDesks(t.Context()))
	readNow(t, s, "one")
	return s, x
}

func ticketsOf(me *person, s *Server, path string) []map[string]any {
	me.t.Helper()
	var out []map[string]any
	for _, x := range me.v1(s, "GET "+path, nil, 200)["items"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

// age makes the state of all tickets old enough to be read again, and lets the database forget who made one just now.
func age(t *testing.T, s *Server) {
	t.Helper()
	var ids []string
	ok(t, s.db.Tickets(t.Context(), func(x store.Ticket) { ids = append(ids, x.ID) }))
	for _, id := range ids {
		ok(t, s.db.ChangeTicket(t.Context(), id, func(x *store.Ticket) bool {
			x.Read, x.At = store.Stamp(time.Now().Add(-2*time.Hour)), store.Stamp(time.Now().Add(-2*time.Hour))
			return true
		}))
	}
	s.desks.proofs = nil
	for _, name := range []string{"ticket:CVE-1:all", "ticket:CVE-1:g-ot", "ticket:step:openssl:all"} {
		ok(t, s.db.DropBlob(t.Context(), name))
	}
}

func round(t *testing.T, s *Server) {
	t.Helper()
	ok(t, s.db.DropBlob(t.Context(), "tickets:round"))
	s.readTickets(t.Context())
}

// A finding never gets a second ticket while the first one is open, whether it was made for a CVE or for a step.
func TestNoSecondTicket(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2"}, "db": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	made := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	equal(t, "ticket", []any{made["number"], made["state"], made["left"], made["count"], made["in"]}, "[#1 open 2 2 GitLab]")
	age(t, s)
	text := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 409)["detail"].(string)
	equal(t, "refused", text, "Ticket #1 is about this already.")
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch", "again": true, "team": "g-ot"}, 409)

	// The step has CVE-2 left, on one host.
	step := object{"plan": "take=5", "update": "openssl", "title": "Update openssl"}
	made = me.v1(s, "POST /plan/tickets", step, 201)
	equal(t, "step", []any{made["number"], made["left"], made["count"], made["findings"], made["cve"], made["update"]}, "[#2 1 1 1  openssl]")
	for _, want := range []string{"Update `openssl` on 1 host", "Install version `3.0.9` or newer", "This removes 1 finding", "`web`", "another ticket has them: 1 host", "/plan?", "step=openssl"} {
		if !strings.Contains(x.issues[1].text, want) {
			t.Errorf("no %q in\n%s", want, x.issues[1].text)
		}
	}
	me.v1(s, "POST /plan/tickets", object{"plan": "'; x; --", "update": "openssl", "title": "x"}, 400)
	age(t, s)
	me.v1(s, "POST /plan/tickets", step, 409)
	equal(t, "the step covers its CVE", me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "x"}, 409)["detail"], "Ticket #2 is about this already.")
	equal(t, "tickets of the CVE", len(ticketsOf(me, s, "/vulnerabilities/CVE-2/tickets")), 1)
	equal(t, "tickets of the step", len(ticketsOf(me, s, "/tickets?update=openssl")), 1)

	// Closed is not fixed: the page says so, and a new ticket names the old one.
	x.issues[0].closed = true
	round(t, s)
	row := ticketsOf(me, s, "/vulnerabilities/CVE-1/tickets")[0]
	equal(t, "closed", []any{row["state"], row["word"], row["left"]}, "[closed Closed 2]")
	made = me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Again"}, 201)
	if text := x.issues[2].text; made["number"] != "#3" || !strings.Contains(text, "Closed before, and still found: [\\#1](<"+x.URL+"/a/b/-/issues/1>)") {
		t.Error(made, text)
	}
	equal(t, "nothing else was written", x.count("PUT")+x.count("DELETE"), 0)
}

// What a decision covers is not in a ticket without a word about it.
func TestTicketsSayWhatIsLeftOut(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}, "app": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	hosts := map[string]string{}
	for _, h := range me.v1(s, "GET /vulnerabilities/CVE-1", nil, 200)["hosts"].([]any) {
		h := h.(map[string]any)
		hosts[h["name"].(string)] = h["id"].(string)
	}
	decide := func(host string, want bool) {
		in := object{"cve": "CVE-1", "scope": "selection", "value": "Selected hosts", "hosts": []string{hosts[host]}, "severity": "all", "state": "risk-accepted", "owner": "g-ot", "reason": "x", "expires": time.Now().AddDate(0, 0, 20).UTC().Format(time.DateOnly)}
		in["fingerprint"] = me.v1(s, "POST /decisions/preview", in, 200)["fingerprint"]
		equal(t, "waiting", me.v1(s, "POST /decisions", in, 201)["waiting"], want)
	}
	decide("web", false)
	me.v1(s, "PATCH /settings", object{"values": object{"approval": "admin"}, "revision": 0}, 200)
	decide("db", true)
	made := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	text := x.issues[0].text
	if made["count"] != 2.0 || !strings.Contains(text, "such as an accepted risk: 1 host.") || strings.Contains(text, "`web`") || !strings.Contains(text, "`db` (`Linux`), High, due ") || strings.Count(text, "a decision about it awaits approval") != 1 {
		t.Error(made, text)
	}
}

func TestStatesOfTickets(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	for _, cve := range []string{"CVE-1", "CVE-2", "CVE-3"} {
		me.v1(s, "POST /vulnerabilities/"+cve+"/tickets", object{"title": cve}, 201)
	}
	state := func(cve string) string {
		t.Helper()
		row := ticketsOf(me, s, "/vulnerabilities/"+cve+"/tickets")[0]
		return fmt.Sprint(row["state"])
	}
	system := func() map[string]any { return ticketsOf(me, s, "/ticket-systems")[0] }
	x.count("")
	round(t, s)
	equal(t, "read within the hour", x.count("GET"), 0)
	x.issues[0].closed, x.issues[1].gone = true, true
	age(t, s)
	round(t, s)
	equal(t, "states", []string{state("CVE-1"), state("CVE-2"), state("CVE-3")}, "[closed gone open]")
	x.count("")
	x.issues[0].closed = false
	age(t, s)
	round(t, s)
	equal(t, "only open ones are read again", x.count("GET /issues/"), 1)

	// The system is away: the last state stays, one question is enough, and it is said in the settings.
	x.status, x.after = 429, "7200"
	age(t, s)
	round(t, s)
	equal(t, "busy", []any{state("CVE-3"), system()["state"], x.count("GET")}, "[open problem 1]")
	x.status, x.after = 0, ""
	round(t, s)
	equal(t, "waits as long as it was asked to", x.count("GET"), 0)
	ok(t, s.db.DropBlob(t.Context(), deskBlob("Lab")))

	// A token without rights sees nothing. That does not mean that the tickets are gone.
	x.status = 404
	round(t, s)
	equal(t, "no rights", []any{state("CVE-3"), system()["state"]}, "[open problem]")
	x.status = 0
	round(t, s)
	equal(t, "works again", []any{state("CVE-3"), system()["state"]}, "[open ok]")
}

func TestCommentWhenProven(t *testing.T) {
	quietLab, x := newLab(t), newLab(t)
	s, wazuh := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-8", "CVE-9"}, "db": {"CVE-1", "CVE-8", "CVE-9"}}, nil, labSystem(x, "Lab", object{"comment": true}), labSystem(quietLab, "Quiet", nil))
	me := &person{t: t}
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Update", "system": "Lab"}, 201)
	me.v1(s, "POST /vulnerabilities/CVE-8/tickets", object{"title": "Update", "system": "Quiet"}, 201)
	round(t, s)
	equal(t, "nothing is fixed", len(x.issues[0].notes), 0)
	wazuh.set(map[string][]string{"web": {"CVE-8", "CVE-9"}, "db": {"CVE-1", "CVE-8", "CVE-9"}}, nil)
	readNow(t, s, "two")
	age(t, s)
	round(t, s)
	equal(t, "half is fixed", len(x.issues[0].notes), 0)
	wazuh.set(map[string][]string{"web": {"CVE-9"}, "db": {"CVE-9"}}, nil)
	readNow(t, s, "three")
	equal(t, "before the round", ticketsOf(me, s, "/vulnerabilities/CVE-1/tickets")[0]["proven"], nil)
	age(t, s)
	round(t, s)
	for _, cve := range []string{"CVE-1", "CVE-8"} {
		row := ticketsOf(me, s, "/vulnerabilities/"+cve+"/tickets")[0]
		equal(t, "proven", []any{row["left"], row["proven"], row["state"]}, "[0 yes open]")
	}
	equal(t, "comments", []int{len(x.issues[0].notes), len(quietLab.issues[0].notes)}, "[1 0]")
	if text := x.issues[0].notes[0]; !strings.HasPrefix(text, "All 2 findings of this ticket on 2 hosts are proven to be fixed.") {
		t.Error(text)
	}
	age(t, s)
	round(t, s)
	equal(t, "said once", len(x.issues[0].notes), 1)
	equal(t, "never closed", x.issues[0].closed, false)
}

// A host that is gone is no fix, and gets no comment.
func TestNoCommentWithoutProof(t *testing.T) {
	x := newLab(t)
	s, wazuh := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-9"}, "db": {"CVE-1", "CVE-9"}}, map[string]string{"FIX_CONFIRM_HOURS": "24"}, labSystem(x, "Lab", object{"comment": true}))
	me := &person{t: t}
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	wazuh.set(map[string][]string{"web": {"CVE-9"}, "db": {"CVE-9"}}, nil)
	readNow(t, s, "two")
	age(t, s)
	round(t, s)
	row := ticketsOf(me, s, "/tickets")[0]
	equal(t, "not confirmed, so it counts as open", []any{row["left"], row["proven"], len(x.issues[0].notes)}, "[2 <nil> 0]")
	// Hosts that are not in the inventory any more.
	ok(t, s.db.ChangeTicket(t.Context(), row["id"].(string), func(x *store.Ticket) bool { x.Hosts = []string{"gone-1", "gone-2"}; return true }))
	age(t, s)
	round(t, s)
	row = ticketsOf(me, s, "/tickets")[0]
	equal(t, "not proven", []any{row["left"], row["proven"], len(x.issues[0].notes)}, "[0 no 0]")
}

// No answer after the ticket was sent: nobody can make a second one until FlawForge has looked.
func TestTicketWithoutAnAnswer(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	x.hangUp = true
	text := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 502)["detail"].(string)
	if !strings.Contains(text, "It is not known whether GitLab created the ticket.") || !strings.Contains(text, "FlawForge looks for it") {
		t.Error(text)
	}
	x.answers(1)
	equal(t, "kept", ticketsOf(me, s, "/vulnerabilities/CVE-1/tickets")[0]["state"], "unsure")
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 409)
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch", "again": true, "team": "g-ot"}, 409)
	round(t, s)
	row := ticketsOf(me, s, "/vulnerabilities/CVE-1/tickets")[0]
	equal(t, "found", []any{row["state"], row["number"], len(x.issues)}, "[open #1 1]")

	// This one never arrived.
	x.hangUp = true
	me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "Patch"}, 502)
	x.answers(1)
	round(t, s)
	equal(t, "still looking", ticketsOf(me, s, "/vulnerabilities/CVE-2/tickets")[0]["state"], "unsure")
	age(t, s)
	x.blind = true // the account lost its rights: it finds nothing, and that is no answer
	round(t, s)
	equal(t, "without rights", ticketsOf(me, s, "/vulnerabilities/CVE-2/tickets")[0]["state"], "unsure")
	x.blind = false
	ok(t, s.db.DropBlob(t.Context(), deskBlob("Lab")))
	round(t, s)
	equal(t, "not there", ticketsOf(me, s, "/vulnerabilities/CVE-2/tickets")[0]["state"], "lost")
	me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "Patch"}, 201)

	// Refused for sure: nothing is kept.
	x.status = 403
	me.v1(s, "POST /plan/tickets", object{"plan": "", "update": "openssl", "title": "x"}, 409) // both have one
	equal(t, "tickets", len(ticketsOf(me, s, "/tickets")), 3)
}

// The audit trail says "Ticket created" only of a ticket that is there, also when its system was taken out meanwhile.
func TestAuditTrailHasOnlyTicketsThatAreThere(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	created := func() int {
		t.Helper()
		return strings.Count(me.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body.String(), "Ticket created")
	}
	id := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)["id"].(string)
	equal(t, "made", created(), 1)
	stopped(t, s, id)
	equal(t, "nobody knows yet", created(), 0)
	all := s.desks.all
	s.desks.all = nil
	equal(t, "nobody can look any more", created(), 0)
	s.desks.all = all
	round(t, s)
	equal(t, "found", created(), 1)
	ok(t, s.db.ChangeTicket(t.Context(), id, func(x *store.Ticket) bool { x.State = store.TicketLost; return true }))
	equal(t, "not there", created(), 0)
	equal(t, "the list has it", ticketsOf(me, s, "/tickets")[0]["state"], "lost")
}

// stopped takes the ticket back into the state of one that was sent and never answered, as a server leaves it that stops.
func stopped(t *testing.T, s *Server, id string) {
	t.Helper()
	ok(t, s.db.ChangeTicket(t.Context(), id, func(x *store.Ticket) bool {
		x.State, x.Number, x.URL, x.Ref, x.Read = store.TicketUnsure, "", nil, "", ""
		return true
	}))
}

// A ticket is noted before the system is asked, so that a server that stops in between does not lose it.
func TestServerStopsDuringATicket(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	noted := ""
	x.stop = func() {
		ok(t, s.db.Tickets(t.Context(), func(x store.Ticket) { noted += x.ID + " " + x.State }))
	}
	made := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	x.stop = nil
	equal(t, "noted while it was asked", noted, made["id"].(string)+" unsure")
	stopped(t, s, made["id"].(string))
	ok(t, s.db.DropBlob(t.Context(), "ticket:CVE-1:all"))
	// Asking again looks first, and finds it at once.
	text := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 409)["detail"]
	equal(t, "again", text, "Ticket #1 is about this already.")
	stopped(t, s, made["id"].(string))
	round(t, s)
	row := ticketsOf(me, s, "/tickets")[0]
	equal(t, "found by the round", []any{row["state"], row["number"], len(x.issues)}, "[open #1 1]")
}

// FlawForge looks for its own mark before it makes a ticket.
func TestLooksBeforeItMakesATicket(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	made := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	forget := func() {
		t.Helper()
		age(t, s)
		ok(t, s.db.DropTicket(t.Context(), made["id"].(string)))
	}

	// An older database was brought back: the ticket is there, and FlawForge does not know it.
	forget()
	again := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	equal(t, "taken over", []any{again["number"], again["taken"], again["id"] == made["id"], again["state"], len(x.issues)}, "[#1 true true open 1]")
	row := ticketsOf(me, s, "/tickets")
	equal(t, "listed", []any{len(row), row[0]["left"]}, "[1 1]")

	// Somebody opened a closed one again.
	ok(t, s.db.ChangeTicket(t.Context(), made["id"].(string), func(x *store.Ticket) bool { x.State = store.TicketClosed; return true }))
	age(t, s)
	equal(t, "open again", me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 409)["detail"], "Ticket #1 is about this already.")
	equal(t, "state", ticketsOf(me, s, "/tickets")[0]["state"], "open")

	// One that is closed is no reason against a new one.
	x.issues[0].closed = true
	forget()
	equal(t, "new", me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)["number"], "#2")

	// Who cannot look makes none, and says why.
	for status, want := range map[int]string{403: "GitLab does not let this token do this (403). Give it the scope api", 401: "GitLab refused the token (401).", 503: "GitLab has a problem of its own (503)."} {
		x.status = status
		x.count("")
		text := me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "Patch"}, 502)["detail"].(string)
		if !strings.HasPrefix(text, "No ticket was created, because FlawForge could not look whether there is one already. "+want) || x.count("POST") != 0 {
			t.Error(status, text)
		}
	}
	x.status = 0
	equal(t, "nothing stays behind", len(ticketsOf(me, s, "/vulnerabilities/CVE-2/tickets")), 0)
	me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "Patch"}, 201)
}

// A closed ticket closes no finding, and neither does one that is gone.
var lastSeen = regexp.MustCompile(`"lastSeen":"[^"]*",?`)

func TestTicketsCloseNoFinding(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}, "db": {"CVE-1"}}, nil, labSystem(x, "Lab", object{"comment": true}))
	me := &person{t: t}
	open := func() string {
		text, _ := json.Marshal([]any{me.v1(s, "GET /vulnerabilities/CVE-1/hosts", nil, 200)["items"], me.v1(s, "GET /remediation/changes", nil, 200)["items"], me.v1(s, "GET /decisions", nil, 200)["items"]})
		return lastSeen.ReplaceAllString(string(text), "") // it moves on by itself
	}
	before := open()
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "Patch"}, 201)
	x.issues[0].closed = true
	age(t, s)
	round(t, s)
	readNow(t, s, "two")
	equal(t, "closed", ticketsOf(me, s, "/tickets")[0]["state"], "closed")
	equal(t, "findings after it was closed", open(), before)
	ok(t, s.db.ChangeTicket(t.Context(), ticketsOf(me, s, "/tickets")[0]["id"].(string), func(x *store.Ticket) bool { x.State = store.TicketOpen; return true }))
	x.issues[0].gone = true
	age(t, s)
	round(t, s)
	equal(t, "gone", ticketsOf(me, s, "/tickets")[0]["state"], "gone")
	equal(t, "findings after it was deleted", open(), before)
	equal(t, "comments", len(x.issues[0].notes), 0)
}

// Several people ask at once, also for a step and a CVE that share a finding.
func TestTicketsAtOnce(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	var wg sync.WaitGroup
	codes := make([]int, 6)
	for i := range codes {
		wg.Go(func() {
			me := &person{t: t}
			path, body := v1+"/vulnerabilities/CVE-1/tickets", object{"title": "Patch"}
			if i%2 == 1 {
				path, body = v1+"/plan/tickets", object{"plan": "take=5", "update": "openssl", "title": "Patch"}
			}
			data, _ := json.Marshal(body)
			codes[i] = me.send(s, http.MethodPost, path, "application/json", data).Code
		})
	}
	wg.Wait()
	slices.Sort(codes)
	equal(t, "answers", codes, "[201 409 409 409 409 409]")
	equal(t, "tickets", len(x.issues), 1)
}

// The same with two replicas, which also share the work of looking at the tickets.
func TestReplicasShareTickets(t *testing.T) {
	address := schema(t)
	x := newLab(t)
	systems, _ := json.Marshal([]object{labSystem(x, "Lab", object{"comment": true})})
	wazuh := newIndexer(t, map[string][]string{"web": {"CVE-1", "CVE-9"}})
	var all []*Server
	for range 2 {
		s, err := New(t.Context(), liveSettings(t, wazuh, map[string]string{"DATABASE_URL": address, "FIX_CONFIRM_HOURS": "0", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password", "TICKET_SYSTEMS": string(systems), "TICKET_LAB": labToken, "CONNECTIONS_KEY": randomKey()}))
		ok(t, err)
		t.Cleanup(s.Close)
		s.auth = auth.Demo(accounts{s.db}, true)
		ok(t, s.refresh(t.Context(), time.Hour))
		all = append(all, s)
	}
	codes := make([]int, 6)
	var wg sync.WaitGroup
	for i := range codes {
		wg.Go(func() {
			path, body := v1+"/vulnerabilities/CVE-1/tickets", object{"title": "Patch"}
			if i%3 == 1 {
				path, body = v1+"/plan/tickets", object{"plan": "take=5", "update": "openssl", "title": "Patch"}
			}
			data, _ := json.Marshal(body)
			codes[i] = (&person{t: t}).send(all[i%2], http.MethodPost, path, "application/json", data).Code
		})
	}
	wg.Wait()
	// One for the CVE, and one for the step, which may have come first with both CVEs or second with the other one.
	about := 0
	for _, i := range x.issues {
		if strings.Contains(i.text, "This removes 2 findings") || strings.Contains(i.text, "`CVE-1` in") {
			about++
		}
	}
	if about != 1 || len(x.issues) > 2 {
		t.Error(codes, len(x.issues), about)
	}

	// Settings from the page of one replica count on the other.
	me := &person{t: t}
	mark := me.v1(all[0], "GET /ticket-systems/Lab", nil, 200)["mark"]
	me.v1(all[0], "PATCH /ticket-systems/Lab", object{"mark": mark, "values": object{"labels": []string{"x"}}}, 200)
	equal(t, "seen by the other", me.v1(all[1], "GET /ticket-systems/Lab", nil, 200)["values"].(map[string]any)["labels"], "[x]")

	wazuh.set(map[string][]string{"web": {"CVE-9"}}, nil)
	ok(t, all[0].refresh(t.Context(), 0))
	ok(t, all[1].refresh(t.Context(), time.Hour))
	age(t, all[0])
	x.count("")
	ok(t, all[0].db.DropBlob(t.Context(), "tickets:round"))
	for _, s := range all {
		wg.Go(func() { s.readTickets(t.Context()) })
	}
	wg.Wait()
	if n := x.count("GET /issues/"); n != len(x.issues) {
		t.Errorf("%d states read for %d tickets", n, len(x.issues))
	}
}

func TestSystemOfATeam(t *testing.T) {
	all, own := newLab(t), newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1", "CVE-2", "CVE-3"}}, nil, labSystem(all, "All", nil), labSystem(own, "OT", object{"teams": []string{"g-ot"}}))
	me := &person{t: t}
	systems := me.v1(s, "GET /summary", nil, 200)
	equal(t, "to choose from", []any{systems["tickets"], len(systems["ticketSystems"].([]any))}, "[several 2]")
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x"}, 201)
	me.v1(s, "POST /vulnerabilities/CVE-2/tickets", object{"title": "x", "team": "g-ot"}, 201)
	equal(t, "by team", []int{len(all.issues), len(own.issues)}, "[1 1]")
	me.v1(s, "POST /vulnerabilities/CVE-3/tickets", object{"title": "x", "team": "g-ot", "system": "All"}, 201)
	equal(t, "chosen", []int{len(all.issues), len(own.issues)}, "[2 1]")
	me.v1(s, "POST /vulnerabilities/CVE-3/tickets", object{"title": "x", "system": "Nothing"}, 409)
}

// osTicket cannot be read. Somebody has to be able to say that its ticket does not count any more.
func TestTicketsThatCannotBeRead(t *testing.T) {
	made := 0
	desk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			made++
		}
		io.WriteString(w, strconv.Itoa(700+made))
	}))
	defer desk.Close()
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}}, nil, object{"name": "Desk", "kind": "osticket", "address": desk.URL + "/api/tickets.json", "allowHTTP": true, "email": "a@b.example", "passwordEnv": "TICKET_LAB"})
	me := &person{t: t}
	row := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x"}, 201)
	equal(t, "ticket", []any{row["number"], row["state"]}, "[701 <nil>]")
	age(t, s)
	text := me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x"}, 409)["detail"]
	equal(t, "refused", text, "Ticket 701 is about this already. FlawForge cannot see whether it is still open.")
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x", "again": true}, 201)
	equal(t, "made", made, 2)
	round(t, s)
}

// The page changes ticket systems like connections: field by field, and no token comes back or goes somewhere else.
func TestEditDesks(t *testing.T) {
	var log bytes.Buffer
	quiet := slog.Default()
	slog.SetDefault(newLogger(&log))
	defer slog.SetDefault(quiet)
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	const secret = "typed-on-the-page"
	var answers bytes.Buffer
	ask := func(what string, body any, status int) map[string]any {
		t.Helper()
		s.limits = limiter{}
		out := me.v1(s, what, body, status)
		text, _ := json.Marshal(out)
		answers.Write(text)
		return out
	}
	equal(t, "check", ask("POST /ticket-systems/Lab/check", object{}, 200)["works"], true)
	shown := ask("GET /ticket-systems/Lab", nil, 200)
	mark := shown["mark"]
	ask("PATCH /ticket-systems/Lab", object{"mark": mark, "values": object{"address": "https://evil.example.org"}}, 400) // without a new token
	ask("PATCH /ticket-systems/Lab", object{"mark": mark, "values": object{"labels": []string{"security"}, "comment": true}}, 200)
	shown = ask("GET /ticket-systems/Lab", nil, 200)
	values := shown["values"].(map[string]any)
	equal(t, "over the configuration", []any{values["labels"], values["project"], shown["connection"].(map[string]any)["changed"], len(shown["history"].([]any))}, "[[security] a/b 2 1]")
	ask("PATCH /ticket-systems/Lab", object{"mark": mark, "values": object{"labels": nil}}, 409) // somebody else was faster
	ask("PATCH /ticket-systems/Lab", object{"mark": shown["mark"], "reset": true}, 200)
	ask("DELETE /ticket-systems/Lab", object{"mark": ask("GET /ticket-systems/Lab", nil, 200)["mark"]}, 409) // it is in the configuration

	draft := object{"name": "Hub", "address": "https://github.example.org", "repository": "a/b"}
	ask("POST /ticket-systems", object{"kind": "trivy-operator", "values": draft, "password": secret}, 400)
	ask("POST /connections", object{"kind": "github", "values": draft, "password": secret}, 400)
	ask("POST /ticket-systems", object{"kind": "github", "values": draft}, 400) // a token is needed
	made := ask("POST /ticket-systems", object{"kind": "github", "values": draft, "password": secret}, 201)
	at := "/ticket-systems/" + made["id"].(string)
	detail := ask("GET "+at, nil, 200)
	equal(t, "token", detail["password"].(map[string]any)["here"], true)
	ask("POST /ticket-systems", object{"kind": "github", "values": draft, "password": secret}, 409) // the name
	// This server itself is no place for a token.
	own := ask("POST /ticket-systems/check", object{"kind": "gitlab", "values": object{"name": "Own", "address": strings.Replace(x.URL, "http:", "https:", 1), "project": "a/b"}, "password": secret}, 200)
	if own["works"] != false || !strings.Contains(own["text"].(string), "leads to FlawForge itself") {
		t.Error(own)
	}
	ask("PATCH "+at, object{"mark": detail["mark"], "values": object{"paused": true}}, 200)
	equal(t, "paused", len(me.v1(s, "GET /summary", nil, 200)["ticketSystems"].([]any)), 1)
	ask("DELETE "+at, object{"mark": ask("GET "+at, nil, 200)["mark"]}, 204)
	ask("GET "+at, nil, 404)
	rows, err := s.db.Desks(t.Context())
	ok(t, err)
	stored, _ := json.Marshal(rows)
	for name, text := range map[string]string{"answers": answers.String(), "log": log.String(), "database": string(stored)} {
		if strings.Contains(text, secret) || strings.Contains(text, labToken) {
			t.Error("a token in the", name)
		}
	}
}

// Who removed a connection or a ticket system is in the audit trail: the history of it is gone with its page.
func TestRemovalsInTheAuditTrail(t *testing.T) {
	s := replicas(t, map[string]string{"CONNECTIONS_KEY": randomKey()})[0]
	me := &person{t: t}
	trail := func() (out []string) {
		t.Helper()
		in := tables.NewReader(me.send(s, http.MethodGet, v1+"/exports/audit-trail.csv", "", nil).Body)
		in.FieldsPerRecord = -1
		rows, err := in.ReadAll()
		ok(t, err)
		for _, row := range rows {
			if strings.HasSuffix(row[1], " removed") {
				equal(t, "when and who", row[0] != "" && row[2] != "" && row[3] != "", true)
				out = append(out, row[1]+": "+row[6])
			}
		}
		slices.Sort(out)
		return out
	}
	link := me.use(s, "add", "", object{"kind": "toy-images", "values": object{"name": "Cluster", "address": "removed-target.example.org"}, "password": "x"}, 200)["id"].(string)
	desk := "/ticket-systems/" + me.v1(s, "POST /ticket-systems", object{"kind": "github", "values": object{"name": "Hub", "address": "https://github.example.org", "repository": "a/b"}, "password": "x"}, 201)["id"].(string)
	me.use(s, "remove", link, object{"mark": "another", "findings": "keep"}, 409)
	me.v1(s, "DELETE "+desk, object{"mark": "another"}, 409)
	equal(t, "both are still there", len(trail()), 0)

	me.use(s, "remove", link, object{"mark": markOf(me, s, link), "findings": "keep"}, 200)
	me.v1(s, "DELETE "+desk, object{"mark": me.v1(s, "GET "+desk, nil, 200)["mark"]}, 204)
	equal(t, "removed", trail(), []string{"Connection removed: Cluster", "Ticket system removed: Hub"})
	records, err := s.db.Records(t.Context())
	ok(t, err)
	equal(t, "only for administrators", []int{len(records), len(app.RecordEntries(records, false))}, []int{2, 0})
}

// When a system is taken away, its tickets stay, and nobody knows their state any more.
func TestRemovedSystem(t *testing.T) {
	x := newLab(t)
	s, _ := withDesks(t, map[string][]string{"web": {"CVE-1"}}, nil, labSystem(x, "Lab", nil))
	me := &person{t: t}
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x"}, 201)
	age(t, s)
	s.desks.entries, s.desks.loaded = nil, false
	ok(t, s.loadDesks(t.Context()))
	row := ticketsOf(me, s, "/tickets")[0]
	equal(t, "ticket", []any{row["number"], row["state"]}, "[#1 <nil>]")
	round(t, s)
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x"}, 409)

	// The same system with another name: its open ticket is known again, whatever somebody says.
	list, problems := connect.LoadDesks(mustText(t, []object{labSystem(x, "New name", nil)}), func(string) string { return labToken })
	equal(t, "problems", len(problems), 0)
	s.desks.entries, s.desks.loaded = list, false
	ok(t, s.loadDesks(t.Context()))
	age(t, s)
	me.v1(s, "POST /vulnerabilities/CVE-1/tickets", object{"title": "x", "again": true}, 409)
	row = ticketsOf(me, s, "/tickets")[0]
	equal(t, "known again", []any{row["state"], row["desk"], len(x.issues)}, "[open New name 1]")
}

func mustText(t *testing.T, v any) []byte {
	t.Helper()
	text, err := json.Marshal(v)
	ok(t, err)
	return text
}
