package siem

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

const hostile = "web\"}\n{\"type\":\"finding-fixed\",\"cve\":\"CVE-0-0\"}\r\u2028<script>"

type receiver struct {
	sync.Mutex
	status int
	lines  []map[string]any
	bodies []string
	auth   []string
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	r.Lock()
	defer r.Unlock()
	body, _ := io.ReadAll(q.Body)
	if r.status != 0 {
		w.WriteHeader(r.status)
		return
	}
	r.bodies = append(r.bodies, string(body))
	r.auth = append(r.auth, q.Header.Get("Authorization"))
	for _, l := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		var e map[string]any
		if err := json.Unmarshal([]byte(l), &e); err != nil {
			panic(err)
		}
		r.lines = append(r.lines, e)
	}
}

func setUp(t *testing.T, format string, names bool) (*store.Store, *receiver, func() *Sender) {
	db, err := store.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	got := &receiver{}
	server := httptest.NewServer(got)
	t.Cleanup(server.Close)
	return db, got, func() *Sender {
		return &Sender{Store: db, Names: names, Target: &Target{URL: server.URL, Format: format, Token: "secret", Client: server.Client()},
			Rules: func(context.Context) ([]app.RuleChange, error) { return nil, nil }, Log: func(string, ...any) {}}
	}
}

func round(t *testing.T, s *Sender) {
	t.Helper()
	if err := s.Round(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func fix(t *testing.T, db *store.Store, cve, host, name string) {
	t.Helper()
	if err := db.AddChanges(t.Context(), store.Fixed, time.Now().UTC().Format(time.DateOnly), []triage.Change{{CVE: cve, Host: host, Name: name, Severity: 3}}); err != nil {
		t.Fatal(err)
	}
}

// A target that answers 500 and then 200 gets everything once, also after a restart and from two replicas.
func TestOnceAlsoAfterFailureRestartAndTwoReplicas(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	fix(t, db, "CVE-BEFORE", "001", "old")
	round(t, sender())
	fix(t, db, "CVE-1", "host:web-01", "web-01")
	got.status = 500
	a := sender()
	round(t, a)
	st, err := a.State(t.Context())
	if err != nil || st.Failed != 1 || st.Problem != "the SIEM answered HTTP 500" || len(got.lines) != 0 {
		t.Fatal(st, err, got.lines)
	}
	got.status = 0
	round(t, a) // too early
	if len(got.lines) != 0 {
		t.Fatal(got.lines)
	}
	later := func() time.Time { return time.Now().Add(2 * time.Hour) }
	var both sync.WaitGroup
	for range 2 {
		s := sender()
		s.now = later
		both.Go(func() { round(t, s) })
	}
	both.Wait()
	restarted := sender()
	restarted.now = later
	round(t, restarted)
	if len(got.lines) != 1 || got.lines[0]["cve"] != "CVE-1" || got.lines[0]["type"] != "finding-fixed" {
		t.Fatal(got.lines)
	}
	line := got.lines[0]
	// The id must not be something that whoever gets it can make of a name that he guesses.
	plain := sha256.Sum256([]byte(fmt.Sprintf("fixed|CVE-1|host:web-01|%v|%v", line["day"], line["time"])))
	if host, _ := line["host"].(string); !strings.HasPrefix(host, "ref-") || line["id"] == hex.EncodeToString(plain[:16]) || got.auth[0] != "Bearer secret" {
		t.Fatal("the host can be found out, or the token went in another way", line, got.auth)
	}
	if strings.Contains(strings.Join(got.bodies, ""), "web-01") {
		t.Fatal("a host name left without names", got.bodies)
	}
}

// A fix that the history takes back is told to the SIEM, once.
func TestAWithdrawnFixIsTold(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	round(t, sender())
	fix(t, db, "CVE-1", "001", "web")
	round(t, sender())
	row := triage.Change{CVE: "CVE-1", Host: "001", Day: time.Now().UTC().Format(time.DateOnly), Name: "web"}
	if err := db.TakeBack(t.Context(), store.CheckTime(), false, nil, []triage.Pending{{Change: row, Since: time.Now()}}, nil); err != nil {
		t.Fatal(err)
	}
	round(t, sender())
	round(t, sender())
	if len(got.lines) != 2 || got.lines[1]["type"] != "finding-fix-withdrawn" || got.lines[1]["fix"] != got.lines[0]["id"] {
		t.Fatal(got.lines)
	}
}

// A ticket is noted before its system is asked. Until it is known that the ticket is there, the SIEM does not hear of it.
func TestOnlyTicketsThatAreThereAreTold(t *testing.T) {
	db, got, sender := setUp(t, "json", true)
	round(t, sender())
	add := func(id, state, number string) {
		t.Helper()
		if err := db.AddTicket(t.Context(), store.Ticket{ID: id, CVE: "CVE-1", System: "jira", Title: `"state":"unsure"`, State: state, Number: number, At: store.Stamp(time.Now())}); err != nil {
			t.Fatal(err)
		}
	}
	change := func(id, state, number string) {
		t.Helper()
		if err := db.ChangeTicket(t.Context(), id, func(x *store.Ticket) bool { x.State, x.Number = state, number; return true }); err != nil {
			t.Fatal(err)
		}
	}
	told := func(what string, want ...string) {
		t.Helper()
		round(t, sender())
		var numbers []string
		for _, l := range got.lines {
			if l["type"] != "ticket-created" {
				t.Fatal(what, l)
			}
			numbers = append(numbers, fmt.Sprint(l["number"]))
		}
		if !slices.Equal(numbers, want) {
			t.Fatalf("%s: the SIEM has %q, not %q", what, numbers, want)
		}
	}
	add("a", store.TicketUnsure, "")
	add("b", store.TicketUnsure, "")
	told("nobody knows yet")
	change("a", store.TicketOpen, "SEC-1")
	change("b", store.TicketLost, "")
	told("one is there, one is not", "SEC-1")
	add("c", "", "4711") // of a system that cannot be read
	told("each goes once", "SEC-1", "4711")
	// Those that are not there take no place from the others.
	add("d", store.TicketOpen, "SEC-2")
	if rows, err := db.UnsentEntries(t.Context(), "", endOf, 1); err != nil || len(rows) != 1 || rows[0].Key != "ticket|d" {
		t.Fatal(rows, err)
	}
	change("b", store.TicketOpen, "SEC-3") // it turned up after all
	told("found later", "SEC-1", "4711", "SEC-3", "SEC-2")

	add("e", store.TicketLost, "")
	late := sender()
	late.now = func() time.Time { return time.Now().Add(Keep + time.Hour) }
	round(t, late)
	if st, err := late.State(t.Context()); err != nil || st.Dropped != 0 || len(got.lines) != 4 {
		t.Fatal("a ticket that is not there counts as left out", st, err, got.lines)
	}
}

func TestAHostileNameStaysOneValue(t *testing.T) {
	for _, format := range []string{"json", "splunk"} {
		db, got, sender := setUp(t, format, true)
		round(t, sender())
		fix(t, db, "CVE-1", "001", hostile)
		round(t, sender())
		want := 1
		if len(got.lines) != want {
			t.Fatal(format, got.lines)
		}
		line := got.lines[want-1]
		name := line["hostName"]
		switch format {
		case "splunk":
			name = line["event"].(map[string]any)["hostName"]
		}
		if name != hostile {
			t.Fatalf("%s: %q", format, name)
		}
	}
}

// The receiver gets the names of people too, and an entry can have been saved with a mail address as the name.
func TestNamesLeaveWithoutMailAddresses(t *testing.T) {
	const name = "kim@example.org"
	db, got, sender := setUp(t, "json", true)
	round(t, sender())
	at := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	for _, err := range []error{
		db.AddRecordOnce(t.Context(), &store.Record{ID: "r", Kind: store.FindingTaken, CVE: "CVE-1", Actor: "oid-1", Name: name, At: at, Note: "Reassigned from " + name}),
		db.AddTicket(t.Context(), store.Ticket{ID: "t", CVE: "CVE-1", Actor: "oid-1", Name: name, At: at}),
		db.ChangeReports(t.Context(), &store.ReportsChange{Day: at[:10], Taken: []store.Taken{{At: at, Actor: "oid-1", Name: name, Scanner: "Trivy", Host: "web"}}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	round(t, sender())
	if len(got.lines) != 3 || strings.Contains(strings.Join(got.bodies, ""), "@") {
		t.Fatal(got.bodies)
	}
	for _, line := range got.lines {
		if line["actorName"] != "kim" {
			t.Error(line)
		}
	}
}

func TestOlderThanSevenDaysIsLeftOutAndSaid(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	round(t, sender())
	fix(t, db, "CVE-1", "001", "web")
	got.status = 500
	round(t, sender())
	got.status = 0
	s := sender()
	said := ""
	s.Log = func(message string, _ ...any) { said += message }
	s.now = func() time.Time { return time.Now().Add(Keep + time.Hour) }
	round(t, s)
	st, err := s.State(t.Context())
	// The day of a fix says nothing here: its time does.
	if err != nil || st.Dropped != 1 || len(got.lines) != 0 || !strings.Contains(said, "longer than 7 days") {
		t.Fatal(st, err, got.lines, said)
	}
}

// Without names, a hostile name that is the ID of its host does not leave at all.
func TestAHostileNameDoesNotLeaveWithoutNames(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	round(t, sender())
	fix(t, db, "CVE-1", "host:"+hostile, hostile)
	round(t, sender())
	if all := strings.Join(got.bodies, ""); len(got.lines) != 1 || strings.Contains(all, "script") || strings.Contains(all, "web") {
		t.Fatal(got.bodies)
	}
}

// Splunk gets its own form: the token as "Splunk", and each event under "event" with its time as a number.
func TestSplunkForm(t *testing.T) {
	db, got, sender := setUp(t, "splunk", false)
	round(t, sender())
	fix(t, db, "CVE-1", "001", "web")
	round(t, sender())
	if len(got.lines) != 1 || got.auth[0] != "Splunk secret" {
		t.Fatal(got.lines, got.auth)
	}
	line := got.lines[0]
	event, _ := line["event"].(map[string]any)
	if at, _ := line["time"].(float64); at < 1e9 || event["type"] != "finding-fixed" || event["cve"] != "CVE-1" || event["host"] != "001" || line["sourcetype"] != "_json" {
		t.Fatal(line)
	}
}

// The history has four kinds of changes of a finding, and each one is an event. A finding that is seen for the first time
// is none of them and comes from a list of its own, see TestNewFindings. The text for administrators names all of them.
func TestEachKindOfChangeOfAFindingIsAnEvent(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	round(t, sender())
	day := time.Now().UTC().Format(time.DateOnly)
	kinds := []string{store.Fixed, store.Reopened, store.Unreported, store.Restored}
	for i, kind := range kinds {
		if err := db.AddChanges(t.Context(), kind, day, []triage.Change{{CVE: fmt.Sprint("CVE-", i), Host: "001", Name: "web", Severity: 3}}); err != nil {
			t.Fatal(kind, err)
		}
	}
	round(t, sender())
	text, err := os.ReadFile("../../docs/technical.md")
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, l := range got.lines {
		types = append(types, l["type"].(string))
	}
	slices.Sort(types)
	if want := []string{"finding-fixed", "finding-reopened", "finding-restored", "finding-unreported"}; !slices.Equal(types, want) {
		t.Fatal(types)
	}
	for _, kind := range append(types, "finding-new") {
		if !strings.Contains(string(text), "`"+kind+"`") {
			t.Error("docs/technical.md does not name", kind)
		}
	}
}

// A new finding goes once, and one from before the sending was switched on never does.
func TestNewFindings(t *testing.T) {
	db, got, sender := setUp(t, "json", false)
	add := func(cve string) {
		t.Helper()
		if err := db.AddNew(t.Context(), time.Now().UTC().Format(time.DateOnly), []triage.Change{{CVE: cve, Host: "web@lab", Name: "web", Group: "g", Pkg: "curl", Severity: 4}}); err != nil {
			t.Fatal(err)
		}
	}
	add("CVE-1")
	round(t, sender())
	add("CVE-2")
	add("CVE-2")
	fix(t, db, "CVE-3", "web@lab", "web")
	add("CVE-3") // the history knows it
	round(t, sender())
	round(t, sender())
	got.lines = slices.DeleteFunc(got.lines, func(l map[string]any) bool { return l["type"] == "finding-fixed" })
	if len(got.lines) != 1 {
		t.Fatalf("%v", got.lines)
	}
	l := got.lines[0]
	if l["type"] != "finding-new" || l["cve"] != "CVE-2" || l["severity"] != "Critical" || l["package"] != "curl" || l["scanner"] != triage.Wazuh || l["hostName"] != nil || !strings.HasPrefix(l["host"].(string), "ref-") {
		t.Errorf("%v", l)
	}
}
