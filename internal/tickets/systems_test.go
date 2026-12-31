package tickets

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/connect"
)

var systems = []string{"jira", "jira-cloud", "github", "gitlab", "gitea", "forgejo"}

// needed is what the project of the stand-in for Jira asks for.
func needed(kind string, more object) object {
	set := object{}
	if strings.HasPrefix(kind, "jira") {
		set["fields"] = []string{"customfield_10010: security"}
	}
	for name, value := range more {
		set[name] = value
	}
	return set
}

func sample() *Ticket {
	return &Ticket{ID: "0b0e1b0c-1111-4222-8333-444455556666", Key: KeyOf("https://ff.example.org", "x"), CVE: "CVE-2026-1000", Pkg: "openssl", KEV: true, Link: "https://ff.example.org/vulnerabilities/CVE-2026-1000", Title: "openssl: CVE-2026-1000", Team: "g-ot", Severity: "Critical",
		Hosts: []Host{{Name: "web-1", Group: "Web", Severity: "Critical", Due: "2027-01-09"}, {Name: "web-2", Severity: "High", Due: "2027-01-02", Waiting: true}}, Details: Details{Fix: "3.0.1", Info: "A flaw.", Note: "Please patch.", By: "Ana"}, Accepted: 2}
}

func problem(t *testing.T, err error) *connect.Problem {
	t.Helper()
	p, ok := errors.AsType[*connect.Problem](err)
	if !ok {
		t.Fatalf("no problem in words: %v", err)
	}
	return p
}

func TestLifeOfATicket(t *testing.T) {
	for _, kind := range systems {
		t.Run(kind, func(t *testing.T) {
			p := play(t, kind)
			s := p.open(t, needed(kind, nil)).(Reader)
			if text, err := s.Check(t.Context()); err != nil || !strings.HasPrefix(text, "FlawForge ") {
				t.Fatal(text, err)
			}
			if len(p.issues) != 0 {
				t.Fatal("the check made a ticket")
			}
			began := time.Now()
			made, err := s.Create(t.Context(), sample())
			if err != nil {
				t.Fatal(err)
			}
			if made.Ref != "1" || !strings.HasSuffix(made.Number, "1") || made.URL == nil || !strings.HasPrefix(*made.URL, p.URL+"/") {
				t.Errorf("%+v", made)
			}
			body, _ := json.Marshal(p.issues[0].body)
			for _, want := range []string{"CVE-2026-1000", "openssl", "known to be exploited", "Please patch", "A flaw.", "web-1", "awaits approval", "2 hosts", "Ana", "https://ff.example.org/vulnerabilities/CVE-2026-1000"} {
				if !strings.Contains(strings.NewReplacer(`\\`, "", "\u200b", "invisible").Replace(string(body)), want) {
					t.Errorf("no %q in %s", want, body)
				}
			}
			if found, err := s.Find(t.Context(), sample().ID, began); err != nil || found == nil || found.Ref != made.Ref || found.Number != made.Number {
				t.Error("find", found, err)
			}
			if found, err := s.Find(t.Context(), "another", began); err != nil || found != nil {
				t.Error("found another one", found, err)
			}
			if is, err := s.State(t.Context(), made.Ref); err != nil || !is.Open || is.Number != made.Number {
				t.Error(is, err)
			}
			if err := s.Comment(t.Context(), made.Ref, &Fixed{3, 2, "https://ff.example.org/tickets"}); err != nil || len(p.issues[0].comments) != 1 {
				t.Error("comment", err)
			}
			p.issues[0].closed = true
			if is, err := s.State(t.Context(), made.Ref); err != nil || is.Open || is.Word == "" {
				t.Error(is, err)
			}
			p.issues[0].gone = true
			if _, err := s.State(t.Context(), made.Ref); err != ErrGone {
				t.Error("gone:", err)
			}
			if err := s.Comment(t.Context(), made.Ref, &Fixed{1, 1, "https://x"}); err != ErrGone {
				t.Error("comment on one that is gone:", err)
			}
			if _, err := s.State(t.Context(), "1/../../user"); err != ErrGone {
				t.Error("a path as an ID:", err)
			}
		})
	}
}

// The same work has the same key, so FlawForge finds a ticket that it does not know, and only one of its own that is open.
func TestKnownTickets(t *testing.T) {
	for _, kind := range systems {
		p := play(t, kind)
		s := p.open(t, needed(kind, nil)).(Reader)
		x := sample()
		look := func(key string) string {
			t.Helper()
			list, err := s.Known(t.Context(), key)
			if err != nil {
				t.Fatal(kind, err)
			}
			out := ""
			for _, k := range list {
				out += k.Ref + " " + k.ID + ";"
			}
			return out
		}
		if got := look(x.Key); got != "" {
			t.Error(kind, got)
		}
		if _, err := s.Create(t.Context(), x); err != nil {
			t.Fatal(err)
		}
		if got := look(x.Key); got != "1 "+x.ID+";" {
			t.Error(kind, got)
		}
		if got := look(KeyOf("https://other.example.org", "x")); got != "" {
			t.Error(kind, "another installation:", got)
		}
		p.issues[0].by = "somebody"
		if got := look(x.Key); got != "" {
			t.Error(kind, "copied by somebody:", got)
		}
		p.issues[0].by, p.issues[0].closed = "", true
		if got := look(x.Key); got != "" {
			t.Error(kind, "closed:", got)
		}
	}
}

// An empty list means that there is no ticket. Who does not know says so.
func TestKnownOrNot(t *testing.T) {
	p := play(t, "github")
	s := p.open(t, nil).(Reader)
	x := sample()
	if _, err := s.Create(t.Context(), x); err != nil {
		t.Fatal(err)
	}
	p.nobody = true
	if list, err := s.Known(t.Context(), x.Key); err != nil || len(list) != 1 || !list[0].Doubt {
		t.Error("the author is not known:", list, err)
	}
	p.nobody, p.partly = false, true
	if list, err := s.Known(t.Context(), x.Key); err == nil || list != nil {
		t.Error("a search that did not finish:", list, err)
	}
	for _, kind := range systems {
		p := play(t, kind)
		s := p.open(t, needed(kind, nil)).(Reader)
		made, err := s.Create(t.Context(), x)
		if err != nil {
			t.Fatal(made, err)
		}
		for range 100 {
			p.add("copy", p.issues[0].body, nil)
		}
		if list, err := s.Known(t.Context(), x.Key); err == nil || list != nil {
			t.Error(kind, "more than one page:", len(list), err)
		}
	}
}

// A busy project has many new tickets, and the lost one is not on the first page.
func TestLostAmongMany(t *testing.T) {
	for _, kind := range []string{"github", "gitlab", "gitea"} {
		p := play(t, kind)
		s := p.open(t, nil).(Reader)
		if _, err := s.Create(t.Context(), sample()); err != nil {
			t.Fatal(err)
		}
		for range 250 {
			p.add("another", "text", nil)
		}
		if found, err := s.Find(t.Context(), sample().ID, time.Now()); err != nil || found == nil || found.Ref != "1" {
			t.Error(kind, found, err)
		}
		for range 1000 {
			p.add("another", "text", nil)
		}
		if found, err := s.Find(t.Context(), sample().ID, time.Now()); err != errFull || found != nil {
			t.Error(kind, "nobody knows, but it says", found, err)
		}
	}
}

func TestTokenThatOnlyReads(t *testing.T) {
	p := play(t, "gitlab")
	p.scopes = []string{"read_api"}
	if _, err := p.open(t, nil).Check(t.Context()); err == nil || !strings.Contains(problem(t, err).Text, "scope api") {
		t.Error(err)
	}
	p.scopes = []string{"api"}
	if _, err := p.open(t, nil).Check(t.Context()); err != nil {
		t.Error(err)
	}
}

// All systems name the packages as osTicket does.
func TestSeveralPackages(t *testing.T) {
	x := sample()
	x.Places = "1 host and 2 images"
	x.Details.Fix = ""
	for i := range mostPackages + 3 {
		x.Details.Packages = append(x.Details.Packages, Package{Name: fmt.Sprintf("lib%d", i), Fix: map[bool]string{true: "1.2"}[i == 0], Hosts: 2, Perhaps: i == 1})
	}
	text := x.Describe(x.Details)
	for _, want := range []string{"and 23 other packages on 1 host and 2 images.", "- lib0, fixed in 1.2, on 2", "- lib1, no fixing version known, perhaps on 2", "- and 3 more, see the link below", "Where:"} {
		if !strings.Contains(text, want) || !strings.Contains(plainText(x.document(listed, mostDetails)), want) || !strings.Contains(strings.ReplaceAll(markdown(x.document(listed, mostDetails)), "`", ""), want) {
			t.Errorf("no %q in\n%s\n%s", want, text, markdown(x.document(listed, mostDetails)))
		}
	}
}

func TestMovedTickets(t *testing.T) {
	p := play(t, "jira")
	s := p.open(t, needed("jira", nil)).(Reader)
	made, err := s.Create(t.Context(), sample())
	if err != nil {
		t.Fatal(err)
	}
	p.moved = true
	if is, err := s.State(t.Context(), made.Ref); err != nil || is.Number != "OPS-7" || !strings.HasSuffix(*is.URL, "/browse/OPS-7") {
		t.Error(is, err)
	}
	p = play(t, "github")
	s = p.open(t, nil).(Reader)
	made, _ = s.Create(t.Context(), sample())
	p.moved = true
	if _, err := s.State(t.Context(), made.Ref); err != ErrGone {
		t.Error(err)
	}
}

func TestRefusals(t *testing.T) {
	for _, kind := range systems {
		t.Run(kind, func(t *testing.T) {
			p := play(t, kind)
			s := p.open(t, needed(kind, nil)).(Reader)
			for _, c := range []struct {
				status int
				header map[string]string
				text   string
				wait   time.Duration
			}{
				{401, nil, "(401)", 0},
				{403, nil, "(403)", 0},
				{404, nil, "", 0},
				{429, map[string]string{"Retry-After": "300"}, "too many requests (429)", 5 * time.Minute},
				{429, nil, "too many requests (429)", time.Minute},
				{302, map[string]string{"Location": "https://evil.example/"}, "(302)", 0},
				{407, nil, "(407)", 0},
				{503, nil, "(503)", 0},
			} {
				p.status, p.header, p.calls = c.status, c.header, nil
				for name, ask := range map[string]func() error{
					"check":   func() error { _, err := s.Check(t.Context()); return err },
					"comment": func() error { return s.Comment(t.Context(), "1", &Fixed{1, 1, "https://x"}) },
					"create": func() error {
						made, err := s.Create(t.Context(), sample())
						if e, ok := errors.AsType[*Error](err); !ok || made != nil {
							t.Errorf("%d: %v", c.status, err)
						} else if e.Unsure != (c.status >= 500 && !strings.HasPrefix(kind, "jira")) { // Jira is asked for its fields first
							t.Errorf("%d: unsure is %v: %s", c.status, e.Unsure, e.Text)
						}
						return err
					},
				} {
					err := ask()
					if c.status == 404 && name == "comment" {
						if err != ErrGone {
							t.Error(err)
						}
						continue
					}
					told := problem(t, err)
					all := told.Text + told.Do + err.Error() + fmt.Sprintf("%+v", told)
					if !strings.Contains(told.Text, c.text) || strings.Contains(all, "words of") || strings.Contains(all, token) {
						t.Errorf("%s %d: %s", name, c.status, all)
					}
					later, _ := errors.AsType[*Later](err)
					if c.wait == 0 && later != nil || c.wait > 0 && (later == nil || later.For != c.wait) {
						t.Errorf("%s %d: %v", name, c.status, later)
					}
				}
				if len(p.calls) != 3 {
					t.Errorf("%d: %d requests, none may be repeated: %v", c.status, len(p.calls), p.calls)
				}
			}
			p.status = 0
			p.archived = true
			if _, err := s.Check(t.Context()); !strings.Contains(problem(t, err).Text, "archived") {
				t.Error(err)
			}
			if _, err := s.Create(t.Context(), sample()); err == nil || len(p.issues) != 0 {
				t.Error("a ticket in an archived project")
			}
		})
	}
}

func TestGitHubLimits(t *testing.T) {
	p := play(t, "github")
	s := p.open(t, nil)
	p.status, p.header = 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": fmt.Sprint(time.Now().Add(20 * time.Minute).Unix())}
	_, err := s.Create(t.Context(), sample())
	later, _ := errors.AsType[*Later](err)
	if later == nil || later.For < 19*time.Minute || later.For > 21*time.Minute {
		t.Error(err, later)
	}
	// The second limit can come without a word in the headers.
	busy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		io.WriteString(w, `{"message":"You have exceeded a secondary rate limit."}`)
	}))
	defer busy.Close()
	_, err = open(t, object{"name": "G", "kind": "github", "address": busy.URL, "allowHTTP": true, "passwordEnv": "TICKET_T", "repository": "a/b"}).Create(t.Context(), sample())
	if later, _ := errors.AsType[*Later](err); later == nil || later.For != time.Minute {
		t.Error(err)
	}
	p.status, p.off = 0, true
	if _, err := s.Create(t.Context(), sample()); !strings.Contains(err.Error(), "switched off") {
		t.Error(err)
	}
	p.off, p.mayNotWrite = false, true
	if _, err := s.Create(t.Context(), sample()); !strings.Contains(err.Error(), "Read and write") {
		t.Error(err)
	}
}

// The answer is lost after the ticket was made: nobody may make a second one, and FlawForge finds the first.
func TestLostAnswer(t *testing.T) {
	for _, kind := range systems {
		p := play(t, kind)
		s := p.open(t, needed(kind, nil)).(Reader)
		p.hangUp = true
		began := time.Now()
		_, err := s.Create(t.Context(), sample())
		e, _ := errors.AsType[*Error](err)
		p.mu.Lock() // nothing came back, so nothing says that the server is done
		made := len(p.issues)
		p.hangUp = false
		p.mu.Unlock()
		if e == nil || !e.Unsure || !strings.Contains(e.Text, "It is not known whether") || made != 1 {
			t.Fatalf("%s: %+v, %d", kind, e, made)
		}
		if found, err := s.Find(t.Context(), sample().ID, began); err != nil || found == nil || found.Ref != "1" {
			t.Error(kind, found, err)
		}
	}
	// Nothing was sent, so there is no ticket.
	p := play(t, "gitlab")
	s := p.open(t, nil)
	p.Close()
	_, err := s.Create(t.Context(), sample())
	if e, _ := errors.AsType[*Error](err); e == nil || e.Unsure {
		t.Error(err)
	}
}

func TestJiraFields(t *testing.T) {
	for _, kind := range []string{"jira", "jira-cloud"} {
		p := play(t, kind)
		s := p.open(t, object{"issueType": "task", "priorities": []string{"Critical: highest", "High: Medium"}, "labels": []string{"flawforge"}, "components": []string{"servers"},
			"fields": []string{"customfield_10010: Security", "customfield_10011: As a user: patch", "customfield_10012: 3"}})
		if _, err := s.Check(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Create(t.Context(), sample()); err != nil {
			t.Fatal(err)
		}
		f := p.issues[0].fields
		delete(f, "description")
		delete(f, "customfield_10011")
		if got, want := fmt.Sprint(f), `map[components:[map[id:77]] customfield_10010:map[id:501] customfield_10012:3 duedate:2027-01-02 issuetype:map[id:10002] labels:[flawforge] priority:map[id:1] project:map[key:SEC] summary:openssl: CVE-2026-1000]`; got != want {
			t.Errorf("%s\n got  %s\n want %s", kind, got, want)
		}
		for _, c := range []struct {
			set  object
			text string
		}{
			{object{}, "asks for: Cost centre (customfield_10010)"},
			{needed(kind, object{"priorities": []string{"Low: Blocker"}}), "no priority Blocker. It has: Highest, Medium."},
			{needed(kind, object{"components": []string{"Nets"}}), "no component Nets. It has: Servers."},
			{needed(kind, object{"issueType": "Epic"}), "no issue type with this name. It has: Bug, Task."},
			{needed(kind, object{"project": "NONE"}), "no project NONE"},
			{object{"fields": []string{"customfield_10010: Sales"}}, "does not have the value Sales. It has: Security."},
			{needed(kind, object{"fields": []string{"customfield_10010: Security", "customfield_9: x"}}), "customfield_9"},
			{needed(kind, object{"fields": []string{"customfield_10010: Security", "customfield_10012: many"}}), "needs a number"},
		} {
			s := p.open(t, c.set)
			_, err := s.Check(t.Context())
			told := problem(t, err)
			_, create := s.Create(t.Context(), sample())
			if text := told.Text + " " + told.Do; !strings.Contains(text, c.text) || create == nil || !strings.Contains(create.Error(), c.text) {
				t.Errorf("%s %v: %s, %v", kind, c.set, text, create)
			}
		}
		if len(p.issues) != 1 {
			t.Error("a ticket was made although something was wrong")
		}
	}
	// Somebody changed the project between the question and the ticket.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST":
			w.WriteHeader(400)
			io.WriteString(w, `{"errorMessages":["evil words"],"errors":{"priority":"evil words","<b>":"x"}}`)
		case strings.HasSuffix(r.URL.Path, "issuetypes"):
			io.WriteString(w, `{"values":[{"id":"1","name":"Task"}],"last":true}`)
		default:
			io.WriteString(w, `{"values":[],"last":true}`)
		}
	}))
	defer server.Close()
	s := open(t, object{"name": "S", "kind": "jira", "address": server.URL, "allowHTTP": true, "passwordEnv": "TICKET_T", "project": "SEC", "issueType": "Task"})
	_, err := s.Create(t.Context(), sample())
	if e, _ := errors.AsType[*Error](err); e == nil || e.Unsure || fmt.Sprint(e.Fields) != "[priority]" || !strings.Contains(e.Text, "the value of priority (400)") || strings.Contains(e.Text, "evil") {
		t.Errorf("%+v", e)
	}
}

func TestLabels(t *testing.T) {
	set := object{"labels": []string{"security"}, "severityLabels": []string{"critical: urgent", "Low: later"}}
	p := play(t, "github")
	if _, err := p.open(t, set).Create(t.Context(), sample()); err != nil || fmt.Sprint(p.issues[0].fields["labels"]) != "[security urgent]" {
		t.Error(err, p.issues)
	}
	p = play(t, "gitlab")
	set["confidential"] = true
	if _, err := p.open(t, set).Create(t.Context(), sample()); err != nil || p.issues[0].fields["labels"] != "security,urgent" || p.issues[0].fields["due_date"] != "2027-01-02" || p.issues[0].fields["confidential"] != true {
		t.Error(err, p.issues[0].fields)
	}
}

func TestSettings(t *testing.T) {
	jira := `"name":"J","kind":"jira","address":"jira.example.org","project":"SEC","issueType":"Task"`
	for text, want := range map[string]string{
		`{"name":"T","kind":"trivy-operator","address":"x"}`:                                       "kind must be one of: jira-cloud, jira, github, gitlab, osticket, webhook",
		`{"name":"J","kind":"jira","address":"x","issueType":"Task","project":"A B"}`:              "project",
		`{` + jira + `,"priorities":["Urgent: 1"]}`:                                                "a severity and a value",
		`{` + jira + `,"labels":["two words"]}`:                                                    "spaces",
		`{` + jira + `,"fields":["summary: x"]}`:                                                   "cannot set summary",
		`{` + jira + `,"minutes":5}`:                                                               "not known",
		`{` + jira + `,"password":"x"}`:                                                            "cannot stand between",
		`{` + jira + `,"passwordEnv":"CONNECTION_X"}`:                                              "must begin with TICKET_",
		`{"name":"G","kind":"github","address":"https://github.com","repository":"x/y/z"}`:         "owner/name",
		`{"name":"G","kind":"gitlab","address":"https://gitlab.com","project":"../x"}`:             "group/name",
		`{"name":"O","kind":"osticket","address":"https://o.example.org/","email":"a@b.example"}`:  "/api/tickets.json",
		`{"name":"W","kind":"webhook","address":"https://o.example.org/","link":"https://x.org/"}`: "{number}",
	} {
		_, problems := connect.LoadDesks([]byte("["+text+"]"), func(string) string { return "" })
		if !strings.Contains(strings.Join(problems, "\n"), want) {
			t.Errorf("%s: %q", text, problems)
		}
	}
	if _, problems := connect.Load([]byte(`[{`+jira+`}]`), nil); len(problems) == 0 {
		t.Error("a ticket system among the scanners")
	}
	// A key in the address of a webhook does not get on the page.
	list, problems := connect.LoadDesks([]byte(`[{"name":"W","kind":"webhook","address":"https://o.example.org/hook?sig=hush"}]`), nil)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	used, _, _, _ := connect.Use(list[0], nil, nil)
	used.Address = "https://127.0.0.1:1/hook?sig=hush"
	tools, _ := connect.NewTools(used, nil, connect.Allow{})
	s, err := Open(used, tools)
	if err != nil {
		t.Fatal(err)
	}
	for _, ask := range []func() error{func() error { _, err := s.Check(t.Context()); return err }, func() error { _, err := s.Create(t.Context(), sample()); return err }} {
		if err := ask(); err == nil || strings.Contains(fmt.Sprintf("%v %+v %v", err, err, errors.Unwrap(err)), "hush") {
			t.Error("the key of a webhook in", err)
		}
	}
	if shown, _ := json.Marshal(connect.Shown(list[0], nil)); strings.Contains(string(shown), "hush") || !strings.Contains(string(shown), "o.example.org/hook") {
		t.Error(string(shown))
	}
}

func TestAddressesOfGitHub(t *testing.T) {
	for address, want := range map[string]string{
		"github.com":              "https://api.github.com https://github.com",
		"https://api.github.com":  "https://api.github.com https://github.com",
		"https://git.example.org": "https://git.example.org/api/v3 https://git.example.org",
		"git.example.org/api/v3":  "https://git.example.org/api/v3 https://git.example.org",
		"octo.ghe.com":            "https://api.octo.ghe.com https://octo.ghe.com",
	} {
		g := open(t, object{"name": "G", "kind": "github", "address": address, "repository": "a/b", "passwordEnv": "TICKET_T"}).(*github)
		if got := g.base + " " + g.site; got != want {
			t.Errorf("%s: %s", address, got)
		}
	}
}

var hostile = []string{
	"/close", "x\n/close\n/assign @root", "\r/close", "@all", "@example/admins", "#12", "GH-7", "example/infra#3", "!5", "~bug", "$1", "%2", "&3",
	"[x](https://evil.example)", "![x](https://evil.example/p.png)", "<img src=x>", "<!-- x", "</details>", "https://evil.example", "www.evil.example", "`", "```", "``` \n/close", "~~~\n/close",
	"{noformat}\n{html}x{html}", "{noformat}", "{code}", "{{x}}", "{include:x}", "[~admin]", "[x|https://evil.example]", "!https://evil.example/x.png!", "h1. x", "bq. x", "||a||", "|a|", "\\\\", "\\{code}", "*x*", "_x_", "??x??", "(x)", "- x", "# x", "| x", "[[x]]", "[issue:3]", "[vulnerability:3]",
	"\u202eevil", "a\u2028/close", "", " ", "\x00", "data:text/html,x", "mailto:a@evil.example",
}

func outside(text string) string { // what is no code in Markdown
	text = regexp.MustCompile("(?ms)^```text\n.*?^```$").ReplaceAllString(text, "")
	return regexp.MustCompile("`[^`\n]*`").ReplaceAllString(text, "")
}

func TestHostileText(t *testing.T) {
	for _, evil := range hostile {
		ticket := sample()
		ticket.CVE, ticket.Pkg, ticket.Title, ticket.Details, ticket.Hosts[0].Name, ticket.Hosts[1].Group = evil, evil, evil+" title", Details{Fix: evil, Info: "One.\n" + evil + "\nTwo.", Note: evil, By: evil}, evil, evil
		step := *ticket
		step.CVE, step.Update = "", evil
		step.Step = &Step{Name: evil, Kind: "host", Releases: []Release{{evil, evil}, {"2", "x"}}, Packages: []string{evil, "b"}, Removes: "2 findings"}
		step.Hosts[0].About = ", runs in " + evil
		for _, x := range []*Ticket{ticket, &step} {
			doc := x.document(listed, mostDetails)
			text := markdown(doc)
			if regexp.MustCompile(`(?m)^\s*/`).MatchString(outside(text)) || regexp.MustCompile(`(?m)^/`).MatchString(text) {
				t.Errorf("%q: a command in\n%s", evil, text)
			}
			rest := outside(text)
			if strings.Contains(rest, "```") || strings.Count(rest, "`") != 0 {
				t.Errorf("%q leaves its code:\n%s", evil, text)
			}
			rest = strings.ReplaceAll(rest, "<https://ff.example.org/vulnerabilities/CVE-2026-1000>", "")
			for _, bad := range []*regexp.Regexp{regexp.MustCompile(`(^|[^\\])[<\[]`), regexp.MustCompile(`[@#!$~%&][\p{L}\p{N}]`), regexp.MustCompile(`GH-\d`), regexp.MustCompile(`https?:\\?//`)} {
				if found := bad.FindString(rest); found != "" {
					t.Errorf("%q: %q outside of code in\n%s", evil, found, rest)
				}
			}
			text = wiki(doc)
			rest = regexp.MustCompile(`(?s)\{noformat\}\n.*?\n\{noformat\}`).ReplaceAllString(text, "")
			if strings.Count(text, "{noformat}") != 2 || regexp.MustCompile(`(^|[^\\])[{|!]`).MatchString(rest) || strings.Count(rest, "[") != strings.Count(rest, `\[`)+1 || strings.Contains(rest, `\\`) || regexp.MustCompile(`(?m)^(h1|bq)\.`).MatchString(rest) || strings.Contains(rest, "http") && strings.Count(rest, "://") != 1 {
				t.Errorf("%q in wiki markup:\n%s", evil, text)
			}
			data, _ := json.Marshal(adf(doc))
			var back object
			if json.Unmarshal(data, &back); !validADF(back, "doc") {
				t.Errorf("%q: Jira would refuse %s", evil, data)
			}
		}
		for _, kind := range systems {
			p := play(t, kind)
			made, err := p.open(t, needed(kind, nil)).(Reader).Create(t.Context(), ticket)
			if err != nil || p.issues[0].closed {
				t.Fatalf("%s, %q: %v", kind, evil, err)
			}
			title := p.issues[0].title
			if strings.ContainsAny(title, "\r\n\u2028\u202e") || !strings.HasPrefix(kind, "jira") && regexp.MustCompile(`[@#!$~%&\[][\p{L}\p{N}]`).MatchString(title) {
				t.Errorf("%s: title %q", kind, title)
			}
			_ = made
		}
	}
}

func TestUsualNamesStay(t *testing.T) {
	for _, name := range []string{"libssl3", "openssl-libs", "Log4j Core", "web01.corp.example", "python3.11_x", "1.2.3-4+deb12u1", "1.0~rc1", "@angular/core", "CVE-2026-1000", "nginx@sha256:ab"} {
		if got := wikiWords(name); regexp.MustCompile(`\\(\W|_)`).ReplaceAllString(got, "$1") != name {
			t.Errorf("wiki: %q", got)
		}
		if got := markdown([]line{says(called(name))}); got != "`"+name+"`\n" {
			t.Errorf("markdown: %q", got)
		}
	}
	if got := wikiWords("libssl3-dev"); got != "libssl3-dev" {
		t.Errorf("%q", got)
	}
}

func TestSizes(t *testing.T) {
	big := sample()
	big.Title = strings.Repeat("t", 199) + "é"
	big.Details.Info = strings.Repeat("word /close ", 20000)
	big.Details.Note = strings.Repeat("*", 2000)
	big.Hosts = nil
	for i := range 5000 {
		big.Hosts = append(big.Hosts, Host{Name: strings.Repeat("ü{", 100) + fmt.Sprint(i), Group: strings.Repeat("@x ", 90), Severity: "High", Due: "2027-01-02"})
	}
	for _, kind := range systems {
		p := play(t, kind)
		if _, err := p.open(t, needed(kind, nil)).Create(t.Context(), big); err != nil {
			t.Error(kind, err)
			continue
		}
		body, _ := json.Marshal(p.issues[0].body)
		if text, is := p.issues[0].body.(string); is && units(text) > 60000 {
			t.Error(kind, len(text))
		}
		if !strings.Contains(string(body), "more, see the link below") || !strings.Contains(string(body), "FlawForge ticket "+big.ID) {
			t.Error(kind, "the end is missing")
		}
	}
}

// entryOf has the settings as somebody types them, with the address of a stand-in.
func entryOf(t *testing.T, c Settings, address string) *connect.Entry {
	t.Helper()
	values := map[string]any{"name": "Desk", "kind": c.System, "address": address, "allowHTTP": true, "passwordEnv": "TICKET_KEY"}
	if c.Link != "" {
		values["link"] = c.Link
	}
	if c.Email != "" {
		values["email"] = c.Email
	}
	var topics []string
	for team, id := range c.Topics {
		topics = append(topics, fmt.Sprint(team, ": ", id))
	}
	if len(topics) > 0 {
		values["topics"] = topics
	}
	if c.Key == "" {
		delete(values, "passwordEnv")
	}
	text, _ := json.Marshal([]any{values})
	list, problems := connect.LoadDesks(text, func(string) string { return c.Key })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	return list[0]
}

// osTicket and a webhook get the same through the settings of the page.
func TestSameTicketsFromThePage(t *testing.T) {
	for _, c := range golden.Calls {
		var body string
		var header http.Header
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			content, _ := io.ReadAll(r.Body)
			header, body = r.Header, string(content)
			w.WriteHeader(c.Status)
			io.WriteString(w, c.Answer)
		}))
		used, reason, _, _ := connect.Use(entryOf(t, c.Settings, server.URL+"/api/tickets.json"), nil, nil)
		if reason != nil {
			t.Fatal(reason)
		}
		tools, _ := connect.NewTools(used, nil, connect.Allow{})
		s, err := Open(used, tools)
		if err != nil {
			t.Fatal(err)
		}
		if _, is := s.(Reader); is {
			t.Error("it cannot be read")
		}
		ticket := golden.Ticket
		ticket.Team = c.Team
		made, err := s.Create(t.Context(), &ticket)
		if body != c.Sent.Body || (err == nil) != (c.Error == nil) || made != nil && made.Number != c.Made.Number {
			t.Errorf("%s: %v %v\n got  %s\n want %s", c.Settings.System, made, err, body, c.Sent.Body)
		}
		for name, value := range c.Sent.Headers {
			if header.Get(name) != value {
				t.Errorf("%s: got %q, want %q", name, header.Get(name), value)
			}
		}
		if _, err := s.Check(t.Context()); err != nil && c.Status < 500 {
			t.Error(err)
		}
		server.Close()
	}
}
