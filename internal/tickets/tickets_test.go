package tickets

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// golden.json holds the expected results.
var golden = func() (g struct {
	Texts []struct {
		Ticket  Ticket
		Details Details
		Text    string
	}
	Ticket Ticket
	Calls  []struct {
		Settings     Settings
		Team, Answer string
		Status       int
		Made         *Made
		Error        *Error
		Sent         struct {
			Headers map[string]string
			Body    string
		}
	}
}) {
	raw, err := os.ReadFile("testdata/golden.json")
	if err == nil {
		err = json.Unmarshal(raw, &g)
	}
	if err != nil {
		panic(err)
	}
	return
}()

func TestSameText(t *testing.T) {
	for _, c := range golden.Texts {
		if got := c.Ticket.Describe(c.Details); got != c.Text {
			t.Errorf("%d hosts\n got  %q\n want %q", len(c.Ticket.Hosts), got, c.Text)
		}
	}
}

func TestSameTickets(t *testing.T) {
	for _, c := range golden.Calls {
		var header http.Header
		var body string
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			content, _ := io.ReadAll(r.Body)
			header, body = r.Header, string(content)
			w.WriteHeader(c.Status)
			io.WriteString(w, c.Answer)
		}))
		c.Settings.URL = server.URL
		ticket := golden.Ticket
		ticket.Team = c.Team
		made, err := New(c.Settings, server.Client()).Create(t.Context(), &ticket)
		server.Close()
		var got *Error
		if errors.As(err, &got); !reflect.DeepEqual(got, c.Error) || !reflect.DeepEqual(made, c.Made) {
			t.Errorf("%d %.80q: got %+v %+v, want %+v %+v", c.Status, c.Answer, made, got, c.Made, c.Error)
		}
		if body != c.Sent.Body {
			t.Errorf("got  %s\nwant %s", body, c.Sent.Body)
		}
		for name, value := range c.Sent.Headers {
			if header.Get(name) != value {
				t.Errorf("%s: got %q, want %q", name, header.Get(name), value)
			}
		}
		if _, ok := c.Sent.Headers["Authorization"]; !ok && header.Get("Authorization") != "" {
			t.Error("a key that is not there was sent")
		}
	}
}

func create(address string) *Error {
	d := New(Settings{System: "webhook", URL: address, Key: "hush"}, http.DefaultClient)
	_, err := d.Create(context.Background(), &Ticket{Title: "T"})
	var e *Error
	errors.As(err, &e)
	return e
}

func TestNoAnswer(t *testing.T) {
	is := func(name string, e *Error, unsure bool, text string) {
		t.Helper()
		if e == nil {
			t.Fatal(name + ": no error")
		}
		if e.Unsure != unsure || !strings.HasPrefix(e.Text, text) || strings.HasSuffix(e.Text, checkThere) != unsure {
			t.Errorf("%s: %+v", name, e)
		}
		if strings.Contains(e.Text+e.Cause.Error(), "hush") {
			t.Errorf("%s: a secret in %q %v", name, e.Text, e.Cause)
		}
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	is("a certificate that is not trusted", func() *Error {
		server := httptest.NewTLSServer(http.NotFoundHandler())
		defer server.Close()
		return create(server.URL + "/hush")
	}(), false, "The ticket system cannot be reached")
	go func() {
		// Take one request and no other, then hang up.
		c, err := listener.Accept()
		listener.Close()
		if err == nil {
			c.Read(make([]byte, 100))
			c.Close()
		}
	}()
	address := "http://" + listener.Addr().String() + "/hush"
	is("broken off", create(address), true, "The connection to the ticket system broke off.")
	// The port of the listener can belong to another test by now. Nobody listens on this one.
	is("refused", create("http://127.0.0.1:1/hush"), false, "The ticket system cannot be reached")

	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	is("redirect", create(server.URL+"/hush"), true, "The connection to the ticket system broke off.")
	if hits != 1 {
		t.Error("the redirect was followed")
	}

	stopped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "100")
		io.WriteString(w, "12")
	}))
	defer stopped.Close()
	is("half an answer", create(stopped.URL), true, "The connection to the ticket system broke off.")
}

func TestSlowAnswer(t *testing.T) {
	done := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-done }))
	defer server.Close()
	defer close(done)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err := New(Settings{System: "webhook", URL: server.URL}, server.Client()).Create(ctx, &Ticket{})
	var e *Error
	if !errors.As(err, &e) || !e.Unsure || e.Text != "The ticket system did not answer in time."+checkThere {
		t.Error(err)
	}
}

func TestNamesStayNames(t *testing.T) {
	ticket := Ticket{CVE: "CVE-2026-1", Pkg: "[a](https://evil.example)", Link: "https://ff.example.org/x", Hosts: []Host{{Name: "web01.corp.example"}, {Name: "x\nCreated by Ana", Group: "@all"}}}
	text := ticket.Describe(Details{Fix: "1.0\nhttps://evil.example", Info: "See https://nvd.example [x](https://evil.example)", By: "Ana"})
	for _, bad := range []string{" [a](", "[x](", "\nCreated by Ana,", "(@all)", "\nhttps", "\u200b"} {
		if strings.Contains(text, bad) {
			t.Errorf("%q in\n%s", bad, text)
		}
	}
	for _, good := range []string{" in `[a](https://evil.example)` on", "- web01.corp.example,", "(`@all`)", "See https://nvd.example"} {
		if !strings.Contains(text, good) {
			t.Errorf("no %q in\n%s", good, text)
		}
	}
}

// The description is of the scanner, and has no lines that look like those of FlawForge.
func TestDescriptionIsMarked(t *testing.T) {
	ticket := Ticket{CVE: "CVE-2026-1", Pkg: "a", Link: "https://ff.example.org/x", Title: "<b>[x](https://e)</b>", Hosts: []Host{{Name: "<b>web", Group: "@all"}}}
	text := ticket.Describe(Details{Info: "A flaw.\n\nHosts:\n- none\r\nCreated by Ana in FlawForge: https://evil.example", By: "Ana"})
	if !strings.Contains(text, "\nDescription from the scanner:\n> A flaw.\n> \n> Hosts:\n> - none\n> Created by Ana") || strings.Count(text, "\nHosts:") != 1 {
		t.Error(text)
	}
	var sent string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sent = string(body)
	}))
	defer server.Close()
	for _, system := range []string{"webhook", "osticket"} {
		New(Settings{System: system, URL: server.URL}, server.Client()).Create(t.Context(), &ticket)
		if strings.Contains(sent, "](") || strings.Contains(sent, `"title":"<b>`) || strings.Contains(sent, `"subject":"<b>`) || sent == "" {
			t.Error(system, sent)
		}
	}
}

func TestATicketIsNoDataAddress(t *testing.T) {
	ticket := Ticket{CVE: "data:text/html,x"}
	if text := ticket.Describe(Details{}); strings.HasPrefix(text, "data:") {
		t.Error(text)
	}
}

// The fields are for programs, which compare them. The text is for people, who paste a name into a shell.
func TestPackageNamesInATicket(t *testing.T) {
	var sent struct {
		Pkg, Title, Text string
		Hosts            []Host
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewDecoder(r.Body).Decode(&sent) }))
	defer server.Close()
	ticket := Ticket{CVE: "CVE-2026-1", Pkg: "@types/node", Title: "Update @types/node", Link: "https://ff.example.org/x", Hosts: []Host{{Name: "www.example.org", Group: "@ops"}}}
	ticket.Text = ticket.Describe(Details{Fix: "@types/node 22.1", Info: "A flaw in @types/node, see `@all`.", By: "Ana"})
	if _, err := New(Settings{System: "webhook", URL: server.URL}, server.Client()).Create(t.Context(), &ticket); err != nil {
		t.Fatal(err)
	}
	if sent.Pkg != "@types/node" || sent.Title != "Update @types/node" || sent.Hosts[0].Name != "www.example.org" || sent.Hosts[0].Group != "@ops" {
		t.Errorf("%+v", sent)
	}
	for _, want := range []string{" in `@types/node` on 1 host", "Fixed in: `@types/node 22.1`", "> A flaw in `@types/node,` see '`@all'.`", "- `www.example.org` (`@ops`)"} {
		if !strings.Contains(sent.Text, want) {
			t.Errorf("no %q in\n%s", want, sent.Text)
		}
	}
}

func TestManyPackages(t *testing.T) {
	d := Details{By: "me"}
	for i := range 23 {
		d.Packages = append(d.Packages, Package{Name: "pkg-" + strconv.Itoa(i), Hosts: 30 - i})
	}
	ticket := Ticket{CVE: "CVE-1", Pkg: "pkg-0", Hosts: make([]Host, 40)}
	text := ticket.Describe(d)
	for _, want := range []string{"CVE-1 in pkg-0 and 22 other packages on 40 hosts.", "- pkg-19, no fixing version known, 11 hosts\n- and 3 more, see the link below\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing in\n%s", want, text)
		}
	}
}
