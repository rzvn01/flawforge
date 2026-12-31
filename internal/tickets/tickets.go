package tickets

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/foreign"
)

const (
	listed       = 200 // hosts named in a ticket
	mostPackages = 20  // named in a ticket
	answerTime   = 30 * time.Second
	checkThere   = " Check there whether the ticket exists before you try again."
)

// Host is a host with an open finding, as the ticket names it.
type Host struct {
	Name     string `json:"name"`
	Group    string `json:"group"`
	Severity string `json:"severity"`
	Due      string `json:"due"`
	Waiting  bool   `json:"waiting,omitempty"` // for the approval of a decision that would close the finding
	About    string `json:"-"`                 // where an image runs and when a host can be patched, for a step
}

// Ticket is what a webhook receives. osTicket gets the title and the text. Title and Text are for people; the names in the
// other fields are for programs and stay exactly as the scanner wrote them.
type Ticket struct {
	CVE      string `json:"cve"`
	Pkg      string `json:"pkg"` // of several, the main one; the text has all of them
	KEV      bool   `json:"kev"`
	Link     string `json:"link"`
	Title    string `json:"title"`
	Team     string `json:"team"` // an owner team, "all" or "none"
	TeamName string `json:"teamName"`
	Severity string `json:"severity"`
	Hosts    []Host `json:"hosts"`
	Text     string `json:"text"`
	Places   string `json:"-"` // counts them in words when they are not only hosts

	Update   string   `json:"update,omitempty"`   // the package of a step of the patch plan. Then CVE is empty
	CVEs     []string `json:"cves,omitempty"`     // of a step
	Earlier  []Made   `json:"earlier,omitempty"`  // closed tickets for the same work
	Accepted int      `json:"accepted,omitempty"` // hosts that are left out because of a decision
	Covered  int      `json:"covered,omitempty"`  // hosts that are left out because another ticket has them

	ID      string  `json:"-"` // FlawForge finds the ticket again with it
	Key     string  `json:"-"` // see KeyOf
	Step    *Step   `json:"-"`
	Details Details `json:"-"`
}

// Step is what a ticket for a step of the patch plan says before the hosts.
type Step struct {
	Name     string
	Kind     string // host, image or app
	Releases []Release
	Packages []string
	Removes  string // "40 findings: 3 critical"
}

// Release is the version that an operating system needs.
type Release struct{ Version, OS string }

// Details are the parts of the text that the ticket itself does not hold.
type Details struct {
	Fix  string // the version that fixes the CVE, or nothing when Packages say it
	Info string // description of the CVE
	Note string
	By   string
	// When it is in several packages, or fixed by several versions: those on most hosts first.
	Packages []Package
}

// Package is one of several with the flaw, and on how many of the hosts it is.
type Package struct {
	Name, Fix string
	Hosts     int
	Perhaps   bool // nobody knows which of several a host has
}

// Describe writes the text of a ticket. It is plain text and begins with the CVE: osTicket reads a message starting
// with "data:" as encoded HTML.
func (t *Ticket) Describe(d Details) string {
	if t.Step != nil {
		t.Details = d
		return plainText(t.document(listed, mostDetails))
	}
	places, head := strconv.Itoa(len(t.Hosts))+" hosts", "Hosts:"
	if len(t.Hosts) == 1 {
		places = "1 host"
	}
	if t.Places != "" {
		places, head = t.Places, "Where:"
	}
	about := foreign.Code(t.CVE)
	if strings.HasPrefix(strings.ToLower(about), "data:") {
		about = "Vulnerability " + about
	}
	in := foreign.Code(t.Pkg)
	if others := t.others(d.Packages); others == 1 {
		in += " and another package"
	} else if others > 1 {
		in += " and " + strconv.Itoa(others) + " other packages"
	}
	lines := []string{about + " in " + in + " on " + places + "."}
	if t.KEV {
		lines = append(lines, "This vulnerability is known to be exploited.")
	}
	if d.Fix != "" {
		lines = append(lines, "Fixed in: "+foreign.Code(d.Fix))
	}
	if len(d.Packages) > 0 {
		lines = append(lines, "", "Packages, those on most hosts first:")
	}
	for _, p := range d.Packages[:min(mostPackages, len(d.Packages))] {
		fix, on := "no fixing version known", strconv.Itoa(p.Hosts)+" hosts"
		if p.Fix != "" {
			fix = "fixed in " + foreign.Code(p.Fix)
		}
		if p.Hosts == 1 {
			on = "1 host"
		}
		if t.Places != "" {
			on = "on " + strconv.Itoa(p.Hosts)
		}
		if p.Perhaps {
			on = "perhaps " + on
		}
		lines = append(lines, "- "+foreign.Code(p.Name)+", "+fix+", "+on)
	}
	if more := len(d.Packages) - mostPackages; more > 0 {
		lines = append(lines, "- and "+strconv.Itoa(more)+" more, see the link below")
	}
	if d.Note != "" {
		lines = append(lines, "", d.Note)
	}
	if d.Info != "" {
		// It must not look like a line of FlawForge.
		lines = append(lines, "", "Description from the scanner:")
		for l := range strings.Lines(foreign.Text(d.Info)) {
			lines = append(lines, "> "+strings.TrimRight(l, "\r\n"))
		}
	}
	lines = append(lines, "", head)
	for _, h := range t.Hosts[:min(listed, len(t.Hosts))] {
		line := "- " + foreign.Code(h.Name)
		if h.Group != "" {
			line += " (" + foreign.Code(h.Group) + ")"
		}
		if h.Due == "" {
			h.Due = "none"
		}
		lines = append(lines, line+", "+h.Severity+", due "+h.Due+waits(h.Waiting))
	}
	if more := len(t.Hosts) - listed; more > 0 {
		lines = append(lines, "- and "+strconv.Itoa(more)+" more, see the link below")
	}
	for _, l := range t.leftOut() {
		lines = append(lines, "", plainText([]line{l}))
	}
	return strings.Join(append(lines, "", "Created by "+d.By+" in FlawForge: "+t.Link), "\n")
}

// others counts the packages beside the one that the ticket names.
func (t *Ticket) others(list []Package) int {
	names := map[string]bool{t.Pkg: true}
	for _, p := range list {
		names[p.Name] = true
	}
	return len(names) - 1
}

// Error says why there is no ticket, or that there may be one. The person sees Text; the rest is for the log.
type Error struct {
	Text string
	// No answer is not the same as no ticket: a second try could make a second one.
	Unsure bool
	Answer string // the beginning of what the ticket system said
	Cause  error
	Fields []string `json:"-"` // that the system refused
}

func (e *Error) Error() string { return e.Text }
func (e *Error) Unwrap() error { return e.Cause }

func unsure(why, answer string, cause error) *Error {
	return &Error{Text: why + checkThere, Unsure: true, Answer: answer, Cause: cause}
}

// Made is a new ticket. The number is empty when the system did not name one.
type Made struct {
	Number string  `json:"number"`
	URL    *string `json:"url"`
	Ref    string  `json:"-"` // what the system finds it by
}

// Settings are those of osTicket and of a webhook. System is the kind.
type Settings struct {
	System, URL, Key, Email string
	Link                    string // with {number} in it
	Topics                  map[string]int
}

// Desk creates tickets in osTicket, or hands them to a webhook.
type Desk struct {
	c      Settings
	client http.Client
}

// New returns a desk. A redirect is an error: it could take the key to another server.
func New(c Settings, client *http.Client) *Desk {
	d := &Desk{c, *client}
	d.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return d
}

// Check asks for nothing that changes something. Neither osTicket nor a webhook can say more than that it is there.
func (d *Desk) Check(ctx context.Context) (string, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodOptions, d.c.URL, nil)
	if err != nil {
		return "", &connect.Problem{Text: "This is not an address."}
	}
	res, err := d.client.Do(r)
	if err != nil {
		if e, ok := errors.AsType[*url.Error](err); ok {
			err = e.Err // without the address, which can have a key
		}
		return "", connect.Explain(err, r.URL.Host)
	}
	res.Body.Close()
	if code := res.StatusCode; code >= 500 {
		return "", &connect.Problem{Text: fmt.Sprintf("The system has a problem of its own (%d).", code), Do: "Look at its log."}
	}
	return "The server answers. Whether the key and the address are right shows with the first ticket.", nil
}

var (
	ticketNumber = regexp.MustCompile(`^[\w.#/-]{1,30}$`)
	shortText    = regexp.MustCompile(`^[^<>\r\n]{1,60}$`)
	webAddress   = regexp.MustCompile(`^https?://`)
)

// Create makes a ticket. The error is always an *Error.
func (d *Desk) Create(ctx context.Context, t *Ticket) (*Made, error) {
	named := *t
	named.Title = foreign.Title(t.Title) // the form begins with the name of the package
	t = &named
	if d.c.System == "osticket" {
		return d.osTicket(ctx, t)
	}
	header := http.Header{}
	if d.c.Key != "" {
		header.Set("Authorization", "Bearer "+d.c.Key)
	}
	answer, err := d.send(ctx, header, struct {
		Source string `json:"source"`
		Event  string `json:"event"`
		*Ticket
	}{"flawforge", "ticket", t})
	if err != nil {
		return nil, err
	}
	return d.read(answer), nil
}

func (d *Desk) osTicket(ctx context.Context, t *Ticket) (*Made, error) {
	topic, ok := d.c.Topics[t.Team]
	if !ok {
		topic = d.c.Topics["default"]
	}
	number, err := d.send(ctx, http.Header{"X-Api-Key": {d.c.Key}}, struct {
		Name    string `json:"name"`
		Email   string `json:"email"`
		Subject string `json:"subject"`
		Message string `json:"message"`
		Source  string `json:"source"`
		// The requester is a mailbox, not a person who waits for a receipt.
		Autorespond bool `json:"autorespond"`
		Topic       int  `json:"topicId,omitempty"`
	}{"FlawForge", d.c.Email, t.Title, t.Text, "API", false, topic})
	if err != nil {
		return nil, err
	}
	// A login or maintenance page can answer 200 as well: only a ticket number means a ticket.
	if !ticketNumber.MatchString(number) {
		return nil, unsure("The ticket system did not answer with a ticket number.", start(number, 300), nil)
	}
	return &Made{Number: number, URL: d.link(number)}, nil
}

// read finds the number and address of a ticket in what a webhook answers: {"number": …, "url": …}, the bare number,
// or something else.
func (d *Desk) read(answer string) *Made {
	number := answer
	var data any
	decoder := json.NewDecoder(strings.NewReader(answer))
	decoder.UseNumber()
	if decoder.Decode(&data) != nil || decoder.More() {
		data = answer
	}
	asText := func(v any) string {
		switch v := v.(type) {
		case string:
			return v
		case json.Number:
			return v.String()
		}
		return ""
	}
	var fields map[string]any
	switch data := data.(type) {
	case nil, []any:
		number = ""
	case map[string]any:
		number, fields = "", data
		for _, name := range []string{"number", "key", "id"} {
			if v := fields[name]; v != nil {
				number = start(asText(v), 60)
				break
			}
		}
	case string:
		number = data
	}
	if fields == nil && !shortText.MatchString(number) {
		number = ""
	}
	if address := asText(fields["url"]); webAddress.MatchString(address) {
		address = start(address, 500)
		return &Made{Number: number, URL: &address}
	}
	return &Made{Number: number, URL: d.link(number)}
}

func (d *Desk) link(number string) *string {
	if d.c.Link == "" || number == "" {
		return nil
	}
	address := strings.Replace(d.c.Link, "{number}", config.EncodeComponent(number), 1)
	return &address
}

// start returns the first characters of a text, counted as browsers do.
func start(s string, most int) string {
	n := 0
	for i, r := range s {
		if n += max(1, utf16.RuneLen(r)); n > most {
			return s[:i]
		}
	}
	return s
}

func (d *Desk) send(ctx context.Context, header http.Header, body any) (string, error) {
	content, err := config.EncodeJSON(body, "")
	if err != nil {
		return "", &Error{Text: "The ticket cannot be written", Cause: err}
	}
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	// Without a connection nothing was sent, so there is no ticket.
	connected := false
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected = true }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.c.URL, bytes.NewReader(content))
	if err != nil {
		return "", &Error{Text: "The ticket system cannot be reached", Cause: errors.New("not a valid URL")}
	}
	req.Header = header
	req.Header.Set("Content-Type", "application/json")
	res, err := d.client.Do(req)
	var text []byte
	if err == nil {
		defer res.Body.Close()
		text, err = io.ReadAll(io.LimitReader(res.Body, 8000))
	}
	if err != nil {
		cause := errors.New(config.Unreachable(err))
		switch {
		case res == nil && !connected:
			return "", &Error{Text: "The ticket system cannot be reached", Cause: cause}
		case config.TimedOut(err):
			return "", unsure("The ticket system did not answer in time.", "", cause)
		}
		return "", unsure("The connection to the ticket system broke off.", "", cause)
	}
	answer := strings.TrimSpace(start(strings.ToValidUTF8(string(text), "\ufffd"), 2000))
	begin := start(answer, 300)
	switch code := res.StatusCode; {
	case code >= 500:
		return "", unsure(fmt.Sprintf("The ticket system answered with an error (HTTP %d).", code), begin, nil)
	case code == 301 || code == 302 || code == 303 || code == 307 || code == 308:
		return "", unsure("The connection to the ticket system broke off.", begin, errors.New("unexpected redirect"))
	case code < 200 || code > 299:
		return "", &Error{Text: fmt.Sprintf("The ticket system refused the ticket (HTTP %d)", code), Answer: begin}
	}
	return answer, nil
}
