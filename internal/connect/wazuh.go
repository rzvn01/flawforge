package connect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/hostname"
	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
)

// A Wazuh server is a connection like the others: the form, the certificates, where it may go, and when it is asked.
// Only what is asked is not here but in package scan, because Wazuh tells what changed and makes no reports.

// WazuhID is the kind.
const WazuhID = "wazuh"

// MostServers is how many servers there can be beside the one in the configuration.
const MostServers = 5

var indexName = regexp.MustCompile(`^[\w.*,-]+$`)

var wazuhKind = &Kind{
	ID: WazuhID, Title: "Wazuh", Scanner: "Wazuh", Assets: []string{"host"}, Every: 15 * time.Minute, Asked: true, Schemes: []string{"https"},
	About:   "Reads a Wazuh server: its findings, agents and installed programs.",
	Address: Field{Label: "Address of the indexer", Hint: "Not that of the dashboard. Port 9200 unless someone changed it.", Example: "https://wazuh-indexer.example.org:9200"},
	User:    Field{Label: "User name", Needed: true, Hint: "A user of the indexer that can only read."},
	Secret:  Field{Label: "Password", Needed: true},
	Options: []Field{
		{ID: "index", Label: "Index of the findings", Type: "text", More: true, Example: "wazuh-states-vulnerabilities-*"},
		{ID: "monitoringIndex", Label: "Index of the agents", Type: "text", More: true, Example: "wazuh-monitoring-*"},
		{ID: fieldDashboard, Label: "Address of the dashboard", Type: "text", More: true, Private: true, Example: "https://wazuh.example.org", Hint: "For the link Open in Wazuh on the page of a host. FlawForge does not connect to it."},
		{ID: wazuhAPI.Address, Label: "Address of the Wazuh API", Type: "text", More: true, Target: true, For: wazuhAPI.Secret, Example: "https://wazuh-manager.example.org:55000", Hint: "For the configuration checks of Wazuh 4. Without it, there are none. Port 55000 unless someone changed it."},
		{ID: wazuhAPI.User, Label: "User name of the Wazuh API", Type: "text", More: true, Private: true, Hint: "A user of the API with only agent:read and sca:read. It is not the user of the indexer."},
		{ID: wazuhAPI.Secret, Label: "Password of the Wazuh API", Type: "secret", More: true},
		{ID: wazuhAPI.Fingerprint, Label: "Fingerprint of the certificate of the Wazuh API", Type: "text", More: true, Target: true, For: wazuhAPI.Secret, Hint: "SHA-256. The API makes a certificate of its own unless someone changed it, so this is usually needed."},
	},
	Second: wazuhAPI,
	Check: func(c *Config) (wrong []Wrong) {
		if u, err := url.Parse(c.Address); err == nil && strings.Trim(u.Path, "/") != "" {
			wrong = append(wrong, Wrong{fieldAddress, "must be a host with an optional port, without a path"})
		}
		for _, id := range []string{"index", "monitoringIndex"} {
			if x := c.Text(id); x != "" && !indexName.MatchString(x) {
				wrong = append(wrong, Wrong{id, "may use letters, digits, _ . - * and commas only"})
			}
		}
		if x := c.Text(fieldDashboard); x != "" && dashboard(x) == "" {
			wrong = append(wrong, Wrong{fieldDashboard, "must be an https:// address without a user name, a ? or a #"})
		}
		if c.Second != nil {
			if u, err := url.Parse(c.Second.Address); err == nil && strings.Trim(u.Path, "/") != "" {
				wrong = append(wrong, Wrong{wazuhAPI.Address, "must be a host with an optional port, without a path"})
			}
		}
		return wrong
	},
	Open: openWazuh,
}

// wazuhAPI is the API of the manager, which knows the configuration checks.
var wazuhAPI = &Second{Address: "apiAddress", User: "apiUsername", Secret: "apiPassword", Fingerprint: "apiFingerprint"}

const fieldDashboard = "dashboard"

// dashboard brings the address of a dashboard into one form. Browsers follow it, so it is empty for anything else than https.
func dashboard(text string) string {
	if !strings.Contains(text, "://") {
		text = "https://" + text
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme != "https" || !hostname.Valid(hostname.ASCII(u.Hostname())) || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return ""
	}
	return strings.TrimRight(u.String(), "/")
}

// Dashboard is the address of the Wazuh dashboard, or empty.
func (c *Config) Dashboard() string {
	if c.Kind != wazuhKind || c.Text(fieldDashboard) == "" {
		return ""
	}
	return dashboard(c.Text(fieldDashboard))
}

// WazuhLine is an open connection to a Wazuh server.
type WazuhLine struct {
	config   *Config
	client   *http.Client
	password string
	api      *http.Client // nil without one

	WriteUser bool // the operator accepts a user of the API that could change something
}

func openWazuh(c *Config, t Tools) (Connector, error) {
	w, err := t.Web(c.Address)
	if err != nil {
		return nil, err
	}
	if transport, ok := w.client.Transport.(*http.Transport); ok {
		transport.ResponseHeaderTimeout = 0 // package scan has a limit for each question
	}
	password, err := c.Password.Read()
	if err != nil {
		return nil, err
	}
	if password == "" {
		return nil, &Problem{Text: "There is no password.", Do: "Type one."}
	}
	line := &WazuhLine{config: c, client: w.client, password: password}
	if t.Second != nil {
		api, err := t.Second.Web(c.Second.Address)
		if err != nil {
			return nil, err
		}
		line.api = api.client
	}
	return line, nil
}

// Assessor makes the reader of the configuration checks, or returns nil when the API is not used. More has what does not
// stand in the settings of the connection.
func (l *WazuhLine) Assessor(more scan.WazuhAPIConfig) (*scan.WazuhAPI, error) {
	if l.config.Waits != nil {
		return nil, l.config.Waits
	}
	if l.api == nil {
		return nil, nil
	}
	password, err := l.config.Second.Password.Read()
	if err != nil {
		return nil, err
	}
	more.URL, more.User, more.Password = l.config.Second.Address, l.config.Second.Username, password
	return scan.NewWazuhAPI(more, scan.Tools{Client: l.api})
}

// Reader makes the reader of the server. More has what does not stand in the settings of the connection.
func (l *WazuhLine) Reader(more scan.WazuhConfig) (*scan.Wazuh, error) {
	more.URL, more.User, more.Password = l.config.Address, l.config.Username, l.password
	more.Index, more.AgentIndex = l.config.Text("index"), l.config.Text("monitoringIndex")
	return scan.NewWazuh(more, scan.Tools{Client: l.client})
}

// Check implements Connector.
func (l *WazuhLine) Check(ctx context.Context) (string, error) {
	w, err := l.Reader(scan.WazuhConfig{})
	if err != nil {
		return "", err
	}
	agents, records, err := w.Try(ctx)
	if err != nil {
		return "", ExplainWazuh(err, l.config.Host())
	}
	text := fmt.Sprintf("Sees %d agents with %d records.", agents, records)
	api, err := l.Assessor(scan.WazuhAPIConfig{AllowWriteUser: l.WriteUser})
	if err == nil && api != nil {
		if err = api.Try(ctx); err == nil {
			text += " The Wazuh API works too."
		}
	}
	if err != nil {
		p := *ExplainWazuhAPI(err, l.config.Second.Host())
		p.Text = "The indexer works, the Wazuh API does not. " + p.Text
		return "", &p
	}
	return text, nil
}

// ExplainWazuhAPI puts an error of the API into words.
func ExplainWazuhAPI(err error, host string) *Problem {
	if p, ok := errors.AsType[*Problem](err); ok {
		return p
	}
	p := &Problem{Err: err}
	switch status := scan.APIStatus(err); {
	case errors.Is(err, scan.ErrNotReadOnly):
		p.Text, p.Do = "Its user can change something there, so it is not used.", "Use a user with only agent:read and sca:read. The log of FlawForge says what it can change."
	case errors.Is(err, scan.ErrNoChecks):
		p.Text = "Wazuh 5 does not give its configuration checks through the API."
	case errors.Is(err, scan.ErrBusy):
		p.Text, p.Do = "It has too much to do.", "It is asked again after a pause."
	case status == http.StatusUnauthorized:
		p.Text, p.Do = "The user name or the password was refused (401).", "Check both. The user must be one of the Wazuh API, not of the indexer."
	case status == http.StatusForbidden:
		p.Text, p.Do = "The user may not read this (403).", "Give it agent:read and sca:read."
	case status > 0:
		p.Text, p.Do = fmt.Sprintf("It answered with status %d.", status), "Check the address. It is that of the manager, usually on port 55000."
	default:
		if x, ok := errors.AsType[*Problem](Explain(err, host)); ok {
			return x
		}
		p.Text = "It did not answer in time."
	}
	return p
}

var errAsked = errors.New("Wazuh is asked what changed, and not for reports")

func (l *WazuhLine) List(context.Context, string) (*Listing, error)      { return nil, errAsked }
func (l *WazuhLine) Get(context.Context, *Unit) ([]report.Report, error) { return nil, errAsked }

// ExplainWazuh puts an error of package scan into words. No text of the other side is a part of them.
func ExplainWazuh(err error, host string) error {
	if _, ok := errors.AsType[*Problem](err); ok || errors.Is(err, context.Canceled) {
		return err
	}
	p := &Problem{Err: err}
	if why, ok := errors.AsType[scan.Refusal](err); ok {
		p.Text, p.Do = why.Short(), "Nothing of it is imported. What was read before stays."
		return p
	}
	status := 0
	if e, ok := errors.AsType[*scan.StatusError](err); ok {
		status = e.Code
	}
	_, syntax := errors.AsType[*json.SyntaxError](err)
	_, shape := errors.AsType[*json.UnmarshalTypeError](err)
	text := err.Error()
	switch {
	case status == http.StatusUnauthorized:
		p.Text, p.Do, p.Wait = "The user name or the password was refused (401).", "Check both. The user must be one of the indexer, not of the Wazuh API.", true
	case status == http.StatusForbidden:
		p.Text, p.Do = "The user may not read the index of the findings (403).", "Give it the right to read."
	case status == http.StatusNotFound, errors.Is(err, scan.ErrNoFindingsIndex):
		p.Text, p.Do = "There is no index with findings.", "Check that the address is that of the indexer and that this is Wazuh 4.8 or later."
	case status > 0 && errors.Is(err, scan.ErrBusy):
		p.Text, p.Do = fmt.Sprintf("The indexer has too much to do (%d).", status), "It is asked again after a pause."
	case status > 0:
		p.Text, p.Do = fmt.Sprintf("The indexer answered with status %d.", status), "Look at its log if it stays."
	case syntax || shape:
		p.Text, p.Do = "Something answers there, but not like a Wazuh indexer.", "Check the address. It is that of the indexer, usually on port 9200, and not of the dashboard or the API."
	case strings.HasPrefix(text, "large inventory drop"):
		p.Text, p.Do = "Far fewer hosts have findings than before, so the index may be half empty. What was read before stays.", "It is tried again by itself."
	case strings.HasPrefix(text, "partial index result"), strings.HasPrefix(text, "incomplete scroll"):
		p.Text, p.Do = "A part of the index did not answer.", "It is tried again by itself. Look at the health of the indexer if it stays."
	default:
		return Explain(err, host)
	}
	return p
}
