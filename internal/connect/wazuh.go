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

	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/scan"
)

// A further Wazuh server is a connection like the others: the form, the certificates, where it may go, and when it is asked.
// Only what is asked is not here but in package scan, because Wazuh tells what changed and makes no reports.

// WazuhID is the kind.
const WazuhID = "wazuh"

// MostServers is how many further servers there can be.
const MostServers = 5

var indexName = regexp.MustCompile(`^[\w.*,-]+$`)

var wazuhKind = &Kind{
	ID: WazuhID, Title: "Wazuh", Scanner: "Wazuh", Assets: []string{"host"}, Every: 15 * time.Minute, Asked: true, Schemes: []string{"https"},
	About:   "Reads one more Wazuh server, beside the one in the configuration of FlawForge: its findings, agents and installed programs.",
	Address: Field{Label: "Address of the indexer", Hint: "Not that of the dashboard. Port 9200 unless someone changed it.", Example: "https://wazuh-indexer.example.org:9200"},
	User:    Field{Label: "User name", Needed: true, Hint: "A user of the indexer that can only read."},
	Secret:  Field{Label: "Password", Needed: true},
	Options: []Field{
		{ID: "index", Label: "Index of the findings", Type: "text", More: true, Example: "wazuh-states-vulnerabilities-*"},
		{ID: "monitoringIndex", Label: "Index of the agents", Type: "text", More: true, Example: "wazuh-monitoring-*"},
	},
	Check: func(c *Config) (wrong []Wrong) {
		if u, err := url.Parse(c.Address); err == nil && strings.Trim(u.Path, "/") != "" {
			wrong = append(wrong, Wrong{fieldAddress, "must be a host with an optional port, without a path"})
		}
		for _, id := range []string{"index", "monitoringIndex"} {
			if x := c.Text(id); x != "" && !indexName.MatchString(x) {
				wrong = append(wrong, Wrong{id, "may use letters, digits, _ . - * and commas only"})
			}
		}
		return wrong
	},
	Open: openWazuh,
}

// WazuhLine is an open connection to a Wazuh server.
type WazuhLine struct {
	config   *Config
	client   *http.Client
	password string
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
	return &WazuhLine{c, w.client, password}, nil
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
	return fmt.Sprintf("Sees %d agents with %d records.", agents, records), nil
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
