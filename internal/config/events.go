package config

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
)

// Events is the SIEM that gets every change. URL is empty when there is none.
type Events struct {
	URL    string `json:"url"`
	Format string `json:"format"` // json or splunk
	Names  bool   `json:"names"`  // host names and free texts leave the server
	Token  string `json:"-"`
}

// events reads EVENTS. No message repeats the address: it can carry a password.
func (l *loader) events(c *Config) {
	text, token := l.env("EVENTS"), strings.TrimSpace(l.key("EVENTS_TOKEN"))
	if text == "" {
		return
	}
	e := Events{Token: token}
	read := json.NewDecoder(strings.NewReader(text))
	read.DisallowUnknownFields()
	if err := read.Decode(&e); err != nil {
		l.fail(`EVENTS must be a JSON object such as {"url":"https://siem.example.org/in","format":"json","names":false}`)
		return
	}
	if e.Format == "" {
		e.Format = "json"
	}
	if !slices.Contains([]string{"json", "splunk"}, e.Format) {
		l.fail("EVENTS: format must be json or splunk")
	}
	if u, err := url.Parse(e.URL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		l.fail("EVENTS: url must be an https:// address without a user or password; the token goes into EVENTS_TOKEN")
	}
	if strings.ContainsAny(e.Token, "\r\n") {
		l.fail("EVENTS_TOKEN must be one line")
	}
	c.Events = e
}
