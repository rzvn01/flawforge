package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Target is where the events go: JSON lines, or the HTTP Event Collector of Splunk.
type Target struct {
	URL, Format, Token string
	Client             *http.Client
}

const answerTime = 30 * time.Second

func (t *Target) body(events []Event) ([]byte, string, error) {
	var out bytes.Buffer
	to := json.NewEncoder(&out) // it escapes every line break, so a name cannot start a line of its own
	for _, e := range events {
		var line any = e
		if t.Format == "splunk" {
			wrapped := Event{"source": "flawforge", "sourcetype": "_json", "event": e}
			// What has only a day gets the time at which Splunk takes it.
			if at, err := time.Parse(time.RFC3339Nano, fmt.Sprint(e["time"])); err == nil {
				wrapped["time"] = float64(at.UnixMilli()) / 1000
			}
			line = wrapped
		}
		if err := to.Encode(line); err != nil {
			return nil, "", err
		}
	}
	if t.Format == "splunk" {
		return out.Bytes(), "application/json", nil
	}
	return out.Bytes(), "application/x-ndjson", nil
}

// Send posts one batch. No error repeats the address or the token.
func (t *Target) Send(ctx context.Context, events []Event) error {
	body, kind, err := t.body(events)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the address of EVENTS is not a valid URL")
	}
	req.Header.Set("Content-Type", kind)
	if t.Token != "" {
		scheme := "Bearer "
		if t.Format == "splunk" {
			scheme = "Splunk "
		}
		req.Header.Set("Authorization", scheme+t.Token)
	}
	res, err := t.Client.Do(req)
	if err != nil {
		return errors.New("the SIEM cannot be reached")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("the SIEM answered HTTP %d", res.StatusCode)
	}
	return nil
}
