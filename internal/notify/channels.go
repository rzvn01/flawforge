package notify

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
)

const webhookTime = 20 * time.Second

// Channels send messages to the configured mail server and chat. It is the Sender for real use.
type Channels struct {
	mail    config.Mail
	webhook config.Webhook
	client  http.Client
	roots   *x509.CertPool
}

// New returns the channels. Roots are the certificate authorities for the mail server; nil means those of the system.
func New(mail config.Mail, webhook config.Webhook, client *http.Client, roots *x509.CertPool) *Channels {
	c := &Channels{mail, webhook, *client, roots}
	// A redirect is not followed, so the answer to it counts as a failure.
	c.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func (c *Channels) HasMail() bool    { return c.mail.URL != "" }
func (c *Channels) HasWebhook() bool { return c.webhook.URL != "" }

// Webhook posts a message to the chat. The address is a secret, so no error repeats it.
func (c *Channels) Webhook(ctx context.Context, m *Message) error {
	to, body, err := m.Post(c.webhook.Format, c.webhook.URL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, webhookTime)
	defer cancel()
	var met atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { met.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return errors.New("The webhook address is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.client.Do(req)
	if err != nil {
		why := config.Unreachable(err)
		// This error repeats what the server answered, which can be the address itself.
		var name *net.DNSError
		var cert *tls.CertificateVerificationError
		switch {
		case config.TimedOut(err):
		case strings.Contains(why, "Location header"):
			why = "it answered with a redirect that cannot be read"
		case met.Load():
			// Once the connection stands, an error can repeat what the other side sent, and that can be the request.
			why = "it gave no answer that can be read"
		case errors.As(err, &name):
			why = "the name of its server is not known"
		case errors.As(err, &cert):
			why = "the certificate of its server is not accepted"
		case errors.Is(err, http.ErrSchemeMismatch):
			why = "its server speaks HTTP and the address says HTTPS"
		default:
			// The error of a connection that never stood names the server and its port, which are a part of the address.
			why = "no connection to its server"
		}
		return errors.New("The webhook cannot be reached: " + why)
	}
	res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("The webhook answered HTTP %d", res.StatusCode)
	}
	return nil
}
