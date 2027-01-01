package server

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/connect"
	"github.com/rzvn01/flawforge/internal/scan"
	"github.com/rzvn01/flawforge/internal/store"
)

// fromWazuh marks an error that comes from asking Wazuh, and not from the database.
type fromWazuh struct{ error }

func (e fromWazuh) Unwrap() error { return e.error }

// notSaved marks an error that came after Wazuh had answered.
type notSaved struct{ error }

func (e notSaved) Unwrap() error { return e.error }

// explain says why Wazuh cannot be read and what to do, in the names of the configuration.
func explain(err error, address, index string) (text, do string) {
	if _, ok := errors.AsType[notSaved](err); ok {
		return "What was read from Wazuh could not be saved.", "Look at the database. The log of FlawForge has the reason."
	}
	if why, ok := errors.AsType[*scan.Empty](err); ok {
		if why.Had > 0 {
			return why.Error(), "Check in Wazuh that vulnerability detection is on and that its index was not emptied."
		}
		return "Wazuh has no findings in " + index + ".", "Check that vulnerability detection is on in Wazuh 4.8 or later, that its first scan is over, and that WAZUH_INDEX is right if it is set."
	}
	if why, ok := errors.AsType[*scan.Unknown](err); ok {
		if why.Release5 || why.Release4 {
			return why.Error(), "After an update to Wazuh 5, set WAZUH_INDEX to wazuh-states-vulnerabilities, which has only the records of version 5, or delete the old index. Nothing is imported before."
		}
		return why.Error(), "Look at one of these records in the index. Nothing is imported before all of them have an agent."
	}
	if why, ok := errors.AsType[*scan.Unsupported](err); ok {
		return why.Error(), "Wait for a version of FlawForge that reads it. What was read before stays, and reports of other scanners can be used meanwhile."
	}
	host := address
	if u, err := url.Parse(address); err == nil {
		host = u.Host
	}
	noIndex := func(status string) (string, string) {
		return "There is no index " + index + " at " + host + status + ".", "Check that INDEXER_URL leads to the Wazuh indexer, usually on port 9200, that this is Wazuh 4.8 or later, and that WAZUH_INDEX is right if it is set."
	}
	if errors.Is(err, scan.ErrNoFindingsIndex) {
		return noIndex("")
	}
	if e, ok := errors.AsType[*scan.StatusError](err); ok {
		switch e.Code {
		case http.StatusUnauthorized:
			return "Wazuh refused the user name or the password (401).", "Check INDEXER_USERNAME and INDEXER_PASSWORD. They are of a user of the Wazuh indexer, not of the Wazuh API."
		case http.StatusForbidden:
			return "The user may not read the findings of Wazuh (403).", "Give the user of INDEXER_USERNAME the right to read " + index + "."
		case http.StatusNotFound:
			return noIndex(" (404)")
		}
	}
	_, syntax := errors.AsType[*json.SyntaxError](err)
	_, shape := errors.AsType[*json.UnmarshalTypeError](err)
	if syntax || shape {
		return host + " answers, but not like a Wazuh indexer.", "Check INDEXER_URL. It is the address of the indexer, usually on port 9200, and not of the dashboard or the API."
	}
	if !isNetwork(err) {
		return whyFailed(err), ""
	}
	p, ok := errors.AsType[*connect.Problem](connect.Explain(err, host))
	if !ok {
		return whyFailed(err), ""
	}
	return p.Text, inSettings(err, p.Do, host)
}

func isNetwork(err error) bool {
	_, asked := errors.AsType[*url.Error](err)
	_, net := errors.AsType[net.Error](err)
	return asked || net
}

// inSettings puts the advice of package connect into the names of the settings for Wazuh.
func inSettings(err error, advice, host string) string {
	if e, ok := errors.AsType[*net.OpError](err); ok && e.Op == "proxyconnect" {
		return "Check HTTPS_PROXY, or name the host of the indexer in NO_PROXY when it is in the own network."
	}
	if _, ok := errors.AsType[x509.HostnameError](err); ok {
		return "Use the name in the certificate in INDEXER_URL."
	}
	if e, ok := errors.AsType[x509.CertificateInvalidError](err); ok && e.Reason == x509.Expired {
		return advice
	}
	if strings.Contains(err.Error(), "certificate") {
		return "Set EXTRA_CA_CERTS to the CA that signed it: root-ca.pem of the Wazuh installation. With Docker Compose this is WAZUH_ROOT_CA, with Helm caConfigMap."
	}
	if name, _, err := net.SplitHostPort(host); err == nil && strings.Contains(advice, "nothing answers on this port") && (name == "localhost" || strings.HasPrefix(name, "127.")) {
		return "In a container, " + name + " is the container itself. Give the name or the address of the host in INDEXER_URL."
	}
	return strings.Replace(advice, "Check the address,", "Check INDEXER_URL,", 1)
}

// goWithout lets people in without the findings of Wazuh: to sign in, to set things up, to use what other scanners report,
// and to learn what is wrong.
func (s *Server) goWithout() {
	if s.now.Load() != nil || s.scanner == nil {
		return
	}
	s.mu.Lock()
	if s.now.Load() == nil {
		s.use(s.build(&store.Snapshot{}))
	}
	s.mu.Unlock()
	s.checkAge()
}

// trying tells whether there is a Wazuh to read and nothing of it to show, or nothing at all.
func (s *Server) trying() bool {
	return s.cfg.Live && s.scanner != nil && (s.now.Load() == nil || s.missing())
}

// missing tells whether there is a Wazuh to read, but nothing of it yet.
func (s *Server) missing() bool {
	if s.scanner == nil || !s.cfg.Live {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inventory != nil && s.inventory.Version == ""
}

// lacking tells whether findings of Wazuh are in the database that this replica cannot show. It answers and says why, but
// it is not ready: it must not take the place of one that shows them. Its figures are not saved, because they are too low.
func (s *Server) lacking() bool { return s.unread.Load() || s.knew.Load() && s.missing() }

// wazuhProblem is what a person may know about it.
type wazuhProblem struct {
	Text  string `json:"text"`
	Do    string `json:"do,omitempty" about:"What to do about it, for administrators."`
	At    string `json:"at" about:"When it was tried last."`
	Next  string `json:"next,omitempty" about:"When it is tried again."`
	Since string `json:"since"`
	Times int    `json:"times" about:"How often in a row it has failed."`
}

func (s *Server) problemFor(ctx context.Context, user *auth.User) *wazuhProblem {
	last := s.troubleWith(ctx, looksBlob)
	if last == nil && s.failed.Load() && s.missing() {
		last = &trouble{Why: "The last try did not work, and the reason could not be saved.", Do: "The log of FlawForge has it."}
	}
	if last == nil {
		return nil
	}
	out := &wazuhProblem{Text: "Wazuh cannot be read. Ask your administrator.", At: moment(last.Last), Since: moment(last.Since), Times: last.Times}
	if user != nil && user.Admin {
		out.Text, out.Do = last.Why, cmp.Or(last.Do, "It is tried again by itself.")
	}
	if until, err := s.db.RetryAfter(ctx); err == nil {
		out.Next = moment(until)
	}
	return out
}
