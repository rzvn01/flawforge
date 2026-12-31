package connect

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// trivyKind reads the VulnerabilityReports that the Trivy Operator writes into Kubernetes. It needs to get and list
// them, and nothing else.
var trivyKind = &Kind{
	ID: "trivy-operator", Title: "Trivy Operator", Scanner: "trivy", Assets: []string{"image"}, About: "Reads what the Trivy Operator found in the images of a Kubernetes cluster.",
	Every: 15 * time.Minute, Leaves: true, Local: true, Schemes: []string{"https"},
	Address: Field{Label: "Address of the Kubernetes API", Example: "https://kubernetes.example.org:6443", Hint: "Empty: the cluster that FlawForge runs in, when its pods may read the reports there."},
	Secret:  Field{Label: "Token", Hint: "Of a service account that may get and list vulnerabilityreports.aquasecurity.github.io. Not needed for the own cluster."},
	Options: []Field{{ID: "namespaces", Label: "Namespaces", Type: "list", Hint: "Only these. Empty: all."}},
	Check: func(c *Config) (wrong []Wrong) {
		for _, name := range c.Items("namespaces") {
			if !namespace.MatchString(name) {
				wrong = append(wrong, Wrong{"namespaces", "has something that is not the name of a namespace"})
				break
			}
		}
		if c.Address == "" && c.fingerprint != "" {
			wrong = append(wrong, Wrong{fieldFingerprint, "needs an address: the own cluster is known by its CA"})
		}
		return wrong
	},
	Open: func(c *Config, t Tools) (Connector, error) {
		address, token := c.Address, c.Password
		if address == "" {
			var err error
			if address, err = ownCluster(&t); err != nil {
				return nil, err
			}
			token = SecretFile(serviceAccount + "/token")
		} else if !token.Given() {
			return nil, &Problem{Text: "The cluster needs a token.", Do: "Make one for a service account that may get and list the reports."}
		}
		w, err := t.Web(address)
		if err != nil {
			return nil, err
		}
		w.Explain = explainKubernetes
		w.Sign = func(r *http.Request) error {
			text, err := token.Read() // each time: Kubernetes renews the one of a pod every hour
			if err != nil {
				return err
			}
			if text = strings.TrimSpace(text); !plain(text, 64<<10) || strings.Contains(text, " ") {
				return &Problem{Text: "The token has spaces or line breaks, which no token has.", Do: "Copy it again.", Wait: true}
			}
			r.Header.Set("Authorization", "Bearer "+text)
			return nil
		}
		x := &trivyOperator{web: w, namespaces: slices.Compact(slices.Sorted(slices.Values(c.Items("namespaces"))))}
		if len(x.namespaces) == 0 {
			x.namespaces = []string{""}
		}
		return x, nil
	},
}

var (
	namespace      = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	serviceAccount = "/var/run/secrets/kubernetes.io/serviceaccount"
	// A ReplicaSet has the name of its Deployment and a hash of these letters.
	replicaSet = regexp.MustCompile(`^([^/]+/ReplicaSet/.+)-[bcdfghjklmnpqrstvwxz2456789]{4,10}(/|$)`)
)

// ownCluster finds the API of the cluster that FlawForge runs in, the way every pod can.
func ownCluster(t *Tools) (address string, err error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), cmp.Or(os.Getenv("KUBERNETES_SERVICE_PORT"), "443")
	if host == "" {
		return "", &Problem{Text: "FlawForge does not run in Kubernetes, so there is no own cluster.", Do: "Give the address and a token of the cluster."}
	}
	if _, err := os.Stat(serviceAccount + "/token"); err != nil {
		return "", &Problem{Text: "The pods of FlawForge have no token for their cluster.", Do: "In the chart, add this connection to connections.list, or set connections.readCluster. Then the pods get a token that may only read these reports.", Err: err}
	}
	pool, err := readRoots(serviceAccount + "/ca.crt")
	if err != nil {
		return "", &Problem{Text: "The CA of the own cluster cannot be read.", Err: err}
	}
	t.TLS, t.proxy = &tls.Config{RootCAs: pool}, nil
	return "https://" + net.JoinHostPort(host, port), nil
}

func explainKubernetes(status int, body []byte) *Problem {
	// Kubernetes explains itself with an object. Something in front of it does not.
	itself := bytes.Contains(body, []byte(`"Status"`))
	const right = "Let its service account get and list vulnerabilityreports in the group aquasecurity.github.io"
	switch status {
	case http.StatusUnauthorized:
		return &Problem{Text: "The cluster refused the token (401).", Do: "Make a new one. Tokens of service accounts end after some time.", Wait: true}
	case http.StatusForbidden:
		if itself {
			return &Problem{Text: "The token may not read the reports of the Trivy Operator (403).", Do: right + ", or name only the namespaces where it may.", Wait: true}
		}
	case http.StatusNotFound:
		return &Problem{Text: "The cluster does not know reports of the Trivy Operator (404).", Do: "Check the address, and that the Trivy Operator is installed there."}
	case http.StatusNotAcceptable:
		return &Problem{Text: "The cluster cannot list reports without their content (406).", Do: "It is too old. FlawForge needs Kubernetes 1.16 or later."}
	}
	return nil
}

type trivyOperator struct {
	web        *Web
	namespaces []string // "" for all
}

const reportsPath = "/apis/aquasecurity.github.io/v1alpha1"

type kubeItem struct{ Metadata report.OperatorMetadata }

type kubePage struct {
	Continue           string
	RemainingItemCount int
	items              int
}

func (o *trivyOperator) page(ctx context.Context, namespace string, limit int, next string, each func(*kubeItem) error) (page kubePage, err error) {
	path := reportsPath
	if namespace != "" {
		path += "/namespaces/" + namespace
	}
	q := url.Values{"limit": {fmt.Sprint(limit)}}
	if next != "" {
		q.Set("continue", next)
	}
	// Only what stands about the reports, not the reports.
	err = o.web.Get(ctx, path+"/vulnerabilityreports", q, http.Header{"Accept": {"application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"}}, MostList, listing("Kubernetes", func(l *lister) error {
		return l.fields(func(name string) error {
			switch strings.ToLower(name) {
			case "metadata":
				return l.into(&page)
			case "items":
				return rows(l, func(item *kubeItem) error {
					page.items++
					return each(item)
				})
			}
			return l.skip()
		})
	}))
	return page, err
}

// list reads all pages. When they take too long, the cluster forgets where they began, and it has to begin again.
func (o *trivyOperator) list(ctx context.Context, namespace string, kept *room) (units []Unit, err error) {
	before := *kept
	for try, next, pages := 1, "", 0; pages < mostPages; pages++ {
		page, err := o.page(ctx, namespace, 500, next, func(item *kubeItem) error {
			m := &item.Metadata
			place := m.Place()
			u := Unit{Key: m.Namespace + "/" + m.Name, Version: m.UID + "/" + m.ResourceVersion, Name: place, Place: place, Spot: replicaSet.ReplaceAllString(place, "$1$2"), Scope: strings.Clone(m.Namespace)}
			units = append(units, u)
			return kept.take(u.Key, u.Version, u.Place, u.Spot, u.Scope)
		})
		if StatusOf(err) == http.StatusGone && next != "" && try < 4 {
			units, next, *kept = nil, "", before
			try++
			continue
		}
		if err != nil {
			return nil, err
		}
		if page.Continue == "" {
			return units, nil
		}
		if page.Continue == next {
			return nil, &Problem{Text: "The cluster gives the same part of its list again and again.", Do: "It is tried again by itself."}
		}
		next = page.Continue
	}
	return nil, errTooMany
}

func (o *trivyOperator) List(ctx context.Context, _ string) (*Listing, error) {
	out := &Listing{Unread: map[string]error{}}
	var first error
	kept := room{} // for all namespaces together
	for _, name := range o.namespaces {
		units, err := o.list(ctx, name, &kept)
		if err != nil {
			// One namespace can be closed or gone while the others are fine.
			if status := StatusOf(err); name != "" && (status == http.StatusForbidden || status == http.StatusNotFound) {
				out.Unread[name] = err
				first = cmp.Or(first, err)
				continue
			}
			return nil, err
		}
		out.Units = append(out.Units, units...)
	}
	if len(out.Unread) == len(o.namespaces) {
		return nil, first
	}
	return out, nil
}

func (o *trivyOperator) Get(ctx context.Context, u *Unit) (list []report.Report, err error) {
	in, name, _ := strings.Cut(u.Key, "/")
	err = o.web.Get(ctx, reportsPath+"/namespaces/"+in+"/vulnerabilityreports/"+name, nil, http.Header{"Accept": {"application/json"}}, MostReport, func(r io.Reader) error {
		list, err = report.Parse(r, MostReport)
		return err
	})
	if StatusOf(err) == http.StatusNotFound {
		return nil, ErrGone
	}
	return list, err
}

func (o *trivyOperator) Check(ctx context.Context) (string, error) {
	all := 0
	for _, name := range o.namespaces {
		page, err := o.page(ctx, name, 1, "", func(*kubeItem) error { return nil })
		if err != nil {
			if p, ok := errors.AsType[*Problem](err); ok && name != "" {
				return "", &Problem{Text: "Namespace " + name + ": " + p.Text, Do: p.Do, Err: p.Err}
			}
			return "", err
		}
		all += page.items + page.RemainingItemCount
	}
	if all == 0 {
		return "The cluster can be read, but it has no reports yet. The Trivy Operator writes them after its first scans.", nil
	}
	return fmt.Sprintf("Works. The cluster has %d reports of the Trivy Operator.", all), nil
}
