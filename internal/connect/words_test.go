package connect

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// opened makes a connector for a server of a test. Pauses take no time.
func opened(t *testing.T, kind *Kind, s *httptest.Server, user, secret string, more map[string]any) Connector {
	t.Helper()
	v := Values{}
	set := func(id string, value any) { v[id], _ = json.Marshal(value) }
	set(fieldName, "A")
	set(fieldAddress, s.URL)
	set(fieldProxy, "none")
	set(fieldCA, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
	if user != "" {
		set(fieldUser, user)
	}
	for id, value := range more {
		set(id, value)
	}
	c, wrong := build(kind, v, nil)
	if len(wrong) > 0 {
		t.Fatal(wrong)
	}
	c.Password = Secret{text: secret}
	tools, err := NewTools(c, nil, Allow{})
	ok(t, err)
	x, err := kind.Open(c, tools)
	ok(t, err)
	quick := func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	x.(interface{ client() *Web }).client().pause = quick
	return x
}

// says checks an error: its words, and that it shows nothing secret and no text of the answer.
func says(t *testing.T, err error, want string) {
	t.Helper()
	p := new(Problem)
	if !errors.As(err, &p) {
		t.Errorf("%v is not a problem in words, wanted %q", err, want)
		return
	}
	for _, bad := range []string{"INNER", "secret-of-the-test"} {
		if strings.Contains(err.Error()+p.Do+fmt.Sprintf("%+v", p.Err), bad) {
			t.Errorf("shows %s: %v", bad, err)
		}
	}
	if !strings.Contains(p.Text+" "+p.Do, want) {
		t.Errorf("%q %q does not say %q", p.Text, p.Do, want)
	}
}

// shelf is a store in memory. It keeps what was handed over.
type shelf struct {
	assets map[string]Stored
	last   map[string]*report.Report
	fixed  []string // what a report did not have any more, although it was complete
	gone   []string
	quiet  bool // the last report
	sure   map[string]report.Sorts
}

func (s *shelf) Assets() map[string]Stored         { return s.assets }
func (s *shelf) Save(context.Context, *Book) error { return nil }
func (s *shelf) Apply(_ context.Context, hands []Hand) (map[string]Refusal, error) {
	for _, h := range hands {
		switch {
		case h.Report != nil:
			s.quiet = h.Quiet
			if s.sure == nil {
				s.sure = map[string]report.Sorts{}
			}
			s.sure[h.Asset] = h.Sure
			if old := s.last[h.Asset]; old != nil && h.Report.Partial == "" {
				for _, f := range old.Findings {
					if !slices.ContainsFunc(h.Report.Findings, func(g report.Finding) bool { return g.CVE == f.CVE }) {
						s.fixed = append(s.fixed, h.Asset+" "+f.CVE)
					}
				}
			}
			s.assets[h.Asset], s.last[h.Asset] = Stored{From: h.From}, h.Report
		case h.Remove:
			s.gone = append(s.gone, h.Asset)
			delete(s.assets, h.Asset)
			delete(s.last, h.Asset)
		default:
			x := s.assets[h.Asset]
			x.Stopped = h.Since
			s.assets[h.Asset] = x
		}
	}
	return nil, nil
}

// rounds does one round after the other with a connector, as the server does.
type rounds struct {
	*shelf
	book Book
	line *Line
	now  time.Time
}

func newRounds(kind *Kind, x Connector) *rounds {
	return &rounds{shelf: &shelf{assets: map[string]Stored{}, last: map[string]*report.Report{}}, now: time.Now(), line: &Line{Config: &Config{ID: "A", Kind: kind}, Connector: x}}
}

func (r *rounds) round(t *testing.T) (Result, error) {
	t.Helper()
	one := &Round{Book: &r.book, Lines: map[string]*Line{"A": r.line}, IDs: map[string]bool{"A": true}, Old: 90 * 24 * time.Hour, Store: r.shelf, Now: func() time.Time { return r.now }}
	return one.Fetch(t.Context(), r.line)
}

func (r *rounds) cves(asset string) string {
	var out []string
	if x := r.last[asset]; x != nil {
		for _, f := range x.Findings {
			out = append(out, f.CVE)
		}
	} else {
		return "nothing"
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), " ")
}

// trouble answers the next requests in a bad way.
type trouble struct {
	status int
	times  int
	path   string // only requests with this in their path
	cut    bool   // breaks off in the middle
}

// meets tells whether it answered the request.
func (b *trouble) meets(w http.ResponseWriter, r *http.Request) bool {
	if b == nil || b.times == 0 || !strings.Contains(r.URL.Path, b.path) {
		return false
	}
	b.times--
	if b.cut {
		w.Header().Set("Content-Length", "100000")
		w.Write([]byte(`[{"name":"INNER`))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Retry-After", "3")
	w.WriteHeader(b.status)
	w.Write([]byte(`{"errors":[{"code":"INNER","message":"INNER TEXT"}]}`))
	return true
}

func TestFits(t *testing.T) {
	for wanted, names := range map[string]string{"shop": "shop SHOP", "web-*": "web-1 web-", "*prod*": "prod a/prod/b", "a.b": "a.b"} {
		for _, name := range strings.Fields(names) {
			if !fits([]string{"x", wanted}, name) {
				t.Errorf("%s does not fit %s", name, wanted)
			}
		}
	}
	for wanted, name := range map[string]string{"shop": "shop2", "web-*": "aweb-1", "a.b": "axb"} {
		if fits([]string{wanted}, name) {
			t.Errorf("%s fits %s", name, wanted)
		}
	}
}
