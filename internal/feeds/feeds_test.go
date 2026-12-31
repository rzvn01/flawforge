package feeds

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/config"
)

// golden.json holds the expected results.
var golden = func() (g struct {
	URLs  []string
	Cases []struct {
		Name, Error string
		File        []byte
		Parts       []struct {
			Kind, Date, Version string
			Count               int
			Entries             [][]json.RawMessage
		}
	}
	Blob  string
	Loads []struct {
		Name, Source, Error string
		KEV, EPSS           int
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

func file(t *testing.T, name string) []byte {
	t.Helper()
	for _, c := range golden.Cases {
		if c.Name != name {
			continue
		}
		r, err := gzip.NewReader(bytes.NewReader(c.File))
		if err != nil {
			t.Fatal(err)
		}
		content, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	t.Fatal("no file " + name)
	return nil
}

func TestSameUploads(t *testing.T) {
	for _, c := range golden.Cases {
		t.Run(c.Name, func(t *testing.T) {
			parts, err := ReadUpload(file(t, c.Name), "x")
			text := ""
			if err != nil {
				text = err.Error()
			}
			if text != c.Error || len(parts) != len(c.Parts) {
				t.Fatalf("got %d lists and %q, want %d and %q", len(parts), text, len(c.Parts), c.Error)
			}
			for i, want := range c.Parts {
				p := parts[i]
				if p.Kind != want.Kind || p.Date != want.Date || p.Version != want.Version || p.Len() != want.Count || p.From != "x" || p.At == "" {
					t.Errorf("got %s %s %s %d, want %+v", p.Kind, p.Date, p.Version, p.Len(), want)
				}
				for _, e := range want.Entries {
					var id string
					json.Unmarshal(e[0], &id)
					if p.Kind == "epss" {
						var chance app.Probability
						json.Unmarshal(e[1], &chance)
						if got, ok := p.Chance[id]; !ok || got != chance {
							t.Errorf("%s: got %d, want %d", id, got, chance)
						}
						continue
					}
					var known app.Exploit
					json.Unmarshal(e[1], &known)
					if got, ok := p.Exploited[id]; !ok || !reflect.DeepEqual(got, known) {
						t.Errorf("%s: got %+v, want %+v", id, got, known)
					}
				}
			}
		})
	}
}

func TestDatabaseForm(t *testing.T) {
	var p Part
	if err := json.Unmarshal([]byte(golden.Blob), &p); err != nil {
		t.Fatal(err)
	}
	if p.Len() != 2 || p.From != "uploaded by Ana" || p.Exploited["CVE-2021-44228"].Name != "Log4j" {
		t.Errorf("%+v", p)
	}
	raw, err := json.Marshal(&p)
	if got := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">").Replace(string(raw)); err != nil || got != golden.Blob {
		t.Errorf("%v\n got  %s\n want %s", err, raw, golden.Blob)
	}
	// One that was saved with a mail address as the name of the person is read without it.
	if err := json.Unmarshal([]byte(strings.Replace(golden.Blob, "by Ana", "by ana@example.org", 1)), &p); err != nil || p.From != "uploaded by ana" || p.Origin() != p.From {
		t.Errorf("from %q, %v", p.From, err)
	}
	parts, _ := ReadUpload(file(t, "epss"), "x")
	raw, _ = json.Marshal(parts[0])
	var again Part
	if err := json.Unmarshal(raw, &again); err != nil || !reflect.DeepEqual(&again, parts[0]) {
		t.Error("EPSS changes on its way through the database", err)
	}
}

type answer struct {
	status int
	body   []byte
}

func serve(t *testing.T, kev, epss answer) (config.Feeds, *http.Client) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := epss
		if strings.Contains(r.URL.Path, "kev") {
			a = kev
		}
		w.WriteHeader(a.status)
		w.Write(a.body)
	}))
	t.Cleanup(server.Close)
	return config.Feeds{KEVURL: server.URL + "/kev", EPSSURL: strings.Replace(server.URL, "127.0.0.1", "localhost", 1) + "/epss"}, server.Client()
}

func TestSameDownloads(t *testing.T) {
	kev, epss, bad := answer{200, file(t, "kev")}, answer{200, file(t, "epss")}, answer{200, []byte("cve,epss,percentile")}
	answers := map[string][2]answer{"both": {kev, epss}, "same host": {kev, epss}, "kev fails": {{403, nil}, epss}, "epss fails": {kev, {500, []byte("x")}}, "epss is small": {kev, bad}}
	for _, want := range golden.Loads {
		c, client := serve(t, answers[want.Name][0], answers[want.Name][1])
		if want.Name == "same host" {
			c.EPSSURL = strings.Replace(c.EPSSURL, "localhost", "127.0.0.1", 1)
		}
		f, err := Load(t.Context(), c, "", client)
		if err != nil {
			t.Fatal(err)
		}
		host := func(address string) string { return strings.Split(address, "/")[2] }
		named := strings.NewReplacer("a.example:8443", host(c.KEVURL), "b.example", host(c.EPSSURL))
		if f.Source != named.Replace(want.Source) || len(f.Exploited) != want.KEV || len(f.Chance) != want.EPSS || f.Error != named.Replace(want.Error) {
			t.Errorf("%s: got %q %d %d %q, want %+v", want.Name, f.Source, len(f.Exploited), len(f.Chance), f.Error, want)
		}
	}
	if !slices.Equal(golden.URLs, []string{KEVURL, KEVCSVURL, EPSSURL}) {
		t.Error(golden.URLs)
	}
}

func TestFolder(t *testing.T) {
	refuse := &http.Client{Transport: failing{}}
	c := config.Feeds{KEVURL: "https://feeds.example/kev?key=hush"}
	if _, err := Load(t.Context(), c, "", refuse); err == nil || err.Error() != "feeds.example: proxy refused" {
		t.Error(err)
	}
	c.Dir = t.TempDir()
	if _, err := Load(t.Context(), c, "", refuse); err == nil || err.Error() != "No known_exploited_vulnerabilities.json in "+c.Dir {
		t.Error(err)
	}
	os.WriteFile(filepath.Join(c.Dir, "known_exploited_vulnerabilities.json.gz"), file(t, "kev gz"), 0o600)
	os.WriteFile(filepath.Join(c.Dir, "epss_scores-current.csv.gz"), file(t, "epss"), 0o600)
	f, err := Load(t.Context(), c, "", refuse)
	if err != nil || len(f.Exploited) != 2 || len(f.Chance) != 1501 || f.Source != "local file" || !slices.Equal(f.Notes, []string{"feeds.example: proxy refused", "epss.cyentia.com: proxy refused, epss.empiricalsecurity.com: proxy refused"}) {
		t.Errorf("%v %+v", err, f)
	}
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("proxy refused")
}

func TestReplaces(t *testing.T) {
	at := func(date string) *Part { return &Part{Kind: "kev", Date: date} }
	for _, c := range []struct {
		next, current *Part
		want          bool
	}{{at("2026-12-20"), at("2026-12-20"), true}, {at("2026-12-19"), at("2026-12-20"), false}, {at(""), at("2026-12-20"), true}, {at("2026-12-19"), at(""), true}, {at("2026-12-19"), nil, true}} {
		if c.next.Replaces(c.current) != c.want {
			t.Errorf("%v %v", c.next, c.current)
		}
	}
	none := Join(nil, nil)
	if none.Source != "Not loaded" || none.Updated != "" || none.Exploited == nil {
		t.Errorf("%+v", none)
	}
	f := none.Take([]*Part{at("2026-12-20"), nil}).Take([]*Part{at("2026-12-19"), {Kind: "epss", Date: "2026-12-01", From: "x", At: "2026"}}, "note")
	if f.KEV.Date != "2026-12-20" || f.EPSS == nil || f.Updated != "2026" || len(f.Notes) != 1 {
		t.Errorf("%+v", f)
	}
}

// The real limit would make the test itself take hundreds of megabytes.
func TestLimits(t *testing.T) {
	before := largest
	largest = 100_000
	defer func() { largest = before }()
	packed := func(size int) []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write(bytes.Repeat([]byte("x"), size))
		w.Close()
		return b.Bytes()
	}
	archive := func(files ...[]byte) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		for i, content := range files {
			f, _ := w.Create(string(rune('a'+i)) + ".json")
			f.Write(content)
		}
		w.Close()
		return b.Bytes()
	}
	x := func(size int) []byte { return bytes.Repeat([]byte("x"), size) }
	for name, content := range map[string][]byte{
		"gzip":                 packed(100_001),
		"zip":                  archive(x(100_001)),
		"files together":       archive(x(60_000), x(60_000)),
		"gzip in zip":          archive(packed(100_001)),
		"gzip in zip together": archive(packed(60_000), packed(60_000)),
	} {
		if _, err := ReadUpload(content, "x"); err != errTooLarge {
			t.Errorf("%s: %v", name, err)
		}
	}
	largest = before
	for name, content := range map[string]string{
		"exploited":     `{"vulnerabilities":[` + strings.Repeat("{},", mostExploited) + `{}]}`,
		"exploited csv": "cveID,dateAdded\n" + strings.Repeat("\n", mostExploited+1),
	} {
		if _, err := ReadUpload([]byte(content), "x"); err != errTooLarge {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ReadUpload([]byte("cveID,"+strings.Repeat(",", 1000)), "x"); err != errPartial {
		t.Error("columns:", err)
	}
	largest = 10
	c, client := serve(t, answer{200, file(t, "kev")}, answer{200, file(t, "kev")})
	if _, err := Load(t.Context(), c, "", client); err != errTooLarge {
		t.Error("download:", err)
	}
}

// One entry with an odd date must not make a list look newer than all that follow.
func TestAnOddDateDoesNotDateTheList(t *testing.T) {
	list := func(rows ...string) *Part {
		p, err := parseKEV([]byte("cveID,dateAdded\n" + strings.Join(rows, "\n")))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, odd := range []string{"Unknown", "9999-12-31", "31/12/2026", "2026-12-41"} {
		before := list("CVE-2026-0001,2026-12-01", "CVE-2026-0002,"+odd)
		if before.Date != "2026-12-01" || !list("CVE-2026-0003,2026-12-02").Replaces(before) {
			t.Errorf("%s dates the list %q, and a newer one is refused", odd, before.Date)
		}
	}
}

func TestAnOddDateDoesNotDateTheScores(t *testing.T) {
	list := func(date string) *Part {
		rows := []string{"#model_version:v1,score_date:" + date, "cve,epss,percentile"}
		for i := range 1000 {
			rows = append(rows, fmt.Sprintf("CVE-2026-%04d,0.1,0.2", i))
		}
		p, err := parseEPSS([]byte(strings.Join(rows, "\n")))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got := list("2026-12-01T00:00:00+0000").Date; got != "2026-12-01" {
		t.Error(got)
	}
	for _, odd := range []string{"9999-99-99", "9999-12-31", "-", "2026"} {
		if got := list(odd); got.Date != "" || !list("2026-12-02").Replaces(got) {
			t.Errorf("%s dates the list %q", odd, got.Date)
		}
	}
}

// The EPSS list has moved before, so a download follows to another server, but never out of the encryption.
// Some networks get an error from the first address. The publishers have the same files at a second one.
func TestTheOtherAddress(t *testing.T) {
	refused := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }
	for _, c := range []struct {
		name          string
		other         http.HandlerFunc
		kev           int
		problem, note string
	}{
		{"it works", func(w http.ResponseWriter, _ *http.Request) { w.Write(file(t, "kev")) }, len(must(parseKEV(file(t, "kev"))).Exploited), "", "HTTP 403 from FIRST"},
		{"it fails too", refused, 0, "HTTP 403 from FIRST, HTTP 403 from OTHER", ""},
	} {
		first, other := httptest.NewServer(http.HandlerFunc(refused)), httptest.NewServer(c.other)
		epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(file(t, "epss")) }))
		otherAddress[first.URL] = other.URL
		host := func(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "http://") }
		named := strings.NewReplacer("FIRST", host(first), "OTHER", host(other))
		f, err := Load(t.Context(), config.Feeds{KEVURL: first.URL, EPSSURL: epss.URL}, "", http.DefaultClient)
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Exploited) != c.kev || f.Error != named.Replace(c.problem) || strings.Join(f.Notes, "") != named.Replace(c.note) || c.kev > 0 && f.KEV.From != host(other) {
			t.Errorf("%s: %d entries, %q, %q", c.name, len(f.Exploited), f.Error, f.Notes)
		}
		// A mirror of the site itself stands alone.
		delete(otherAddress, first.URL)
		if f, err = Load(t.Context(), config.Feeds{KEVURL: first.URL, EPSSURL: epss.URL}, "", http.DefaultClient); err != nil || f.Error != named.Replace("HTTP 403 from FIRST") {
			t.Errorf("%s: %v %q", c.name, err, f.Error)
		}
		first.Close()
		other.Close()
		epss.Close()
	}
}

func must(p *Part, err error) *Part {
	if err != nil {
		panic(err)
	}
	return p
}

func TestOldLists(t *testing.T) {
	now := time.Date(2027, 1, 30, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		p   Part
		old bool
	}{
		{Part{Kind: "kev", Date: "2027-01-09"}, false}, {Part{Kind: "kev", Date: "2027-01-08"}, true},
		{Part{Kind: "epss", Date: "2027-01-23"}, false}, {Part{Kind: "epss", Date: "2027-01-22"}, true},
		{Part{Kind: "epss", At: "2027-01-29T10:00:00.000Z"}, false}, {Part{Kind: "epss", At: "2027-01-02T10:00:00.000Z"}, true},
	} {
		if c.p.Old(now) != c.old {
			t.Errorf("%+v", c)
		}
	}
}

func TestRedirectsStayEncrypted(t *testing.T) {
	inner := false
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { inner = true }))
	defer plain.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/out":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/moved":
			http.Redirect(w, r, "/kev", http.StatusMovedPermanently)
		case "/kev":
			w.Write(file(t, "kev"))
		}
	}))
	defer server.Close()
	for path, want := range map[string]string{"/out": "redirect", "/loop": "redirect", "/moved": ""} {
		_, err := download(t.Context(), server.Client(), server.URL+path, parseKEV)
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v", path, err)
		}
	}
	if inner {
		t.Error("a redirect led out of the encryption")
	}
}

// The texts of the KEV list are in memory several times while it is read.
func TestAHugeEntryOfTheKEVList(t *testing.T) {
	content := []byte(`{"vulnerabilities":[{"cveID":"CVE-2026-0001","vulnerabilityName":"` + strings.Repeat("x", largestKEV) + `"}]}`)
	if _, err := ReadUpload(content, "x"); err != errTooLarge {
		t.Error(err)
	}
}
