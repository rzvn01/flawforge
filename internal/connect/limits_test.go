package connect

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/testrace"
	"github.com/rzvn01/flawforge/internal/triage"
)

// watched runs something and returns the most memory that it took at one time, and how long.
func watched(do func()) (peak uint64, took time.Duration) {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	before, done, end := m.HeapAlloc, make(chan bool), make(chan bool)
	began := time.Now()
	go func() {
		defer close(end)
		var m runtime.MemStats
		for {
			runtime.ReadMemStats(&m)
			if peak = max(peak, m.HeapAlloc-min(before, m.HeapAlloc)); peak > 1200<<20 {
				fmt.Println("over 1200 MB: stopped after", time.Since(began))
				os.Exit(1)
			}
			select {
			case <-done:
				return
			case <-time.After(3 * time.Millisecond):
			}
		}
	}()
	do()
	close(done)
	<-end
	return peak, time.Since(began)
}

// work is what a source had to answer. A slow computer needs more time for it, but not more of it.
type work struct{ questions, bytes atomic.Int64 }

func (w *work) enough(t *testing.T, questions int64) {
	t.Helper()
	t.Logf("%d questions, %d MB sent", w.questions.Load(), w.bytes.Load()>>20)
	if w.questions.Load() > questions || w.bytes.Load() > 2*MostList {
		t.Error("it takes too much")
	}
}

type counted struct {
	http.ResponseWriter
	n *atomic.Int64
}

func (c counted) Write(b []byte) (int, error) {
	n, err := c.ResponseWriter.Write(b)
	c.n.Add(int64(n))
	return n, err
}

// flood answers with a start, the same row until the limit of FlawForge, and an end.
func flood(w io.Writer, start, row, end string, size int) {
	out := bufio.NewWriterSize(w, 256<<10)
	out.WriteString(start + row)
	for n := 0; n < size; n += len(row) + 1 {
		out.WriteByte(',')
		if _, err := out.WriteString(row); err != nil {
			return
		}
	}
	out.WriteString(end)
	out.Flush()
}

const mostForAnswer = 250 << 20

func TestListsWithoutAnEnd(t *testing.T) {
	page := 0
	var done *work
	server := func(answer func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
		page, done = 0, &work{}
		mine := done
		s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mine.questions.Add(1)
			answer(counted{w, &mine.bytes}, r)
		}))
		s.Config.ErrorLog = nil
		t.Cleanup(s.Close)
		return s
	}
	track := func(projects func(w http.ResponseWriter)) *httptest.Server {
		return server(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/version":
				io.WriteString(w, `{"application":"Dependency-Track","version":"4.14.0"}`)
			case "/api/v1/project":
				page++
				projects(w)
			default:
				w.WriteHeader(404)
			}
		})
	}
	harbor := func(images, projects func(w http.ResponseWriter)) *httptest.Server {
		return server(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/systeminfo"):
				io.WriteString(w, `{"auth_mode":"db_auth","harbor_version":"v2.16.0"}`)
			case strings.HasSuffix(r.URL.Path, "/artifacts"):
				images(w)
			case r.URL.Query().Get("page") != "1" && projects == nil:
				io.WriteString(w, "[]")
			case strings.HasSuffix(r.URL.Path, "/repositories"):
				io.WriteString(w, `[{"name":"shop/web"}]`)
			case projects != nil:
				page++
				projects(w)
			default:
				io.WriteString(w, `[{"name":"shop"}]`)
			}
		})
	}
	kube := func(answer func(w http.ResponseWriter)) *httptest.Server {
		return server(func(w http.ResponseWriter, r *http.Request) { page++; answer(w) })
	}
	const all = MostList - 100
	for _, c := range []struct {
		what   string
		kind   *Kind
		user   string
		server func() *httptest.Server
		want   string
	}{
		{"projects that are empty", trackKind, "", func() *httptest.Server { return track(func(w http.ResponseWriter) { flood(w, "[", "{}", "]", all) }) }, "more than FlawForge reads"},
		{"one project with many tags", trackKind, "", func() *httptest.Server {
			return track(func(w http.ResponseWriter) { flood(w, `[{"uuid":"1","tags":[`, "{}", "]}]", all) })
		}, "more than FlawForge reads"},
		{"always another project", trackKind, "", func() *httptest.Server {
			return track(func(w http.ResponseWriter) {
				fmt.Fprintf(w, `[{"uuid":"%d","name":"%s"}]`, page, strings.Repeat("x", 1<<20))
			})
		}, "more than FlawForge reads"},
		{"projects of Harbor again and again", harborKind, "robot", func() *httptest.Server {
			return harbor(func(w http.ResponseWriter) { io.WriteString(w, "[]") }, func(w http.ResponseWriter) { io.WriteString(w, `[{"name":"shop"}]`) })
		}, ""},
		{"images that are empty", harborKind, "robot", func() *httptest.Server {
			return harbor(func(w http.ResponseWriter) { flood(w, "[", "{}", "]", all) }, nil)
		}, "more than FlawForge reads"},
		{"one image with many tags", harborKind, "robot", func() *httptest.Server {
			return harbor(func(w http.ResponseWriter) { flood(w, `[{"type":"IMAGE","digest":"a","tags":[`, "{}", "]}]", all) }, nil)
		}, "more than FlawForge reads"},
		{"runs that are empty", nessusKind, "key", func() *httptest.Server {
			return server(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/server/properties":
					io.WriteString(w, `{}`)
				case "/scans":
					io.WriteString(w, `{"folders":null,"scans":[{"id":1,"name":"a","status":"running"}],"timestamp":1}`)
				default:
					flood(w, `{"vulnerabilities":[`, "{}", `],"history":[`, all)
					flood(w, "", "{}", `]}`, all)
				}
			})
		}, "more than FlawForge reads"},
		{"scans that are empty", nessusKind, "key", func() *httptest.Server {
			return server(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/scans" {
					flood(w, `{"scans":[`, "{}", `]}`, all)
				} else {
					io.WriteString(w, "{}")
				}
			})
		}, "more than FlawForge reads"},
		{"reports that are empty", trivyKind, "", func() *httptest.Server {
			return kube(func(w http.ResponseWriter) { flood(w, `{"metadata":{},"items":[`, "{}", `]}`, all) })
		}, "more than FlawForge reads"},
		{"always another report", trivyKind, "", func() *httptest.Server {
			return kube(func(w http.ResponseWriter) {
				fmt.Fprintf(w, `{"metadata":{"continue":"%d"},"items":[{"metadata":{"namespace":"n","name":"%d%s"}}]}`, page, page, strings.Repeat("x", 1<<20))
			})
		}, "more than FlawForge reads"},
		{"the same place of the list", trivyKind, "", func() *httptest.Server {
			return kube(func(w http.ResponseWriter) { io.WriteString(w, `{"metadata":{"continue":"a"},"items":[]}`) })
		}, "again and again"},
	} {
		t.Run(c.what, func(t *testing.T) {
			x := opened(t, c.kind, c.server(), c.user, "secret", nil)
			var err error
			peak, took := watched(func() { _, err = x.List(t.Context(), "") })
			t.Logf("%d MB, %v, %v", peak>>20, took.Round(time.Millisecond), err)
			if peak > mostForAnswer {
				t.Error("it takes too much memory")
			}
			done.enough(t, 100)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Error(err)
			}
		})
	}
}

func TestFindingsWithoutAnEnd(t *testing.T) {
	page := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/version" {
			io.WriteString(w, `{"application":"Dependency-Track","version":"5.2.0"}`)
			return
		}
		page++
		w.Write([]byte("["))
		for i := range 90_000 {
			fmt.Fprintf(w, `{"component":{"name":"p%d-%d"},"vulnerability":{"vulnId":"CVE-2026-0001"}},`, page, i)
		}
		w.Write([]byte("{}]"))
	}))
	t.Cleanup(s.Close)
	x := opened(t, trackKind, s, "", "secret", nil)
	var err error
	peak, _ := watched(func() { _, err = x.Get(t.Context(), &Unit{Key: "1", Version: `{"p":"1","k":"app","n":"a"}`}) })
	t.Logf("%d MB, %d pages, %v", peak>>20, page, err)
	if err == nil || page > 3 || peak > 400<<20 {
		t.Error("all pages together have the limits of one report")
	}
}

// gmpServer answers get_tasks in its own way.
func gmpServer(t *testing.T, tasks func(w io.Writer, n int)) *greenbone {
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	certificate := s.TLS.Certificates[0]
	s.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	ok(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				in, n := bufio.NewReader(conn), 0
				for {
					text, err := in.ReadString('>')
					if err != nil {
						return
					}
					switch {
					case strings.Contains(text, "get_version"):
						io.WriteString(conn, `<get_version_response status="200"><version>22.7</version></get_version_response>`)
					case strings.Contains(text, "</authenticate>"):
						io.WriteString(conn, `<authenticate_response status="200"><role>Observer</role></authenticate_response>`)
					case strings.Contains(text, "get_tasks"):
						n++
						out := bufio.NewWriter(conn)
						tasks(out, n)
						out.Flush()
					}
				}
			}(conn)
		}
	}()
	sum := sha256.Sum256(certificate.Certificate[0])
	return greenboneAt(t, l.Addr().String(), hex.EncodeToString(sum[:]), `x`)
}

func TestTasksWithoutAnEnd(t *testing.T) {
	const start, end = `<get_tasks_response status="200">`, `<task_count><filtered>99999999</filtered></task_count></get_tasks_response>`
	for what, c := range map[string]struct {
		tasks func(w io.Writer, n int)
		want  string
	}{
		"the same task": {func(w io.Writer, _ int) { io.WriteString(w, start+`<task id="1"><name>a</name></task>`+end) }, ""},
		"always another": {func(w io.Writer, n int) {
			fmt.Fprintf(w, `%s<task id="%d"><name>%s</name></task>%s`, start, n, strings.Repeat("x", 1<<20), end)
		}, "more than FlawForge reads"},
		"tasks that are empty": {func(w io.Writer, _ int) {
			io.WriteString(w, start)
			for range 8_000_000 {
				if _, err := io.WriteString(w, "<task/>"); err != nil {
					return
				}
			}
			io.WriteString(w, end)
		}, "more than FlawForge reads"},
	} {
		t.Run(what, func(t *testing.T) {
			done := &work{}
			x := gmpServer(t, func(w io.Writer, n int) { done.questions.Add(1); c.tasks(w, n) })
			var err error
			peak, took := watched(func() { _, err = x.List(t.Context(), "") })
			x.Done()
			t.Logf("%d MB, %v, %v", peak>>20, took.Round(time.Millisecond), err)
			done.enough(t, 100)
			if peak > mostForAnswer || (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Error(err)
			}
		})
	}
}

// Anybody who can edit a project can write the digest of another image into it.
func TestTrackClaimedDigest(t *testing.T) {
	d := newTracker(t)
	const purl = "pkg:oci/app@sha256:0123?repository_url=registry.example.org/app"
	d.put("1", "registry.example.org/app", "v1", map[string]any{"classifier": "CONTAINER", "purl": purl, "lastBomImport": 1000, "lastVulnerabilityAnalysis": 2000}, "CVE-2026-0001")
	d.put("2", "app", "v1", map[string]any{"purl": purl, "lastBomImport": 5000, "lastVulnerabilityAnalysis": 6000}, "CVE-2026-0002")
	r := newRounds(trackKind, d.open(t, "secret-of-the-test", nil))
	_, err := r.round(t)
	ok(t, err)
	if got := r.cves("image:registry.example.org/app:v1"); got != "CVE-2026-0001 CVE-2026-0002" {
		t.Error("one project hides the findings of the other:", got)
	}
}

// What comes only from a connection that was removed is no fix, also when the next report is not complete.
func TestQuietStays(t *testing.T) {
	x := &canned{units: []Unit{{Key: "1", Version: "1"}}}
	r := newRounds(trackKind, x)
	x.get = func(u *Unit) report.Report {
		return report.Report{Scanner: "dependency-track", Asset: report.Asset{Kind: "image", Name: "shop:1"}, Scanned: r.now, Partial: x.partial}
	}
	_, err := r.round(t)
	ok(t, err)
	r.book.Assets["image:shop:1"].Quiet = true // as Forget does
	for n, c := range []struct {
		partial string
		quiet   bool
	}{{"it stopped", true}, {"", true}, {"", false}} {
		x.units[0].Version, x.partial = fmt.Sprint("v", n), c.partial
		_, err := r.round(t)
		ok(t, err)
		if r.quiet != c.quiet {
			t.Error(n, r.quiet)
		}
	}
}

// Without the book, nobody knows what belongs to the part of the source that cannot be read.
func TestLostBook(t *testing.T) {
	x := &canned{units: []Unit{{Key: "1", Version: "1"}, {Key: "2", Version: "2"}}}
	r := newRounds(trackKind, x)
	x.get = func(u *Unit) report.Report {
		return report.Report{Scanner: "dependency-track", Asset: report.Asset{Kind: "image", Name: u.Key}, Scanned: r.now}
	}
	_, err := r.round(t)
	ok(t, err)
	r.assets = map[string]Stored{"image:1": {From: []string{"A"}}, "image:2": {From: []string{"A"}}}
	r.book = Book{}
	x.units[1].Later = true
	_, err = r.round(t)
	ok(t, err)
	if !r.assets["image:2"].Stopped.IsZero() {
		t.Error("no one said that it is gone")
	}
	r.book, x.units = Book{}, x.units[:1]
	_, err = r.round(t)
	ok(t, err)
	if r.assets["image:2"].Stopped.IsZero() {
		t.Error("it is not listed any more")
	}
}

type canned struct {
	fail    error
	failOn  string // the unit, or empty for all
	units   []Unit
	partial string
	get     func(*Unit) report.Report
}

func (c *canned) List(context.Context, string) (*Listing, error) {
	return &Listing{Units: slices.Clone(c.units)}, nil
}
func (c *canned) Get(_ context.Context, u *Unit) ([]report.Report, error) {
	if c.fail != nil && (c.failOn == "" || c.failOn == u.Key) {
		return nil, c.fail
	}
	return []report.Report{c.get(u)}, nil
}
func (c *canned) Check(context.Context) (string, error) { return "", nil }

func (o *trivyOperator) client() *Web { return o.web }

// A public project that cannot be read right now is not gone.
func TestHarborClosedProject(t *testing.T) {
	g := newRegistry(t)
	one := func(name string) *registryProject {
		return &registryProject{name: name, public: true, repositories: []*registryRepository{{name: "web", images: []*registryImage{scanned(name, 1, "1", "CVE-2026-0001")}}}}
	}
	g.projects = []*registryProject{one("shop"), one("library")}
	r := newRounds(harborKind, g.open(t, "secret-of-the-test", nil))
	_, err := r.round(t)
	ok(t, err)
	g.projects[1].closed = true
	for range 3 {
		r.now = r.now.Add(2 * GoneAfter)
		_, err := r.round(t)
		ok(t, err)
	}
	if got := r.cves("image:harbor.example.org/library/web:1"); got != "CVE-2026-0001" {
		t.Error("an image that is still there:", got)
	}
}

// Tags in tags fill the memory of the parser, also before the sign-in.
func TestDeepAnswer(t *testing.T) {
	x := gmpServer(t, func(w io.Writer, _ int) {
		io.WriteString(w, `<get_tasks_response status="200">`)
		for range 20_000_000 {
			if _, err := io.WriteString(w, "<a>"); err != nil {
				return
			}
		}
	})
	var err error
	peak, _ := watched(func() { _, err = x.List(t.Context(), "") })
	x.Done()
	if err == nil || peak > 50<<20 {
		t.Error(peak>>20, err)
	}
}

// After a rebuild an image can have nothing left. Other images that were scanned before and after it show that no filter
// did that, for the Trivy Operator and for Harbor. Without them it waits, like a file that somebody hands in.
func TestNothingIsLeft(t *testing.T) {
	var many []string
	for i := range 25 {
		many = append(many, fmt.Sprintf("CVE-2026-%04d", i))
	}
	k := newKubernetes(t)
	g := newRegistry(t)
	reported := func(name string, cves ...string) {
		k.put("shop", name, "ReplicaSet", name+"-5d4f8bc9", "c", "shop/"+name+":1", cves...)
	}
	images := func(day int, web *registryImage) {
		g.projects = []*registryProject{{name: "shop", repositories: []*registryRepository{{name: "web", images: []*registryImage{web}},
			{name: "one", images: []*registryImage{scanned(fmt.Sprint("one", day), day-1, "1", many...)}}, {name: "two", images: []*registryImage{scanned(fmt.Sprint("two", day), day+1, "1", many...)}}}}}
	}
	for what, c := range map[string]struct {
		rounds       *rounds
		asset        string
		first, clean func()
	}{
		"Trivy Operator": {newRounds(trivyKind, k.connector(t, "right")), "image:registry.example.org/shop/web:1", func() { reported("web", many...) }, func() {
			reported("one", many...)
			reported("web")
			time.Sleep(1100 * time.Millisecond) // its times have no parts of a second
			reported("two", many...)
		}},
		"Harbor": {newRounds(harborKind, g.open(t, "secret-of-the-test", nil)), "image:harbor.example.org/shop/web:1", func() { images(2, scanned("a", 2, "1", many...)) }, func() { images(9, scanned("a", 9, "1")) }},
	} {
		c.first()
		_, err := c.rounds.round(t)
		ok(t, err)
		first := *c.rounds.last[c.asset]
		c.clean()
		_, err = c.rounds.round(t)
		ok(t, err)
		second, sure := *c.rounds.last[c.asset], c.rounds.sure[c.asset]
		second.Asset.ID, second.Asset.Builds = "sha256:another", nil // it was built anew, or nothing could be gone at all
		if len(first.Findings) != 25 || len(second.Findings) != 0 || second.Partial != "" {
			t.Fatalf("%s: %d findings, then %d %q", what, len(first.Findings), len(second.Findings), second.Partial)
		}
		second.Asset.ID = "sha256:another" // a scan of the same build fixes nothing
		for _, x := range []struct {
			from []string
			sure report.Sorts
			gone int
		}{{[]string{"A"}, sure, 25}, {[]string{"A"}, 0, 0}, {nil, 0, 0}} {
			set, now := assets.Empty(), time.Now().Add(time.Hour)
			var got assets.Result
			var change *assets.Change
			for _, r := range []report.Report{first, second} {
				change, now = set.Change(), now.Add(time.Hour)
				got, err = change.Take(&r, &assets.Handed{Now: now, From: x.from, Sure: x.sure, GroupOf: func(_, _, own string) string { return own }, Judge: func(*triage.Change, *triage.Host, int) {},
					Waiting: func(string) ([]triage.Pending, error) { return nil, nil }, Texts: func(string) ([]byte, error) { return nil, nil }})
				ok(t, err)
				rows, err := change.Rows(now)
				ok(t, err)
				set = change.Saved(rows)
			}
			if got.Gone != x.gone || got.Kept != 25-x.gone || len(change.Fixed) != 0 || len(change.Left) != x.gone || (got.Partial == "") != (x.gone > 0) {
				t.Errorf("%s from %v, sure of %v: %+v, %d fixed", what, x.from, x.sure.Names(), got, len(change.Fixed))
			}
		}
	}
}

func imageOf(name, digest string, at time.Time, cves ...string) report.Report {
	r := report.Report{Scanner: "trivy", Asset: report.Asset{Kind: "image", Name: name, ID: digest}, Scanned: at}
	for _, cve := range cves {
		r.Findings = append(r.Findings, report.Finding{CVE: cve, Package: "p"})
	}
	return r
}

// A source speaks for its own scanner only, and nobody can be from tomorrow.
func TestReportsOfAnotherScanner(t *testing.T) {
	for what, c := range map[string]struct {
		kind *Kind
		said report.Report
		good bool
	}{
		"Trivy through Nessus":   {nessusKind, imageOf("shop:1", "", time.Now()), false},
		"Nessus through Trivy":   {trivyKind, report.Report{Scanner: "nessus", Asset: report.Asset{Kind: "host", Name: "web"}}, false},
		"a host through Harbor":  {harborKind, report.Report{Scanner: "trivy", Asset: report.Asset{Kind: "host", Name: "web"}}, false},
		"an image through Trivy": {trivyKind, imageOf("shop:1", "", time.Now().AddDate(5, 0, 0), "CVE-2026-0001"), true},
	} {
		x := &canned{units: []Unit{{Key: "1", Version: "1"}}, get: func(*Unit) report.Report { return c.said }}
		r := newRounds(c.kind, x)
		got, err := r.round(t)
		ok(t, err)
		if taken := len(r.last) == 1; taken != c.good || taken != (got.BadCount == 0) {
			t.Errorf("%s: %d taken, %+v", what, len(r.last), got)
		}
		for _, x := range r.last {
			if x.Scanned.After(r.now) {
				t.Error(what, x.Scanned)
			}
		}
	}
}

// What the source says in a damaged answer is only in the log.
func TestWordsOfTheSource(t *testing.T) {
	x := &broken{canned{units: []Unit{{Key: "1", Version: "1", Name: "scan"}}}}
	got, err := newRounds(greenboneKind, x).round(t)
	ok(t, err)
	if len(got.Bad) != 1 || strings.Contains(got.Bad[0], "INNER") {
		t.Error(got.Bad)
	}
}

type broken struct{ canned }

func (b *broken) Get(context.Context, *Unit) ([]report.Report, error) {
	return report.Parse(strings.NewReader(`<get_reports_response status="404" status_text="INNER"/>`), 1<<20)
}

// After a rollout, the image before stays until the report about the new one is there.
func TestReplacedButNotRead(t *testing.T) {
	x := &canned{units: []Unit{{Key: "old", Version: "1", Place: "web-1", Spot: "web"}}}
	r := newRounds(trivyKind, x)
	x.get = func(u *Unit) report.Report { return imageOf("shop:latest", u.Key, r.now, "CVE-2026-0001") }
	_, err := r.round(t)
	ok(t, err)
	x.units = []Unit{{Key: "new", Version: "1", Place: "web-2", Spot: "web"}}
	x.fail = &Problem{Text: "It has a problem.", Err: &StatusError{500}}
	r.now = r.now.Add(time.Hour)
	_, err = r.round(t)
	says(t, err, "It has a problem") // it is the only report of the source
	if got := r.cves("image:shop:latest"); got != "CVE-2026-0001" || r.assets["image:shop:latest"].From == nil {
		t.Error("it is gone before anybody knows what replaced it:", got)
	}
	x.fail, x.get = nil, func(u *Unit) report.Report { return imageOf("shop:latest", u.Key, r.now, "CVE-2026-0002") }
	r.now = r.now.Add(time.Hour)
	_, err = r.round(t)
	ok(t, err)
	if got := r.cves("image:shop:latest"); got != "CVE-2026-0002" || len(r.book.Units) != 1 {
		t.Error(got, len(r.book.Units))
	}
}

// The time of a newer report is remembered, whatever else is wrong with an asset.
func TestNewerReportIsRemembered(t *testing.T) {
	now := time.Now()
	r := &Round{Old: 90 * 24 * time.Hour, Now: time.Now, Book: &Book{Assets: map[string]*Done{"a": {Builds: map[string]time.Time{"b": now}}}}}
	p := r.plan("a", []piece{{&Known{Line: "A", Unit: Unit{Key: "1"}, Behind: "it failed"}, &Cover{Asset: "a", Build: "b", Scanned: now.Add(-time.Hour)}}})
	if p.partial == "" || !p.builds["b"].Equal(now) {
		t.Error(p.partial, p.builds)
	}
}

// Without the book, a report that cannot be read can be about any asset.
func TestLostBookAndADamagedReport(t *testing.T) {
	x := &canned{units: []Unit{{Key: "1", Version: "1"}, {Key: "2", Version: "1"}}}
	r := newRounds(greenboneKind, x)
	x.get = func(u *Unit) report.Report {
		return report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Address: "192.0.2.1"}, Scanned: r.now}
	}
	r.assets = map[string]Stored{"host:A/192.0.2.1": {From: []string{"A"}}}
	x.fail, x.failOn = &report.Error{Text: "damaged"}, "2"
	_, err := r.round(t)
	ok(t, err)
	if got := r.last["host:A/192.0.2.1"]; got == nil || got.Partial == "" {
		t.Errorf("it counts as complete: %+v", got)
	}
}

func TestDeepListAnswer(t *testing.T) {
	l := &lister{d: json.NewDecoder(strings.NewReader(strings.Repeat("[", 5000)))}
	if err := l.skip(); !errors.Is(err, errOther) {
		t.Error(err)
	}
}

// A report can say that it is about a workload of another namespace. It replaces nothing there.
func TestPlaceOfAnotherNamespace(t *testing.T) {
	x := &canned{units: []Unit{{Key: "shop/web", Version: "1", Spot: "shop/web", Scope: "shop"}}}
	r := newRounds(trivyKind, x)
	x.get = func(u *Unit) report.Report { return imageOf(u.Key, u.Key, r.now, "CVE-2026-0001") }
	_, err := r.round(t)
	ok(t, err)
	x.units = []Unit{{Key: "evil/web", Version: "1", Spot: "shop/web", Scope: "evil"}}
	r.now = r.now.Add(time.Hour)
	_, err = r.round(t)
	ok(t, err)
	if _, there := r.assets["image:shop/web"]; !there || len(r.book.Units) != 2 {
		t.Error("it is gone at once", len(r.book.Units))
	}
}

// Two namespaces that name the same build both count, whichever report is newer.
func TestOneBuildInTwoNamespaces(t *testing.T) {
	x := &canned{units: []Unit{{Key: "shop/web", Version: "1", Scope: "shop"}, {Key: "evil/web", Version: "1", Scope: "evil"}}}
	r := newRounds(trivyKind, x)
	x.get = func(u *Unit) report.Report {
		if u.Scope == "evil" {
			return imageOf("web:1", "d1", r.now, "CVE-2026-0002")
		}
		return imageOf("web:1", "d1", r.now.Add(-time.Hour), "CVE-2026-0001")
	}
	_, err := r.round(t)
	ok(t, err)
	if got := r.cves("image:web:1"); got != "CVE-2026-0001 CVE-2026-0002" {
		t.Error(got)
	}
}

// A source with ever more names is left before they fill the memory. What was read before that counts.
func TestBookWithoutAnEnd(t *testing.T) {
	x := &canned{}
	for i := range 100 {
		x.units = append(x.units, Unit{Key: fmt.Sprint(i), Version: "1"})
	}
	many := &manyHosts{canned: x}
	r := newRounds(greenboneKind, many)
	many.now = r.now
	_, err := r.round(t)
	size := 0
	for _, k := range r.book.Units {
		size += k.size()
	}
	if !errors.Is(err, errTooMany) || size > mostNoted || size < mostNoted/2 || many.asked > 30 {
		t.Error(err, size, many.asked)
	}
	x.units, many.hosts = x.units[:1], mostCovers+1
	r = newRounds(greenboneKind, many)
	if _, err = r.round(t); err != nil || len(r.book.Units["A/0"].Covers) != 0 || r.book.Units["A/0"].Bad == "" {
		t.Error(err, r.book.Units["A/0"].Bad)
	}
}

type manyHosts struct {
	*canned
	now          time.Time
	hosts, asked int
}

func (m *manyHosts) Get(_ context.Context, u *Unit) (out []report.Report, err error) {
	m.asked++
	for i := range cmp.Or(m.hosts, 8000) {
		out = append(out, report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Address: fmt.Sprint(u.Key, "-", i, strings.Repeat("x", 280))}, Scanned: m.now})
	}
	return out, nil
}

// What a source refuses is asked for once in a round, also when an asset has to be put together again. A source can take
// many refusals for a wrong password, and lock the account.
func TestARefusedReportIsAskedForOnce(t *testing.T) {
	x := &askedFor{canned: &canned{units: []Unit{{Key: "1", Version: "1"}, {Key: "2", Version: "1"}}}, asked: map[string]int{}}
	r := newRounds(greenboneKind, x)
	x.get = func(u *Unit) report.Report {
		return report.Report{Scanner: "greenbone", Asset: report.Asset{Kind: "host", Address: "192.0.2." + u.Key}, Scanned: r.now, Findings: []report.Finding{{CVE: "CVE-2026-0001", Package: "p"}}}
	}
	_, err := r.round(t)
	ok(t, err)
	// The latest report fails once, so the host is put together from one that is newer than the list.
	x.units[0].Version, x.fail, x.failOn = "2", &StatusError{Status: 500}, "1"
	r.now = r.now.Add(time.Hour)
	_, err = r.round(t)
	ok(t, err)
	for _, refusal := range []error{ErrLater, &StatusError{Status: 500}} {
		x.fail = refusal
		for range 3 {
			clear(x.asked)
			r.now = r.now.Add(time.Hour)
			_, err = r.round(t)
			ok(t, err)
			if x.asked["1"] != 1 || len(r.fixed) > 0 {
				t.Error(refusal, x.asked, r.fixed)
			}
		}
	}
}

type askedFor struct {
	*canned
	asked map[string]int
}

func (c *askedFor) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	c.asked[u.Key]++
	return c.canned.Get(ctx, u)
}

// With one connection alone: a report is made anew between the list and the reading. It may not close what another report
// about the same build has, which is newer still but not read yet.
func TestReportNewerThanTheList(t *testing.T) {
	x := &canned{units: []Unit{{Key: "one", Version: "1", Scope: "shop", Place: "shop/one"}, {Key: "two", Version: "1", Scope: "shop", Place: "shop/two"}}}
	r := newRounds(trivyKind, x)
	reports := map[string]report.Report{"one": imageOf("web:1", "d1", r.now, "CVE-2026-0001"), "two": imageOf("web:1", "d1", r.now.Add(-time.Hour), "CVE-2026-0001")}
	x.get = func(u *Unit) report.Report { return reports[u.Key] }
	_, err := r.round(t)
	ok(t, err)
	if got := r.cves("image:web:1"); got != "CVE-2026-0001" {
		t.Fatal(got)
	}
	// Another place makes the image be put together again. Both reports are new by then, and the list does not say so yet.
	r.now = r.now.Add(time.Hour)
	reports["one"], reports["two"] = imageOf("web:1", "d1", r.now.Add(-2*time.Second)), imageOf("web:1", "d1", r.now.Add(-time.Second), "CVE-2026-0001")
	x.units[0].Place = "shop/one-more"
	_, err = r.round(t)
	ok(t, err)
	if last := r.last["image:web:1"]; last.Partial == "" || len(r.fixed) > 0 {
		t.Errorf("closed from a report that the list does not have: %q %v", last.Partial, r.fixed)
	}
	// The next list has both.
	x.units[0].Version, x.units[1].Version = "2", "2"
	r.now = r.now.Add(time.Hour)
	_, err = r.round(t)
	ok(t, err)
	if last := r.last["image:web:1"]; last.Partial != "" || r.cves("image:web:1") != "CVE-2026-0001" || len(r.fixed) > 0 {
		t.Errorf("%q %s %v", last.Partial, r.cves("image:web:1"), r.fixed)
	}
}

// A report that is needed again can come from a source that never ends. The round ends all the same, and keeps the rest.
func TestReadingAgainEnds(t *testing.T) {
	x := &canned{units: []Unit{{Key: "1", Version: "1"}, {Key: "2", Version: "1"}}}
	r := newRounds(harborKind, x)
	x.get = func(u *Unit) report.Report { return imageOf("shop:1", "d"+u.Key, r.now, "CVE-2026-000"+u.Key) }
	_, err := r.round(t)
	ok(t, err)
	// The first one has news, so the asset is made anew, and the second one is not in memory any more.
	x.units[0].Version = "2"
	slow := &trickle{canned: x, on: "2"}
	r.line.Connector = slow
	one := &Round{Book: &r.book, Lines: map[string]*Line{"A": r.line}, IDs: map[string]bool{"A": true}, Old: 90 * 24 * time.Hour, Store: r.shelf, Now: func() time.Time { return r.now }, Longest: 200 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	began := time.Now()
	_, err = one.Fetch(ctx, r.line)
	if took := time.Since(began); took > testrace.Time(2*time.Second) || err == nil || errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
		t.Error(took, err)
	}
	if got := r.cves("image:shop:1"); got != "CVE-2026-0001" && got != "CVE-2026-0001 CVE-2026-0002" {
		t.Error("what was known is gone:", got)
	}
}

// trickle never finishes one of its reports.
type trickle struct {
	*canned
	on string
}

func (x *trickle) Get(ctx context.Context, u *Unit) ([]report.Report, error) {
	if u.Key == x.on {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return x.canned.Get(ctx, u)
}
