package server

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/assets"
	"github.com/rzvn01/flawforge/internal/connect"
	parser "github.com/rzvn01/flawforge/internal/report"
	"github.com/rzvn01/flawforge/internal/testrace"
)

// toy is a source of reports in memory.
type toy struct {
	mu      sync.Mutex
	units   map[string]*toyUnit
	broken  error // for everything
	getFail error // for Get after so many more
	getsOK  int
	lists   int
	gets    int
	hold    chan struct{} // List waits for it or for the end
	empty   bool
	sent    []string
	refuses map[string]error // by unit
	then    func()           // runs once, when a report was read and before it arrives
	later   string           // the key of a unit that is there but has no report now
	pushed  map[string]time.Time
	order   *rand.Rand // of the list, which is any order; without it, by key
}

type toyUnit struct {
	version int
	place   string
	spot    string
	list    []parser.Report
}

func (y *toy) Check(context.Context) (string, error) { return "Works.", y.broken }

func (y *toy) List(ctx context.Context, _ string) (*connect.Listing, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	y.lists++
	if hold := y.hold; hold != nil {
		y.mu.Unlock()
		select {
		case <-hold:
		case <-ctx.Done():
		}
		y.mu.Lock()
	}
	if err := cmpErr(ctx.Err(), y.broken); err != nil {
		return nil, err
	}
	out := &connect.Listing{}
	keys := slices.Sorted(maps.Keys(y.units))
	if y.order != nil {
		y.order.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
	}
	for _, key := range keys {
		if u := y.units[key]; !y.empty {
			out.Units = append(out.Units, connect.Unit{Key: key, Version: fmt.Sprint(u.version), Name: key, Place: u.place, Spot: u.spot, Later: y.later == key, Pushed: y.pushed[key]})
		}
	}
	return out, nil
}

func cmpErr(list ...error) error {
	for _, err := range list {
		if err != nil {
			return err
		}
	}
	return nil
}

func (y *toy) Get(ctx context.Context, u *connect.Unit) ([]parser.Report, error) {
	list, err := y.get(u)
	y.mu.Lock()
	then := y.then
	y.then = nil
	y.mu.Unlock()
	if then != nil {
		then()
	}
	return list, cmpErr(err, ctx.Err())
}

func (y *toy) get(u *connect.Unit) ([]parser.Report, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	y.gets++
	if y.getFail != nil {
		if y.getsOK--; y.getsOK < 0 {
			return nil, y.getFail
		}
	}
	if err := y.refuses[u.Key]; err != nil {
		return nil, err
	}
	x := y.units[u.Key]
	if x == nil {
		return nil, connect.ErrGone
	}
	return slices.Clone(x.list), nil
}

var toys sync.Map // by the first part of the host

// signing notes every password that would go out, and where to.
type signing struct {
	*toy
	c *connect.Config
}

func (x *signing) sign() error {
	secret, err := x.c.Password.Read()
	x.mu.Lock()
	defer x.mu.Unlock()
	if secret != "" {
		x.sent = append(x.sent, x.c.Address+" "+secret)
	}
	return err
}

func (x *signing) Check(ctx context.Context) (string, error) {
	if err := x.sign(); err != nil {
		return "", err
	}
	return x.toy.Check(ctx)
}

func (x *signing) List(ctx context.Context, mark string) (*connect.Listing, error) {
	if err := x.sign(); err != nil {
		return nil, err
	}
	out, err := x.toy.List(ctx, mark)
	if err != nil {
		return nil, err
	}
	if only := x.c.Items("only"); len(only) > 0 {
		out.Units = slices.DeleteFunc(out.Units, func(u connect.Unit) bool { return !slices.Contains(only, u.Key) })
	}
	if x.c.On("certain") {
		for i := range out.Units {
			out.Units[i].Version += " certain"
		}
	}
	return out, nil
}

func (x *signing) Get(ctx context.Context, u *connect.Unit) ([]parser.Report, error) {
	list, err := x.toy.Get(ctx, u)
	for i := range list {
		if x.c.On("certain") {
			list[i].Findings = slices.DeleteFunc(slices.Clone(list[i].Findings), func(f parser.Finding) bool { return strings.HasSuffix(f.CVE, "9") })
		}
	}
	return list, err
}

func init() {
	open := func(c *connect.Config, _ connect.Tools) (connect.Connector, error) {
		name, _, _ := strings.Cut(c.Host(), ".")
		y, _ := toys.LoadOrStore(name, &toy{units: map[string]*toyUnit{}})
		return &signing{y.(*toy), c}, nil
	}
	options := []connect.Field{{ID: "only", Label: "Only", Type: "list"}, {ID: "certain", Label: "Only certain ones", Type: "switch", Hides: true}, {ID: "other", Label: "Something else", Type: "switch"}}
	connect.Kinds = append(connect.Kinds,
		&connect.Kind{ID: "toy-images", Title: "Toy images", Scanner: "trivy", Every: time.Hour, Leaves: true, Schemes: []string{"https"}, Secret: connect.Field{Label: "Token"}, Options: options, Open: open},
		&connect.Kind{ID: "toy-hosts", Title: "Toy hosts", Scanner: "greenbone", Every: time.Hour, Schemes: []string{"https"}, Options: options, Open: open})
}

// withToys starts servers, like replicas, that ask the same toys.
func withToys(t *testing.T, kind string, replicas int, names ...string) ([]*Server, map[string]*toy) {
	t.Helper()
	of := map[string]*toy{}
	var list []string
	for _, name := range names {
		of[name] = &toy{units: map[string]*toyUnit{}}
		host := strings.ToLower(name + strings.NewReplacer("/", "-", "#", "-").Replace(t.Name()))
		toys.Store(host, of[name])
		list = append(list, fmt.Sprintf(`{"name":%q,"kind":%q,"address":%q}`, name, kind, "https://"+host+".example.org"))
	}
	c := withoutWazuh(t, map[string]string{"CONNECTIONS": "[" + strings.Join(list, ",") + "]"}).cfg
	quiet := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(quiet) })
	// SQLite has one user only, so the replicas share it.
	out := []*Server{onFile(t, c, ":memory:", "x")}
	for range replicas - 1 {
		s, err := prepare(c)
		ok(t, err)
		s.db, s.auth = out[0].db, out[0].auth
		t.Cleanup(func() { s.stop(); s.jobs.Wait() })
		out = append(out, s)
	}
	for _, s := range out {
		s.feeds.Exploited["CVE-0000-0001"] = app.Exploit{} // without a list, every finding counts as exploited
		ok(t, s.startReports(t.Context()))
		ok(t, s.loadConnections(t.Context()))
	}
	return out, of
}

// fetchNow does one round of a connection, whether it is due or not.
func fetchNow(t *testing.T, s *Server, name string) *fetched {
	t.Helper()
	l := s.link(name)
	before, err := s.stateOf(t.Context(), l)
	ok(t, err)
	claim, free := s.claim(l.ctx, l.Kind.Scanner)
	if claim == nil {
		t.Fatal("somebody else works on it")
	}
	defer free()
	s.fetch(l.ctx, l.Kind.Scanner, l, before, claim)
	return l.last.Load()
}

func imageReport(name, digest string, at time.Time, cves ...string) parser.Report {
	r := parser.Report{Scanner: "trivy", Asset: parser.Asset{Kind: "image", Name: name, ID: digest, OS: "Debian 12"}, Scanned: at, Packages: &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}}
	for _, cve := range cves {
		f := finding(cve, "High", "1", "2")
		f.Package = "program of " + cve // the list shows when it is gone
		r.Findings = append(r.Findings, f)
		r.Packages.Put("deb", f.Package, f.Installed)
	}
	return r
}

func hostReport(address string, at time.Time, cves ...string) parser.Report {
	r := parser.Report{Scanner: "greenbone", Asset: parser.Asset{Kind: "host", Name: "h" + address, Address: address, ID: "id-" + address}, Scanned: at, Method: "a task", Look: parser.Look{Host: "answered", Finished: "yes", Feed: "1"}}
	for _, cve := range cves {
		f := finding(cve, "High", "1", "2")
		f.Package = "program of " + cve // so that each can be updated alone
		r.Findings = append(r.Findings, f)
	}
	return r
}

func (s *Server) asset(name string) *assets.Asset {
	for _, a := range s.reports.Load().All() {
		if a.Name == name {
			return a
		}
	}
	return nil
}

// openOn is what is open on an asset, sorted.
func (s *Server) openOn(name string) []string {
	out := []string{}
	a, inv := s.asset(name), s.fresh().Inv
	if a == nil {
		return out
	}
	n := inv.Host(a.Host)
	for i := range inv.CVEs {
		if n >= 0 && inv.Finding(i, n) >= 0 {
			out = append(out, inv.CVEs[i].ID)
		}
	}
	slices.Sort(out)
	return out
}

func (s *Server) fixes(t *testing.T, cve string) (n int) {
	rows, err := s.db.ChangesOfCVE(t.Context(), cve, 1000)
	ok(t, err)
	for _, r := range rows {
		if r.Kind == "fixed" {
			n++
		}
	}
	return n
}

func TestConnection(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East", "West")
	s, east, west := on[0], of["East"], of["West"]
	at := time.Now().Add(-time.Hour)
	east.units["web"] = &toyUnit{1, "shop/ReplicaSet/web-1/c", "shop/ReplicaSet/web/c", []parser.Report{imageReport("web:1", "d1", at, "CVE-1", "CVE-2")}}
	west.units["web"] = &toyUnit{1, "west/ReplicaSet/web-1/c", "west/ReplicaSet/web/c", []parser.Report{imageReport("web:1", "d2", at, "CVE-2", "CVE-3")}}
	fetchNow(t, s, "East")
	equal(t, "one cluster", s.openOn("web:1"), "[CVE-1 CVE-2]")
	fetchNow(t, s, "West")
	equal(t, "both clusters", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	equal(t, "places", s.asset("web:1").Used, "[shop/ReplicaSet/web-1/c west/ReplicaSet/web-1/c]")
	equal(t, "nothing fixed", s.fixes(t, "CVE-1")+s.fixes(t, "CVE-3"), 0)

	// Without news, nothing is read again.
	gets := east.gets
	fetchNow(t, s, "East")
	equal(t, "reads", east.gets, gets)

	// A connection that fails, or is suddenly empty, changes nothing and says why.
	west.broken = &connect.Problem{Text: "The token was refused (401).", Do: "Make another one.", Wait: true}
	f := fetchNow(t, s, "West")
	equal(t, "problem", []any{f.Problem, f.Do, f.Failures, f.Next.Sub(f.Ended)}, "[The token was refused (401). Make another one. 1 1h0m0s]")
	west.broken, west.empty = errors.New("strange"), true
	f = fetchNow(t, s, "West")
	equal(t, "backoff", []any{f.Failures, f.Next.Sub(f.Ended)}, "[2 4m0s]")
	west.broken = nil
	if f = fetchNow(t, s, "West"); !strings.Contains(f.Problem, "suddenly empty") {
		t.Error(f.Problem)
	}
	equal(t, "still there", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	west.empty = false
	equal(t, "good again", fetchNow(t, s, "West").Problem, "")

	// A new version of the image takes the place of the old one, which leaves without a fix.
	east.units["web2"] = &toyUnit{1, "shop/ReplicaSet/web-2/c", "shop/ReplicaSet/web/c", []parser.Report{imageReport("web:2", "d3", time.Now(), "CVE-2")}}
	delete(east.units, "web")
	fetchNow(t, s, "East")
	equal(t, "the new one", s.openOn("web:2"), "[CVE-2]")
	equal(t, "the old one runs in one place", s.asset("web:1").Used, "[west/ReplicaSet/web-1/c]")
	equal(t, "and has only its build", s.openOn("web:1"), "[CVE-2 CVE-3]")

	// One that is being scanned again has no report for a while. It stays, whatever its version says.
	west.later, west.units["web"].version, gets = "web", 7, west.gets
	equal(t, "later", fetchNow(t, s, "West").Problem, "")
	equal(t, "what is known stays", []any{s.openOn("web:1"), west.gets == gets}, "[[CVE-2 CVE-3] true]")
	west.later = ""
	fetchNow(t, s, "West")
	equal(t, "then it is read", west.gets > gets, true)

	// One report that the source cannot give does not keep the others away, and closes nothing. Three do.
	refused := func() error {
		return &connect.Problem{Text: "It has a problem of its own (500).", Err: &connect.StatusError{Status: 500}}
	}
	for _, name := range []string{"a", "b", "c", "d"} {
		west.units[name] = &toyUnit{1, "west/Pod/" + name + "/c", "", []parser.Report{imageReport("one:"+name, "d", time.Now(), "CVE-7")}}
	}
	west.units["web"].version++
	west.units["web"].list = []parser.Report{imageReport("web:1", "d5", time.Now(), "CVE-3")} // a new build
	west.refuses = map[string]error{"b": refused(), "web": refused(), "d": connect.ErrLater}
	f = fetchNow(t, s, "West")
	equal(t, "two refused", []any{f.Problem, f.Result.BadCount, s.openOn("one:a"), s.openOn("one:c"), s.openOn("web:1")}, "[ 2 [CVE-7] [CVE-7] [CVE-2 CVE-3]]")
	west.refuses = map[string]error{}
	for name, u := range west.units {
		u.version++
		west.refuses[name] = refused()
	}
	if f = fetchNow(t, s, "West"); !strings.Contains(f.Problem, "(500)") {
		t.Errorf("%+v", f)
	}
	west.refuses = nil
	for _, name := range []string{"a", "b", "c", "d"} {
		delete(west.units, name)
	}
	fetchNow(t, s, "West")
	equal(t, "all well again", s.openOn("web:1"), "[CVE-3]")
	equal(t, "nothing partial", s.asset("web:1").Partial, "")

	// The pages.
	me := &person{t: t}
	list := me.v1(s, "GET /connections", nil, 200)["items"].([]any)
	row := list[0].(map[string]any)
	equal(t, "row", []any{row["name"], row["title"], row["scanner"], row["state"], row["reports"], row["assets"]}, "[East Toy images Trivy ok 1 1]")
	equal(t, "check", me.use(s, "check", "East", object{}, 200)["text"], "Works.")
	east.broken = &connect.Problem{Text: "No.", Do: "Do this."}
	equal(t, "check", me.use(s, "check", "East", object{}, 200)["do"], "Do this.")
	me.use(s, "check", "Other", object{}, 404)
	me.use(s, "fetch", "East", object{}, 409) // just now
	var text strings.Builder
	s.writeMetrics(&text)
	if !strings.Contains(text.String(), `flawforge_connection_up{connection="West",kind="toy-images"} 1`) {
		t.Error(text.String())
	}
}

// What a connection reads belongs to it also when the last report about it was handed in, by any version.
func TestFindingsOfAConnectionAfterAHandIn(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s := on[0]
	of["East"].units["web"] = &toyUnit{1, "p", "", []parser.Report{imageReport("web:1", "d1", time.Now().Add(-time.Hour), "CVE-1", "CVE-2")}}
	fetchNow(t, s, "East")
	findings := func(what, want string) {
		t.Helper()
		row := (&person{t: t}).v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
		equal(t, what, []any{row["assets"], row["findings"]}, want)
	}
	findings("fetched", "[1 2]")
	r := imageReport("web:1", "d1", time.Now(), "CVE-1", "CVE-2", "CVE-3")
	_, err := s.takeReports(t.Context(), []parser.Report{r}, handedBy{who: "Ana"})
	ok(t, err)
	equal(t, "handed in", s.asset("web:1").From == nil, true)
	findings("after somebody handed one in", "[1 3]")
	// An earlier version does not note who reads it. The next round does.
	ok(t, s.changeReports(t.Context(), handedBy{who: "x"}, func(c *assets.Change, _ *assets.Handed) error {
		c.ReadBy(c.Get(s.asset("web:1").ID), nil)
		return nil
	}))
	findings("by an earlier version", "[1 0]")
	gets := of["East"].gets
	fetchNow(t, s, "East")
	findings("after Fetch now", "[1 3]")
	equal(t, "nothing was read again", of["East"].gets, gets)
	equal(t, "and nothing is closed", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
}

// The end of a round that could not be saved does not look like a round that still runs.
func TestTheEndOfARoundThatWasNotSaved(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East")
	s := on[0]
	of["East"].broken = errors.New("strange")
	done := *fetchNow(t, s, "East")
	started := done
	started.Ended, started.Problem = time.Time{}, ""
	ok(t, s.db.SaveBlob(t.Context(), linkBlob("East"), &started))
	row := (&person{t: t}).v1(s, "GET /connections", nil, 200)["items"].([]any)[0].(map[string]any)
	equal(t, "row", []any{row["running"], row["state"]}, "[false problem]")
	var saved fetched
	_, err := s.db.LoadBlob(t.Context(), linkBlob("East"), &saved)
	ok(t, err)
	equal(t, "for the others", saved.Ended.Equal(done.Ended), true)
}

// The loop: due rounds, Sync, one replica at a time, and one that stops in the middle.
func TestConnectionLoop(t *testing.T) {
	on, of := withToys(t, "toy-images", 2, "East")
	east := of["East"]
	east.units["web"] = &toyUnit{1, "p", "", []parser.Report{imageReport("web:1", "d1", time.Now(), "CVE-1")}}
	for _, s := range on {
		s.poll = 20 * time.Millisecond
		s.background(s.fetchLoop)
	}
	count := func() int { east.mu.Lock(); defer east.mu.Unlock(); return east.lists }
	eventually(t, "the first fetch", func() bool { return on[0].reports.Load().Hits()+on[1].reports.Load().Hits() > 0 })
	time.Sleep(200 * time.Millisecond)
	equal(t, "lists", count(), 1)
	me := &person{t: t}
	equal(t, "sync says", me.v1(on[0], "GET /sync", nil, 200)["fetches"], true)
	me.use(on[0], "fetch", "East", object{}, 409)

	// Its time is over, and it is asked for on both.
	hold := make(chan struct{})
	east.mu.Lock()
	east.hold = hold
	east.mu.Unlock()
	l := on[0].link("East")
	f, err := on[0].stateOf(t.Context(), l)
	ok(t, err)
	later := *f
	later.Ended = later.Ended.Add(-2 * time.Minute)
	ok(t, on[0].db.SaveBlob(t.Context(), linkBlob("East"), later))
	for _, s := range on {
		l := s.link("East")
		l.last.Store(&later)
		equal(t, "started", me.v1(s, "POST /sync", nil, 202)["started"], true)
		eventually(t, "the first works", func() bool { return count() == 2 })
	}
	time.Sleep(200 * time.Millisecond)
	equal(t, "only one", count(), 2)
	equal(t, "reading", me.v1(on[0], "GET /sync", nil, 200)["reading"], true)
	on[0].stop()
	on[0].jobs.Wait()
	close(hold)
	east.mu.Lock()
	east.hold = nil
	east.mu.Unlock()
	eventually(t, "the other goes on", func() bool { return count() >= 3 })
}

func union(units map[string]*toyUnit, more map[string]*toyUnit, name string) (open, places []string) {
	newest := map[string]parser.Report{} // of each cluster and build
	for n, all := range []map[string]*toyUnit{units, more} {
		for _, u := range all {
			for _, r := range u.list {
				if r.Asset.Name != name {
					continue
				}
				if !slices.Contains(places, u.place) {
					places = append(places, u.place)
				}
				build := fmt.Sprint(n, r.Asset.ID)
				if old, ok := newest[build]; !ok || r.Scanned.After(old.Scanned) {
					newest[build] = r
				}
			}
		}
	}
	found := map[string]bool{}
	for _, r := range newest {
		for _, f := range r.Findings {
			found[f.CVE] = true
		}
	}
	open = slices.AppendSeq([]string{}, maps.Keys(found))
	slices.Sort(open)
	slices.Sort(places)
	return open, places
}

// Random lives of two clusters with two replicas, next to the obvious rule: an image has what the latest report of each
// of its builds in each cluster has. On the way the source fails in the middle, forgets reports for some hours, the stored
// book gets lost, and people remove images and hand reports in.
func TestRandomClusters(t *testing.T) {
	for seed := range uint64(*mixes) {
		for _, single := range []bool{false, true} {
			synctest.Test(t, func(t *testing.T) { randomClusters(t, uint64(*firstSeed)+seed, uint64(*order), single) })
		}
	}
	// The round breaks off after it handed over an image that has rightly lost a CVE.
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 85, 2, false) })
	// A round that breaks off has read a report without a CVE, which counts as fixed in the next round of the other cluster.
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 118, 7, false) })
	// The book is lost while the last report was handed in, and only one of two clusters was read again.
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 246, 0, false) })
	// The same after somebody has removed the image; and a report that is newer than its list, but not the newest.
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 481, 1, false) })
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 1078, 1, false) })
	// A replica that waits after an error; and a new workload that could not be read yet.
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 757, 3, false) })
	synctest.Test(t, func(t *testing.T) { randomClusters(t, 1320, 2, false) })
}

var order = flag.Int("order", 0, "the order of what has none in TestRandomClusters")

// The same seed and order do the same again. With single, reports fail one by one, and otherwise the connection breaks off.
func randomClusters(t *testing.T, seed, order uint64, single bool) {
	r := rand.New(rand.NewPCG(seed, 5))
	on, of := withToys(t, "toy-images", 2, "East", "West")
	clusters := []string{"East", "West"}
	mix := rand.New(rand.NewPCG(seed, order))
	for _, c := range clusters {
		of[c].order = mix
	}
	var story strings.Builder
	tell := func(format string, args ...any) {
		fmt.Fprintf(&story, "%s "+format+"\n", append([]any{time.Now().Format("02 15:04")}, args...)...)
	}
	die := func(format string, args ...any) {
		t.Helper()
		t.Fatalf("seed %d: "+format+"\n%s", append(append([]any{seed}, args...), story.String())...)
	}
	images := []string{"a:1", "a:2", "b:1"}
	// A build has the packages of its flaws at any time. It has the others too, but repaired.
	holds := func(digest, cve string) bool {
		h := fnv.New32a()
		fmt.Fprint(h, seed, digest, cve)
		return h.Sum32()%2 == 0
	}
	scans, first := 0, map[string]string{} // the first day of a CVE on an image
	scan := func(image, digest string) []parser.Report {
		scans++ // no two at the same time
		var cves []string
		list := &parser.Packages{Worth: parser.Complete, Kinds: []string{"deb"}}
		for i := range 6 {
			cve, version := fmt.Sprint("CVE-2026-", i), "2"
			if holds(digest, cve) {
				// The scanner learns of more, and takes some back.
				if version = "1"; r.IntN(3) > 0 {
					cves = append(cves, cve)
				}
			}
			list.Put("deb", "program of "+cve, version)
		}
		at := time.Now().Add(-time.Minute + time.Duration(scans%1000)*time.Millisecond)
		for _, cve := range cves {
			if day := at.UTC().Format(time.DateOnly); first[image+cve] == "" || day < first[image+cve] {
				first[image+cve] = day
			}
		}
		one := imageReport(image, digest, at, cves...)
		one.Packages = list
		return []parser.Report{one}
	}
	hidden := map[string]map[string]*toyUnit{"East": {}, "West": {}} // reports that expired; the image still runs
	version := 0
	seen := map[string]bool{}                 // clusters whose last round was good since the last change
	known := map[string]map[string]*toyUnit{} // what the last good round could see
	sync2 := func() {
		for _, s := range on {
			ok(t, s.syncReports(t.Context()))
		}
	}
	fixesOf := func(cve string) int { return on[0].fixes(t, cve) }
	// What a script has handed in stays while no cluster runs that build, see assets.Earlier.
	type handIn struct {
		build, day string
		cves       map[string]bool // that were known until the end of that day
	}
	handed := map[string]*handIn{}
	learn := func() {
		for image, h := range handed {
			if time.Now().UTC().Format(time.DateOnly) == h.day {
				for _, cve := range on[0].openOn(image) {
					h.cves[cve] = true
				}
			}
		}
	}
	runs := func(image, build string) bool {
		for _, c := range clusters {
			for _, u := range of[c].units {
				if a := u.list[0].Asset; a.Name == image && a.ID == build {
					return true
				}
			}
		}
		return false
	}
	// flawed tells whether one of the builds that run under these names has a flaw, whatever its reports say.
	flawed := func(cve string, east, west map[string]*toyUnit, names ...string) bool {
		for _, units := range []map[string]*toyUnit{east, west} {
			for _, u := range units {
				if a := u.list[0].Asset; slices.Contains(names, a.Name) && holds(a.ID, cve) {
					return true
				}
			}
		}
		return false
	}
	// A replica does not ask a cluster again right after it failed there, so an image that needs it stays as it is.
	failed, stays := [2]map[string]bool{{}, {}}, map[string]bool{}
	round := func(c string, good bool) {
		n := r.IntN(2)
		s := on[n]
		ok(t, s.syncReports(t.Context()))
		before := map[string][]string{}
		for _, image := range images {
			before[image] = s.openOn(image)
		}
		fixed := map[string]int{}
		for i := range 6 {
			fixed[fmt.Sprint("CVE-2026-", i)] = fixesOf(fmt.Sprint("CVE-2026-", i))
		}
		f := fetchNow(t, s, c)
		tell("round of %s: %q, %+v", c, f.Problem, f.Result)
		// A report that could not be read is named, and everything else goes on.
		part := f.Result.BadCount > 0
		failed[n][c] = f.Problem != "" || part
		stays[c] = failed[n]["East"] || failed[n]["West"]
		if good && (f.Problem != "" || part) && !strings.Contains(f.Problem, "empty") {
			die("%s", f.Problem)
		}
		sync2()
		learn()
		if seen[c] = f.Problem == "" && !part; seen[c] {
			known[c] = map[string]*toyUnit{}
			for key, u := range of[c].units {
				copied := *u
				known[c][key] = &copied
			}
		}
		// Nothing counts as fixed that a report about the same image still has.
		book := connect.Book{}
		_, err := s.db.LoadBlob(t.Context(), bookBlob("trivy"), &book)
		ok(t, err)
		current := map[string]map[string]*toyUnit{}
		for _, c := range clusters {
			current[c] = maps.Clone(of[c].units)
			maps.DeleteFunc(current[c], func(key string, _ *toyUnit) bool {
				// Nobody can know what a new workload has before its first report was read.
				return known[c][key] == nil && book.Units[s.link(c).ID+"/"+key] == nil
			})
		}
		for cve, n := range fixed {
			if fixesOf(cve) == n {
				continue
			}
			// The truth, and not what a report says: no build that the app can know of has the flaw any more. It knows
			// what runs now, or what ran at the last good round when this one broke off.
			gone := false
			views := []map[string]map[string]*toyUnit{current, {c: current[c], clusters[1-slices.Index(clusters, c)]: known[clusters[1-slices.Index(clusters, c)]]}}
			if f.Problem != "" || part {
				views = append(views, known)
			}
			for _, names := range [][]string{images[:2], images[2:]} {
				had := slices.ContainsFunc(names, func(image string) bool { return slices.Contains(before[image], cve) })
				for _, v := range views {
					gone = gone || had && !flawed(cve, v["East"], v["West"], names...)
				}
			}
			if !gone || of[c].broken != nil {
				die("%s counts as fixed", cve)
			}
		}
		if of[c].broken != nil {
			for _, image := range images {
				if len(s.openOn(image)) < len(before[image]) {
					die("a failed round took findings of %s", image)
				}
			}
		}
	}
	for range 60 {
		c := clusters[r.IntN(2)]
		y := of[c]
		image := images[r.IntN(len(images))]
		time.Sleep(time.Duration(1+r.IntN(300)) * time.Minute)
		version++
		clear(seen)
		switch x := r.IntN(16); {
		case x < 4: // a workload starts, or gets another image
			n := r.IntN(4)
			spot := fmt.Sprint("ns/ReplicaSet/w", n, "/c")
			for key, u := range y.units {
				if u.spot == spot {
					delete(y.units, key)
				}
			}
			digest := fmt.Sprint("d", image[0], r.IntN(2))
			y.units[fmt.Sprint("w", n, "-", version)] = &toyUnit{version, fmt.Sprint(c, "/ReplicaSet/w", n, "-", version, "/c"), spot, scan(image, digest)}
			tell("%s: w%d runs %s %s", c, n, image, digest)
		case x < 7: // a new scan
			for _, key := range slices.Sorted(maps.Keys(y.units)) {
				if u := y.units[key]; r.IntN(2) == 0 {
					u.version, u.list = version, scan(u.list[0].Asset.Name, u.list[0].Asset.ID)
					tell("%s: %s scanned again: %d", c, key, len(u.list[0].Findings))
				}
			}
		case x < 8: // a workload goes
			for _, key := range slices.Sorted(maps.Keys(y.units)) {
				if len(y.units) > 1 && r.IntN(3) == 0 {
					delete(y.units, key)
					tell("%s: %s goes", c, key)
				}
			}
		case x < 9: // reports expire for some hours
			for _, key := range slices.Sorted(maps.Keys(y.units)) {
				if len(y.units) > 1 && r.IntN(3) == 0 {
					hidden[c][key] = y.units[key]
					delete(y.units, key)
					tell("%s: %s expires", c, key)
				}
			}
		case x < 10:
			tell("the book is lost")
			ok(t, on[0].db.SaveBlob(t.Context(), bookBlob("trivy"), connect.Book{}))
		case x < 11:
			if a := on[0].asset(image); a != nil {
				(&person{t: t}).v1(on[0], "DELETE /assets/"+segment(a.ID), nil, 204)
				tell("somebody removes %s", image)
				sync2()
			}
		case x < 12:
			if r.IntN(3) == 0 {
				build := fmt.Sprint("d", image[0], r.IntN(3)) // no cluster runs the last one
				_, err := on[0].takeReports(t.Context(), scan(image, build), handedBy{who: "script"})
				ok(t, err)
				tell("a script hands in %s %s", image, build)
				sync2()
				handed[image] = &handIn{build, time.Now().UTC().Format(time.DateOnly), map[string]bool{}}
				learn()
			}
		case x < 14:
			y.broken = errors.New("no network")
			round(c, false)
			y.broken = nil
		default:
			y.getFail, y.getsOK = &net.OpError{Op: "dial", Err: errors.New("broke off")}, r.IntN(3)
			if single {
				y.getFail = errors.New("this one does not come")
			}
			round(c, false)
			y.getFail = nil
		}
		for _, i := range mix.Perm(len(clusters)) {
			c := clusters[i]
			all := hidden[c]
			if r.IntN(3) == 0 {
				for _, key := range slices.Sorted(maps.Keys(all)) {
					u := all[key]
					if !slices.ContainsFunc(slices.Collect(maps.Values(of[c].units)), func(o *toyUnit) bool { return o.spot == u.spot }) {
						version++
						u.version, u.list = version, scan(u.list[0].Asset.Name, u.list[0].Asset.ID)
						of[c].units[key] = u
						delete(seen, c) // a round of this step can have been before
						tell("%s: %s is back", c, key)
					}
				}
				clear(all)
			}
		}
		for _, c := range clusters {
			if r.IntN(3) > 0 {
				round(c, true)
			}
		}
		if len(seen) < 2 || !seen["East"] || !seen["West"] {
			continue
		}
		for _, image := range images {
			open, places := union(of["East"].units, of["West"].units, image)
			a := on[1].asset(image)
			if a == nil {
				if len(places) > 0 {
					die("%s is missing", image)
				}
				continue
			}
			if a.From == nil || len(places) == 0 {
				continue // handed in, or it does not run any more
			}
			got := on[1].openOn(image)
			for _, cve := range open {
				if !slices.Contains(got, cve) {
					die("%s has %v, but %v is known", image, got, open)
				}
			}
			for _, place := range places {
				if !slices.Contains(a.Used, place) {
					die("%s runs in %v, but %v is known", image, places, a.Used)
				}
			}
			for _, cve := range got { // more only when it was not repaired
				if a.Partial == "" && a.Earlier == nil && !stays["East"] && !stays["West"] && !slices.Contains(open, cve) && !flawed(cve, of["East"].units, of["West"].units, image) {
					die("%s has %v, but no build has %s any more", image, got, cve)
				}
			}
			if !a.Stopped.IsZero() {
				die("%s runs but counts as stopped", image)
			}
		}
	}
	// In the end everything is scanned again, and what went has left.
	again := func(rounds int) {
		for range rounds {
			time.Sleep(25 * time.Hour)
			for _, c := range clusters {
				for _, key := range slices.Sorted(maps.Keys(of[c].units)) {
					version++
					u := of[c].units[key]
					u.version, u.list = version, scan(u.list[0].Asset.Name, u.list[0].Asset.ID)
				}
				round(c, true)
			}
		}
	}
	again(5)
	if !seen["East"] || !seen["West"] {
		return // one of them is empty, which is never believed
	}
	waits := false
	for _, image := range images {
		a, h := on[0].asset(image), handed[image]
		if a == nil || a.From == nil || a.Earlier == nil {
			continue
		}
		waits = true
		if h == nil || h.build != a.Earlier.Build || runs(image, h.build) {
			die("%s waits for another build: %+v", image, a.Earlier)
		}
		open, _ := union(of["East"].units, of["West"].units, image)
		for _, cve := range on[0].openOn(image) {
			if !slices.Contains(open, cve) && !flawed(cve, of["East"].units, of["West"].units, image) && !h.cves[cve] && (first[image+cve] == "" || first[image+cve] > a.Earlier.Scanned.Format(time.DateOnly)) {
				die("%s has %s, which nobody knew: %+v, %+v, now %v", image, cve, a.Earlier, h, open)
			}
		}
	}
	if waits { // but not forever
		time.Sleep(31 * 24 * time.Hour)
		again(1)
	}
	for _, image := range images {
		open, places := union(of["East"].units, of["West"].units, image)
		a := on[0].asset(image)
		if a == nil && len(places) == 0 || a != nil && a.From == nil && len(places) == 0 {
			continue
		}
		got := on[0].openOn(image)
		less := slices.ContainsFunc(open, func(cve string) bool { return !slices.Contains(got, cve) })
		more := slices.ContainsFunc(got, func(cve string) bool { return !flawed(cve, of["East"].units, of["West"].units, image) })
		if a == nil || less || more || !slices.Equal(a.Used, places) {
			die("in the end %s is %+v with %v instead of %v in %v", image, a, on[0].openOn(image), open, places)
		}
	}
}

// Random scans of hosts that several tasks cover.
func TestRandomTasks(t *testing.T) {
	for seed := range uint64(*mixes) {
		synctest.Test(t, func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 6))
			on, of := withToys(t, "toy-hosts", 2, "Office")
			y := of["Office"]
			var story strings.Builder
			last := map[string]map[string]bool{} // the tasks that have found it and did not look again, by host and CVE
			for step := range 40 {
				time.Sleep(time.Duration(1+r.IntN(100)) * time.Hour)
				key := fmt.Sprint("task", r.IntN(3))
				if r.IntN(12) == 0 && len(y.units) > 1 {
					delete(y.units, key)
					fmt.Fprintf(&story, "%s is deleted\n", key)
				} else {
					u := &toyUnit{version: step}
					for h := range 4 {
						if r.IntN(3) > 0 {
							var cves []string
							for i := range 5 {
								if r.IntN(2) == 0 {
									cves = append(cves, fmt.Sprint("CVE-2026-", i))
								}
							}
							for i := range 5 {
								cve := fmt.Sprint("CVE-2026-", i)
								of := fmt.Sprint("h10.0.0.", h, cve)
								if last[of] == nil {
									last[of] = map[string]bool{}
								}
								last[of][key] = slices.Contains(cves, cve)
							}
							u.list = append(u.list, hostReport(fmt.Sprint("10.0.0.", h), time.Now(), cves...))
							fmt.Fprintf(&story, "%s %s finds %v on %d\n", time.Now().Format("01-02 15:04"), key, cves, h)
						}
					}
					y.units[key] = u
				}
				if r.IntN(4) == 0 {
					continue
				}
				s := on[r.IntN(2)]
				if r.IntN(5) == 0 {
					y.getFail, y.getsOK = errors.New("broke off"), r.IntN(3)
					fetchNow(t, s, "Office")
					y.getFail = nil
				}
				if f := fetchNow(t, s, "Office"); f.Problem != "" {
					t.Fatal(seed, f.Problem)
				}
				for h := range 4 {
					name := fmt.Sprint("10.0.0.", h)
					found, newest := map[string]bool{}, time.Time{}
					for _, u := range y.units {
						for _, x := range u.list {
							if x.Asset.Address == name && x.Scanned.After(newest) {
								newest = x.Scanned
							}
						}
					}
					if newest.IsZero() {
						continue
					}
					for _, u := range y.units {
						for _, x := range u.list {
							if x.Asset.Address == name && newest.Sub(x.Scanned) <= 30*24*time.Hour {
								for _, f := range x.Findings {
									found[f.CVE] = true
								}
							}
						}
					}
					a, want, got := s.asset("h"+name), slices.Sorted(maps.Keys(found)), s.openOn("h"+name)
					for _, cve := range want {
						if !slices.Contains(got, cve) {
							t.Fatalf("seed %d: %s has %v instead of %v\n%s", seed, name, got, want, story.String())
						}
					}
					for _, cve := range got { // more only when the task that found it has not looked again
						if a.Partial == "" && !slices.Contains(want, cve) && !slices.Contains(slices.Collect(maps.Values(last["h"+name+cve])), true) {
							t.Fatalf("seed %d: %s has %v instead of %v\n%s", seed, name, got, want, story.String())
						}
					}
				}
			}
		})
	}
}

// Two replicas on PostgreSQL ask the same source: each report is read once, and both show it.
func TestTwoReplicasFetch(t *testing.T) {
	address := schema(t)
	east := &toy{units: map[string]*toyUnit{}}
	for i := range 20 {
		east.units[fmt.Sprint(i)] = &toyUnit{1, fmt.Sprint("ns/Pod/p", i, "/c"), "", []parser.Report{imageReport(fmt.Sprint("i:", i), "d", time.Now(), "CVE-1", fmt.Sprint("CVE-2026-", i))}}
	}
	toys.Store("pg", east)
	env := map[string]string{"MODE": "live", "PUBLIC_ORIGIN": publicOrigin, "DATABASE_URL": address, "AUTH": "local", "FEEDS": "off", "ADMIN_USERNAME": "admin", "ADMIN_PASSWORD": "the first password",
		"CONNECTIONS": `[{"name":"East","kind":"toy-images","address":"https://pg.example.org"}]`}
	c := withoutWazuh(t, env).cfg
	a, b := start(t, c), start(t, c)
	defer b.Close()
	for _, s := range []*Server{a, b} {
		eventually(t, "both have it", func() bool { return s.reports.Load().Hits() == 40 && s.fresh().Inv.Count() == 40 })
	}
	east.mu.Lock()
	equal(t, "lists and reads", []int{east.lists, east.gets}, "[1 20]")
	hold := make(chan struct{})
	east.hold = hold
	east.mu.Unlock()
	// The one that works stops; the other one does it at once.
	l := a.link("East")
	f, err := a.stateOf(t.Context(), l)
	ok(t, err)
	f.Next = time.Time{}
	ok(t, a.db.SaveBlob(t.Context(), linkBlob("East"), f))
	for _, s := range []*Server{a, b} {
		l := s.link("East")
		s.press(l)
	}
	eventually(t, "it runs", func() bool { east.mu.Lock(); defer east.mu.Unlock(); return east.lists == 2 })
	began := time.Now()
	a.Close()
	if took := time.Since(began); took > testrace.Time(5*time.Second) {
		t.Error("stopping took", took)
	}
	east.mu.Lock()
	east.hold = nil
	east.mu.Unlock()
	close(hold)
	eventually(t, "the other did it", func() bool {
		l := b.link("East")
		f, err := b.stateOf(t.Context(), l)
		return err == nil && f.Good.After(began)
	})
}

// A connection that waits after an error, such as a refused password, is left alone until then, also by the others that
// know the same image: many refused passwords lock an account.
func TestAWaitingConnectionIsNotAskedForOthers(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East", "West")
	s, east, west := on[0], of["East"], of["West"]
	at := time.Now().Add(-time.Hour)
	east.units["web"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("web:1", "d1", at, "CVE-1")}}
	west.units["web"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("web:1", "d2", at, "CVE-2")}}
	fetchNow(t, s, "East")
	fetchNow(t, s, "West")
	refused := &connect.Problem{Text: "The token was refused (401).", Wait: true}
	west.broken, west.getFail, west.getsOK = refused, refused, 0
	fetchNow(t, s, "West")
	before := west.gets
	for version := range 3 {
		east.units["web"].version = version + 2
		east.units["web"].list = []parser.Report{imageReport("web:1", "d1", at.Add(time.Duration(version+1)*time.Minute), "CVE-1", "CVE-3")}
		fetchNow(t, s, "East")
	}
	equal(t, "questions to the one that waits", west.gets-before, 0)
	equal(t, "nothing is closed", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	west.broken, west.getFail = nil, nil
	fetchNow(t, s, "West")
	fetchNow(t, s, "East")
	equal(t, "asked again", west.gets > before, true)
	equal(t, "good again", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
}

// Two clusters can say that they run the same build. One of them must not be able to take the findings of the other away.
func TestTwoSourcesOfOneBuild(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East", "West")
	s, east, west := on[0], of["East"], of["West"]
	at := time.Now().Add(-time.Hour)
	east.units["web"] = &toyUnit{1, "a", "a", []parser.Report{imageReport("web:1", "same", at, "CVE-1", "CVE-2")}}
	west.units["web"] = &toyUnit{1, "b", "b", []parser.Report{imageReport("web:1", "same", at.Add(time.Minute), "CVE-3")}}
	fetchNow(t, s, "East")
	fetchNow(t, s, "West")
	equal(t, "both count", s.openOn("web:1"), "[CVE-1 CVE-2 CVE-3]")
	equal(t, "nothing fixed", s.fixes(t, "CVE-1")+s.fixes(t, "CVE-2"), 0)
	// Within one source, the latest report of a build counts. What it does not have stays: a build does not change.
	east.units["web2"] = &toyUnit{1, "c", "c", []parser.Report{imageReport("web:1", "same", at.Add(2*time.Minute), "CVE-1")}}
	fetchNow(t, s, "East")
	equal(t, "the latest of each", []any{s.openOn("web:1"), s.asset("web:1").Kept}, "[[CVE-1 CVE-2 CVE-3] 1]")
}

// What a connection does not read any more because of its settings was not fixed. What is fixed after that is.
func TestSettingsThatReadLess(t *testing.T) {
	for _, kind := range []string{"toy-hosts", "toy-images"} {
		t.Run(kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				on, of := withToys(t, kind, 1, "Office")
				s, y, me := on[0], of["Office"], &person{t: t}
				name := map[string]string{"toy-hosts": "h10.0.0.1", "toy-images": "web:1"}[kind]
				scan := func(unit string, cves ...string) {
					u := &toyUnit{version: int(time.Now().Unix()), list: []parser.Report{hostReport("10.0.0.1", time.Now(), cves...)}}
					if kind == "toy-images" {
						u.list = []parser.Report{imageReport("web:1", fmt.Sprint("build ", time.Now().Unix(), " of ", unit), time.Now(), cves...)}
					}
					y.units[unit] = u
				}
				set := func(id string, value any) {
					t.Helper()
					me.use(s, "change", "Office", object{"mark": markOf(me, s, "Office"), "values": object{id: value}}, 200)
				}
				is := func(what string, open string, fixes int) {
					t.Helper()
					time.Sleep(time.Hour)
					if f := fetchNow(t, s, "Office"); f.Problem != "" {
						t.Fatal(what, f.Problem)
					}
					n := 0
					for i := range 10 {
						n += s.fixes(t, fmt.Sprint("CVE-", i))
					}
					equal(t, what, []any{s.openOn(name), n}, fmt.Sprintf("[%s %d]", open, fixes))
				}
				scan("a", "CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-9")
				is("the first read", "[CVE-1 CVE-2 CVE-3 CVE-4 CVE-9]", 0)

				set("certain", true)
				y.getFail = errors.New("broke off")
				time.Sleep(time.Hour)
				fetchNow(t, s, "Office")
				equal(t, "it breaks off", s.openOn(name), "[CVE-1 CVE-2 CVE-3 CVE-4 CVE-9]")
				y.getFail = nil
				is("without the uncertain ones", "[CVE-1 CVE-2 CVE-3 CVE-4]", 0)
				scan("a", "CVE-1", "CVE-2", "CVE-3", "CVE-9")
				is("the next one is a fix", "[CVE-1 CVE-2 CVE-3]", 1)

				set("other", true)
				is("a setting that changes nothing", "[CVE-1 CVE-2 CVE-3]", 1)
				scan("a", "CVE-1", "CVE-2", "CVE-9")
				is("a fix after it", "[CVE-1 CVE-2]", 2)

				set("certain", false)
				is("they are back", "[CVE-1 CVE-2 CVE-9]", 2)
				rows, err := s.db.ChangesOfCVE(t.Context(), "CVE-9", 10)
				ok(t, err)
				equal(t, "without a trace in the history", len(rows), 0)

				scan("b", "CVE-1", "CVE-5")
				is("a second scan", "[CVE-1 CVE-2 CVE-5 CVE-9]", 2)
				set("only", []string{"a"})
				is("is not wanted", "[CVE-1 CVE-2 CVE-5 CVE-9]", 2)
				for range 9 {
					time.Sleep(5 * 24 * time.Hour)
					scan("a", "CVE-1", "CVE-2", "CVE-9")
					fetchNow(t, s, "Office")
				}
				is("and leaves", "[CVE-1 CVE-2 CVE-9]", 2)
				scan("a", "CVE-1", "CVE-9")
				is("another fix", "[CVE-1 CVE-9]", 3)
			})
		})
	}
}

// One damaged row of the settings neither keeps the app from starting nor takes away what its connection has found.
func TestAConnectionThatCannotBeRead(t *testing.T) {
	on, of := withToys(t, "toy-images", 1, "East", "West")
	s := on[0]
	of["East"].units["a"] = &toyUnit{1, "p", "", []parser.Report{imageReport("a:1", "d", time.Now(), "CVE-1")}}
	of["West"].units["b"] = &toyUnit{1, "p", "", []parser.Report{imageReport("b:1", "d", time.Now(), "CVE-2")}}
	fetchNow(t, s, "East")
	ok(t, s.db.ChangeConnection(t.Context(), "East", "", json.RawMessage("damaged"), nil))
	ok(t, s.loadConnections(t.Context()))
	equal(t, "it asks nobody, the other one works", []any{s.link("East").runs(), s.link("West").runs()}, "[false true]")
	admin := &person{t: t}
	east := admin.v1(s, "GET /connections/East", nil, 200)
	shown := east["connection"].(map[string]any)
	equal(t, "the page says so", []any{shown["state"], shown["since"] != nil, shown["problem"] != nil, strings.Contains(shown["do"].(string), "back to the configuration")}, "[unreadable true true true]")
	equal(t, "needs attention", admin.v1(s, "GET /summary", nil, 200)["sync"].(map[string]any)["failing"].([]any)[0].(map[string]any)["name"], "East")
	fetchNow(t, s, "West")
	equal(t, "what they found", []any{s.openOn("a:1"), s.openOn("b:1"), s.asset("a:1").Stopped.IsZero()}, "[[CVE-1] [CVE-2] true]")
	// The same for one that is not in the configuration.
	s.cfg.Connections.List = s.cfg.Connections.List[1:]
	ok(t, s.db.ChangeConnection(t.Context(), "other", "", json.RawMessage("damaged"), nil))
	ok(t, s.loadConnections(t.Context()))
	of["West"].units["b"].version++
	fetchNow(t, s, "West")
	equal(t, "still there", []any{s.openOn("a:1"), s.asset("a:1").Stopped.IsZero()}, "[[CVE-1] true]")
	equal(t, "the page", len((&person{t: t}).v1(s, "GET /connections", nil, 200)["items"].([]any)), 3)
	mark := admin.v1(s, "GET /connections/other", nil, 200)["mark"]
	admin.v1(s, "PATCH /connections/other", object{"mark": mark, "values": object{"paused": true}}, 400)
	admin.v1(s, "DELETE /connections/other", object{"mark": mark, "findings": "keep"}, 204)
	equal(t, "removed", s.link("other") == nil, true)
}

// One of the configuration works again as soon as somebody goes back to it.
func TestBackFromSettingsThatCannotBeRead(t *testing.T) {
	on, _ := withToys(t, "toy-images", 1, "East")
	s, admin := on[0], &person{t: t}
	ok(t, s.db.ChangeConnection(t.Context(), "East", "", json.RawMessage("damaged"), nil))
	mark := admin.v1(s, "GET /connections/East", nil, 200)["mark"]
	equal(t, "damaged", s.link("East").runs(), false)
	admin.v1(s, "PATCH /connections/East", object{"mark": mark, "values": object{"paused": true}}, 409)
	admin.v1(s, "PATCH /connections/East", object{"mark": mark, "reset": true}, 200)
	equal(t, "again", []any{s.link("East").runs(), s.link("East").state}, "[true ]")
	// When nobody can change anything here, only the configuration counts.
	ok(t, s.db.ChangeConnection(t.Context(), "East", "", json.RawMessage("damaged"), nil))
	s.cfg.Connections.Edit = false
	ok(t, s.loadConnections(t.Context()))
	equal(t, "switched off", s.link("East").runs(), true)
}
