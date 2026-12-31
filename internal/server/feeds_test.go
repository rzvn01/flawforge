package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/auth"
	"github.com/rzvn01/flawforge/internal/feeds"
	"github.com/rzvn01/flawforge/internal/store"
)

// A server that starts while nothing can be downloaded has the list of the last download. An upload counts when it is newer.
func TestTheLastDownloadStays(t *testing.T) {
	down, list := false, `{"title":"KEV","catalogVersion":"2026.12.20","dateReleased":"2026-12-20T10:00:00Z","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-12-20","dueDate":"2027-01-10","knownRansomwareCampaignUse":"Unknown","vulnerabilityName":"A flaw"}]}`
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down || r.URL.Path != "/kev" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		io.WriteString(w, list)
	}))
	defer x.Close()
	file := filepath.Join(t.TempDir(), "db")
	start := func(on string) *Server {
		s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FEEDS": on, "KEV_URL": x.URL + "/kev", "EPSS_URL": x.URL + "/epss"}), file, "a")
		s.client = x.Client()
		if !s.loadUploads(t.Context()) {
			t.Fatal("cannot be read")
		}
		return s
	}
	s := start("on")
	equal(t, "at first", len(s.currentFeeds().Exploited), 0)
	s.refreshFeeds(t.Context())
	before := s.currentFeeds().KEV
	equal(t, "downloaded", before.Len(), 1)
	down = true
	s = start("on")
	s.refreshFeeds(t.Context())
	now := s.currentFeeds()
	if _, there := now.Exploited["CVE-2026-0001"]; !there || now.KEV.From != before.From || now.KEV.At != before.At || now.KEV.Version != before.Version {
		t.Fatalf("after a restart: %+v", now.KEV)
	}
	// The name of a mirror is for administrators.
	shown := exploitData{Source: now.Source, KEVFrom: fromFeed(now.KEV)}
	equal(t, "for an administrator", shown.KEVFrom.From == before.From && strings.Contains(shown.Source, before.From), true)
	shown.forReader(now)
	equal(t, "for a reader", shown.KEVFrom.From+", "+shown.Source, "a mirror, KEV a mirror")
	public := &feeds.Part{From: "www.cisa.gov"}
	equal(t, "a publisher", public.Origin(), "www.cisa.gov")
	if s.feedError(&call{user: &auth.User{Admin: true}}) == "" {
		t.Error("nobody says that the download fails")
	}
	equal(t, "switched off", len(start("off").currentFeeds().Exploited), 0)
	// An older upload does not take its place, a newer one does.
	for date, want := range map[string]string{"2026-12-01": before.Version, "2026-12-24": "uploaded"} {
		ok(t, s.db.SaveBlob(t.Context(), uploadedFeed+"kev", &feeds.Part{Kind: "kev", Date: date, Version: "uploaded", At: time.Now().UTC().Format(time.RFC3339), Exploited: before.Exploited}))
		equal(t, "an upload of "+date, start("on").currentFeeds().KEV.Version, want)
	}
}

// One replica downloads for all: the others take its lists and what went wrong, and a start does not ask again.
func TestReplicasShareTheDownload(t *testing.T) {
	asked, down, day := 0, false, "2026-12-20"
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kev" {
			asked++
		}
		switch {
		case down:
			w.WriteHeader(http.StatusBadGateway)
		case r.URL.Path == "/kev":
			io.WriteString(w, `{"catalogVersion":"`+day+`","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"`+day+`"}]}`)
		default:
			io.WriteString(w, "#model_version:v2026.01.01,score_date:"+day+"T00:00:00+0000\ncve,epss,percentile\n")
			for i := range 1000 {
				fmt.Fprintf(w, "CVE-2026-%04d,0.5,0.9\n", i)
			}
		}
	}))
	defer x.Close()
	file := filepath.Join(t.TempDir(), "db")
	start := func(name string) *Server {
		s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-2026-0001"}}), map[string]string{"FEEDS": "on", "KEV_URL": x.URL + "/kev", "EPSS_URL": x.URL + "/epss"}), file, name)
		s.client = x.Client()
		if !s.loadUploads(t.Context()) {
			t.Fatal("cannot be read")
		}
		return s
	}
	has := func(s *Server) string {
		f := s.currentFeeds()
		if f.KEV == nil || f.EPSS == nil {
			return "no lists"
		}
		return f.KEV.Version + ", " + f.EPSS.Date
	}
	a, b := start("a"), start("b")
	a.refreshFeeds(t.Context())
	down = true
	b.refreshFeeds(t.Context())
	equal(t, "one download for both", []any{asked, has(a), has(b)}, []any{1, "2026-12-20, 2026-12-20", "2026-12-20, 2026-12-20"})

	// The next day the other one is first. A replica that starts then takes the same lists.
	down, day = false, "2026-12-21"
	dayLater(t, a)
	b.refreshFeeds(t.Context())
	c := start("c")
	c.refreshFeeds(t.Context())
	// This one has not looked yet, and refuses an older file all the same.
	readNow(t, a, "one")
	old := `{"catalogVersion":"old","count":1,"vulnerabilities":[{"cveID":"CVE-2026-0001","dateAdded":"2026-12-20"}]}`
	if w := (&person{t: t}).send(a, http.MethodPut, "/api/v1/exploit-data", "application/octet-stream", []byte(old)); w.Code != http.StatusConflict {
		t.Errorf("an older file: %d %s", w.Code, w.Body)
	}
	a.refreshFeeds(t.Context())
	equal(t, "the next day", []any{asked, has(a), has(b), has(c)}, []any{2, "2026-12-21, 2026-12-21", "2026-12-21, 2026-12-21", "2026-12-21, 2026-12-21"})

	// What went wrong is known everywhere, and one of them tries again.
	down = true
	dayLater(t, a)
	admin := &call{user: &auth.User{Admin: true}}
	a.refreshFeeds(t.Context())
	b.refreshFeeds(t.Context())
	equal(t, "a failure", []any{asked, a.feedError(admin) != "", b.feedError(admin), has(b)}, []any{3, true, a.feedError(admin), "2026-12-21, 2026-12-21"})
	down = false
	dayLater(t, a)
	claim, err := a.db.ClaimBlob(t.Context(), feedRoundBlob, feedRetry, time.Time{})
	ok(t, err)
	b.refreshFeeds(t.Context())
	equal(t, "while another one downloads", asked, 3)
	ok(t, a.db.ReleaseBlob(t.Context(), claim))
	b.refreshFeeds(t.Context())
	a.refreshFeeds(t.Context())
	equal(t, "it works again", []any{asked, a.feedError(admin), b.feedError(admin)}, []any{4, "", ""})
}

// Of an uploaded list and a downloaded one that say no date, every replica and every start use the one that came later.
func TestTheLaterListWithoutADateCounts(t *testing.T) {
	file := filepath.Join(t.TempDir(), "db")
	c := liveSettings(t, newIndexer(t, nil), map[string]string{"FEEDS": "on"})
	s := onFile(t, c, file, "a")
	for at, place := range map[string]string{"2026-12-21T10:00:00.000Z": downloadedFeed, "2026-12-20T10:00:00.000Z": uploadedFeed} {
		ok(t, s.db.SaveBlob(t.Context(), place+"kev", &feeds.Part{Kind: "kev", At: at, Version: place, Exploited: map[string]app.Exploit{"CVE-2026-0001": {}}}))
	}
	equal(t, "read", s.loadUploads(t.Context()), true)
	equal(t, "the later one", s.currentFeeds().KEV.Version, downloadedFeed)
}

// dayLater makes the last download a day older.
func dayLater(t *testing.T, s *Server) {
	t.Helper()
	var last feedRound
	_, err := s.db.LoadBlob(t.Context(), feedRoundBlob, &last)
	ok(t, err)
	last.Began = last.Began.Add(-24 * time.Hour)
	ok(t, s.db.SaveBlob(t.Context(), feedRoundBlob, last))
}

// The list of the EU counts as soon as an administrator chooses it, everywhere at once, and nobody asks for it before.
func TestChoosingTheListOfTheEU(t *testing.T) {
	asked, down := 0, false
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			io.WriteString(w, `{"catalogVersion":"2026.12.20","count":1,"vulnerabilities":[{"cveID":"CVE-2020-0001","dateAdded":"2026-12-20"}]}`)
		case "/eu":
			if asked++; down {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			io.WriteString(w, `[{"cveID":"CVE-2026-0001","vendorProject":"Example","product":"Gateway","dateReported":"2026/12/02","exploitationType":["ransomware"]}]`)
		default:
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer x.Close()
	file := filepath.Join(t.TempDir(), "db")
	s := onFile(t, liveSettings(t, newIndexer(t, nil), map[string]string{"FEEDS": "on", "KEV_URL": x.URL + "/kev", "EPSS_URL": x.URL + "/epss", "EU_KEV_URL": x.URL + "/eu"}), file, "a")
	s.client = x.Client()
	refresh := s.refreshFeeds
	known := func() []app.Listing {
		s.mu.Lock()
		defer s.mu.Unlock()
		settings, _ := s.settings()
		return s.feeds.Known(settings.SLA.Lists)["CVE-2026-0001"].Lists
	}
	refresh(t.Context())
	refresh(t.Context())
	equal(t, "before", []any{asked, known()}, []any{0, []app.Listing(nil)})
	ok(t, s.db.SaveSettings(t.Context(), store.SettingsChange{Values: map[string]json.RawMessage{"sla": json.RawMessage(`{"exploitedLists":"both"}`)}, Changed: []string{"sla"}, At: store.Stamp(time.Now())}, 0))
	refresh(t.Context())
	equal(t, "after", []any{asked, known()}, []any{1, []app.Listing{{List: "eu", Since: "2026-12-02"}}})
	refresh(t.Context())
	equal(t, "again on the same day", asked, 1)

	// The list is away: the last one stays, also after a restart, and the pages say so when it is a week old.
	down = true
	dayLater(t, s)
	s.refreshFeeds(t.Context())
	equal(t, "while it is away", known(), []app.Listing{{List: "eu", Since: "2026-12-02"}})
	admin := &call{user: &auth.User{Admin: true}}
	if text := s.feedError(admin); !strings.Contains(text, "HTTP 404") {
		t.Errorf("nobody says that the list of the EU cannot be loaded: %q", text)
	}
	again := onFile(t, s.cfg, file, "b")
	if !again.loadUploads(t.Context()) {
		t.Fatal("cannot be read")
	}
	lists := again.currentFeeds()
	equal(t, "after a restart", []any{lists.EU.Len(), len(lists.Missing("both")), len(lists.Guard("both"))}, []any{1, 0, 2})
}
