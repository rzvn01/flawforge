package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/app"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The list is downloaded only where it is switched on, kept in the database, and not asked for twice a day.
func TestWindowsUpdatesAreKeptAndUsed(t *testing.T) {
	asked, down := 0, false
	x := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if asked++; down {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		io.WriteString(w, `{"Vulnerability":[{"Remediations":[{"Description":{"Value":"9000001"},"Type":2,"FixedBuild":"10.0.19045.9001"}]}]}`)
	}))
	defer x.Close()
	file := filepath.Join(t.TempDir(), "db")
	env := map[string]string{"FEEDS": "on", "WINDOWS_UPDATES_URL": x.URL + "/cvrf/"}
	if off := liveSettings(t, newIndexer(t, nil), env); off.Feeds.Windows || off.Feeds.WindowsURL != "" {
		t.Fatal("the list is on although nobody switched it on")
	}
	env["WINDOWS_UPDATES"] = "on"
	s := onFile(t, liveSettings(t, newIndexer(t, nil), env), file, "a")
	s.client = x.Client()
	has := func(s *Server) string {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.windows == nil {
			return "no list"
		}
		return s.windows["10.0.19045.9001"]
	}
	equal(t, "before", has(s), "no list")
	refresh := s.refreshWindowsUpdates()
	refresh(t.Context())
	equal(t, "first round", []any{asked, has(s)}, []any{12, "9000001"})
	refresh(t.Context())
	equal(t, "again on the same day", asked, 12)

	// A start while the address does not answer has the stored list, and does not ask on the same day.
	down = true
	again := onFile(t, liveSettings(t, newIndexer(t, nil), env), file, "b")
	again.client = x.Client()
	again.refreshWindowsUpdates()(t.Context())
	equal(t, "after a start", []any{asked, has(again)}, []any{12, "9000001"})
}

// Only the Windows of a host gets an update, and only with the list.
func TestWindowsUpdateInThePanel(t *testing.T) {
	b := triage.NewBuilder()
	h := &triage.Host{ID: "1", Name: "a", OS: "Microsoft Windows 10 Pro 10.0.19045.9000"}
	b.Add(h, &triage.Record{CVE: "CVE-2031-1", Package: h.OS, Condition: "Package less than 10.0.19045.9001"})
	inv := b.Finish(time.Now())
	list := func() []installed {
		fix := func(version string, exact bool) *triage.Fix { return &triage.Fix{Version: version, Exact: exact} }
		return []installed{
			{Pkg: h.OS, Fix: fix("10.0.19045.9001", true)}, {Pkg: "Microsoft Windows 10 Pro", Fix: fix("10.0.19045.9002", true)}, {Pkg: "Development Kit", Fix: fix("10.0.19045.9001", true)},
			{Pkg: h.OS, Fix: fix("10.0.19045.9001", false)}, {Pkg: h.OS}, {Pkg: "Microsoft", Fix: fix("10.0.19045.9001", true)},
		}
	}
	said := func(list []installed) (out []string) {
		for _, p := range list {
			if p.Update == nil {
				out = append(out, "-")
			} else {
				out = append(out, "KB"+*p.Update)
			}
		}
		return
	}
	now := &state{World: &app.World{Inv: inv}}
	without := list()
	nameWindowsUpdates(now, "1", without)
	equal(t, "without the list", said(without), []string{"-", "-", "-", "-", "-", "-"})
	now.WindowsUpdates = map[string]string{"10.0.19045.9001": "9000001"}
	with := list()
	nameWindowsUpdates(now, "1", with)
	equal(t, "with the list", said(with), []string{"KB9000001", "KB", "-", "-", "-", "-"})
	other := list()
	nameWindowsUpdates(now, "2", other)
	equal(t, "a host that is not there", said(other), []string{"-", "-", "-", "-", "-", "-"})
}
