package connect

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/report"
)

// What happens in Fleet and in Falcon so that an entry is not listed any more. Nothing of it is a repair for FlawForge.
// A new way belongs here.
func TestWhatFleetAndCrowdStrikeLeaveOutIsNotFixed(t *testing.T) {
	never := func(what string, before, after report.Report) {
		t.Helper()
		if after.Asset.ID != before.Asset.ID || len(after.Findings) >= len(before.Findings) {
			t.Fatalf("%s: it is not the case that is meant: %+v, %d and %d findings", what, after.Asset, len(before.Findings), len(after.Findings))
		}
		for _, x := range takeBoth(t, before, after) {
			t.Errorf("%s: %s counts as fixed: %s", what, x.CVE, x.Proof)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	openssl := func(version string, cves ...string) object {
		list := []object{}
		for _, cve := range cves {
			list = append(list, object{"cve": cve, "resolved_in_version": "3.0.2"})
		}
		return object{"name": "openssl", "version": version, "vulnerabilities": list}
	}
	curl := object{"name": "curl", "version": "8.0", "vulnerabilities": []object{{"cve": "CVE-2026-0009"}}}
	fleet := func(software ...object) report.Report {
		f := newFleetWeb(t)
		f.hosts = []object{{"id": 1, "hostname": "web-1", "os_version": "Ubuntu 24.04", "detail_updated_at": now, "software_updated_at": now, "software": software}}
		return firstOf(t, f.open(nil))
	}
	had := fleet(openssl("3.0.1", "CVE-2026-0001"), curl)
	for what, software := range map[string][]object{
		"it is not listed any more":               {openssl("3.0.1"), curl},
		"the version that Fleet names as the fix": {openssl("3.0.2"), curl},
		"a higher version":                        {openssl("4.0.0"), curl},
		"the program is gone":                     {curl},
		"no vulnerability at all any more":        {openssl("3.0.2"), {"name": "curl", "version": "8.0"}},
	} {
		never("Fleet, "+what, had, fleet(software...))
	}

	falcon := func(change func(f *falconWeb)) report.Report {
		f := newFalconWeb(t)
		f.rows = []object{f.rows[0], f.rows[2]} // both of the first host
		change(f)
		return firstOf(t, f.open("secret-of-the-test"))
	}
	had = falcon(func(*falconWeb) {})
	for what, change := range map[string]func(f *falconWeb){
		"it is closed":              func(f *falconWeb) { f.rows[0]["status"] = "closed" },
		"it is expired":             func(f *falconWeb) { f.rows[0]["status"] = "expired" },
		"it is not listed any more": func(f *falconWeb) { f.rows = f.rows[1:] },
	} {
		never("CrowdStrike, "+what, had, falcon(change))
	}
}

// A token that ends before its time is asked for again, and a host ID that is none makes the whole list count for nothing.
func TestCrowdStrikeTokenAndHostID(t *testing.T) {
	f := newFalconWeb(t)
	x, ctx := f.open("secret-of-the-test"), context.Background()
	_, err := x.List(ctx, "")
	ok(t, err)
	f.token = "token-2"
	if list, err := x.List(ctx, ""); list != nil || StatusOf(err) != http.StatusUnauthorized || strings.Contains(err.Error(), "token-") {
		t.Fatal(list, err)
	}
	list, err := x.List(ctx, "")
	ok(t, err)
	if len(list.Units) != 2 {
		t.Fatal(list.Units)
	}
	for _, id := range []string{strings.Repeat("a", 101), "a\n1"} {
		f.rows[0]["aid"] = id
		if list, err := x.List(ctx, ""); err == nil || list != nil {
			t.Fatal(list, err)
		}
	}
}

// The own way of a source to say how long to wait counts where it counted before, and also when a 429 or 503 comes without
// Retry-After. It never counts instead of Retry-After.
func TestBusyAndRetryAfter(t *testing.T) {
	var mu sync.Mutex
	status, header := 0, ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if status == 0 {
			return
		}
		if header != "" {
			w.Header().Set("Retry-After", header)
		}
		w.WriteHeader(status)
		status = 0
	}))
	t.Cleanup(s.Close)
	w := opened(t, fleetKind, s, "", "token-of-the-test", nil).(*fleet).web
	waited := time.Duration(0)
	w.pause = func(_ context.Context, d time.Duration) error { waited += d; return nil }
	w.Busy = func(status int, _ http.Header) time.Duration {
		switch status {
		case http.StatusConflict:
			return 5 * time.Second
		case http.StatusTooManyRequests:
			return 7 * time.Second
		}
		return 0
	}
	for _, c := range []struct {
		status int
		header string
		want   time.Duration
	}{
		{409, "", 5 * time.Second}, {409, "9", 5 * time.Second},
		{429, "3", 3 * time.Second}, {429, "", 7 * time.Second},
		{503, "4", 4 * time.Second}, {503, "", 2 * time.Second},
	} {
		mu.Lock()
		status, header, waited = c.status, c.header, 0
		mu.Unlock()
		ok(t, w.Get(context.Background(), "/x", nil, nil, 1<<10, func(io.Reader) error { return nil }))
		if waited != c.want {
			t.Errorf("%d with Retry-After %q: waited %s, not %s", c.status, c.header, waited, c.want)
		}
	}
}
