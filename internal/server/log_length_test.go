package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Anybody can send a long address, also without an account.
func TestLongRequestsInTheLog(t *testing.T) {
	s := onFile(t, liveSettings(t, newIndexer(t, map[string][]string{"web": {"CVE-1"}}), nil), ":memory:", "a")
	readNow(t, s, "0")
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	defer slog.SetDefault(before)
	host := strings.TrimPrefix(s.origin, "https://")
	long := strings.Repeat("x", 12000)
	for name, x := range map[string]struct {
		method, host, at, want string
	}{
		"no such address":      {"GET", host, "/api/v1/" + long, "/api/v1/" + long[:192] + "..."},
		"needs an account":     {"GET", host, "/api/v1/vulnerabilities/" + long, "/api/v1/vulnerabilities/" + long[:176] + "..."},
		"without a version":    {"GET", host, "/api/" + long, "/api/" + long[:195] + "..."},
		"another host":         {"GET", "other.example", "/api/v1/" + long, "/api/v1/" + long[:192] + "..."},
		"two slashes":          {"GET", host, "/api//" + long, "/api//" + long[:194] + "..."},
		"an invented method":   {long, host, "/api/v1/summary", "/api/v1/summary"},
		"letters of two bytes": {"GET", host, "/api/v1/a" + strings.Repeat("é", 6000), "/api/v1/a" + strings.Repeat("é", 95) + "..."},
		"200 characters":       {"GET", host, "/api/v1/" + long[:192], "/api/v1/" + long[:192]},
		"a normal one":         {"GET", host, "/api/v1/summary?q=" + long, "/api/v1/summary"},
	} {
		log.Reset()
		r := httptest.NewRequest(http.MethodGet, x.at, nil)
		r.Method, r.Host = x.method, x.host
		s.ServeHTTP(httptest.NewRecorder(), r)
		found := 0
		for line := range strings.Lines(log.String()) {
			var in struct{ Msg, Path, Method string }
			ok(t, json.Unmarshal([]byte(line), &in))
			if len(line) > 1000 {
				t.Errorf("%s: a line with %d bytes", name, len(line))
			}
			if in.Msg == "request" {
				found++
				equal(t, name, in.Path, x.want)
			}
		}
		equal(t, name+": lines", found, 1)
	}
}
