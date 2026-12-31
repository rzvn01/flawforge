package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A script learns when to come back, and the example on the page does it.
func TestRetryAfter(t *testing.T) {
	r := (&person{t: t}).request(http.MethodPost, "/api/v1/reports", "application/octet-stream", nil)
	w := httptest.NewRecorder()
	a := &answer{ResponseWriter: w}
	a.fail(r, "1", errTooManyReports)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "30" {
		t.Error(w.Code, w.Header())
	}
	w = httptest.NewRecorder()
	(&answer{ResponseWriter: w}).fail(r, "2", errorf(bad, "No"))
	if w.Header().Get("Retry-After") != "" {
		t.Error("a wrong request does not get better")
	}
	if !strings.Contains(exampleFor("https://x"), " --retry 5 ") {
		t.Error(exampleFor("https://x"))
	}
}
