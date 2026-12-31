package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestHelper(t *testing.T) {
	status := http.StatusOK
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			t.Errorf("asked for %s", r.URL.Path)
		}
		w.WriteHeader(status)
	}))
	defer app.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	address, _ := url.Parse(app.URL)
	getenv := func(string) string { return address.Port() }
	is := func(what string, code int, ran bool, args ...string) {
		t.Helper()
		if c, r := helper(args, getenv, io.Discard); c != code || r != ran {
			t.Errorf("%s: exit code %d, ran %v", what, c, r)
		}
	}
	is("no command starts the app", 0, false)
	is("healthy", 0, true, "health")
	status = http.StatusServiceUnavailable
	is("not healthy", 1, true, "health")
	app.Close()
	is("no answer", 1, true, "health")
	is("unknown command", 1, true, "serve")
	is("sleep without a number", 1, true, "sleep", "soon")
	start := time.Now()
	is("sleep", 0, true, "sleep", "1")
	if time.Since(start) < time.Second {
		t.Error("did not wait")
	}
}
