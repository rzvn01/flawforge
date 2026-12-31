package server

import (
	"net/http/httptest"
	"testing"

	"github.com/rzvn01/flawforge/internal/config"
)

// open starts a server on a free port with settings from the environment.
func open(t *testing.T, env map[string]string) (*Server, *httptest.Server) {
	t.Helper()
	c, problems := config.Load(func(name string) string { return env[name] })
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	host := httptest.NewUnstartedServer(nil)
	if !c.Live {
		c.Origin = "http://" + host.Listener.Addr().String()
	}
	s, err := New(t.Context(), c)
	if err != nil {
		host.Close()
		t.Fatal(err)
	}
	host.Config.Handler = s
	host.Start()
	s.Start()
	t.Cleanup(func() {
		host.Close()
		s.Close()
	})
	return s, host
}
