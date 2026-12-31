package config

import (
	"strings"
	"testing"
)

func TestEvents(t *testing.T) {
	read := func(env map[string]string) (Events, string) {
		c, problems := Load(func(name string) string { return env[name] })
		return c.Events, strings.Join(problems, "\n")
	}
	if e, _ := read(map[string]string{"MODE": "live"}); e.URL != "" {
		t.Fatal("on without EVENTS", e)
	}
	e, problems := read(map[string]string{"MODE": "live", "EVENTS": `{"url":"https://siem.example.org/in"}`, "EVENTS_TOKEN": "t\n"})
	if e.Format != "json" || e.Names || e.Token != "t" || strings.Contains(problems, "EVENTS") {
		t.Fatal(e, problems)
	}
	for _, wrong := range []string{`{"url":"http://siem.example.org"}`, `{"url":"https://me:secret@siem.example.org"}`, `{"url":"https://a","format":"xml"}`, `{"url":"https://a","format":"elastic"}`, `{"url":"https://a","token":"secret"}`} {
		if _, problems := read(map[string]string{"MODE": "live", "EVENTS": wrong}); !strings.Contains(problems, "EVENTS") || strings.Contains(problems, "secret") {
			t.Error(wrong, problems)
		}
	}
}
