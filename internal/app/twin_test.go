package app

import (
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/triage"
)

// The twin: the same own host, once beside a host of another team and once alone.
func ownAlone(t *testing.T, cond1, v1, cond2, v2, pkg, os string) (withOthers, alone *World) {
	t.Helper()
	settings := config.Standard()
	settings.Owners, settings.HostOwners = map[string]string{"a": "A", "b": "B"}, []triage.TeamRule{{Match: "own", Team: "a"}, {Match: "other", Team: "b"}}
	now := time.Now()
	make := func(others bool) *World {
		b := triage.NewBuilder()
		add := func(id, name, cond, v string) {
			h := &triage.Host{ID: id, Name: name, OS: os}
			b.AddHost(h)
			if err := b.Add(h, &triage.Record{CVE: "CVE-2026-1", Severity: "High", Package: pkg, Version: v, Condition: cond, Seen: now}); err != nil {
				t.Fatal(err)
			}
		}
		add("001@own", "own", cond1, v1)
		if others {
			add("002@other", "other", cond2, v2)
		}
		w := NewWorld(b.Finish(now), nil, &settings, nil, nil, 7, 7, time.Now)
		cut, from := w.Inv.Part(w.HostsOf([]string{"a"}))
		p, err := w.Part([]string{"a"}, cut, from)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	return make(true), make(false)
}

func asJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestPartTellsOwnSupport(t *testing.T) {
	const c = "Package less than 99.0.0"
	a, b := ownAlone(t, c, "18.1.0", c, "22.1.0", "Node.js", "Microsoft Windows Server 2022 Standard 10.0.20348.1")
	x, _ := a.HostPage("001@own")
	y, _ := b.HostPage("001@own")
	if asJSON(x.Support) != asJSON(y.Support) {
		t.Errorf("host page\n with others %s\n alone       %s", asJSON(x.Support), asJSON(y.Support))
	}
	p, _ := a.Plan(url.Values{})
	q, _ := b.Plan(url.Values{})
	if asJSON(p.Support) != asJSON(q.Support) {
		t.Errorf("plan\n with others %s\n alone       %s", asJSON(p.Support), asJSON(q.Support))
	}
}

func TestPartNamesOwnFixVersion(t *testing.T) {
	a, b := ownAlone(t, "Package less than 1.2", "1.0", "Package less than 7.7.7", "7.0", "openssl", "Ubuntu 22.04")
	x, _ := a.List(url.Values{"kind": {"packages"}}, &User{}, false)
	y, _ := b.List(url.Values{"kind": {"packages"}}, &User{}, false)
	if asJSON(x) != asJSON(y) {
		t.Errorf("packages\n with others %s\n alone       %s", asJSON(x), asJSON(y))
	}
}
