package app

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/rzvn01/flawforge/internal/config"
	"github.com/rzvn01/flawforge/internal/store"
	"github.com/rzvn01/flawforge/internal/triage"
)

// An image is not called a host in figures, messages and tickets.
func TestKindsAreNamed(t *testing.T) {
	now := time.Date(2028, 2, 27, 12, 0, 0, 0, time.UTC)
	b := triage.NewBuilder()
	host := &triage.Host{ID: "1@web", Name: "web", Group: "Web"}
	first, second := &triage.Host{ID: "image:shop:1", Name: "shop:1", Kind: "image", Group: "Images"}, &triage.Host{ID: "image:shop:2", Name: "shop:2", Kind: "image", Group: "Images"}
	score := 9.8
	for _, x := range []struct {
		h   *triage.Host
		cve string
	}{{host, "CVE-2028-1"}, {first, "CVE-2028-1"}, {second, "CVE-2028-1"}, {first, "CVE-2028-2"}, {host, "CVE-2028-3"}} {
		// Critical findings have 15 days: these went past due yesterday.
		if err := b.Add(x.h, &triage.Record{CVE: x.cve, Severity: "Critical", Score: &score, Package: "openssl", Seen: now.AddDate(0, 0, -16)}); err != nil {
			t.Fatal(err)
		}
	}
	settings := config.Standard()
	w := NewWorld(b.Finish(now), nil, &settings, map[string]Exploit{}, nil, 7, 7, func() time.Time { return now })
	want := map[string]int{"host": 1, "image": 2}
	f := w.Figures(&User{})
	if !maps.Equal(f.LateKinds, want) || !maps.Equal(f.CriticalKinds, want) || f.LateHosts != 3 {
		t.Error(f.LateKinds, f.CriticalKinds, f.LateHosts)
	}
	if _, err := w.HostPage("image:shop:3"); err == nil || !strings.HasPrefix(err.Error(), "This image is not in the inventory") {
		t.Error(err)
	}
	db, err := store.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	teams, err := w.TeamFigures(t.Context(), db)
	if err != nil || len(teams) != 1 || !maps.Equal(teams[0].Kinds, want) {
		t.Error(teams, err)
	}
	says := func(text string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			if !strings.Contains(text, part) {
				t.Errorf("%q is missing in\n%s", part, text)
			}
		}
	}
	says(w.Digest(allTeams, 3, w.Attention(3, now, nil)).Message("o").Text(), "CVE-2028-1 (openssl): 1 host and 2 images", "CVE-2028-2 (openssl): 1 image", "CVE-2028-3 (openssl): 1 host\n")
	if c := w.Alert(allTeams, []string{"CVE-2028-1", "CVE-2028-3"}); len(c) != 2 || c[0].Places != "1 host and 2 images" || c[1].Places != "" {
		t.Error(c)
	}
	d, err := w.DraftTicket("CVE-2028-1", &TicketRequest{Title: "Update openssl", Team: nil}, &User{Edit: true}, "o")
	if err != nil {
		t.Fatal(err)
	}
	d.Describe(nil, "", "Ada")
	says(d.Text, "on 1 host and 2 images.", "Where:\n- ")
}
